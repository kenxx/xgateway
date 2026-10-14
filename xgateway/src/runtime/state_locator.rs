//! Private recovery locator for startup when the source is invalid.

use super::*;

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct StateLocator {
    pub(super) config_path: PathBuf,
    pub(super) database_path: PathBuf,
}
pub(super) fn locator_path(config_path: &Path) -> Result<PathBuf> {
    let name = config_path
        .file_name()
        .context("configuration filename missing")?
        .to_string_lossy();
    Ok(config_path.with_file_name(format!(".{name}.xgateway-state.json")))
}
pub(super) fn write_state_locator(config_path: &Path, database_path: &Path) -> Result<()> {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let database_path = std::path::absolute(database_path)?;
    let path = locator_path(config_path)?;
    if let Ok(metadata) = std::fs::symlink_metadata(&path) {
        anyhow::ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.mode() & 0o077 == 0,
            "state locator is not privately owned"
        );
    }
    let temporary = path.with_extension(candidates::opaque_id("pending"));
    let result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(&serde_json::to_vec(&StateLocator {
            config_path: config_path.to_owned(),
            database_path,
        })?)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, &path)?;
        std::fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
pub(super) async fn load_startup_config(config_path: &Path) -> Result<Config> {
    match Config::load(config_path) {
        Ok(config) => Ok(config),
        Err(original) => {
            use std::{
                io::Read,
                os::unix::fs::{MetadataExt, OpenOptionsExt},
            };
            let recovered = async {
                let mut file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(locator_path(config_path)?)?;
                let metadata = file.metadata()?;
                anyhow::ensure!(
                    metadata.is_file()
                        && metadata.uid() == 0
                        && metadata.mode() & 0o077 == 0
                        && metadata.len() <= 8192,
                    "state locator is not private"
                );
                let mut bytes = Vec::new();
                file.by_ref().take(8193).read_to_end(&mut bytes)?;
                let locator: StateLocator = serde_json::from_slice(&bytes)?;
                anyhow::ensure!(
                    locator.config_path == config_path && locator.database_path.is_absolute(),
                    "state locator mismatch"
                );
                anyhow::ensure!(locator.database_path.is_file(), "recovery database missing");
                let store = Store::open(&locator.database_path).await?;
                let control = ControlStore::open(store).await?;
                let intent = control
                    .pending_intents()
                    .await?
                    .into_iter()
                    .find(|intent| intent.domain == "config")
                    .context("no configuration intent to recover")?;
                let data_dir = locator
                    .database_path
                    .parent()
                    .context("database parent missing")?;
                let inputs = restore_staged(&intent, config_path, data_dir)?;
                anyhow::ensure!(
                    std::path::absolute(&inputs.config.storage.path)? == locator.database_path,
                    "frozen recovery database mismatch"
                );
                Ok::<_, anyhow::Error>(inputs.config)
            }
            .await;
            match recovered {
                Ok(config) => {
                    tracing::warn!(
                        "configuration source is invalid; verified frozen publication will recover startup"
                    );
                    Ok(config)
                }
                Err(error) => {
                    tracing::warn!(%error,"configuration recovery unavailable");
                    Err(original)
                }
            }
        }
    }
}
