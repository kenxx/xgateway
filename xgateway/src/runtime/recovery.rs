//! Verified persisted input snapshots used during crash recovery.

use super::*;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct EffectiveRecord {
    pub(super) fingerprint: String,
    pub(super) staging_path: PathBuf,
    pub(super) manifest_sha256: String,
    pub(super) generation: u32,
    #[serde(default)]
    pub(super) group_targets: BTreeMap<String, u16>,
}

pub(super) struct Bootstrap {
    pub(super) inputs: Inputs,
    pub(super) previous: Option<EffectiveRecord>,
    pub(super) recovering: Option<CommitIntent>,
    pub(super) recovered: bool,
    pub(super) generation: u32,
    pub(super) group_targets: BTreeMap<String, u16>,
}

pub(super) fn input_fingerprint(inputs: &Inputs) -> Result<String> {
    // Only stored privately. Public candidate digests stay process-keyed HMACs.
    let files: Vec<_> = inputs
        .local
        .iter()
        .map(|f| (f.path.to_string_lossy().into_owned(), f.sha256.clone()))
        .collect();
    let providers: BTreeMap<_, _> = inputs
        .provider_bytes
        .iter()
        .map(|(name, bytes)| (name.clone(), candidates::sha256(bytes)))
        .collect();
    Ok(candidates::sha256(&serde_json::to_vec(&(
        inputs.root.sha256.clone(),
        files,
        providers,
    ))?))
}

pub(super) async fn effective_record(store: &Store) -> Result<Option<EffectiveRecord>> {
    use rusqlite::OptionalExtension;
    store.with_connection(|connection| {
        connection.execute_batch("CREATE TABLE IF NOT EXISTS runtime_effective (singleton INTEGER PRIMARY KEY CHECK(singleton=1), document TEXT NOT NULL)")?;
        let document: Option<String> = connection.query_row("SELECT document FROM runtime_effective WHERE singleton=1", [], |row| row.get(0)).optional()?;
        document.map(|document| Ok(serde_json::from_str(&document)?)).transpose()
    }).await
}

pub(super) fn invalid_overrides(
    config: &Config,
    selections: HashMap<String, String>,
) -> Vec<String> {
    selections.into_iter().filter_map(|(name,member)| {
        let valid=config.groups.iter().find(|group|group.name==name).is_some_and(|group|matches!(&group.kind,crate::config::GroupKind::Select{members,..} if members.contains(&member)));
        (!valid).then_some(name)
    }).collect()
}
pub(super) fn remove_invalid_overrides(
    tx: &rusqlite::Transaction<'_>,
    groups: &[String],
) -> Result<()> {
    let revision: String = tx.query_row(
        "SELECT control_revision FROM control_metadata WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    for group in groups {
        tx.execute("DELETE FROM group_selection WHERE group_name=?1", [group])?;
        tx.execute("INSERT INTO control_selection_revision(group_name,revision) VALUES(?1,?2) ON CONFLICT(group_name) DO UPDATE SET revision=excluded.revision",rusqlite::params![group,revision])?;
    }
    Ok(())
}

pub(super) fn write_effective_record(
    tx: &rusqlite::Transaction<'_>,
    record: &EffectiveRecord,
) -> Result<()> {
    tx.execute("INSERT INTO runtime_effective(singleton,document) VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET document=excluded.document", [serde_json::to_string(record)?])?;
    Ok(())
}

pub(super) fn staged_record(
    inputs: &Inputs,
    path: PathBuf,
    generation: u32,
    group_targets: BTreeMap<String, u16>,
) -> Result<EffectiveRecord> {
    Ok(EffectiveRecord {
        group_targets,
        fingerprint: input_fingerprint(inputs)?,
        manifest_sha256: candidates::sha256(&std::fs::read(path.join("manifest.json"))?),
        staging_path: path,
        generation,
    })
}

/// Recovery reads only the fsynced, privately owned snapshot named by an intent.
/// It never refetches providers or substitutes current token/config bytes.
pub(super) fn restore_staged(
    intent: &CommitIntent,
    config_path: &Path,
    data_dir: &Path,
) -> Result<Inputs> {
    use std::os::unix::fs::MetadataExt;
    let directory = PathBuf::from(
        intent.after["staging_path"]
            .as_str()
            .context("missing recovery staging path")?,
    );
    let expected_manifest = intent.after["manifest_sha256"]
        .as_str()
        .context("missing recovery manifest hash")?;
    let root = data_dir
        .join("control-staging")
        .canonicalize()
        .context("recovery staging directory missing")?;
    let canonical = directory.canonicalize()?;
    anyhow::ensure!(
        canonical.parent() == Some(root.as_path()),
        "recovery staging path escapes state directory"
    );
    let metadata = std::fs::symlink_metadata(&directory)?;
    anyhow::ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "recovery directory is not private"
    );
    let manifest_path = directory.join("manifest.json");
    let metadata = std::fs::symlink_metadata(&manifest_path)?;
    anyhow::ensure!(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() <= 1024 * 1024
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "recovery manifest is not private"
    );
    let manifest_bytes = std::fs::read(&manifest_path)?;
    anyhow::ensure!(
        candidates::sha256(&manifest_bytes) == expected_manifest,
        "recovery manifest checksum mismatch"
    );
    let manifest: Vec<Value> = serde_json::from_slice(&manifest_bytes)?;
    anyhow::ensure!(
        !manifest.is_empty() && manifest.len() <= 8192,
        "invalid recovery manifest length"
    );
    let mut names = BTreeSet::new();
    let mut restored = BTreeMap::new();
    let mut bytes_total = 0usize;
    for (index, row) in manifest.iter().enumerate() {
        let name = row["name"]
            .as_str()
            .context("invalid recovery input name")?;
        anyhow::ensure!(names.insert(name.to_owned()), "duplicate recovery input");
        let filename = row["file"]
            .as_str()
            .context("invalid recovery input filename")?;
        anyhow::ensure!(
            filename == format!("input-{index}"),
            "invalid recovery input path"
        );
        let path = directory.join(filename);
        let metadata = std::fs::symlink_metadata(&path)?;
        anyhow::ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() <= 64 * 1024 * 1024
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o077 == 0,
            "recovery input is not private"
        );
        let bytes = Arc::new(std::fs::read(&path)?);
        let sha256 = candidates::sha256(&bytes);
        anyhow::ensure!(
            row["sha256"].as_str() == Some(sha256.as_str()),
            "recovery input checksum mismatch"
        );
        bytes_total = bytes_total
            .checked_add(bytes.len())
            .context("recovery size overflow")?;
        anyhow::ensure!(
            bytes_total <= 256 * 1024 * 1024,
            "recovery input size exceeds limit"
        );
        restored.insert(name.to_owned(), (bytes, sha256));
    }
    let (root_bytes, root_sha256) = restored
        .remove("config")
        .context("recovery config input missing")?;
    let config = Config::parse(std::str::from_utf8(&root_bytes)?)?;
    let root_input = FileInput {
        path: config_path.to_owned(),
        bytes: root_bytes,
        sha256: root_sha256,
    };
    let base = config_path.parent().unwrap_or(Path::new("."));
    let mut local = Vec::new();
    let mut provider_bytes = BTreeMap::new();
    let mut providers = BTreeMap::new();
    for (name, spec) in &config.rule_providers {
        let key = format!("provider:{name}");
        let (bytes, _) = restored
            .remove(&key)
            .context("recovery provider input missing")?;
        providers.insert(
            name.clone(),
            crate::providers::parse_provider(spec, &bytes)?,
        );
        provider_bytes.insert(name.clone(), bytes);
        if let Some(path) = &spec.path {
            let path = base.join(path);
            if local.iter().any(|input: &FileInput| input.path == path) {
                continue;
            }
            let (bytes, sha256) = restored
                .remove(&path.to_string_lossy().into_owned())
                .context("recovery local provider input missing")?;
            local.push(FileInput {
                path,
                bytes,
                sha256,
            });
        }
    }
    if let Some(api) = &config.api {
        for token in &api.tokens {
            let path = if token.token_file.is_absolute() {
                token.token_file.clone()
            } else {
                base.join(&token.token_file)
            };
            if !local.iter().any(|input| input.path == path) {
                let (bytes, sha256) = restored
                    .remove(&path.to_string_lossy().into_owned())
                    .context("recovery token input missing")?;
                local.push(FileInput {
                    path,
                    bytes,
                    sha256,
                });
            }
        }
    }
    anyhow::ensure!(restored.is_empty(), "unexpected recovery inputs");
    local.sort_by(|a, b| a.path.cmp(&b.path));
    let inputs = Inputs {
        config,
        root: root_input,
        local,
        providers: Arc::new(providers),
        provider_bytes,
        provider_errors: BTreeMap::new(),
        refreshed_providers: BTreeMap::new(),
        checked_providers: Default::default(),
        verify_root: false,
        digest: intent.after["candidate_digest"]
            .as_str()
            .unwrap_or("recovered")
            .to_owned(),
        bytes: bytes_total,
    };
    candidates::token_set(&inputs)?;
    Ok(inputs)
}
