//! Validated provider cache: never publish bytes that failed to parse.
use crate::{config::ProviderConfig, rules::RuleSet};
use anyhow::{Context, Result, bail};
use std::{
    collections::BTreeMap,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

pub type DownloadFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
pub trait ProviderDownloader: Send + Sync {
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a>;
}
pub struct DirectDownloader {
    client: reqwest::Client,
}
impl Default for DirectDownloader {
    fn default() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .expect("TLS client"),
        }
    }
}
impl ProviderDownloader for DirectDownloader {
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a> {
        Box::pin(async move {
            if via != "DIRECT" {
                bail!("provider {url} requires proxy transport for {via}")
            }
            let response = self.client.get(url).send().await?.error_for_status()?;
            if response
                .content_length()
                .is_some_and(|s| s > 64 * 1024 * 1024)
            {
                bail!("provider exceeds 64 MiB limit")
            }
            let mut response = response;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if bytes.len() + chunk.len() > 64 * 1024 * 1024 {
                    bail!("provider exceeds 64 MiB limit")
                }
                bytes.extend_from_slice(&chunk)
            }
            Ok(bytes)
        })
    }
}
pub fn parse_provider(spec: &ProviderConfig, bytes: &[u8]) -> Result<RuleSet> {
    match spec.provider_type.as_str() {
        "geoip-dat" => RuleSet::geoip_dat(bytes),
        "geosite-dat" => RuleSet::geosite_dat(bytes),
        "mmdb" => RuleSet::mmdb(bytes),
        "clash" => RuleSet::clash(
            std::str::from_utf8(bytes).context("Clash provider is not UTF-8")?,
            spec.behavior.as_deref().context("missing behavior")?,
        ),
        other => bail!("unsupported provider {other}"),
    }
}
pub struct ProviderManager {
    base: PathBuf,
    cache: PathBuf,
    downloader: Arc<dyn ProviderDownloader>,
    last: BTreeMap<String, Instant>,
}
impl ProviderManager {
    pub fn new(
        config_path: &Path,
        data_dir: &Path,
        downloader: Arc<dyn ProviderDownloader>,
    ) -> Self {
        Self {
            base: config_path.parent().unwrap_or(Path::new(".")).to_owned(),
            cache: data_dir.join("providers"),
            downloader,
            last: BTreeMap::new(),
        }
    }
    fn cache_path(&self, name: &str) -> Result<PathBuf> {
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
        {
            bail!("invalid provider cache name")
        }
        Ok(self.cache.join(format!("{name}.rules")))
    }
    pub async fn load(
        &mut self,
        specs: &BTreeMap<String, ProviderConfig>,
    ) -> Result<BTreeMap<String, RuleSet>> {
        let mut result = BTreeMap::new();
        for (name, spec) in specs {
            let bytes = if let Some(path) = &spec.path {
                tokio::fs::read(self.base.join(path))
                    .await
                    .with_context(|| format!("read provider {name}"))?
            } else {
                let url = spec.url.as_deref().context("provider missing URL")?;
                match self
                    .downloader
                    .download(url, &spec.via)
                    .await
                    .and_then(|b| {
                        parse_provider(spec, &b)?;
                        Ok(b)
                    }) {
                    Ok(bytes) => {
                        self.save(name, &bytes).await?;
                        bytes
                    }
                    Err(error) => {
                        tracing::warn!(provider=%name,%error,"download failed; use validated previous provider");
                        tokio::fs::read(self.cache_path(name)?)
                            .await
                            .with_context(|| {
                                format!("provider {name} unavailable and has no previous cache")
                            })?
                    }
                }
            };
            result.insert(
                name.clone(),
                parse_provider(spec, &bytes).with_context(|| format!("parse provider {name}"))?,
            );
            self.last.insert(name.clone(), Instant::now());
        }
        Ok(result)
    }
    async fn save(&self, name: &str, bytes: &[u8]) -> Result<()> {
        tokio::fs::create_dir_all(&self.cache).await?;
        let final_path = self.cache_path(name)?;
        let temporary = final_path.with_extension("pending");
        use tokio::io::AsyncWriteExt;
        let mut file = tokio::fs::File::create(&temporary).await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(temporary, final_path).await?;
        let directory = self.cache.clone();
        tokio::task::spawn_blocking(move || std::fs::File::open(directory)?.sync_all()).await??;
        Ok(())
    }
    /// Called only after runtime publication. Preparation never replaces the
    /// effective cache, including when two immutable candidates coexist.
    pub async fn publish_frozen(
        &mut self,
        specs: &BTreeMap<String, ProviderConfig>,
        bytes: &BTreeMap<String, Arc<Vec<u8>>>,
    ) -> Result<()> {
        for (name, spec) in specs {
            if spec.url.is_some() {
                self.save(name, bytes.get(name).context("prepared provider missing")?)
                    .await?;
            }
            self.last.insert(name.clone(), Instant::now());
        }
        Ok(())
    }
    pub fn due(&self, specs: &BTreeMap<String, ProviderConfig>) -> bool {
        specs.iter().any(|(name, spec)| {
            spec.url.is_some()
                && self
                    .last
                    .get(name)
                    .is_none_or(|t| t.elapsed() >= spec.interval)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Fake {
        fail: AtomicBool,
    }
    impl ProviderDownloader for Fake {
        fn download<'a>(&'a self, _: &'a str, _: &'a str) -> DownloadFuture<'a> {
            Box::pin(async move {
                if self.fail.load(Ordering::SeqCst) {
                    bail!("offline")
                }
                Ok(b"example.com\n+.example.org\n".to_vec())
            })
        }
    }
    #[tokio::test]
    async fn preserves_previous_when_network_fails() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("config.yaml");
        let fetcher = Arc::new(Fake {
            fail: AtomicBool::new(false),
        });
        let mut manager = ProviderManager::new(&source, temp.path(), fetcher.clone());
        let spec = ProviderConfig {
            provider_type: "clash".into(),
            behavior: Some("domain".into()),
            path: None,
            url: Some("https://example.com/list".into()),
            interval: Duration::from_secs(1),
            via: "DIRECT".into(),
        };
        let specs = BTreeMap::from([("domains".into(), spec)]);
        let first = manager.load(&specs).await.unwrap();
        fetcher.fail.store(true, Ordering::SeqCst);
        let second = manager.load(&specs).await.unwrap();
        assert_eq!(first["domains"].rules.len(), second["domains"].rules.len());
    }
    #[tokio::test]
    async fn relative_paths_and_no_cache_escape() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("rules.txt"), "10.0.0.0/8").unwrap();
        let spec = ProviderConfig {
            provider_type: "clash".into(),
            behavior: Some("ipcidr".into()),
            path: Some("rules.txt".into()),
            url: None,
            interval: Duration::from_secs(1),
            via: "DIRECT".into(),
        };
        let mut manager = ProviderManager::new(
            &temp.path().join("config.yaml"),
            temp.path(),
            Arc::new(DirectDownloader::default()),
        );
        assert_eq!(
            manager
                .load(&BTreeMap::from([("local".into(), spec)]))
                .await
                .unwrap()["local"]
                .rules
                .len(),
            1
        );
        assert!(manager.cache_path("../../x").is_err());
    }
    struct MutableDownload(Mutex<Vec<u8>>);
    use std::sync::Mutex;
    impl ProviderDownloader for MutableDownload {
        fn download<'a>(&'a self, _: &'a str, _: &'a str) -> DownloadFuture<'a> {
            Box::pin(async { Ok(self.0.lock().unwrap().clone()) })
        }
    }
    #[tokio::test]
    async fn malformed_update_does_not_replace_validated_cache() {
        let temp = tempfile::tempdir().unwrap();
        let downloader = Arc::new(MutableDownload(Mutex::new(
            b"payload: [example.com]\n".to_vec(),
        )));
        let mut manager = ProviderManager::new(
            &temp.path().join("config.yaml"),
            temp.path(),
            downloader.clone(),
        );
        let spec = ProviderConfig {
            provider_type: "clash".into(),
            behavior: Some("domain".into()),
            path: None,
            url: Some("https://example.com/rules".into()),
            interval: Duration::from_secs(1),
            via: "DIRECT".into(),
        };
        let specs = BTreeMap::from([("domains".into(), spec)]);
        let original = manager.load(&specs).await.unwrap();
        let cached = tokio::fs::read(manager.cache_path("domains").unwrap())
            .await
            .unwrap();
        *downloader.0.lock().unwrap() = b"payload: [42]\n".to_vec();
        let fallback = manager.load(&specs).await.unwrap();
        assert_eq!(
            original["domains"].rules.len(),
            fallback["domains"].rules.len()
        );
        assert_eq!(
            cached,
            tokio::fs::read(manager.cache_path("domains").unwrap())
                .await
                .unwrap()
        );
    }
}
