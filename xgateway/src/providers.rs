//! Validated provider cache: never publish bytes that failed to parse.
use crate::{config::ProviderConfig, rules::RuleSet};
use anyhow::{Context, Result, bail};
#[cfg(test)]
use std::time::Duration;
use std::{
    collections::BTreeMap,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Instant,
};

pub type DownloadFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;
pub trait ProviderDownloader: Send + Sync {
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a>;
}
#[derive(Default)]
pub struct DirectDownloader {
    _private: (),
}
impl ProviderDownloader for DirectDownloader {
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a> {
        Box::pin(async move {
            if via != "DIRECT" {
                bail!("provider {url} requires proxy transport for {via}")
            }
            crate::proxy::download_direct(url).await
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
    cache: PathBuf,
    last: BTreeMap<String, Instant>,
}
impl ProviderManager {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            cache: data_dir.join("providers"),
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
    use crate::{
        api::candidates::{self, Fetch, Inputs, Source},
        config::Config,
    };
    use std::{collections::BTreeSet, sync::Mutex};

    struct Download(Mutex<Option<Vec<u8>>>);
    impl ProviderDownloader for Download {
        fn download<'a>(&'a self, _: &'a str, _: &'a str) -> DownloadFuture<'a> {
            Box::pin(async { self.0.lock().unwrap().clone().context("offline") })
        }
    }
    fn spec(path: Option<PathBuf>) -> ProviderConfig {
        ProviderConfig {
            provider_type: "clash".into(),
            behavior: Some("domain".into()),
            url: path.is_none().then(|| "https://example.com/rules".into()),
            path,
            interval: Duration::from_secs(1),
            via: "DIRECT".into(),
        }
    }
    fn write_config(directory: &Path, specs: &BTreeMap<String, ProviderConfig>) -> PathBuf {
        let mut config = Config::parse(include_str!("../../config.example.yaml")).unwrap();
        config.nodes.clear();
        config.groups.clear();
        config.rules = vec!["MATCH,DIRECT".into()];
        config.dns.policy.clear();
        for upstream in &mut config.dns.upstreams {
            upstream.via = "DIRECT".into();
        }
        config.rule_providers = specs.clone();
        let path = directory.join("config.yaml");
        std::fs::write(&path, serde_saphyr::to_string(&config).unwrap()).unwrap();
        path
    }
    async fn prepare(path: &Path, download: Arc<dyn ProviderDownloader>) -> Inputs {
        candidates::prepare(
            Source::Disk(path.to_owned()),
            path,
            &path.parent().unwrap().join("providers"),
            download,
            Fetch::Validate,
            &[7; 32],
        )
        .await
        .unwrap()
    }
    #[tokio::test]
    async fn preparation_uses_published_cache_when_network_fails_without_writing_it() {
        let temp = tempfile::tempdir().unwrap();
        let specs = BTreeMap::from([("domains".into(), spec(None))]);
        let path = write_config(temp.path(), &specs);
        let download = Arc::new(Download(Mutex::new(Some(
            b"example.com\n+.example.org\n".to_vec(),
        ))));
        let mut manager = ProviderManager::new(temp.path());
        let first = prepare(&path, download.clone()).await;
        let cache = manager.cache_path("domains").unwrap();
        assert!(!cache.exists(), "preparation must not publish a cache");
        manager
            .publish_frozen(&specs, &first.provider_bytes)
            .await
            .unwrap();
        *download.0.lock().unwrap() = None;
        let second = prepare(&path, download).await;
        assert_eq!(first.providers, second.providers);
        assert!(second.provider_errors.contains_key("domains"));
        assert_eq!(
            std::fs::read(cache).unwrap(),
            *first.provider_bytes["domains"]
        );
    }
    #[tokio::test]
    async fn production_preparation_resolves_relative_files_and_cache_rejects_escape() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("rules.txt"), "10.0.0.0/8").unwrap();
        let mut local = spec(Some("rules.txt".into()));
        local.behavior = Some("ipcidr".into());
        let specs = BTreeMap::from([("local".into(), local)]);
        let path = write_config(temp.path(), &specs);
        let inputs = prepare(&path, Arc::new(DirectDownloader::default())).await;
        assert_eq!(inputs.providers["local"].rules.len(), 1);
        assert_eq!(inputs.local[0].path, temp.path().join("rules.txt"));
        assert!(
            ProviderManager::new(temp.path())
                .cache_path("../../x")
                .is_err()
        );
    }
    #[tokio::test]
    async fn malformed_update_preserves_effective_inputs_and_published_cache() {
        let temp = tempfile::tempdir().unwrap();
        let specs = BTreeMap::from([("domains".into(), spec(None))]);
        let path = write_config(temp.path(), &specs);
        let download = Arc::new(Download(Mutex::new(Some(
            b"payload: [example.com]\n".to_vec(),
        ))));
        let original = prepare(&path, download.clone()).await;
        let mut manager = ProviderManager::new(temp.path());
        manager
            .publish_frozen(&specs, &original.provider_bytes)
            .await
            .unwrap();
        let cache = manager.cache_path("domains").unwrap();
        let cached = std::fs::read(&cache).unwrap();
        *download.0.lock().unwrap() = Some(b"payload: [42]\n".to_vec());
        assert!(
            candidates::update_effective(
                &original,
                &BTreeSet::from(["domains".into()]),
                download.clone(),
                &[7; 32]
            )
            .await
            .is_err()
        );
        let fallback = prepare(&path, download).await;
        assert_eq!(original.providers, fallback.providers);
        assert_eq!(std::fs::read(cache).unwrap(), cached);
        assert_eq!(*original.provider_bytes["domains"], cached);
    }
}
