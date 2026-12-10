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
    fn memory_limit(&self) -> usize {
        usize::MAX
    }
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a>;
}
pub struct MemoryLimitedDownloader {
    pub inner: Arc<dyn ProviderDownloader>,
    pub maximum: usize,
}
impl ProviderDownloader for MemoryLimitedDownloader {
    fn memory_limit(&self) -> usize {
        self.maximum
    }
    fn download<'a>(&'a self, url: &'a str, via: &'a str) -> DownloadFuture<'a> {
        Box::pin(async move {
            let bytes = self.inner.download(url, via).await?;
            if bytes.len() > self.maximum {
                return Err(crate::api::persistence::ApiError::new(
                    "resource_limit",
                    "provider download exceeds configuration memory headroom",
                    429,
                )
                .with_details(
                    serde_json::json!({"resource":"configuration_preparation","phase":"download"}),
                )
                .into());
            }
            Ok(bytes)
        })
    }
}
pub fn parse_provider_limited(
    spec: &ProviderConfig,
    bytes: &[u8],
    maximum: usize,
) -> Result<RuleSet> {
    crate::rules::model::with_parse_limit(maximum, || parse_provider(spec, bytes))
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
    use std::sync::{Mutex, OnceLock, Weak};
    type Key = (String, Option<String>, String);
    type Cache = BTreeMap<Key, Weak<crate::rules::model::RuleSetData>>;
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    let key = (
        spec.provider_type.clone(),
        spec.behavior.clone(),
        crate::api::candidates::sha256(bytes),
    );
    let cache = CACHE.get_or_init(Default::default);
    if let Some(content) = cache
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
        .and_then(Weak::upgrade)
    {
        return Ok(RuleSet(content));
    }
    let content = parse_uncached(spec, bytes)?;
    let mut entries = cache.lock().unwrap_or_else(|p| p.into_inner());
    entries.retain(|_, weak| weak.strong_count() > 0);
    if entries.len() >= 128 {
        entries.pop_first();
    }
    // Another preparation may have parsed the same content concurrently.
    if let Some(existing) = entries.get(&key).and_then(Weak::upgrade) {
        return Ok(RuleSet(existing));
    }
    entries.insert(key, Arc::downgrade(&content.0));
    Ok(content)
}
fn parse_uncached(spec: &ProviderConfig, bytes: &[u8]) -> Result<RuleSet> {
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
/// Publication cache and per-provider refresh clocks. Input loading belongs to
/// the frozen candidate pipeline; this object never owns a downloader.
pub struct ProviderManager {
    cache: PathBuf,
    last: BTreeMap<String, Instant>,
    failures: BTreeMap<String, (usize, Instant)>,
}
impl ProviderManager {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            cache: data_dir.join("providers"),
            last: BTreeMap::new(),
            failures: BTreeMap::new(),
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
    /// Only successful fetches advance a provider's refresh clock. Publishing a
    /// different provider or a local configuration cannot postpone its deadline.
    /// On startup, restored cache entries start a fresh scheduling interval.
    pub async fn publish_frozen(
        &mut self,
        specs: &BTreeMap<String, ProviderConfig>,
        bytes: &BTreeMap<String, Arc<Vec<u8>>>,
        refreshed: &BTreeMap<String, Instant>,
    ) -> Result<()> {
        self.last
            .retain(|name, _| specs.get(name).is_some_and(|spec| spec.url.is_some()));
        self.failures
            .retain(|name, _| specs.get(name).is_some_and(|spec| spec.url.is_some()));
        for (name, spec) in specs {
            if spec.url.is_some() && (refreshed.contains_key(name) || !self.last.contains_key(name))
            {
                self.save(name, bytes.get(name).context("prepared provider missing")?)
                    .await?;
                let fetched_at = refreshed.get(name).copied().unwrap_or_else(Instant::now);
                self.last
                    .entry(name.clone())
                    .and_modify(|last| *last = (*last).max(fetched_at))
                    .or_insert(fetched_at);
                if refreshed.contains_key(name) {
                    self.failures.remove(name);
                }
            }
        }
        Ok(())
    }
    pub fn record_failure(
        &mut self,
        names: &std::collections::BTreeSet<String>,
        maximum: std::time::Duration,
        resource_blocked: bool,
    ) -> std::time::Duration {
        let mut delay = std::time::Duration::from_secs(5);
        for name in names {
            let failures = self.failures.get(name).map_or(0, |(count, _)| *count);
            let base = if resource_blocked {
                maximum
            } else {
                std::time::Duration::from_secs(
                    [5, 30, 120, 600]
                        .get(failures)
                        .copied()
                        .unwrap_or(maximum.as_secs()),
                )
                .min(maximum)
            };
            let jitter = std::time::Duration::from_millis(
                rand::random::<u64>() % ((base.as_millis() / 10).max(1) as u64),
            );
            let wait = (base + jitter).min(maximum);
            self.failures.insert(
                name.clone(),
                (failures.saturating_add(1), Instant::now() + wait),
            );
            delay = delay.max(wait);
        }
        delay
    }
    pub fn next_due(&self, specs: &BTreeMap<String, ProviderConfig>) -> Option<String> {
        let now = Instant::now();
        specs
            .iter()
            .filter(|(name, spec)| {
                spec.url.is_some()
                    && self
                        .last
                        .get(*name)
                        .is_none_or(|time| now.saturating_duration_since(*time) >= spec.interval)
                    && self
                        .failures
                        .get(*name)
                        .is_none_or(|(_, next)| now >= *next)
            })
            .min_by_key(|(name, spec)| {
                (
                    self.last
                        .get(*name)
                        .and_then(|last| last.checked_add(spec.interval)),
                    *name,
                )
            })
            .map(|(name, _)| name.clone())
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
    #[test]
    fn parse_limits_stop_new_content_and_do_not_leak_into_next_parse() {
        let spec = spec(None);
        let error = parse_provider_limited(&spec, b"parse-limited-unique.example", 1).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<crate::api::persistence::ApiError>()
                .unwrap()
                .code,
            "resource_limit"
        );
        let parsed = parse_provider(&spec, b"parse-limited-unique.example").unwrap();
        let shared = parse_provider_limited(&spec, b"parse-limited-unique.example", 1).unwrap();
        assert_eq!(parsed.content_id(), shared.content_id());
        assert_eq!(parsed.rules.len(), 1);
    }
    #[tokio::test]
    async fn unchanged_checks_share_content_and_recover_stale_status() {
        let temp = tempfile::tempdir().unwrap();
        let specs = BTreeMap::from([("domains".into(), spec(None))]);
        let path = write_config(temp.path(), &specs);
        let download = Arc::new(Download(Mutex::new(Some(b"unchanged.example".to_vec()))));
        let mut original = prepare(&path, download.clone()).await;
        original
            .provider_errors
            .insert("domains".into(), "previous failure".into());
        for _ in 0..100 {
            let checked = candidates::update_effective(
                &original,
                &BTreeSet::from(["domains".into()]),
                download.clone(),
                &[7; 32],
            )
            .await
            .unwrap();
            assert!(!checked.changed_from(&original));
            assert!(Arc::ptr_eq(&checked.providers, &original.providers));
            assert!(Arc::ptr_eq(
                &checked.provider_bytes["domains"],
                &original.provider_bytes["domains"]
            ));
            assert!(checked.provider_errors.is_empty());
        }
    }
    #[test]
    fn parse_cache_shares_content_and_separates_parsing_parameters() {
        let spec = spec(None);
        let first = parse_provider(&spec, b"cache-sharing.example").unwrap();
        let second = parse_provider(&spec, b"cache-sharing.example").unwrap();
        assert_eq!(first.content_id(), second.content_id());
        let weak = Arc::downgrade(&first.0);
        drop((first, second));
        assert!(weak.upgrade().is_none());
        let mut different = spec;
        different.behavior = Some("ipcidr".into());
        assert!(parse_provider(&different, b"cache-sharing.example").is_err());
    }
    #[test]
    fn a_failed_automatic_provider_does_not_postpone_a_healthy_due_provider() {
        let path = tempfile::tempdir().unwrap();
        let mut manager = ProviderManager::new(path.path());
        let specs = BTreeMap::from([
            ("broken".into(), spec(None)),
            ("healthy".into(), spec(None)),
        ]);
        let now = Instant::now();
        manager
            .last
            .insert("broken".into(), now - Duration::from_secs(10));
        manager
            .last
            .insert("healthy".into(), now - Duration::from_secs(5));
        assert_eq!(manager.next_due(&specs).as_deref(), Some("broken"));
        manager.record_failure(
            &BTreeSet::from(["broken".into()]),
            Duration::from_secs(60),
            true,
        );
        assert_eq!(manager.next_due(&specs).as_deref(), Some("healthy"));
    }
    #[tokio::test]
    async fn due_selection_and_retry_state_survive_other_provider_updates() {
        let temp = tempfile::tempdir().unwrap();
        let specs = BTreeMap::from([("a".into(), spec(None)), ("b".into(), spec(None))]);
        let bytes = BTreeMap::from([
            ("a".into(), Arc::new(b"a.example".to_vec())),
            ("b".into(), Arc::new(b"b.example".to_vec())),
        ]);
        let mut manager = ProviderManager::new(temp.path());
        manager
            .publish_frozen(&specs, &bytes, &BTreeMap::new())
            .await
            .unwrap();
        manager
            .last
            .insert("b".into(), Instant::now() - Duration::from_secs(2));
        assert_eq!(manager.next_due(&specs).as_deref(), Some("b"));
        let maximum = Duration::from_secs(1800);
        assert_eq!(
            manager.record_failure(&BTreeSet::from(["b".into()]), maximum, true),
            maximum
        );
        manager
            .publish_frozen(
                &specs,
                &bytes,
                &BTreeMap::from([("a".into(), Instant::now())]),
            )
            .await
            .unwrap();
        assert_eq!(manager.next_due(&specs), None);
        assert!(manager.failures.contains_key("b"));
        manager
            .publish_frozen(
                &specs,
                &bytes,
                &BTreeMap::from([("b".into(), Instant::now())]),
            )
            .await
            .unwrap();
        assert!(!manager.failures.contains_key("b"));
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
            .publish_frozen(&specs, &first.provider_bytes, &first.refreshed_providers)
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
            .publish_frozen(
                &specs,
                &original.provider_bytes,
                &original.refreshed_providers,
            )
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
    #[tokio::test]
    async fn refresh_clocks_and_cache_writes_are_per_provider() {
        let temp = tempfile::tempdir().unwrap();
        let mut manager = ProviderManager::new(temp.path());
        let spec = |seconds| ProviderConfig {
            provider_type: "clash".into(),
            behavior: Some("domain".into()),
            path: None,
            url: Some("https://example.invalid/list".into()),
            interval: Duration::from_secs(seconds),
            via: "DIRECT".into(),
        };
        let specs = BTreeMap::from([("fast".into(), spec(300)), ("slow".into(), spec(86400))]);
        let bytes = BTreeMap::from([
            ("fast".into(), Arc::new(b"fast.example\n".to_vec())),
            ("slow".into(), Arc::new(b"slow.example\n".to_vec())),
        ]);
        manager
            .publish_frozen(&specs, &bytes, &BTreeMap::new())
            .await
            .unwrap();
        let now = Instant::now();
        manager
            .last
            .insert("fast".into(), now - Duration::from_secs(301));
        manager
            .last
            .insert("slow".into(), now - Duration::from_secs(86399));
        assert_eq!(manager.next_due(&specs).as_deref(), Some("fast"));
        let slow_clock = manager.last["slow"];
        let slow_metadata = std::fs::metadata(manager.cache_path("slow").unwrap())
            .unwrap()
            .modified()
            .unwrap();
        manager
            .publish_frozen(&specs, &bytes, &BTreeMap::from([("fast".into(), now)]))
            .await
            .unwrap();
        assert_eq!(
            manager.last["fast"], now,
            "publication must keep the fetch timestamp"
        );
        assert_eq!(manager.last["slow"], slow_clock);
        manager
            .publish_frozen(
                &specs,
                &bytes,
                &BTreeMap::from([("fast".into(), now - Duration::from_secs(120))]),
            )
            .await
            .unwrap();
        assert_eq!(
            manager.last["fast"], now,
            "an older no-op candidate cannot rewind a later successful refresh"
        );
        assert_eq!(
            std::fs::metadata(manager.cache_path("slow").unwrap())
                .unwrap()
                .modified()
                .unwrap(),
            slow_metadata
        );
        manager
            .last
            .insert("slow".into(), now - Duration::from_secs(86401));
        assert_eq!(manager.next_due(&specs).as_deref(), Some("slow"));
        assert!(manager.cache_path("../../escape").is_err());
    }
}
