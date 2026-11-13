//! Validated provider cache: never publish bytes that failed to parse.
use crate::{config::ProviderConfig, rules::RuleSet};
use anyhow::{Context, Result, bail};
#[cfg(test)]
use std::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet},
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
/// Publication cache and per-provider refresh clocks. Input loading belongs to
/// the frozen candidate pipeline; this object never owns a downloader.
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
            }
        }
        Ok(())
    }
    pub fn due_names(&self, specs: &BTreeMap<String, ProviderConfig>) -> BTreeSet<String> {
        let now = Instant::now();
        specs
            .iter()
            .filter(|(name, spec)| {
                spec.url.is_some()
                    && self
                        .last
                        .get(*name)
                        .is_none_or(|time| now.saturating_duration_since(*time) >= spec.interval)
            })
            .map(|(name, _)| name.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(manager.due_names(&specs), BTreeSet::from(["fast".into()]));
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
        assert_eq!(manager.due_names(&specs), BTreeSet::from(["slow".into()]));
        assert!(manager.cache_path("../../escape").is_err());
    }
}
