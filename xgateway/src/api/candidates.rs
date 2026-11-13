//! Immutable, private inputs. Publication is performed by the runtime owner.
use crate::{
    config::Config,
    providers::{ProviderDownloader, parse_provider_limited},
    rules::RuleSet,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::{fs::MetadataExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_CANDIDATE_BYTES: usize = 256 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 512 * 1024 * 1024;

/// Bound CPU/file preparation separately from Tokio's packet-serving workers.
/// The permit lives in the blocking closure even if its async waiter is cancelled.
static PREPARATION_WORK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

pub(crate) async fn blocking<T, F>(work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let permit = PREPARATION_WORK
        .acquire()
        .await
        .context("preparation queue closed")?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .context("preparation worker failed")?
}

pub fn opaque_id(prefix: &str) -> String {
    let bytes: [u8; 18] = rand::random();
    format!("{prefix}_{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Clone)]
pub struct FileInput {
    pub path: PathBuf,
    pub bytes: Arc<Vec<u8>>,
    pub sha256: String,
}
impl FileInput {
    pub fn read(path: &Path) -> Result<Self> {
        let before = std::fs::metadata(path).context("read input metadata")?;
        ensure!(
            before.is_file() && before.len() <= MAX_FILE,
            "input file too large"
        );
        let bytes = std::fs::read(path).context("read input")?;
        let after = std::fs::metadata(path).context("recheck input metadata")?;
        ensure!(
            (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec()
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec()
            ) && bytes.len() as u64 == after.len(),
            "source_changed"
        );
        Ok(Self {
            path: path.to_owned(),
            sha256: sha256(&bytes),
            bytes: Arc::new(bytes),
        })
    }
    pub fn verify(&self) -> Result<()> {
        ensure!(
            Self::read(&self.path).context("source_changed")?.sha256 == self.sha256,
            "source_changed"
        );
        Ok(())
    }
}

#[derive(Clone)]
pub struct Inputs {
    pub config: Config,
    pub root: FileInput,
    pub local: Vec<FileInput>,
    pub providers: Arc<BTreeMap<String, RuleSet>>,
    pub provider_bytes: BTreeMap<String, Arc<Vec<u8>>>,
    pub provider_errors: BTreeMap<String, String>,
    /// Successful remote fetches in this candidate, not cache publications.
    pub refreshed_providers: BTreeMap<String, Instant>,
    pub checked_providers: BTreeSet<String>,
    pub verify_root: bool,
    pub digest: String,
    pub bytes: usize,
}
impl Inputs {
    pub async fn verify_sources_async(&self) -> Result<()> {
        let inputs = self.clone();
        blocking(move || inputs.verify_sources()).await
    }
    pub fn verify_sources(&self) -> Result<()> {
        if self.verify_root {
            self.root.verify()?;
        }
        for input in &self.local {
            input.verify()?;
        }
        if let Some(api) = &self.config.api {
            let base = self.root.path.parent().unwrap_or(Path::new("."));
            for token in &api.tokens {
                let path = if token.token_file.is_absolute() {
                    token.token_file.clone()
                } else {
                    base.join(&token.token_file)
                };
                let previous = self
                    .local
                    .iter()
                    .find(|input| input.path == path)
                    .context("source_changed")?;
                let current =
                    super::auth::TokenSnapshot::read(token.name.clone(), token.role, path)
                        .context("source_changed")?;
                ensure!(
                    current.secret_bytes() == previous.bytes.as_slice(),
                    "source_changed"
                );
            }
        }
        Ok(())
    }
    pub fn changed_from(&self, other: &Self) -> bool {
        self.root.sha256 != other.root.sha256
            || self.provider_bytes.iter().any(|(name, bytes)| {
                other
                    .provider_bytes
                    .get(name)
                    .is_none_or(|old| **old != **bytes)
            })
            || self.provider_bytes.len() != other.provider_bytes.len()
            || self
                .local
                .iter()
                .map(|f| (&f.path, &f.sha256))
                .collect::<Vec<_>>()
                != other
                    .local
                    .iter()
                    .map(|f| (&f.path, &f.sha256))
                    .collect::<Vec<_>>()
    }
    /// fsync before writing the intent; files are never exposed by the API.
    pub fn stage(&self, parent: &Path, id: &str) -> Result<PathBuf> {
        use std::io::Write;
        ensure!(
            id.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
            "invalid staging id"
        );
        std::fs::create_dir_all(parent)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        let directory = parent.join(id);
        std::fs::create_dir(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        let result = (|| -> Result<()> {
            let mut manifest = Vec::new();
            for (index, (name, bytes)) in
                std::iter::once(("config".to_owned(), self.root.bytes.clone()))
                    .chain(
                        self.local
                            .iter()
                            .map(|f| (f.path.to_string_lossy().into_owned(), f.bytes.clone())),
                    )
                    .chain(
                        self.provider_bytes
                            .iter()
                            .map(|(name, bytes)| (format!("provider:{name}"), bytes.clone())),
                    )
                    .enumerate()
            {
                let filename = format!("input-{index}");
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(directory.join(&filename))?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                manifest
                    .push(serde_json::json!({"name":name,"file":filename,"sha256":sha256(&bytes)}));
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(directory.join("manifest.json"))?;
            file.write_all(&serde_json::to_vec(&manifest)?)?;
            file.sync_all()?;
            std::fs::File::open(&directory)?.sync_all()?;
            std::fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_dir_all(&directory);
        }
        result?;
        Ok(directory)
    }
}

pub enum Source {
    Disk(PathBuf),
    Effective {
        config: Box<Config>,
        root: FileInput,
    },
    Frozen {
        config: Box<Config>,
        root: FileInput,
        verify_root: bool,
    },
}
pub enum Fetch {
    Validate,
    Update(BTreeSet<String>),
}

pub(crate) async fn freeze_source(source: Source) -> Result<Source> {
    match source {
        Source::Disk(path) => {
            blocking(move || {
                let root = FileInput::read(&path)?;
                let config = Config::parse(std::str::from_utf8(&root.bytes)?)?;
                Ok(Source::Frozen {
                    config: Box::new(config),
                    root,
                    verify_root: true,
                })
            })
            .await
        }
        source => Ok(source),
    }
}

/// Parse and account for immutable provider content on a preparation worker.
fn parse_frozen_provider(
    spec: &crate::config::ProviderConfig,
    bytes: &[u8],
    maximum: usize,
) -> Result<(RuleSet, usize)> {
    ensure!(
        bytes.len() as u64 <= MAX_FILE,
        "provider exceeds byte limit"
    );
    let rules = parse_provider_limited(spec, bytes, maximum.saturating_sub(bytes.len()))?;
    let charge = bytes
        .len()
        .saturating_add(if Arc::strong_count(&rules.0) == 1 {
            rules.memory_usage()
        } else {
            0
        });
    if maximum != usize::MAX && charge > maximum {
        return Err(super::persistence::ApiError::new(
            "resource_limit",
            "provider parsing memory budget exhausted",
            429,
        )
        .with_details(serde_json::json!({"resource":"configuration_preparation","phase":"parse"}))
        .into());
    }
    Ok((rules, charge))
}

async fn parse_download(
    spec: crate::config::ProviderConfig,
    bytes: Vec<u8>,
    maximum: usize,
) -> Result<(Arc<Vec<u8>>, RuleSet, usize)> {
    blocking(move || {
        let (rules, charge) = parse_frozen_provider(&spec, &bytes, maximum)?;
        Ok((Arc::new(bytes), rules, charge))
    })
    .await
}

fn is_resource_limit(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<super::persistence::ApiError>()
        .is_some_and(|error| error.code == "resource_limit")
}

pub async fn prepare(
    source: Source,
    config_path: &Path,
    cache: &Path,
    downloader: Arc<dyn ProviderDownloader>,
    fetch: Fetch,
    digest_key: &[u8; 32],
) -> Result<Inputs> {
    let (config, root, verify_root) = match freeze_source(source).await? {
        Source::Effective { config, root } => (*config, root, false),
        Source::Frozen {
            config,
            root,
            verify_root,
        } => (*config, root, verify_root),
        Source::Disk(_) => unreachable!("disk source was frozen"),
    };
    let base = config_path.parent().unwrap_or(Path::new(".")).to_owned();
    let mut local = Vec::new();
    let mut providers = BTreeMap::new();
    let mut provider_bytes = BTreeMap::new();
    let mut provider_errors = BTreeMap::new();
    let mut refreshed_providers = BTreeMap::new();
    let mut parse_remaining = downloader.memory_limit();
    for (name, spec) in &config.rule_providers {
        let (bytes, rules, charge) = if let Some(path) = &spec.path {
            let path = base.join(path);
            let spec = spec.clone();
            let (input, rules, charge) = blocking(move || {
                let input = FileInput::read(&path)?;
                let (rules, charge) = parse_frozen_provider(&spec, &input.bytes, parse_remaining)?;
                Ok((input, rules, charge))
            })
            .await?;
            let bytes = input.bytes.clone();
            local.push(input);
            (bytes, rules, charge)
        } else {
            let should_fetch = match &fetch {
                Fetch::Validate => true,
                Fetch::Update(names) => names.contains(name),
            };
            let previous = cache.join(format!("{name}.rules"));
            let download = if should_fetch {
                let url = spec.url.as_deref().context("provider URL missing")?;
                match downloader.download(url, &spec.via).await {
                    Ok(bytes) => Some(parse_download(spec.clone(), bytes, parse_remaining).await),
                    Err(error) => Some(Err(error)),
                }
            } else {
                None
            };
            match download {
                Some(Ok(parsed)) => {
                    refreshed_providers.insert(name.clone(), Instant::now());
                    parsed
                }
                result => {
                    if let Some(Err(error)) = result {
                        if is_resource_limit(&error) {
                            return Err(error);
                        }
                        if !matches!(fetch, Fetch::Validate) {
                            bail!("provider update failed for {name}");
                        }
                        provider_errors.insert(name.clone(), format!("{error:#}"));
                    }
                    let spec = spec.clone();
                    blocking(move || {
                        let input = FileInput::read(&previous)
                            .context("provider unavailable without valid cache")?;
                        let (rules, charge) =
                            parse_frozen_provider(&spec, &input.bytes, parse_remaining)?;
                        Ok((input.bytes, rules, charge))
                    })
                    .await?
                }
            }
        };
        if parse_remaining != usize::MAX {
            parse_remaining -= charge;
        }
        providers.insert(name.clone(), rules);
        provider_bytes.insert(name.clone(), bytes);
    }
    let digest_key = *digest_key;
    blocking(move || {
        if let Some(api) = &config.api {
            for token in &api.tokens {
                let path = if token.token_file.is_absolute() {
                    token.token_file.clone()
                } else {
                    base.join(&token.token_file)
                };
                let snapshot =
                    super::auth::TokenSnapshot::read(token.name.clone(), token.role, path.clone())?;
                let bytes = snapshot.secret_bytes().to_vec();
                local.push(FileInput {
                    path,
                    sha256: sha256(&bytes),
                    bytes: Arc::new(bytes),
                });
            }
        }
        local.sort_by(|a, b| a.path.cmp(&b.path));
        local.dedup_by(|a, b| a.path == b.path);
        let mut inputs = Inputs {
            config,
            root,
            local,
            providers: Arc::new(providers),
            provider_bytes,
            provider_errors,
            checked_providers: refreshed_providers.keys().cloned().collect(),
            refreshed_providers,
            verify_root,
            digest: String::new(),
            bytes: 0,
        };
        refresh_digest(&mut inputs, &digest_key)?;
        inputs.verify_sources()?;
        Ok(inputs)
    })
    .await
}

/// Called only on a bounded preparation worker.
fn refresh_digest(inputs: &mut Inputs, key: &[u8; 32]) -> Result<()> {
    inputs.bytes = inputs.root.bytes.len()
        + inputs
            .local
            .iter()
            .map(|input| input.bytes.len())
            .sum::<usize>()
        + inputs
            .provider_bytes
            .values()
            .map(|bytes| bytes.len())
            .sum::<usize>();
    ensure!(
        inputs.bytes <= MAX_CANDIDATE_BYTES,
        "candidate resource_limit"
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC key");
    mac.update(inputs.root.sha256.as_bytes());
    for input in &inputs.local {
        mac.update(input.path.as_os_str().as_encoded_bytes());
        mac.update(input.sha256.as_bytes());
    }
    for (name, bytes) in &inputs.provider_bytes {
        mac.update(name.as_bytes());
        mac.update(sha256(bytes).as_bytes());
    }
    inputs.digest = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(())
}

pub fn token_set(inputs: &Inputs) -> Result<super::auth::TokenSet> {
    let Some(api) = &inputs.config.api else {
        return Ok(super::auth::TokenSet::default());
    };
    let base = inputs.root.path.parent().unwrap_or(Path::new("."));
    let snapshots = api
        .tokens
        .iter()
        .map(|token| {
            let path = if token.token_file.is_absolute() {
                token.token_file.clone()
            } else {
                base.join(&token.token_file)
            };
            let input = inputs
                .local
                .iter()
                .find(|input| input.path == path)
                .context("candidate token input missing")?;
            super::auth::TokenSnapshot::from_frozen(
                token.name.clone(),
                token.role,
                path,
                input.bytes.as_ref().clone(),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    super::auth::TokenSet::from_snapshots(&snapshots)
}

pub async fn update_effective(
    previous: &Inputs,
    names: &BTreeSet<String>,
    downloader: Arc<dyn ProviderDownloader>,
    key: &[u8; 32],
) -> Result<Inputs> {
    let mut parse_remaining = downloader.memory_limit();
    let mut next = previous.clone();
    next.verify_root = false;
    next.refreshed_providers.clear();
    next.checked_providers.clear();
    next.verify_sources_async().await?;
    // RuleSet itself shares immutable content; unchanged providers are not cloned deeply.
    let mut parsed = next.providers.as_ref().clone();
    for name in names {
        let spec = next
            .config
            .rule_providers
            .get(name)
            .context("provider not found")?;
        let url = spec.url.as_deref().context("remote provider required")?;
        let bytes = downloader.download(url, &spec.via).await.map_err(|error| {
            if is_resource_limit(&error) {
                return error;
            }
            super::persistence::ApiError::new(
                "dependency_unavailable",
                "provider download failed; effective versions retained",
                503,
            )
            .with_details(serde_json::json!({"provider":name,"phase":"download"}))
            .into()
        })?;
        let old_bytes = previous.provider_bytes.get(name).cloned();
        let spec = spec.clone();
        let updated = blocking(move || {
            ensure!(bytes.len() as u64 <= MAX_FILE, "provider resource_limit");
            if old_bytes
                .as_ref()
                .is_some_and(|old| old.as_slice() == bytes.as_slice())
            {
                return Ok(None);
            }
            let (rules, charge) = parse_frozen_provider(&spec, &bytes, parse_remaining)?;
            Ok(Some((Arc::new(bytes), rules, charge)))
        })
        .await
        .map_err(|error| {
            if is_resource_limit(&error) {
                return error;
            }
            super::persistence::ApiError::new(
                "dependency_unavailable",
                "provider content is invalid; effective versions retained",
                503,
            )
            .with_details(serde_json::json!({"provider":name,"phase":"parse"}))
            .into()
        })?;
        if let Some((bytes, rules, charge)) = updated {
            if parse_remaining != usize::MAX {
                parse_remaining -= charge;
            }
            parsed.insert(name.clone(), rules);
            next.provider_bytes.insert(name.clone(), bytes);
        }
        next.provider_errors.remove(name);
        next.checked_providers.insert(name.clone());
        next.refreshed_providers
            .insert(name.clone(), Instant::now());
    }
    if parsed.iter().any(|(name, set)| {
        previous
            .providers
            .get(name)
            .is_none_or(|old| old.content_id() != set.content_id())
    }) {
        next.providers = Arc::new(parsed);
    }
    let key = *key;
    blocking(move || {
        refresh_digest(&mut next, &key)?;
        next.verify_sources()?;
        Ok(next)
    })
    .await
}

pub struct Candidate<T> {
    pub id: String,
    pub principal: String,
    pub base_generation: u32,
    pub inputs: Inputs,
    pub restart_fields: Vec<String>,
    pub expires: Instant,
    pub prepared: T,
}
pub struct Candidates<T> {
    entries: Mutex<BTreeMap<String, Candidate<T>>>,
    consumed: Mutex<BTreeMap<String, (String, Instant)>>,
}
impl<T> Default for Candidates<T> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            consumed: Mutex::new(BTreeMap::new()),
        }
    }
}
impl<T> Candidates<T> {
    pub fn insert(
        &self,
        principal: String,
        base_generation: u32,
        inputs: Inputs,
        restart_fields: Vec<String>,
        prepared: T,
    ) -> Result<String> {
        self.prune()?;
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("candidate lock poisoned"))?;
        entries.retain(|_, c| c.expires > Instant::now());
        ensure!(
            entries
                .values()
                .filter(|c| c.principal == principal)
                .count()
                < 4,
            "candidate resource_limit"
        );
        ensure!(
            entries.values().map(|c| c.inputs.bytes).sum::<usize>() + inputs.bytes
                <= MAX_TOTAL_BYTES,
            "candidate resource_limit"
        );
        let id = opaque_id("cand");
        entries.insert(
            id.clone(),
            Candidate {
                id: id.clone(),
                principal,
                base_generation,
                inputs,
                restart_fields,
                expires: Instant::now() + Duration::from_secs(600),
                prepared,
            },
        );
        Ok(id)
    }
    fn consume(&self, id: &str, principal: &str, generation: u32) -> Result<Candidate<T>> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("candidate lock poisoned"))?;
        let mut consumed = self
            .consumed
            .lock()
            .map_err(|_| anyhow::anyhow!("candidate consumed lock poisoned"))?;
        consumed.retain(|_, (_, expires)| *expires > Instant::now());
        if consumed
            .get(id)
            .is_some_and(|(owner, _)| owner == principal)
        {
            bail!("candidate_consumed");
        }
        let candidate = entries.get(id).context("candidate_expired")?;
        ensure!(candidate.principal == principal, "candidate_expired");
        ensure!(candidate.expires > Instant::now(), "candidate_expired");
        ensure!(consumed.len() < 4096, "candidate resource_limit");
        consumed.insert(id.to_owned(), (principal.to_owned(), candidate.expires));
        let candidate = entries.remove(id).expect("checked candidate");
        drop(consumed);
        drop(entries);
        ensure!(
            candidate.base_generation == generation,
            "generation_conflict"
        );
        Ok(candidate)
    }
    pub async fn take(&self, id: &str, principal: &str, generation: u32) -> Result<Candidate<T>> {
        let candidate = self.consume(id, principal, generation)?;
        candidate.inputs.verify_sources_async().await?;
        Ok(candidate)
    }
    pub fn prune(&self) -> Result<()> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("candidate lock poisoned"))?;
        entries.retain(|_, candidate| candidate.expires > Instant::now());
        self.consumed
            .lock()
            .map_err(|_| anyhow::anyhow!("candidate consumed lock poisoned"))?
            .retain(|_, (_, expires)| *expires > Instant::now());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::parse_provider;
    struct Download(Vec<u8>);
    impl ProviderDownloader for Download {
        fn download<'a>(&'a self, _: &'a str, _: &'a str) -> crate::providers::DownloadFuture<'a> {
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }
    fn source(temp: &tempfile::TempDir) -> (PathBuf, FileInput, Config) {
        let path = temp.path().join("config.yaml");
        std::fs::write(&path, include_bytes!("../../../config.example.yaml")).unwrap();
        let file = FileInput::read(&path).unwrap();
        let config = Config::parse(std::str::from_utf8(&file.bytes).unwrap()).unwrap();
        (path, file, config)
    }
    fn basic_inputs(temp: &tempfile::TempDir) -> Inputs {
        let (_, root, config) = source(temp);
        Inputs {
            bytes: root.bytes.len(),
            config,
            root,
            local: vec![],
            providers: Arc::new(BTreeMap::new()),
            provider_bytes: BTreeMap::new(),
            provider_errors: BTreeMap::new(),
            refreshed_providers: BTreeMap::new(),
            checked_providers: BTreeSet::new(),
            verify_root: true,
            digest: "test".into(),
        }
    }
    #[test]
    fn local_dependency_detects_content_change() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("input");
        std::fs::write(&file, b"first").unwrap();
        let input = FileInput::read(&file).unwrap();
        std::fs::write(&file, b"other").unwrap();
        assert!(input.verify().is_err());
    }
    #[test]
    fn staging_preserves_exact_inputs_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let bytes = include_bytes!("../../../config.example.yaml");
        std::fs::write(&source, bytes).unwrap();
        let root = FileInput::read(&source).unwrap();
        let input = Inputs {
            config: Config::parse(std::str::from_utf8(bytes).unwrap()).unwrap(),
            root,
            local: vec![],
            providers: Arc::new(BTreeMap::new()),
            provider_bytes: BTreeMap::new(),
            provider_errors: BTreeMap::new(),
            refreshed_providers: BTreeMap::new(),
            checked_providers: BTreeSet::new(),
            verify_root: true,
            digest: "test".into(),
            bytes: bytes.len(),
        };
        let staged = input
            .stage(&temp.path().join("staging"), "op_test")
            .unwrap();
        assert_eq!(std::fs::read(staged.join("input-0")).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(staged.join("input-0"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            input
                .stage(&temp.path().join("staging"), "../escape")
                .is_err()
        );
    }
    #[tokio::test]
    async fn frozen_root_never_switches_to_new_disk_yaml() {
        let temp = tempfile::tempdir().unwrap();
        let (path, root, config) = source(&temp);
        std::fs::write(
            &path,
            include_str!("../../../config.example.yaml").replace("MATCH,proxy", "MATCH,DIRECT"),
        )
        .unwrap();
        let result = prepare(
            Source::Frozen {
                config: Box::new(config),
                root,
                verify_root: true,
            },
            &path,
            temp.path(),
            Arc::new(Download(vec![])),
            Fetch::Validate,
            &[7; 32],
        )
        .await;
        assert!(result.is_err());
        assert!(result.err().unwrap().to_string().contains("source_changed"));
    }
    #[tokio::test]
    async fn consume_is_atomic_and_expired_private_resources_are_pruned() {
        let temp = tempfile::tempdir().unwrap();
        let candidates = Arc::new(Candidates::default());
        let id = candidates
            .insert("actor".into(), 1, basic_inputs(&temp), vec![], ())
            .unwrap();
        assert!(candidates.take(&id, "different", 1).await.is_err());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let candidates = candidates.clone();
            let id = id.clone();
            handles.push(tokio::spawn(async move {
                candidates.take(&id, "actor", 1).await.is_ok()
            }));
        }
        let mut successes = 0;
        for handle in handles {
            successes += usize::from(handle.await.unwrap());
        }
        assert_eq!(successes, 1);
        assert!(
            candidates
                .take(&id, "actor", 1)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("candidate_consumed")
        );
        let id = candidates
            .insert("actor".into(), 1, basic_inputs(&temp), vec![], ())
            .unwrap();
        candidates
            .entries
            .lock()
            .unwrap()
            .get_mut(&id)
            .unwrap()
            .expires = Instant::now();
        candidates.prune().unwrap();
        assert!(candidates.entries.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn failed_submission_consumes_candidate_and_releases_private_quota() {
        let temp = tempfile::tempdir().unwrap();
        let candidates = Candidates::default();
        let inputs = basic_inputs(&temp);
        let path = inputs.root.path.clone();
        let id = candidates
            .insert("actor".into(), 1, inputs, vec![], ())
            .unwrap();
        std::fs::write(path, b"changed").unwrap();
        assert!(candidates.take(&id, "different", 1).await.is_err());
        assert_eq!(candidates.entries.lock().unwrap().len(), 1);
        assert!(
            candidates
                .take(&id, "actor", 1)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("source_changed")
        );
        assert!(candidates.entries.lock().unwrap().is_empty());
        assert!(
            candidates
                .take(&id, "actor", 1)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("candidate_consumed")
        );
    }
    #[tokio::test]
    async fn remote_update_keeps_effective_local_inputs_and_rejects_disk_drift() {
        use crate::config::ProviderConfig;
        let temp = tempfile::tempdir().unwrap();
        let mut effective = basic_inputs(&temp);
        let file = temp.path().join("local.txt");
        std::fs::write(&file, "example.org\n").unwrap();
        let local = FileInput::read(&file).unwrap();
        effective.local.push(local.clone());
        let spec = ProviderConfig {
            provider_type: "clash".into(),
            behavior: Some("domain".into()),
            path: None,
            url: Some("https://example.invalid/provider".into()),
            interval: Duration::from_secs(3600),
            via: "DIRECT".into(),
        };
        effective
            .config
            .rule_providers
            .insert("remote".into(), spec.clone());
        effective.providers = Arc::new(BTreeMap::from([(
            "remote".into(),
            parse_provider(&spec, b"old.example\n").unwrap(),
        )]));
        effective
            .provider_bytes
            .insert("remote".into(), Arc::new(b"old.example\n".to_vec()));
        let names = BTreeSet::from(["remote".into()]);
        let next = update_effective(
            &effective,
            &names,
            Arc::new(Download(b"new.example\n".to_vec())),
            &[5; 32],
        )
        .await
        .unwrap();
        assert_eq!(next.local[0].sha256, local.sha256);
        assert_eq!(next.root.bytes, effective.root.bytes);
        std::fs::write(&file, "secretly-new.example\n").unwrap();
        assert!(
            update_effective(
                &effective,
                &names,
                Arc::new(Download(b"new.example\n".to_vec())),
                &[5; 32]
            )
            .await
            .is_err()
        );
        assert_eq!(
            effective.provider_bytes["remote"].as_slice(),
            b"old.example\n"
        );
    }
    fn remote_spec(url: &str) -> crate::config::ProviderConfig {
        crate::config::ProviderConfig {
            provider_type: "clash".into(),
            behavior: Some("domain".into()),
            path: None,
            url: Some(url.into()),
            interval: Duration::from_secs(3600),
            via: "DIRECT".into(),
        }
    }

    #[tokio::test]
    async fn candidate_pipeline_validates_before_publication_and_preserves_previous_cache() {
        let temp = tempfile::tempdir().unwrap();
        let (path, root, mut config) = source(&temp);
        config
            .rule_providers
            .insert("remote".into(), remote_spec("https://example.invalid/list"));
        let cache = temp.path().join("providers");
        let prepare_with = |bytes| {
            prepare(
                Source::Effective {
                    config: Box::new(config.clone()),
                    root: root.clone(),
                },
                &path,
                &cache,
                Arc::new(Download(bytes)),
                Fetch::Validate,
                &[7; 32],
            )
        };
        let first = prepare_with(b"payload: [old.example]\n".to_vec())
            .await
            .unwrap();
        assert!(!cache.exists(), "preparation must not publish cache bytes");
        assert_eq!(
            first
                .refreshed_providers
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["remote".into()])
        );
        let mut manager = crate::providers::ProviderManager::new(temp.path());
        manager
            .publish_frozen(
                &config.rule_providers,
                &first.provider_bytes,
                &first.refreshed_providers,
            )
            .await
            .unwrap();
        let cached = std::fs::read(cache.join("remote.rules")).unwrap();
        let fallback = prepare_with(b"payload: [42]\n".to_vec()).await.unwrap();
        assert_eq!(fallback.providers["remote"], first.providers["remote"]);
        assert!(fallback.refreshed_providers.is_empty());
        assert!(fallback.provider_errors.contains_key("remote"));
        assert_eq!(std::fs::read(cache.join("remote.rules")).unwrap(), cached);
        // Updating explicitly fails instead of accepting a malformed replacement.
        assert!(
            update_effective(
                &first,
                &BTreeSet::from(["remote".into()]),
                Arc::new(Download(b"payload: [42]\n".to_vec())),
                &[7; 32]
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(cache.join("remote.rules")).unwrap(), cached);
    }

    #[tokio::test]
    async fn local_provider_is_frozen_relative_to_configuration_and_detects_later_edits() {
        let temp = tempfile::tempdir().unwrap();
        let (path, root, mut config) = source(&temp);
        std::fs::write(temp.path().join("local.rules"), "local.example\n").unwrap();
        let mut local = remote_spec("https://unused.invalid");
        local.url = None;
        local.path = Some("local.rules".into());
        config.rule_providers.insert("local".into(), local);
        let inputs = prepare(
            Source::Effective {
                config: Box::new(config),
                root,
            },
            &path,
            temp.path(),
            Arc::new(Download(vec![])),
            Fetch::Validate,
            &[7; 32],
        )
        .await
        .unwrap();
        assert_eq!(inputs.providers["local"].rules.len(), 1);
        assert!(inputs.refreshed_providers.is_empty());
        inputs.verify_sources_async().await.unwrap();
        std::fs::write(temp.path().join("local.rules"), "new.example\n").unwrap();
        assert!(inputs.verify_sources_async().await.is_err());
    }

    #[tokio::test]
    async fn updating_one_provider_shares_unchanged_payload_and_fetches_only_requested_name() {
        struct OneDownload;
        impl ProviderDownloader for OneDownload {
            fn download<'a>(
                &'a self,
                url: &'a str,
                _: &'a str,
            ) -> crate::providers::DownloadFuture<'a> {
                Box::pin(async move {
                    ensure!(
                        url == "https://example.invalid/fast",
                        "unrequested provider downloaded"
                    );
                    Ok(b"new.example\n".to_vec())
                })
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let mut inputs = basic_inputs(&temp);
        let fast = remote_spec("https://example.invalid/fast");
        let slow = remote_spec("https://example.invalid/slow");
        inputs.config.rule_providers =
            BTreeMap::from([("fast".into(), fast.clone()), ("slow".into(), slow.clone())]);
        inputs.providers = Arc::new(BTreeMap::from([
            (
                "fast".into(),
                parse_provider(&fast, b"old.example\n").unwrap(),
            ),
            (
                "slow".into(),
                parse_provider(&slow, b"slow.example\n").unwrap(),
            ),
        ]));
        inputs.provider_bytes = BTreeMap::from([
            ("fast".into(), Arc::new(b"old.example\n".to_vec())),
            ("slow".into(), Arc::new(b"slow.example\n".to_vec())),
        ]);
        let next = update_effective(
            &inputs,
            &BTreeSet::from(["fast".into()]),
            Arc::new(OneDownload),
            &[7; 32],
        )
        .await
        .unwrap();
        assert!(Arc::ptr_eq(
            &inputs.providers["slow"].0,
            &next.providers["slow"].0
        ));
        assert!(Arc::ptr_eq(
            &inputs.provider_bytes["slow"],
            &next.provider_bytes["slow"]
        ));
        assert!(!Arc::ptr_eq(
            &inputs.providers["fast"].0,
            &next.providers["fast"].0
        ));
        assert_eq!(
            next.refreshed_providers
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["fast".into()])
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn slow_preparation_does_not_block_async_work_or_exceed_worker_limit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
        let (release, released) = std::sync::mpsc::channel();
        let released = Arc::new(Mutex::new(released));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let active = active.clone();
            let maximum = maximum.clone();
            let started = started.clone();
            let released = released.clone();
            tasks.push(tokio::spawn(blocking(move || {
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                maximum.fetch_max(current, Ordering::SeqCst);
                started.send(()).unwrap();
                released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            })));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            starts.recv().await.unwrap();
            starts.recv().await.unwrap();
            // This timer must run while both blocking workers are occupied.
            tokio::time::sleep(Duration::from_millis(10)).await;
        })
        .await
        .unwrap();
        assert!(starts.try_recv().is_err());
        // Cancelling the waiters must not release permits while their closures
        // still occupy blocking threads. The other four jobs must remain queued.
        tasks[0].abort();
        tasks[1].abort();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(starts.try_recv().is_err());
        for _ in 0..6 {
            release.send(()).unwrap();
        }
        for (index, task) in tasks.into_iter().enumerate() {
            if index < 2 {
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                task.await.unwrap().unwrap();
            }
        }
        assert_eq!(maximum.load(Ordering::SeqCst), 2);
    }
}
