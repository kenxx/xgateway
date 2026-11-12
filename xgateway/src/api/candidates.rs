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
    pub checked_providers: BTreeSet<String>,
    pub verify_root: bool,
    pub digest: String,
    pub bytes: usize,
}
impl Inputs {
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

pub async fn prepare(
    source: Source,
    config_path: &Path,
    cache: &Path,
    downloader: Arc<dyn ProviderDownloader>,
    fetch: Fetch,
    digest_key: &[u8; 32],
) -> Result<Inputs> {
    let (config, root, verify_root) = match source {
        Source::Disk(path) => {
            tokio::task::spawn_blocking(move || -> Result<_> {
                let root = FileInput::read(&path)?;
                let config = Config::parse(std::str::from_utf8(&root.bytes)?)?;
                Ok((config, root, true))
            })
            .await??
        }
        Source::Effective { config, root } => (*config, root, false),
        Source::Frozen {
            config,
            root,
            verify_root,
        } => (*config, root, verify_root),
    };
    let base = config_path.parent().unwrap_or(Path::new("."));
    let mut local = Vec::new();
    let mut providers = BTreeMap::new();
    let mut provider_bytes = BTreeMap::new();
    let mut provider_errors = BTreeMap::new();
    let mut parse_remaining = downloader.memory_limit();
    for (name, spec) in &config.rule_providers {
        let mut parsed = None;
        let bytes = if let Some(path) = &spec.path {
            let input = FileInput::read(&base.join(path))?;
            let bytes = input.bytes.clone();
            local.push(input);
            bytes
        } else {
            let should_fetch = match &fetch {
                Fetch::Validate => true,
                Fetch::Update(names) => names.contains(name),
            };
            let previous = cache.join(format!("{name}.rules"));
            if should_fetch {
                let url = spec.url.as_deref().context("provider URL missing")?;
                match downloader.download(url, &spec.via).await.and_then(|bytes| {
                    ensure!(
                        bytes.len() as u64 <= MAX_FILE,
                        "provider exceeds byte limit"
                    );
                    let content = parse_provider_limited(
                        spec,
                        &bytes,
                        parse_remaining.saturating_sub(bytes.len()),
                    )?;
                    Ok((bytes, content))
                }) {
                    Ok((bytes, content)) => {
                        parsed = Some(content);
                        Arc::new(bytes)
                    }
                    Err(error)
                        if error
                            .downcast_ref::<super::persistence::ApiError>()
                            .is_some_and(|error| error.code == "resource_limit") =>
                    {
                        return Err(error);
                    }
                    Err(error) if matches!(fetch, Fetch::Validate) => {
                        provider_errors.insert(name.clone(), format!("{error:#}"));
                        Arc::new(
                            std::fs::read(previous)
                                .context("provider unavailable without valid cache")?,
                        )
                    }
                    Err(_) => bail!("provider update failed for {name}"),
                }
            } else {
                Arc::new(std::fs::read(previous).context("effective provider cache missing")?)
            }
        };
        ensure!(
            bytes.len() as u64 <= MAX_FILE,
            "provider exceeds byte limit"
        );
        let content = match parsed {
            Some(content) => content,
            None => {
                parse_provider_limited(spec, &bytes, parse_remaining.saturating_sub(bytes.len()))?
            }
        };
        let charge = bytes
            .len()
            .saturating_add(if Arc::strong_count(&content.0) == 1 {
                content.memory_usage()
            } else {
                0
            });
        if parse_remaining != usize::MAX {
            ensure!(charge <= parse_remaining, "provider parsing resource_limit");
            parse_remaining -= charge;
        }
        providers.insert(name.clone(), content);
        provider_bytes.insert(name.clone(), bytes);
    }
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
    let bytes = root.bytes.len()
        + local.iter().map(|f| f.bytes.len()).sum::<usize>()
        + provider_bytes.values().map(|f| f.len()).sum::<usize>();
    ensure!(bytes <= MAX_CANDIDATE_BYTES, "candidate resource_limit");
    let mut mac = Hmac::<Sha256>::new_from_slice(digest_key).expect("HMAC key");
    mac.update(root.sha256.as_bytes());
    for input in &local {
        mac.update(input.path.as_os_str().as_encoded_bytes());
        mac.update(input.sha256.as_bytes());
    }
    for (name, content) in &provider_bytes {
        mac.update(name.as_bytes());
        mac.update(sha256(content).as_bytes());
    }
    let digest = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    let inputs = Inputs {
        checked_providers: config
            .rule_providers
            .iter()
            .filter(|(name, spec)| spec.url.is_some() && !provider_errors.contains_key(*name))
            .map(|(name, _)| name.clone())
            .collect(),
        config,
        root,
        local,
        providers: Arc::new(providers),
        provider_bytes,
        provider_errors,
        verify_root,
        digest,
        bytes,
    };
    inputs.verify_sources()?;
    Ok(inputs)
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
    next.verify_sources()?;
    next.checked_providers = names.clone();
    let mut parsed = next.providers.as_ref().clone();
    for name in names {
        let spec = next
            .config
            .rule_providers
            .get(name)
            .context("provider not found")?;
        let url = spec.url.as_deref().context("remote provider required")?;
        let bytes = downloader.download(url, &spec.via).await.map_err(|error| {
            if error
                .downcast_ref::<super::persistence::ApiError>()
                .is_some_and(|error| error.code == "resource_limit")
            {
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
        ensure!(bytes.len() as u64 <= MAX_FILE, "provider resource_limit");
        next.provider_errors.remove(name);
        if previous
            .provider_bytes
            .get(name)
            .is_some_and(|old| old.as_slice() == bytes.as_slice())
        {
            continue;
        }
        let rules =
            parse_provider_limited(spec, &bytes, parse_remaining.saturating_sub(bytes.len()))
                .map_err(|error| {
                    if error
                        .downcast_ref::<super::persistence::ApiError>()
                        .is_some_and(|error| error.code == "resource_limit")
                    {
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
        let charge = bytes
            .len()
            .saturating_add(if Arc::strong_count(&rules.0) == 1 {
                rules.memory_usage()
            } else {
                0
            });
        if parse_remaining != usize::MAX {
            ensure!(charge <= parse_remaining, "provider parsing resource_limit");
            parse_remaining -= charge;
        }
        parsed.insert(name.clone(), rules);
        next.provider_bytes.insert(name.clone(), Arc::new(bytes));
        next.provider_errors.remove(name);
    }
    if parsed.iter().any(|(name, set)| {
        previous
            .providers
            .get(name)
            .is_none_or(|old| old.content_id() != set.content_id())
    }) {
        next.providers = Arc::new(parsed);
    }
    next.bytes = next.root.bytes.len()
        + next.local.iter().map(|i| i.bytes.len()).sum::<usize>()
        + next.provider_bytes.values().map(|b| b.len()).sum::<usize>();
    ensure!(
        next.bytes <= MAX_CANDIDATE_BYTES,
        "candidate resource_limit"
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC key");
    mac.update(next.root.sha256.as_bytes());
    for input in &next.local {
        mac.update(input.path.as_os_str().as_encoded_bytes());
        mac.update(input.sha256.as_bytes());
    }
    for (name, bytes) in &next.provider_bytes {
        mac.update(name.as_bytes());
        mac.update(sha256(bytes).as_bytes());
    }
    next.digest = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    next.verify_sources()?;
    Ok(next)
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
    pub fn take(&self, id: &str, principal: &str, generation: u32) -> Result<Candidate<T>> {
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
        candidate.inputs.verify_sources()?;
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
            checked_providers: Default::default(),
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
            checked_providers: Default::default(),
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
    #[test]
    fn consume_is_atomic_and_expired_private_resources_are_pruned() {
        let temp = tempfile::tempdir().unwrap();
        let candidates = Arc::new(Candidates::default());
        let id = candidates
            .insert("actor".into(), 1, basic_inputs(&temp), vec![], ())
            .unwrap();
        assert!(candidates.take(&id, "different", 1).is_err());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let candidates = candidates.clone();
            let id = id.clone();
            handles.push(std::thread::spawn(move || {
                candidates.take(&id, "actor", 1).is_ok()
            }));
        }
        assert_eq!(
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|success| *success)
                .count(),
            1
        );
        assert!(
            candidates
                .take(&id, "actor", 1)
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
    #[test]
    fn failed_submission_consumes_candidate_and_releases_private_quota() {
        let temp = tempfile::tempdir().unwrap();
        let candidates = Candidates::default();
        let inputs = basic_inputs(&temp);
        let path = inputs.root.path.clone();
        let id = candidates
            .insert("actor".into(), 1, inputs, vec![], ())
            .unwrap();
        std::fs::write(path, b"changed").unwrap();
        assert!(candidates.take(&id, "different", 1).is_err());
        assert_eq!(candidates.entries.lock().unwrap().len(), 1);
        assert!(
            candidates
                .take(&id, "actor", 1)
                .err()
                .unwrap()
                .to_string()
                .contains("source_changed")
        );
        assert!(candidates.entries.lock().unwrap().is_empty());
        assert!(
            candidates
                .take(&id, "actor", 1)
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
}
