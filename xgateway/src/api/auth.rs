//! Token snapshots and peer credentials. Secret bytes never enter management DTOs.
use crate::config::{ApiConfig, ApiRole};
use anyhow::{Context, Result, bail};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::OnceLock,
};
use subtle::ConstantTimeEq;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Identity {
    pub actor: String,
    pub role: ApiRole,
    pub credential_revision: String,
}
impl Identity {
    pub fn root() -> Self {
        Self {
            actor: "unix:0".into(),
            role: ApiRole::Admin,
            credential_revision: "peercred-root".into(),
        }
    }
    pub fn permits(&self, role: ApiRole) -> bool {
        self.role.permits(role)
    }
}
#[derive(Clone)]
pub struct TokenSnapshot {
    pub name: String,
    pub role: ApiRole,
    pub path: PathBuf,
    bytes: Vec<u8>,
}
impl std::fmt::Debug for TokenSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSnapshot")
            .field("name", &self.name)
            .field("role", &self.role)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}
impl TokenSnapshot {
    /// Trusted candidate bytes previously read through the protected file reader.
    /// Permission checks belong to preparation, not a second read during commit.
    pub fn from_frozen(name: String, role: ApiRole, path: PathBuf, bytes: Vec<u8>) -> Result<Self> {
        token_bytes(&bytes)?;
        Ok(Self {
            name,
            role,
            path,
            bytes,
        })
    }
    /// Used by candidate preparation; snapshots retain the bytes that were validated.
    pub fn read(name: String, role: ApiRole, path: PathBuf) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .context("open API token file")?;
        let metadata = file.metadata().context("inspect API token file")?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
            bail!("API token file must be a regular root-owned file inaccessible to group/other")
        }
        let mut bytes = Vec::new();
        file.by_ref()
            .take(4097)
            .read_to_end(&mut bytes)
            .context("read API token file")?;
        if bytes.len() > 4096 {
            bail!("API token file exceeds 4096 bytes")
        }
        let after = file.metadata().context("reinspect API token file")?;
        if metadata.len() != after.len()
            || metadata.mtime() != after.mtime()
            || metadata.mtime_nsec() != after.mtime_nsec()
            || metadata.ctime() != after.ctime()
            || metadata.ctime_nsec() != after.ctime_nsec()
            || after.uid() != 0
            || after.mode() & 0o077 != 0
        {
            bail!("API token file changed while being read")
        }
        Ok(Self {
            name,
            role,
            path,
            bytes,
        })
    }
    /// Candidate source drift check does not publish a hash of this secret.
    pub fn still_matches(&self) -> Result<bool> {
        let current = Self::read(self.name.clone(), self.role, self.path.clone())?;
        Ok(self.bytes.ct_eq(&current.bytes).into())
    }
    pub fn secret_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
#[derive(Clone)]
struct Token {
    digest: [u8; 32],
    identity: Identity,
}
#[derive(Clone, Default)]
pub struct TokenSet {
    tokens: Vec<Token>,
    revision: String,
}
impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet")
            .field("count", &self.tokens.len())
            .field("revision", &self.revision)
            .finish()
    }
}
fn service_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(rand::random)
}
fn revision(parts: &[&[u8]]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(service_key()).expect("fixed HMAC key");
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn token_bytes(raw: &[u8]) -> Result<&[u8]> {
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    if raw.len() < 32 || raw.len() > 4096 || !raw.iter().all(|b| b.is_ascii_graphic()) {
        bail!(
            "API token needs at least 32 non-whitespace bytes; generate a cryptographically random token"
        )
    }
    // Entropy cannot be proven from a sample. Reject obvious repeated placeholders;
    // operators remain responsible for generating at least 32 random bytes.
    if raw.iter().copied().collect::<BTreeSet<_>>().len() < 8 {
        bail!("API token is an obvious low-diversity placeholder")
    }
    Ok(raw)
}
impl TokenSet {
    pub fn snapshots(config: &ApiConfig) -> Result<Vec<TokenSnapshot>> {
        config
            .tokens
            .iter()
            .map(|t| TokenSnapshot::read(t.name.clone(), t.role, t.token_file.clone()))
            .collect()
    }
    pub fn load(config: &ApiConfig) -> Result<Self> {
        Self::from_snapshots(&Self::snapshots(config)?)
    }
    pub fn from_snapshots(snapshots: &[TokenSnapshot]) -> Result<Self> {
        let mut names = BTreeSet::new();
        let mut digests = BTreeSet::new();
        let mut tokens = Vec::new();
        for snapshot in snapshots {
            if snapshot.name.is_empty() || !names.insert(&snapshot.name) {
                bail!("API token names must be unique and nonempty")
            }
            let bytes = token_bytes(&snapshot.bytes)?;
            let digest: [u8; 32] = Sha256::digest(bytes).into();
            if !digests.insert(digest) {
                bail!("duplicate API token values")
            }
            let role = match snapshot.role {
                ApiRole::Read => b"read".as_slice(),
                ApiRole::Admin => b"admin".as_slice(),
            };
            let identity = Identity {
                actor: format!("api:{}", snapshot.name),
                role: snapshot.role,
                credential_revision: revision(&[snapshot.name.as_bytes(), role, bytes]),
            };
            tokens.push(Token { digest, identity });
        }
        tokens.sort_by(|a, b| a.identity.actor.cmp(&b.identity.actor));
        let parts = tokens
            .iter()
            .map(|t| t.identity.credential_revision.as_bytes())
            .collect::<Vec<_>>();
        let revision = revision(&parts);
        Ok(Self { tokens, revision })
    }
    pub fn authenticate(&self, value: &str) -> Option<Identity> {
        if value.is_empty() || value.len() > 4096 {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        // Always compare against every token so token position cannot affect timing.
        let mut identity = None;
        for token in &self.tokens {
            if bool::from(token.digest.ct_eq(&digest)) {
                identity = Some(token.identity.clone());
            }
        }
        identity
    }
    pub fn authenticate_header(&self, value: &str) -> Option<Identity> {
        let (scheme, token) = value.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        self.authenticate(token)
    }
    pub fn valid_identity(&self, identity: &Identity) -> bool {
        if identity.actor == "unix:0" {
            return identity == &Identity::root();
        }
        self.tokens.iter().any(|token| token.identity == *identity)
    }
    pub fn credentials_revision(&self) -> &str {
        &self.revision
    }
}
/// Only kernel-reported uid 0 receives administrative Unix socket access.
pub fn unix_identity(uid: u32) -> Option<Identity> {
    (uid == 0).then(Identity::root)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snapshot(name: &str, role: ApiRole, secret: &str) -> TokenSnapshot {
        TokenSnapshot {
            name: name.into(),
            role,
            path: PathBuf::from("/unused"),
            bytes: secret.as_bytes().to_vec(),
        }
    }
    const SECRET: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_";
    #[test]
    fn roles_rotation_and_secret_safe_debug() {
        let tokens =
            TokenSet::from_snapshots(&[snapshot("dashboard", ApiRole::Read, SECRET)]).unwrap();
        let identity = tokens
            .authenticate_header(&format!("Bearer {SECRET}"))
            .unwrap();
        assert!(identity.permits(ApiRole::Read));
        assert!(!identity.permits(ApiRole::Admin));
        assert!(tokens.valid_identity(&identity));
        let rotated = TokenSet::from_snapshots(&[snapshot(
            "dashboard",
            ApiRole::Read,
            &format!("{SECRET}changed"),
        )])
        .unwrap();
        assert!(!rotated.valid_identity(&identity));
        assert_ne!(
            tokens.credentials_revision(),
            rotated.credentials_revision()
        );
        assert!(!format!("{tokens:?}").contains(SECRET));
        assert!(
            tokens
                .authenticate_header(&format!("bearer {SECRET}"))
                .is_some()
        );
        assert!(unix_identity(1000).is_none());
    }
    #[test]
    fn duplicate_empty_and_placeholder_tokens_rejected() {
        for secret in [
            "",
            "a",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(TokenSet::from_snapshots(&[snapshot("a", ApiRole::Admin, secret)]).is_err());
        }
        assert!(
            TokenSet::from_snapshots(&[
                snapshot("a", ApiRole::Admin, SECRET),
                snapshot("b", ApiRole::Read, SECRET)
            ])
            .is_err()
        );
        assert!(
            TokenSet::from_snapshots(&[
                snapshot("a", ApiRole::Admin, SECRET),
                snapshot("a", ApiRole::Read, &format!("{SECRET}other"))
            ])
            .is_err()
        );
    }
    #[test]
    fn token_file_permissions_and_frozen_dependency_check() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, format!("{SECRET}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let snap = TokenSnapshot::read("a".into(), ApiRole::Admin, path.clone()).unwrap();
        assert!(snap.still_matches().unwrap());
        std::fs::write(&path, format!("{SECRET}changed\n")).unwrap();
        assert!(!snap.still_matches().unwrap());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(TokenSnapshot::read("a".into(), ApiRole::Admin, path).is_err());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("token"), &link).unwrap();
        assert!(TokenSnapshot::read("a".into(), ApiRole::Admin, link).is_err());
    }
}
