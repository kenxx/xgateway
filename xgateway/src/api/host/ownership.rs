//! Durable host/namespace ownership and the pre-change sysctl baseline.
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
/// Host-specific baseline ownership must be persisted before a sysctl is changed.
#[derive(Clone)]
pub struct HostOwnership {
    connection: Arc<Mutex<Connection>>,
    host_id: String,
}
impl HostOwnership {
    pub async fn open(path: &Path) -> Result<Self> {
        let identity = match tokio::fs::read_to_string("/etc/machine-id").await {
            Ok(machine) if !machine.trim().is_empty() => format!("machine:{}", machine.trim()),
            _ => format!(
                "boot:{}",
                tokio::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    .await
                    .context("read fallback host boot-id")?
                    .trim()
            ),
        };
        use std::os::unix::fs::MetadataExt;
        let namespace = tokio::fs::metadata("/proc/self/ns/net")
            .await
            .context("read network namespace identity")?
            .ino();
        Self::open_with_id(path, format!("{identity}:netns:{namespace}")).await
    }
    pub async fn open_with_id(path: &Path, host_id: String) -> Result<Self> {
        if host_id.is_empty() {
            bail!("host identity cannot be empty")
        }
        let path = path.to_owned();
        let connection=tokio::task::spawn_blocking(move||->Result<Connection>{
            let connection=Connection::open(path)?;
            connection.busy_timeout(Duration::from_secs(5))?;
            connection.execute_batch("CREATE TABLE IF NOT EXISTS host_sysctl_baseline (host_id TEXT NOT NULL, key TEXT NOT NULL, original TEXT NOT NULL, applied TEXT NOT NULL, owner TEXT NOT NULL, PRIMARY KEY(host_id,key)); CREATE TABLE IF NOT EXISTS host_resource_owner (resource TEXT PRIMARY KEY, host_id TEXT NOT NULL, owner TEXT NOT NULL);")?;
            Ok(connection)
        }).await??;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            host_id,
        })
    }
    async fn db<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut Connection, String) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let connection = self.connection.clone();
        let host_id = self.host_id.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = connection
                .lock()
                .map_err(|_| anyhow::anyhow!("host baseline lock poisoned"))?;
            action(&mut connection, host_id)
        })
        .await?
    }
    pub async fn record_sysctl(&self, key: &str, original: &str, applied: &str) -> Result<()> {
        let key = key.to_owned();
        let original = original.to_owned();
        let applied = applied.to_owned();
        self.db(move|db,id|{
            db.execute("INSERT INTO host_sysctl_baseline(host_id,key,original,applied,owner) VALUES(?1,?2,?3,?4,'xgateway') ON CONFLICT(host_id,key) DO UPDATE SET applied=excluded.applied",params![id,key,original,applied])?;Ok(())
        }).await
    }
    pub async fn original(&self, key: &str) -> Result<Option<String>> {
        let key = key.to_owned();
        self.db(move|db,id|Ok(db.query_row("SELECT original FROM host_sysctl_baseline WHERE host_id=?1 AND key=?2 AND owner='xgateway'",params![id,key],|r|r.get(0)).optional()?)).await
    }
    /// A preexisting table on another host or without our ownership record is not ours.
    pub async fn claim(&self, resource: &str, already_exists: bool) -> Result<()> {
        let resource = resource.to_owned();
        self.db(move|db,id|{
            let owner:Option<(String,String)>=db.query_row("SELECT host_id,owner FROM host_resource_owner WHERE resource=?1",[&resource],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
            match owner {
                Some((host,owner)) if host==id && owner=="xgateway"=>Ok(()),
                Some((_,owner)) if owner=="xgateway" && !already_exists=>{
                    // A copied database is evidence only. An absent resource can
                    // be created afresh without inheriting the foreign baseline.
                    db.execute("UPDATE host_resource_owner SET host_id=?1 WHERE resource=?2 AND owner='xgateway'",params![id,resource])?;Ok(())
                },
                Some(_)=>bail!("resource belongs to another host or owner"),
                None if already_exists=>bail!("preexisting host resource has no xgateway ownership record"),
                None=>{db.execute("INSERT INTO host_resource_owner(resource,host_id,owner) VALUES(?1,?2,'xgateway')",params![resource,id])?;Ok(())}
            }
        }).await
    }
    pub async fn owns(&self, resource: &str) -> Result<bool> {
        let resource = resource.to_owned();
        self.db(move|db,id|Ok(db.query_row("SELECT 1 FROM host_resource_owner WHERE resource=?1 AND host_id=?2 AND owner='xgateway'",params![resource,id],|_|Ok(())).optional()?.is_some())).await
    }

    /// Absence is a clean release. Crash recovery keeps the unreleased baseline,
    /// while the next acquisition after release records the administrator's value.
    pub async fn release_sysctl(&self, key: &str, original: &str, applied: &str) -> Result<()> {
        let (key, original, applied) = (key.to_owned(), original.to_owned(), applied.to_owned());
        self.db(move |db, id| {
            db.execute(
                "DELETE FROM host_sysctl_baseline WHERE host_id=?1 AND key=?2 AND original=?3 AND applied=?4 AND owner='xgateway'",
                params![id, key, original, applied],
            )?;
            Ok(())
        }).await
    }

    pub async fn release(&self, resource: &str) -> Result<()> {
        let resource = resource.to_owned();
        self.db(move |db, id| {
            db.execute(
                "DELETE FROM host_resource_owner WHERE resource=?1 AND host_id=?2 AND owner='xgateway'",
                params![resource, id],
            )?;
            Ok(())
        }).await
    }
}
