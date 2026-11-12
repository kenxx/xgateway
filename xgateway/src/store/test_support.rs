//! Fixture seeding and legacy assertions only; production writes use DHCP/control transactions.
use super::*;
use rusqlite::OptionalExtension;

impl Store {
    /// Renew one client atomically; a conflicting live address is never reassigned.
    pub(crate) async fn upsert_lease(&self, lease: &Lease) -> Result<()> {
        let mut lease = lease.clone();
        validate_lan_id(&lease.lan_id)?;
        lease.mac = normalize_mac(&lease.mac)?;
        if lease.expires_at <= lease.updated_at || lease.updated_at < 0 {
            bail!("lease expiry must be later than its nonnegative update timestamp");
        }
        self.with_connection(move |connection| {
            let transaction = connection.transaction()?;
            transaction.execute(
                "DELETE FROM dhcp_lease WHERE lan_id = ?1 AND expires_at <= ?2
                 AND NOT EXISTS(SELECT 1 FROM dhcp_identity i
                   WHERE i.lan_id = dhcp_lease.lan_id AND i.mac = dhcp_lease.mac)",
                params![lease.lan_id, lease.updated_at],
            )?;
            transaction
                .execute(
                    "INSERT INTO dhcp_lease (lan_id, mac, ip, hostname, expires_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(lan_id, mac) DO UPDATE SET ip=excluded.ip, hostname=excluded.hostname,
                    expires_at=excluded.expires_at, updated_at=excluded.updated_at",
                    params![
                        lease.lan_id,
                        lease.mac,
                        lease.ip.to_string(),
                        lease.hostname,
                        lease.expires_at,
                        lease.updated_at
                    ],
                )
                .context("persist DHCP lease (address may already belong to another client)")?;
            transaction.commit()?;
            Ok(())
        })
        .await
    }

    /// Latest advertised lease expiry in UTC; allocation must use `load_dhcp_leases`.
    pub(crate) async fn load_leases(&self, now: i64) -> Result<Vec<Lease>> {
        self.query_leases(None, Some(now), None).await
    }

    pub(crate) async fn load_lan_leases(&self, lan_id: &str, now: i64) -> Result<Vec<Lease>> {
        validate_lan_id(lan_id)?;
        self.query_leases(Some(lan_id.to_owned()), Some(now), None)
            .await
    }

    pub(crate) async fn get_selection(&self, group: &str) -> Result<Option<String>> {
        let group = group.to_owned();
        self.with_connection(move |connection| {
            Ok(connection
                .query_row(
                    "SELECT member FROM group_selection WHERE group_name = ?1",
                    [group],
                    |row| row.get(0),
                )
                .optional()?)
        })
        .await
    }

    pub(crate) async fn set_selection(&self, group: &str, member: &str, now: i64) -> Result<()> {
        self.set_selections(HashMap::from([(group.to_owned(), member.to_owned())]), now)
            .await
    }

    pub(crate) async fn set_selections(
        &self,
        selections: HashMap<String, String>,
        now: i64,
    ) -> Result<()> {
        if selections
            .iter()
            .any(|(group, member)| group.is_empty() || member.is_empty())
        {
            bail!("group and member names cannot be empty");
        }
        self.with_connection(move |connection| {
            let transaction = connection.transaction()?;
            for (group, member) in selections {
                transaction.execute(
                    "INSERT INTO group_selection (group_name, member, updated_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(group_name) DO UPDATE SET member=excluded.member, updated_at=excluded.updated_at",
                    params![group, member, now]
                )?;
            }
            transaction.commit()?;
            Ok(())
        }).await
    }
    /// Restore an exact selection snapshot, removing rows added by an aborted reload.
    pub(crate) async fn replace_selections(
        &self,
        selections: HashMap<String, String>,
        now: i64,
    ) -> Result<()> {
        if selections
            .iter()
            .any(|(group, member)| group.is_empty() || member.is_empty())
        {
            bail!("group and member names cannot be empty");
        }
        self.with_connection(move |connection| {
            let transaction = connection.transaction()?;
            transaction.execute("DELETE FROM group_selection", [])?;
            for (group, member) in selections {
                transaction.execute(
                    "INSERT INTO group_selection (group_name, member, updated_at) VALUES (?1, ?2, ?3)",
                    params![group, member, now],
                )?;
            }
            transaction.commit()?;
            Ok(())
        }).await
    }
}
