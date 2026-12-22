//! Bounded DHCP leases and revocation guards, scoped to stable LAN names.

use super::*;

impl GatewayApi {
    pub(super) async fn populate_leases(
        &self,
        endpoint: &str,
        query: &BTreeMap<String, String>,
        view: &mut ReadView,
        config: &Config,
    ) -> Result<()> {
        if matches!(endpoint, "/dhcp/leases" | "/stats" | "/system/health") {
            let snapshots = if endpoint == "/dhcp/leases" {
                if let Some(lan) = query.get("lan") {
                    let network = config.lan(lan).context("lan_not_found")?;
                    if network.dhcp.is_none() {
                        return Ok(());
                    }
                    vec![self.dhcp.lan(lan)?.snapshot(10_000).await?]
                } else {
                    self.dhcp.snapshot_all(10_000).await?
                }
            } else {
                self.dhcp.snapshot_all(10_000).await?
            };
            for leases in snapshots {
                if leases.truncated
                    || leases.items.len() > 10_000usize.saturating_sub(view.dhcp_leases.len())
                {
                    view.scan_limits
                        .insert("/dhcp/leases".into(), "row_limit".into());
                }
                if leases.degraded && endpoint == "/system/health" {
                    // A conservative guard deadline does not mean DHCP cannot serve.
                    view.health["components"]["dhcp"]["guard_timing_uncertain"] = json!(true);
                }
                let mut pool = serde_json::to_value(leases.pool)?;
                pool["lan_id"] = json!(leases.lan_id);
                view.dhcp_pools.push(pool);
                let remaining = 10_000usize.saturating_sub(view.dhcp_leases.len());
                for item in leases.items.into_iter().take(remaining) {
                    let mut item = serde_json::to_value(item)?;
                    for field in ["granted_at", "expires_at", "hold_until"] {
                        seconds_field(&mut item, field);
                    }
                    view.dhcp_leases.push(item);
                }
            }
            if view.dhcp_pools.len() == 1 {
                view.dhcp_pool = view.dhcp_pools[0].clone();
            }
        }
        Ok(())
    }
}
