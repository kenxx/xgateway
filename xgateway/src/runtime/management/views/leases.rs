//! Bounded DHCP leases and revocation guards.

use super::*;

impl GatewayApi {
    pub(super) async fn populate_leases(&self, endpoint: &str, view: &mut ReadView) -> Result<()> {
        if matches!(endpoint, "/dhcp/leases" | "/stats" | "/system/health") {
            let leases = self.dhcp.snapshot(10_000).await?;
            if leases.truncated {
                view.scan_limits
                    .insert("/dhcp/leases".into(), "row_limit".into());
            }
            if leases.degraded && endpoint == "/system/health" {
                if view.health["status"] != "failed" {
                    view.health["status"] = json!("degraded");
                }
                view.health["components"]["dhcp"]["status"] = json!("degraded");
            }
            view.dhcp_pool = serde_json::to_value(leases.pool)?;
            for item in leases.items {
                let mut item = serde_json::to_value(item)?;
                for field in ["granted_at", "expires_at", "hold_until"] {
                    seconds_field(&mut item, field);
                }
                view.dhcp_leases.push(item);
            }
        }
        Ok(())
    }
}
