//! Incarnation-aware kernel operations required by a session owner.
use super::SessionProtocol;
use anyhow::{Result, bail};
use std::net::SocketAddr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowIdentity {
    pub protocol: SessionProtocol,
    pub client: SocketAddr,
    pub destination: SocketAddr,
    pub target: u16,
    pub cookie: u64,
}

/// Calls must compare the incarnation inside the kernel, rather than perform
/// a user-space lookup followed by an unconditional delete. A true TCP
/// capability also asserts a pinned protection hook survives daemon exit.
pub trait FlowControl: Send + Sync {
    fn flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
    ) -> Result<Option<u64>>;
    /// Validate captured selection evidence before claiming immutable kernel
    /// metadata. Kernel adapters override this to compare and register inside
    /// one short control section; a mismatch must have no claim side effects.
    fn claim_flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
        expected_cookie: Option<u64>,
    ) -> Result<Option<u64>> {
        let cookie = self
            .flow_cookie(protocol, client, destination, target)?
            .filter(|cookie| *cookie != 0);
        if expected_cookie.is_some_and(|expected| cookie != Some(expected)) {
            bail!("flow_incarnation_changed: retry node selection with current flow")
        }
        Ok(cookie)
    }
    fn tcp_termination_supported(&self) -> bool {
        false
    }
    fn udp_termination_supported(&self) -> bool {
        false
    }
    fn prepare_tcp_termination(&self, _identity: &FlowIdentity) -> Result<()> {
        bail!("feature_unavailable: continuous TCP protection is unavailable")
    }
    /// True means this call installed a new guard. False means the same
    /// incarnation was already reserved; that guard belongs to its old owner.
    fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
        self.prepare_tcp_termination(identity)?;
        Ok(true)
    }
    /// Preflight failure must have no reservation side effects. Per-item
    /// results preserve successful ownership before a later failure so the
    /// caller can roll back, including retaining failed rollback guards.
    fn prepare_tcp_termination_batch_owned(
        &self,
        identities: &[FlowIdentity],
    ) -> Result<Vec<Result<bool>>> {
        let mut results = Vec::with_capacity(identities.len());
        for identity in identities {
            let result = self.prepare_tcp_termination_owned(identity);
            let failed = result.is_err();
            results.push(result);
            if failed {
                break;
            }
        }
        Ok(results)
    }
    /// Roll back only a TERMINATING reservation, comparing owner and cookie.
    /// A CLOSED guard must never be released by this method.
    fn cancel_tcp_reservation(&self, _identity: &FlowIdentity) -> Result<bool> {
        bail!("feature_unavailable: safe TCP reservation rollback is unavailable")
    }
    fn invalidate_flow(&self, _identity: &FlowIdentity) -> Result<bool> {
        bail!("feature_unavailable: atomic flow invalidation is unavailable")
    }
    /// Release immutable socket metadata on a natural TCP close while leaving
    /// the packet cache intact. This too must compare the kernel cookie.
    fn release_session(&self, _identity: &FlowIdentity) -> Result<bool> {
        Ok(false)
    }
    fn finish_tcp_termination(&self, _identity: &FlowIdentity) -> Result<()> {
        bail!("feature_unavailable: continuous TCP protection is unavailable")
    }
}
#[derive(Default)]
pub struct UnmanagedFlows;
impl FlowControl for UnmanagedFlows {
    fn flow_cookie(
        &self,
        _: SessionProtocol,
        _: SocketAddr,
        _: SocketAddr,
        _: u16,
    ) -> Result<Option<u64>> {
        Ok(None)
    }
}
