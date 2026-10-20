//! Bridge proxy session ownership and termination to kernel flow maps.

use super::*;

pub(in crate::runtime) fn flow_key(
    protocol: SessionProtocol,
    client: SocketAddr,
    destination: SocketAddr,
) -> Result<xgateway_common::FlowKey> {
    let (SocketAddr::V4(client), SocketAddr::V4(destination)) = (client, destination) else {
        bail!("IPv4 flow required")
    };
    Ok(xgateway_common::FlowKey {
        saddr: xgateway_common::ipv4_key(client.ip().octets()),
        daddr: xgateway_common::ipv4_key(destination.ip().octets()),
        sport: client.port(),
        dport: destination.port(),
        proto: match protocol {
            SessionProtocol::Tcp => 6,
            SessionProtocol::Udp => 17,
        },
        _pad: [0; 3],
    })
}
#[derive(Default)]
pub(in crate::runtime) struct KernelFlowControl {
    pub bpf: Mutex<Weak<Mutex<Bpf>>>,
}
impl KernelFlowControl {
    fn with<T>(&self, action: impl FnOnce(&mut Bpf) -> Result<T>) -> Result<T> {
        let bpf = self
            .bpf
            .lock()
            .map_err(|_| anyhow!("BPF bridge poisoned"))?
            .upgrade()
            .context("not_ready")?;
        let mut maps = bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        action(&mut maps)
    }
}
impl FlowControl for KernelFlowControl {
    fn flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
    ) -> Result<Option<u64>> {
        let key = flow_key(protocol, client, destination)?;
        self.with(|maps| {
            let entry = maps.flow_identity(key)?;
            Ok(entry
                .filter(|entry| entry.target == target)
                .map(|entry| entry.cookie))
        })
    }
    fn claim_flow_cookie(
        &self,
        protocol: SessionProtocol,
        client: SocketAddr,
        destination: SocketAddr,
        target: u16,
        expected_cookie: Option<u64>,
    ) -> Result<Option<u64>> {
        let key = flow_key(protocol, client, destination)?;
        self.with(|maps| {
            let entry = maps
                .flow_identity(key)?
                .filter(|entry| entry.target == target);
            let cookie = entry.map(|entry| entry.cookie);
            ensure!(
                expected_cookie.is_none_or(|expected| cookie == Some(expected)),
                "flow_incarnation_changed"
            );
            if let Some(cookie) = cookie {
                maps.register_session(key, cookie)?;
            }
            Ok(cookie)
        })
    }
    fn tcp_termination_supported(&self) -> bool {
        self.with(|maps| Ok(maps.tcp_termination_supported()))
            .unwrap_or(false)
    }
    fn udp_termination_supported(&self) -> bool {
        self.with(|maps| Ok(maps.udp_termination_supported()))
            .unwrap_or(false)
    }
    fn prepare_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        self.with(|maps| {
            maps.reserve_tcp_guard(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
        .map_err(|error| {
            if error.to_string().contains("capacity") {
                anyhow!("termination_guard_full")
            } else {
                error
            }
        })
    }
    fn prepare_tcp_termination_owned(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.reserve_tcp_guard_new(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
        .map_err(|error| {
            if error.to_string().contains("capacity") {
                anyhow!("termination_guard_full")
            } else {
                error
            }
        })
    }
    fn prepare_tcp_termination_batch_owned(
        &self,
        identities: &[FlowIdentity],
    ) -> Result<Vec<Result<bool>>> {
        let keys = identities
            .iter()
            .map(|identity| flow_key(identity.protocol, identity.client, identity.destination))
            .collect::<Result<Vec<_>>>()?;
        self.with(|maps| {
            maps.prepare_tcp_guard_batch()?;
            let mut reserved = Vec::with_capacity(identities.len());
            for (identity, key) in identities.iter().zip(keys) {
                let result = maps
                    .reserve_tcp_guard_new_prepared(key, identity.cookie)
                    .map_err(|error| {
                        if error.to_string().contains("capacity") {
                            anyhow!("termination_guard_full")
                        } else {
                            error
                        }
                    });
                let failed = result.is_err();
                reserved.push(result);
                if failed {
                    break;
                }
            }
            // The registry records successful reservations before handling the
            // first failure, so its owner retains failed rollback protection.
            Ok(reserved)
        })
        .map_err(|error| {
            if error.to_string().contains("capacity") {
                anyhow!("termination_guard_full")
            } else {
                error
            }
        })
    }
    fn cancel_tcp_reservation(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.cancel_tcp_guard(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
    fn invalidate_flow(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.invalidate_flow(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
    fn release_session(&self, identity: &FlowIdentity) -> Result<bool> {
        self.with(|maps| {
            maps.unregister_session(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
    fn finish_tcp_termination(&self, identity: &FlowIdentity) -> Result<()> {
        self.with(|maps| {
            maps.close_tcp_guard(
                flow_key(identity.protocol, identity.client, identity.destination)?,
                identity.cookie,
            )
        })
    }
}
