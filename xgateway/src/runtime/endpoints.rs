//! Local management listener exclusions from transparent interception.

use super::*;

pub(super) fn local_management_endpoints(
    config: &Config,
    metrics: Option<std::net::SocketAddrV4>,
) -> Result<Vec<(Ipv4Addr, u16)>> {
    let mut listeners = config
        .api
        .as_ref()
        .and_then(|api| api.listen)
        .into_iter()
        .chain(metrics)
        .collect::<Vec<_>>();
    listeners.sort();
    listeners.dedup();
    if !listeners
        .iter()
        .any(|listener| listener.ip().is_unspecified())
    {
        return Ok(listeners
            .into_iter()
            .map(|listener| (*listener.ip(), listener.port()))
            .collect());
    }
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    struct Addresses(*mut libc::ifaddrs);
    impl Drop for Addresses {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _addresses = Addresses(head);
    let mut locals = BTreeSet::new();
    let mut next = head;
    while !next.is_null() {
        // getifaddrs owns each sockaddr until freeifaddrs; family guards casts.
        let entry = unsafe { &*next };
        if !entry.ifa_addr.is_null()
            && unsafe { (*entry.ifa_addr).sa_family } == libc::AF_INET as u16
        {
            let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in>()) };
            locals.insert(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()));
        }
        next = entry.ifa_next;
    }
    let mut endpoints = BTreeSet::new();
    for listener in listeners {
        if listener.ip().is_unspecified() {
            for address in &locals {
                endpoints.insert((*address, listener.port()));
            }
        } else {
            endpoints.insert((*listener.ip(), listener.port()));
        }
    }
    Ok(endpoints.into_iter().collect())
}

pub(super) fn refresh_local_management(api: &GatewayApi) -> Result<()> {
    let endpoints =
        local_management_endpoints(&api.selector.snapshot.load_full().config, api.metrics_addr)?;
    api.bpf
        .lock()
        .map_err(|_| anyhow!("BPF map lock poisoned"))?
        .set_local_tcp_endpoints(&endpoints)
}
