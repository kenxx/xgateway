//! Periodic collection is independent of API reads, metrics scrapes and pruning.
use super::*;
use crate::traffic::{Batch, DestinationReading, Reading, SAMPLE_SECONDS};

pub(super) async fn collect_traffic(api: &GatewayApi) -> Result<()> {
    let config = api.selector.snapshot.load_full().config.clone();
    let interfaces = config
        .lans
        .iter()
        .map(|lan| {
            let name = std::ffi::CString::new(lan.interface.as_str())?;
            Ok((
                unsafe { libc::if_nametoindex(name.as_ptr()) },
                lan.name.clone(),
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let (clients, mut l3_lost, attachments_complete, targets, destination_lost) = {
        let bpf = api.bpf.lock().map_err(|_| anyhow!("BPF lock poisoned"))?;
        (
            bpf.client_traffic()?,
            bpf.client_traffic_lost()?,
            bpf.traffic_attachments_complete()?,
            bpf.destination_traffic()?,
            bpf.destination_traffic_lost()?,
        )
    };
    let mut readings = Vec::new();
    let mut active_sources = BTreeSet::new();
    for (key, value) in clients {
        let source = format!("l3:{}:{}", key.ifindex, key.ip);
        active_sources.insert(source.clone());
        let Some(lan) = interfaces.get(&key.ifindex) else {
            l3_lost.0 = l3_lost.0.wrapping_add(value.upload);
            l3_lost.1 = l3_lost.1.wrapping_add(value.download);
            continue;
        };
        readings.push(Reading {
            source,
            lan: lan.clone(),
            ip: Ipv4Addr::from(key.ip.to_ne_bytes()).to_string(),
            mac: (value.mac != [0; 6]).then(|| {
                value
                    .mac
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":")
            }),
            node: None,
            user_id: None,
            upload: value.upload,
            download: value.download,
        });
    }
    let dns = api
        .selector
        .dns
        .lock()
        .map_err(|_| anyhow!("DNS selector lock poisoned"))?
        .upgrade();
    let mut destinations = Vec::new();
    for (key, value) in targets {
        let source = format!("destination:{}:{}:{}", key.ifindex, key.ip, key.destination);
        active_sources.insert(source.clone());
        let target = Ipv4Addr::from(key.destination.to_ne_bytes());
        destinations.push(DestinationReading {
            source,
            lan: interfaces.get(&key.ifindex).cloned(),
            ip: Ipv4Addr::from(key.ip.to_ne_bytes()).to_string(),
            destination_ip: target.to_string(),
            domain: dns
                .as_ref()
                .map(|dns| dns.domain_for_ip(target))
                .transpose()?
                .flatten(),
            upload: value.upload,
            download: value.download,
        });
    }
    let captured = api.selector.sessions.traffic.snapshot();
    let mut proxy_lost = api.selector.sessions.traffic.lost();
    for sample in captured {
        active_sources.insert(sample.source.clone());
        let Some(lan) = config.lans.iter().find(|lan| match sample.ip {
            std::net::IpAddr::V4(ip) => lan.address.contains(&ip),
            _ => false,
        }) else {
            // Leave unbound counters alive: their cumulative sum must never
            // decrease when reporting unattributed traffic across collections.
            proxy_lost.0 = proxy_lost.0.wrapping_add(sample.upload);
            proxy_lost.1 = proxy_lost.1.wrapping_add(sample.download);
            continue;
        };
        readings.push(Reading {
            source: sample.source,
            lan: lan.name.clone(),
            ip: sample.ip.to_string(),
            mac: None,
            node: Some(sample.node),
            user_id: None,
            upload: sample.upload,
            download: sample.download,
        });
    }
    let committed = api
        .store
        .sample_traffic(Batch {
            epoch: api.selector.sessions.instance_id().into(),
            at: chrono::Utc::now().timestamp(),
            readings,
            active_sources: Some(active_sources),
            l3_lost,
            proxy_lost,
            destinations,
            destination_lost: Some(destination_lost),
            attachments_complete,
        })
        .await?;
    if let Some(committed) = committed {
        committed.acknowledge(
            api.selector.sessions.instance_id(),
            &api.selector.sessions.traffic,
        );
    }
    Ok(())
}

pub(super) async fn observe_traffic(
    api: Arc<GatewayApi>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(SAMPLE_SECONDS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {biased;
            _=shutdown.changed()=>return Ok(()),
            _=tick.tick()=>{
                if let Err(error)=collect_traffic(&api).await {
                    // Keep all in-memory cumulative counters on failed commits;
                    // the next successful transaction recovers their delta.
                    tracing::error!(%error,"traffic collection failed; cumulative counters retained for retry");
                }
            }
        }
    }
}
