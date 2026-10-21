use super::*;
use hickory_proto::{op::Query, rr::Name};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct DnsConflict {
    pub generation: u32,
    pub domain: String,
    pub target: Target,
    pub observed_at: SystemTime,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsConflictView {
    pub config_generation: u32,
    pub domain: String,
    pub target: Target,
    pub observed_at: i64,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsMappingView {
    pub ip: Ipv4Addr,
    pub domain: String,
    pub target: Target,
    pub rule_index: u16,
    pub config_generation: u32,
    pub published_at: i64,
    pub expires_at: i64,
    pub ttl_remaining_ms: u64,
    pub conflict: bool,
    pub previous: Option<DnsConflictView>,
    pub attribution: &'static str,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsCacheView {
    pub domain: String,
    pub record_type: String,
    pub class: String,
    pub upstream: String,
    pub answers: Vec<String>,
    pub recursion_desired: bool,
    pub checking_disabled: bool,
    pub dnssec_ok: bool,
    pub edns_present: bool,
    pub cached_at: i64,
    pub expires_at: i64,
    pub ttl_remaining_ms: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsCacheClear {
    pub removed: usize,
    pub revision: String,
    pub domain: Option<String>,
    pub record_type: Option<String>,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct UpstreamObservation {
    pub up: Option<bool>,
    pub last_response_at: Option<i64>,
    pub latency_ms: Option<u64>,
    pub queries: u64,
    pub timeouts: u64,
    pub failures: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsServerView {
    pub address: String,
    pub up: Option<bool>,
    pub last_response_at: Option<i64>,
    pub latency_ms: Option<u64>,
    pub queries_total: String,
    pub timeouts_total: String,
    pub failures_total: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsUpstreamView {
    pub name: String,
    pub via: String,
    pub servers: Vec<DnsServerView>,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsPreviewAttempt {
    pub server: String,
    pub protocol: &'static str,
    pub via: String,
    pub node: Option<String>,
    pub node_definition_id: Option<String>,
    /// This describes the transport exchange, independently of DNS decoding.
    pub status: &'static str,
    pub error_code: Option<&'static str>,
}
#[derive(Clone, Debug, Serialize)]
pub struct DnsPreviewAnswer {
    pub upstream: String,
    pub addresses: Vec<Ipv4Addr>,
    pub truncated: bool,
    pub transport_attempts: Vec<DnsPreviewAttempt>,
    pub transport_attempts_truncated: bool,
}

impl DnsState {
    pub fn generation(&self) -> u32 {
        self.generation.load(Ordering::Acquire)
    }
    /// Initialization only; reload must use update_snapshot_at_generation.
    pub fn set_generation(&self, generation: u32) {
        self.generation.store(generation, Ordering::Release);
    }
    pub fn cache_view(&self, limit: usize) -> Result<Vec<DnsCacheView>> {
        let now = Instant::now();
        let wall = unix_seconds(SystemTime::now());
        let cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("DNS cache lock poisoned"))?;
        let mut values = Vec::new();
        // Entry count is bounded by cache_limit. Clone only the requested bounded output.
        for (key, answer) in cache
            .iter()
            .filter(|(_, v)| now.saturating_duration_since(v.inserted) < v.lifetime)
            .take(limit.min(10_000))
        {
            let elapsed = now.saturating_duration_since(answer.inserted);
            let remaining = answer.lifetime.saturating_sub(elapsed);
            values.push(DnsCacheView {
                domain: key.name.clone(),
                record_type: key.record_type.to_string(),
                class: key.class.to_string(),
                upstream: answer.upstream.clone(),
                answers: answer
                    .message
                    .answers
                    .iter()
                    .map(|v| v.data.to_string())
                    .take(256)
                    .collect(),
                recursion_desired: key.recursion_desired,
                checking_disabled: key.checking_disabled,
                dnssec_ok: key.dnssec_ok,
                edns_present: key.edns_present,
                cached_at: wall
                    .saturating_sub(i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)),
                expires_at: wall
                    .saturating_add(i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX)),
                ttl_remaining_ms: u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
            });
        }
        values.sort_by(|a, b| {
            (&a.domain, &a.record_type, &a.class).cmp(&(&b.domain, &b.record_type, &b.class))
        });
        Ok(values)
    }
    pub fn mappings_view(&self, limit: usize) -> Result<Vec<DnsMappingView>> {
        let now = Instant::now();
        let wall = unix_seconds(SystemTime::now());
        let reverse = self
            .reverse
            .lock()
            .map_err(|_| anyhow!("DNS reverse lock poisoned"))?;
        let mut values = Vec::new();
        for (&ip, record) in reverse
            .iter()
            .filter(|(_, v)| v.expires_at > now)
            .take(limit.min(10_000))
        {
            let remaining = record.expires_at.saturating_duration_since(now);
            values.push(DnsMappingView {
                ip,
                domain: record.domain.clone(),
                target: record.target,
                rule_index: record.rule_id,
                config_generation: record.generation,
                published_at: unix_seconds(record.published_at),
                expires_at: wall
                    .saturating_add(i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX)),
                ttl_remaining_ms: u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
                conflict: record.previous.is_some(),
                previous: record.previous.as_ref().map(|v| DnsConflictView {
                    config_generation: v.generation,
                    domain: v.domain.clone(),
                    target: v.target,
                    observed_at: unix_seconds(v.observed_at),
                }),
                attribution: "known",
            });
        }
        values.sort_by_key(|v| v.ip);
        Ok(values)
    }
    pub fn mapping_view(&self, ip: Ipv4Addr) -> Result<Option<DnsMappingView>> {
        let now = Instant::now();
        let wall = unix_seconds(SystemTime::now());
        let reverse = self
            .reverse
            .lock()
            .map_err(|_| anyhow!("DNS reverse lock poisoned"))?;
        Ok(reverse
            .get(&ip)
            .filter(|record| record.expires_at > now)
            .map(|record| {
                let remaining = record.expires_at.saturating_duration_since(now);
                DnsMappingView {
                    ip,
                    domain: record.domain.clone(),
                    target: record.target,
                    rule_index: record.rule_id,
                    config_generation: record.generation,
                    published_at: unix_seconds(record.published_at),
                    expires_at: wall
                        .saturating_add(i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX)),
                    ttl_remaining_ms: u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
                    conflict: record.previous.is_some(),
                    previous: record.previous.as_ref().map(|v| DnsConflictView {
                        config_generation: v.generation,
                        domain: v.domain.clone(),
                        target: v.target,
                        observed_at: unix_seconds(v.observed_at),
                    }),
                    attribution: "known",
                }
            }))
    }
    pub fn cache_count(&self) -> Result<usize> {
        let now = Instant::now();
        Ok(self
            .cache
            .lock()
            .map_err(|_| anyhow!("DNS cache lock poisoned"))?
            .values()
            .filter(|v| now.saturating_duration_since(v.inserted) < v.lifetime)
            .count())
    }
    pub fn mapping_count(&self) -> Result<usize> {
        let now = Instant::now();
        Ok(self
            .reverse
            .lock()
            .map_err(|_| anyhow!("DNS reverse lock poisoned"))?
            .values()
            .filter(|v| v.expires_at > now)
            .count())
    }

    pub fn clear_cache(
        &self,
        domain: Option<&str>,
        record_type: Option<RecordType>,
        all: bool,
    ) -> Result<DnsCacheClear> {
        if domain.is_none() && !all {
            bail!("all=true is required when clearing every DNS cache entry");
        }
        if domain.is_none() && record_type.is_some() {
            bail!("type requires domain");
        }
        let domain = domain.map(canonical_domain).transpose()?;
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow!("DNS cache lock poisoned"))?;
        let revision = self
            .cache_revision
            .load(Ordering::Relaxed)
            .checked_add(1)
            .context("DNS cache revision exhausted")?;
        let before = cache.len();
        cache.retain(|key, _| {
            !domain.as_ref().is_none_or(|domain| *domain == key.name)
                || record_type.is_some_and(|kind| kind != key.record_type)
        });
        // Revision and mutation share this lock with the fill check.
        self.cache_revision.store(revision, Ordering::Release);
        Ok(DnsCacheClear {
            removed: before - cache.len(),
            revision: revision.to_string(),
            domain,
            record_type: record_type.map(|v| v.to_string()),
        })
    }
    pub fn upstream_views(&self) -> Result<Vec<DnsUpstreamView>> {
        let snapshot = self.snapshot.load_full();
        let observations = self
            .upstream_observations
            .lock()
            .map_err(|_| anyhow!("DNS upstream observation lock poisoned"))?;
        Ok(snapshot
            .config
            .upstreams
            .iter()
            .map(|upstream| DnsUpstreamView {
                name: upstream.name.clone(),
                via: upstream.via.clone(),
                servers: upstream
                    .servers
                    .iter()
                    .map(|address| {
                        let value = observations
                            .get(&(upstream.name.clone(), address.clone()))
                            .cloned()
                            .unwrap_or_default();
                        DnsServerView {
                            address: address.clone(),
                            up: value.up,
                            last_response_at: value.last_response_at,
                            latency_ms: value.latency_ms,
                            queries_total: value.queries.to_string(),
                            timeouts_total: value.timeouts.to_string(),
                            failures_total: value.failures.to_string(),
                        }
                    })
                    .collect(),
            })
            .collect())
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep the frozen wire query, observation identity and shared deadline across fallback attempts"
    )]
    pub(crate) async fn exchange_observed(
        &self,
        observation_key: (&str, &str),
        server: &DnsEndpoint,
        upstream: &crate::config::DnsUpstream,
        request: Vec<u8>,
        tcp: bool,
        expected: &Message,
        deadline: tokio::time::Instant,
    ) -> Result<Message> {
        let started = Instant::now();
        let key = (observation_key.0.to_owned(), observation_key.1.to_owned());
        {
            let mut values = self
                .upstream_observations
                .lock()
                .map_err(|_| anyhow!("DNS upstream observation lock poisoned"))?;
            let entry = values.entry(key.clone()).or_default();
            entry.queries = entry.queries.saturating_add(1);
        }
        let result = failure::within_deadline(
            deadline,
            self.transport
                .exchange_server_until(server, upstream, request, tcp, deadline),
        )
        .await
        .and_then(|bytes| decode_upstream(&bytes, expected));
        {
            let mut values = self
                .upstream_observations
                .lock()
                .map_err(|_| anyhow!("DNS upstream observation lock poisoned"))?;
            let entry = values.entry(key).or_default();
            entry.up = Some(result.is_ok());
            match &result {
                Ok(_) => {
                    entry.last_response_at = Some(unix_seconds(SystemTime::now()));
                    entry.latency_ms =
                        Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
                }
                Err(error) => {
                    entry.failures = entry.failures.saturating_add(1);
                    if failure::is_timeout(error) {
                        entry.timeouts = entry.timeouts.saturating_add(1);
                    }
                }
            }
        }
        result
    }
    /// Diagnostic resolver never reads/fills business cache, publishes maps or counts queries.
    pub async fn resolve_preview(&self, domain: &str) -> Result<DnsPreviewAnswer> {
        Self::resolve_preview_using(domain, self.snapshot.load_full(), self.transport.clone()).await
    }
    /// API callers can bind both DNS policy and proxy transport to their captured configuration.
    pub async fn resolve_preview_using(
        domain: &str,
        snapshot: Arc<DnsSnapshot>,
        transport: Arc<dyn DnsTransport>,
    ) -> Result<DnsPreviewAnswer> {
        let domain = canonical_domain(domain)?;
        let upstream_name = select_upstream(&snapshot, &domain)?.to_owned();
        let upstream = snapshot
            .config
            .upstreams
            .iter()
            .find(|v| v.name == upstream_name)
            .context("DNS preview upstream missing")?;
        let mut request = Message::query();
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii(format!("{domain}."))?,
            RecordType::A,
        ));
        let packet = request.to_vec()?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        failure::within_deadline(deadline, async {
            let mut last = anyhow!("DNS preview upstream has no servers");
            for address in &upstream.servers {
                failure::ensure_budget(deadline)?;
                let server = DnsEndpoint::parse(address)?;
                let result = async {
                    let mut answer = transport
                        .exchange_server_preview_until(
                            &server,
                            upstream,
                            packet.clone(),
                            false,
                            deadline,
                        )
                        .await
                        .and_then(|bytes| decode_upstream(&bytes, &request))?;
                    if !server.effective_tcp(false) && answer.metadata.truncation {
                        answer = transport
                            .exchange_server_preview_until(
                                &server.with_tcp(),
                                upstream,
                                packet.clone(),
                                true,
                                deadline,
                            )
                            .await
                            .and_then(|bytes| decode_upstream(&bytes, &request))?;
                    }
                    if answer.metadata.truncation {
                        bail!("truncated DNS preview answer");
                    }
                    Ok::<_, anyhow::Error>(answer)
                }
                .await;
                match result {
                    Ok(answer) => {
                        let mut ips = answer
                            .answers
                            .iter()
                            .filter_map(|v| match &v.data {
                                RData::A(v) => Some(v.0),
                                _ => None,
                            })
                            .collect::<Vec<_>>();
                        ips.sort();
                        ips.dedup();
                        let truncated = ips.len() > 32;
                        ips.truncate(32);
                        return Ok(DnsPreviewAnswer {
                            upstream: upstream_name,
                            addresses: ips,
                            truncated,
                            transport_attempts: Vec::new(),
                            transport_attempts_truncated: false,
                        });
                    }
                    Err(error) if crate::proxy::is_rejected_target(&error) => return Err(error),
                    Err(error) => last = error,
                }
            }
            Err(last)
        })
        .await
        .context("DNS preview failed")
    }
}
pub fn domain_suffix_matches(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}
pub(crate) fn canonical_domain(domain: &str) -> Result<String> {
    let name = Name::from_ascii(domain).context("invalid DNS domain")?;
    let normalized = name.to_ascii().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        bail!("DNS domain cannot be empty");
    }
    Ok(normalized)
}
fn unix_seconds(value: SystemTime) -> i64 {
    value
        .duration_since(UNIX_EPOCH)
        .map(|v| i64::try_from(v.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
