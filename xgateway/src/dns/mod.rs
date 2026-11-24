//! DNS forwarding and routing. Cached answers contain DNS data only; every reply
//! recomputes routing using the current rules and writes the map before release.
mod cache;
use cache::{TimedCache, TimedEntry};
pub(crate) mod failure;
mod management;
pub use management::*;
mod server;
pub(crate) mod stream;
pub(crate) mod transport;
mod upstream;

pub use server::DnsServer;
pub use transport::{DirectDnsTransport, DnsTransport, ExchangeFuture};
pub use upstream::{DnsEndpoint, DnsProtocol, normalize_dns_host};

use crate::config::DnsConfig;
use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwap;
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{DNSClass, RData, RecordType},
};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
use xgateway_common::Target;

/// All routing rules, including IP rules, must be evaluated in configured order.
pub trait DnsDecisionResolver: Send + Sync {
    fn decide(&self, domain: &str, ip: Ipv4Addr) -> Result<DnsRoute>;
    fn matches_policy(&self, pattern: &str, domain: &str) -> Result<bool>;
    fn policy_sources(&self, _pattern: &str) -> Option<Vec<u64>> {
        None
    }
    fn proxy_routes(&self) -> Option<&str> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsRoute {
    pub target: Target,
    pub rule_id: u16,
}

#[derive(Clone, Debug)]
pub struct DnsIpRecord {
    pub domain: String,
    pub target: Target,
    pub rule_id: u16,
    /// Monotonic deadline. Hot rule updates must not extend this deadline.
    pub expires_at: Instant,
    pub generation: u32,
    pub published_at: SystemTime,
    pub previous: Option<DnsConflict>,
}

/// This operation is deliberately synchronous: the response cannot be sent until
/// the data plane has accepted every A record's decision.
pub trait DnsMapSink: Send + Sync {
    fn upsert(&self, ip: Ipv4Addr, record: &DnsIpRecord) -> Result<()>;
}

/// Adapter for the compiled ordered rule engine and DNS policy providers.
pub struct RulesResolver {
    pub rules: Arc<crate::rules::Rules>,
    pub providers: Arc<BTreeMap<String, crate::rules::RuleSet>>,
    selectors: Mutex<BTreeMap<String, Arc<crate::rules::DomainSelector>>>,
    proxy_routes: Option<String>,
}
impl RulesResolver {
    pub fn new(
        rules: Arc<crate::rules::Rules>,
        providers: Arc<BTreeMap<String, crate::rules::RuleSet>>,
    ) -> Self {
        Self {
            rules,
            providers,
            selectors: Mutex::new(BTreeMap::new()),
            proxy_routes: None,
        }
    }

    pub(crate) fn with_proxy_routes(mut self, config: &crate::config::Config) -> Self {
        if config
            .dns
            .upstreams
            .iter()
            .any(|u| !matches!(u.via.as_str(), "DIRECT" | "REJECT"))
        {
            let nodes: Vec<_> = config
                .nodes
                .iter()
                .map(crate::proxy::node_definition_id)
                .collect();
            let routes = serde_json::json!([config.groups, nodes]);
            self.proxy_routes = Some(crate::api::candidates::sha256(
                routes.to_string().as_bytes(),
            ));
        }
        self
    }
}
impl DnsDecisionResolver for RulesResolver {
    fn decide(&self, domain: &str, ip: Ipv4Addr) -> Result<DnsRoute> {
        let decision = self.rules.decide(Some(domain), ip);
        Ok(DnsRoute {
            target: decision.target,
            rule_id: decision.rule_id,
        })
    }
    fn matches_policy(&self, pattern: &str, domain: &str) -> Result<bool> {
        let cached = self
            .selectors
            .lock()
            .map_err(|_| anyhow!("DNS policy selector lock poisoned"))?
            .get(pattern)
            .cloned();
        let selector = if let Some(selector) = cached {
            selector
        } else {
            let compiled = Arc::new(crate::rules::DomainSelector::compile(
                pattern,
                &self.providers,
            )?);
            self.selectors
                .lock()
                .map_err(|_| anyhow!("DNS policy selector lock poisoned"))?
                .entry(pattern.to_owned())
                .or_insert(compiled)
                .clone()
        };
        Ok(selector.matches(domain))
    }

    fn policy_sources(&self, pattern: &str) -> Option<Vec<u64>> {
        if let Some(name) = crate::rules::DomainSelector::provider_name(pattern) {
            return self
                .providers
                .get(name)
                .map(|source| vec![source.content_id()]);
        }
        if let Some(category) = pattern.strip_prefix("geosite:") {
            let base = category
                .split('@')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            return Some(
                self.providers
                    .values()
                    .filter(|source| source.categories.contains_key(&base))
                    .map(|source| source.content_id())
                    .collect(),
            );
        }
        Some(Vec::new())
    }

    fn proxy_routes(&self) -> Option<&str> {
        self.proxy_routes.as_deref()
    }
}

pub struct DnsSnapshot {
    pub config: DnsConfig,
    pub resolver: Arc<dyn DnsDecisionResolver>,
}

impl DnsSnapshot {
    fn same_resolution_policy(&self, next: &Self) -> bool {
        self.config.default_upstream == next.config.default_upstream
            && self.config.upstreams == next.config.upstreams
            && self.config.policy == next.config.policy
            && self.resolver.proxy_routes() == next.resolver.proxy_routes()
            && (Arc::ptr_eq(&self.resolver, &next.resolver)
                || self.config.policy.keys().all(|pattern| {
                    self.resolver
                        .policy_sources(pattern)
                        .is_some_and(|current| {
                            next.resolver.policy_sources(pattern) == Some(current)
                        })
                }))
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    name: String,
    record_type: RecordType,
    class: DNSClass,
    recursion_desired: bool,
    checking_disabled: bool,
    dnssec_ok: bool,
    edns_present: bool,
}

#[derive(Clone)]
struct CachedAnswer {
    message: Message,
    upstream: String,
    inserted: Instant,
    lifetime: Duration,
}

impl TimedEntry for CachedAnswer {
    fn expires_at(&self) -> Instant {
        self.inserted + self.lifetime
    }
    fn eviction_at(&self) -> Instant {
        self.inserted
    }
}
impl TimedEntry for DnsIpRecord {
    fn expires_at(&self) -> Instant {
        self.expires_at
    }
    fn eviction_at(&self) -> Instant {
        self.expires_at
    }
}

pub struct DnsState {
    snapshot: ArcSwap<DnsSnapshot>,
    sink: Arc<dyn DnsMapSink>,
    transport: Arc<dyn DnsTransport>,
    cache: Mutex<TimedCache<CacheKey, CachedAnswer>>,
    /// Serializes publication and rule replacement so an old decision cannot
    /// overwrite the newly installed rule's decision.
    publication: Mutex<()>,
    reverse: Mutex<TimedCache<Ipv4Addr, DnsIpRecord>>,
    query_id: AtomicU16,
    conflicts: AtomicU64,
    cache_limit: usize,
    cache_revision: AtomicU64,
    resolution_revision: AtomicU64,
    generation: AtomicU32,
    upstream_observations: Mutex<BTreeMap<(String, String), UpstreamObservation>>,
    query_totals: Mutex<BTreeMap<(String, u16), u64>>,
    business_queries: AtomicU64,
    business_cache_hits: AtomicU64,
    business_aaaa_suppressed: AtomicU64,
    business_decisions: AtomicU64,
    decision_counts: Mutex<DecisionCounts>,
    decision_count_limit: usize,
}

const DECISION_COUNT_LIMIT: usize = 8192;
const EXPIRY_BATCH: usize = 256;
/// One business query shares this budget across servers, bootstrap addresses,
/// UDP-to-TCP fallback and stale connection redial.
const QUERY_BUDGET: Duration = Duration::from_secs(10);
pub type DnsDecisionKey = (u32, u16, Target);
#[derive(Default)]
struct DecisionCounts {
    entries: BTreeMap<DnsDecisionKey, u64>,
    overflow: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsBusinessCounts {
    pub queries_total: u64,
    pub cache_hits_total: u64,
    pub aaaa_suppressed_total: u64,
    pub decisions_total: u64,
    pub decision_overflow_total: u64,
    pub decision_counts_complete: bool,
    pub decisions: BTreeMap<DnsDecisionKey, u64>,
}
impl Default for DnsBusinessCounts {
    fn default() -> Self {
        Self {
            queries_total: 0,
            cache_hits_total: 0,
            aaaa_suppressed_total: 0,
            decisions_total: 0,
            decision_overflow_total: 0,
            decision_counts_complete: true,
            decisions: BTreeMap::new(),
        }
    }
}
fn increment_business_count(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
        Some(count.saturating_add(1))
    });
}

impl DnsState {
    pub fn new(
        snapshot: DnsSnapshot,
        sink: Arc<dyn DnsMapSink>,
        transport: Arc<dyn DnsTransport>,
    ) -> Result<Self> {
        validate_snapshot(&snapshot)?;
        Ok(Self {
            snapshot: ArcSwap::from_pointee(snapshot),
            sink,
            transport,
            cache: Mutex::default(),
            publication: Mutex::new(()),
            reverse: Mutex::default(),
            query_id: AtomicU16::new(1),
            conflicts: AtomicU64::new(0),
            cache_limit: 65_536,
            cache_revision: AtomicU64::new(0),
            resolution_revision: AtomicU64::new(0),
            generation: AtomicU32::new(0),
            upstream_observations: Mutex::new(BTreeMap::new()),
            query_totals: Mutex::new(BTreeMap::new()),
            business_queries: AtomicU64::new(0),
            business_cache_hits: AtomicU64::new(0),
            business_aaaa_suppressed: AtomicU64::new(0),
            business_decisions: AtomicU64::new(0),
            decision_counts: Mutex::new(DecisionCounts::default()),
            decision_count_limit: DECISION_COUNT_LIMIT,
        })
    }

    /// Re-evaluate live IP mappings with the new rules, and reuse cached
    /// DNS answers only while the upstream resolution policy is unchanged.
    pub fn update_snapshot(&self, next: DnsSnapshot) -> Result<()> {
        self.update_snapshot_at_generation(next, self.generation())
    }

    pub fn update_snapshot_at_generation(&self, next: DnsSnapshot, generation: u32) -> Result<()> {
        validate_snapshot(&next)?;
        let _publication = self
            .publication
            .lock()
            .map_err(|_| anyhow!("DNS publication lock poisoned"))?;
        let mut reverse = self
            .reverse
            .lock()
            .map_err(|_| anyhow!("DNS reverse lock poisoned"))?;
        let resolution_revision = if self.snapshot.load().same_resolution_policy(&next) {
            None
        } else {
            Some(
                self.resolution_revision
                    .load(Ordering::Relaxed)
                    .checked_add(1)
                    .context("DNS resolution revision exhausted")?,
            )
        };
        let now = Instant::now();
        let mut updates = Vec::new();
        for (&ip, record) in reverse.iter() {
            if record.expires_at <= now {
                continue;
            }
            let route = next.resolver.decide(&record.domain, ip)?;
            let mut updated = record.clone();
            updated.target = route.target;
            updated.rule_id = route.rule_id;
            updated.generation = generation;
            updated.published_at = SystemTime::now();
            updates.push((ip, updated));
        }
        // The query captures its cache, revision and resolver under the same
        // lock. Acquire before touching the sink so poisoning cannot leave a
        // partially published snapshot.
        let mut cache = resolution_revision
            .map(|_| {
                self.cache
                    .lock()
                    .map_err(|_| anyhow!("DNS cache lock poisoned"))
            })
            .transpose()?;
        for (index, (ip, record)) in updates.iter().enumerate() {
            if let Err(error) = self.sink.upsert(*ip, record) {
                // The old snapshot and reverse table remain published. Restore
                // all attempted writes, including a sink that failed after write.
                let mut rollback_error = None;
                for (attempted, _) in updates[..=index].iter().rev() {
                    if let Err(error) = self.sink.upsert(*attempted, &reverse[attempted]) {
                        rollback_error = Some(error);
                    }
                }
                if let Some(rollback) = rollback_error {
                    return Err(error.context(format!("DNS reload rollback failed: {rollback}")));
                }
                return Err(error.context("DNS reload failed; previous routing restored"));
            }
        }
        for (ip, record) in updates {
            reverse.insert(ip, record);
        }
        if let Ok(mut observations) = self.upstream_observations.lock() {
            observations.retain(|(name, address), _| {
                next.config
                    .upstreams
                    .iter()
                    .any(|upstream| upstream.name == *name && upstream.servers.contains(address))
            });
        }
        if let (Some(revision), Some(cache)) = (resolution_revision, cache.as_mut()) {
            **cache = TimedCache::default();
            self.resolution_revision.store(revision, Ordering::Release);
        }
        self.snapshot.store(Arc::new(next));
        self.generation.store(generation, Ordering::Release);
        Ok(())
    }

    pub fn query_totals(&self) -> Result<BTreeMap<(String, u16), u64>> {
        Ok(self
            .query_totals
            .lock()
            .map_err(|_| anyhow!("DNS metrics lock poisoned"))?
            .clone())
    }

    fn count_query(&self, upstream: &str, rcode: ResponseCode) {
        increment_business_count(&self.business_queries);
        if let Ok(mut totals) = self.query_totals.lock() {
            let count = totals
                .entry((upstream.to_string(), u16::from(rcode)))
                .or_default();
            *count = count.saturating_add(1);
        }
    }

    /// Cumulative values belong to this daemon's counter epoch. Snapshot fields
    /// are individually sampled; the bounded decision map never evicts keys.
    pub fn business_counts(&self) -> Result<DnsBusinessCounts> {
        let counts = self
            .decision_counts
            .lock()
            .map_err(|_| anyhow!("DNS decision metrics lock poisoned"))?;
        Ok(DnsBusinessCounts {
            queries_total: self.business_queries.load(Ordering::Relaxed),
            cache_hits_total: self.business_cache_hits.load(Ordering::Relaxed),
            aaaa_suppressed_total: self.business_aaaa_suppressed.load(Ordering::Relaxed),
            decisions_total: self.business_decisions.load(Ordering::Relaxed),
            decision_overflow_total: counts.overflow,
            decision_counts_complete: counts.overflow == 0,
            decisions: counts.entries.clone(),
        })
    }
    /// Called only after a client reply's A decision reached its map sink.
    /// Administrative reclassification and diagnostic queries do not call it.
    fn count_decision(&self, record: &DnsIpRecord) {
        increment_business_count(&self.business_decisions);
        if let Ok(mut counts) = self.decision_counts.lock() {
            let key = (record.generation, record.rule_id, record.target);
            if let Some(count) = counts.entries.get_mut(&key) {
                *count = count.saturating_add(1);
            } else if counts.entries.len() < self.decision_count_limit {
                counts.entries.insert(key, 1);
            } else {
                counts.overflow = counts.overflow.saturating_add(1);
            }
        }
    }

    pub fn conflict_count(&self) -> u64 {
        self.conflicts.load(Ordering::Relaxed)
    }

    pub fn reverse_records(&self) -> Result<BTreeMap<Ipv4Addr, DnsIpRecord>> {
        Ok(self
            .reverse
            .lock()
            .map_err(|_| anyhow!("DNS reverse lock poisoned"))?
            .iter()
            .map(|(&ip, record)| (ip, record.clone()))
            .collect())
    }

    /// Connection selection needs one address, not a clone of the whole table.
    pub fn domain_for_ip(&self, ip: Ipv4Addr) -> Result<Option<String>> {
        Ok(self
            .reverse
            .lock()
            .map_err(|_| anyhow!("DNS reverse lock poisoned"))?
            .get(&ip)
            .filter(|record| record.expires_at > Instant::now())
            .map(|record| record.domain.clone()))
    }

    /// Bound maintenance work after an expiry burst. Query and management views
    /// check deadlines independently, so delayed cleanup cannot serve stale data.
    pub fn clean_expired(&self) -> Result<()> {
        let now = Instant::now();
        self.cache
            .lock()
            .map_err(|_| anyhow!("DNS cache lock poisoned"))?
            .expire(now, EXPIRY_BATCH);
        self.reverse
            .lock()
            .map_err(|_| anyhow!("DNS reverse lock poisoned"))?
            .expire(now, EXPIRY_BATCH);
        Ok(())
    }

    /// Decodes one query and returns a response. Malformed wire data is rejected;
    /// valid requests with unsupported question counts receive FORMERR.
    pub async fn query(&self, packet: &[u8], tcp: bool) -> Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + QUERY_BUDGET;
        let request = Message::from_vec(packet).context("decode DNS request")?;
        if request.metadata.message_type != MessageType::Query {
            bail!("DNS packet is not a query");
        }
        if request.metadata.op_code != OpCode::Query {
            self.count_query("local", ResponseCode::NotImp);
            return error_response(&request, ResponseCode::NotImp)
                .to_vec()
                .context("encode DNS NOTIMP");
        }
        if request.queries.len() != 1 {
            self.count_query("local", ResponseCode::FormErr);
            return error_response(&request, ResponseCode::FormErr)
                .to_vec()
                .context("encode DNS FORMERR");
        }
        if request.queries.first().unwrap().query_type() == RecordType::AAAA {
            increment_business_count(&self.business_aaaa_suppressed);
            self.count_query("local", ResponseCode::NoError);
            return error_response(&request, ResponseCode::NoError)
                .to_vec()
                .context("encode empty AAAA response");
        }
        match self.resolve(&request, tcp, deadline).await {
            Ok((message, upstream)) => {
                self.count_query(&upstream, message.metadata.response_code);
                message.to_vec().context("encode DNS answer")
            }
            Err(error) => {
                tracing::warn!(%error, "DNS forwarding failed");
                let snapshot = self.snapshot.load_full();
                let domain = request.queries.first().unwrap().name().to_ascii();
                let upstream = select_upstream(&snapshot, domain.trim_end_matches('.'))
                    .unwrap_or(&snapshot.config.default_upstream);
                self.count_query(upstream, ResponseCode::ServFail);
                error_response(&request, ResponseCode::ServFail)
                    .to_vec()
                    .context("encode DNS SERVFAIL")
            }
        }
    }

    async fn resolve(
        &self,
        request: &Message,
        tcp: bool,
        deadline: tokio::time::Instant,
    ) -> Result<(Message, String)> {
        let query = request.queries.first().context("DNS question missing")?;
        let domain = query
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let key = CacheKey {
            name: domain.clone(),
            record_type: query.query_type(),
            class: query.query_class(),
            recursion_desired: request.metadata.recursion_desired,
            checking_disabled: request.metadata.checking_disabled,
            dnssec_ok: request
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            edns_present: request.edns.is_some(),
        };
        // EDNS cookies and client-subnet options are client-specific.
        let can_cache = request
            .edns
            .as_ref()
            .is_none_or(|edns| edns.version() == 0 && edns.options().as_ref().is_empty());
        let (cached, cache_revision, resolution_revision, resolution) = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| anyhow!("DNS cache lock poisoned"))?;
            let cached = match cache.get(&key).filter(|_| can_cache) {
                Some(answer) if answer.inserted.elapsed() < answer.lifetime => Some(answer.clone()),
                Some(_) => {
                    cache.remove(&key);
                    None
                }
                None => None,
            };
            (
                cached,
                self.cache_revision.load(Ordering::Acquire),
                self.resolution_revision.load(Ordering::Acquire),
                self.snapshot.load_full(),
            )
        };
        let (mut answer, upstream_label) = if let Some(cached) = cached {
            increment_business_count(&self.business_cache_hits);
            let mut message = cached.message;
            age_ttls(&mut message, cached.inserted.elapsed().as_secs());
            (message, cached.upstream)
        } else {
            let upstream_name = select_upstream(&resolution, &domain)?;
            let upstream = resolution
                .config
                .upstreams
                .iter()
                .find(|upstream| upstream.name == upstream_name)
                .context("DNS upstream missing")?;
            let mut upstream_request = request.clone();
            upstream_request.metadata.id = self.query_id.fetch_add(1, Ordering::Relaxed);
            let bytes = upstream_request.to_vec()?;
            let mut last_error = anyhow!("DNS upstream has no servers");
            let mut received = None;
            for address in &upstream.servers {
                failure::ensure_budget(deadline)?;
                let server = match DnsEndpoint::parse(address) {
                    Ok(server) => server,
                    Err(error) => {
                        last_error = error;
                        continue;
                    }
                };
                let decoded = match self
                    .exchange_observed(
                        (upstream_name, address),
                        &server,
                        upstream,
                        bytes.clone(),
                        tcp,
                        &upstream_request,
                        deadline,
                    )
                    .await
                {
                    Ok(message) => message,
                    Err(error)
                        if crate::proxy::is_rejected_target(&error)
                            || crate::resources::is_local_resource_error(&error) =>
                    {
                        return Err(error);
                    }
                    Err(error) => {
                        last_error = error;
                        continue;
                    }
                };
                let decoded = if !server.effective_tcp(tcp) && decoded.metadata.truncation {
                    match self
                        .exchange_observed(
                            (upstream_name, address),
                            &server.with_tcp(),
                            upstream,
                            bytes.clone(),
                            true,
                            &upstream_request,
                            deadline,
                        )
                        .await
                    {
                        Ok(message) => message,
                        Err(error)
                            if crate::proxy::is_rejected_target(&error)
                                || crate::resources::is_local_resource_error(&error) =>
                        {
                            return Err(error);
                        }
                        Err(error) => {
                            last_error = error;
                            continue;
                        }
                    }
                } else {
                    decoded
                };
                if decoded.metadata.truncation {
                    last_error = anyhow!("upstream returned truncated TCP DNS answer");
                    continue;
                }
                received = Some(decoded);
                break;
            }
            let received = received.ok_or(last_error)?;
            // Only complete, successful or authoritative negative answers are cacheable.
            if let Some(lifetime) = cache_lifetime(&received).filter(|_| can_cache) {
                let mut cache = self
                    .cache
                    .lock()
                    .map_err(|_| anyhow!("DNS cache lock poisoned"))?;
                if self.cache_revision.load(Ordering::Acquire) == cache_revision
                    && self.resolution_revision.load(Ordering::Acquire) == resolution_revision
                {
                    cache.insert_bounded(
                        key,
                        CachedAnswer {
                            message: received.clone(),
                            upstream: upstream_name.to_string(),
                            inserted: Instant::now(),
                            lifetime,
                        },
                        self.cache_limit,
                        Instant::now(),
                    );
                }
            }
            (received, upstream_name.to_string())
        };
        // Load current rules after the asynchronous exchange. Rule changes that
        // occurred while waiting for the upstream apply to this reply as well.
        {
            let _publication = self
                .publication
                .lock()
                .map_err(|_| anyhow!("DNS publication lock poisoned"))?;
            anyhow::ensure!(
                self.resolution_revision.load(Ordering::Acquire) == resolution_revision,
                "DNS upstream policy changed while resolving the query"
            );
            let snapshot = self.snapshot.load_full();
            let now = Instant::now();
            let mut addresses = BTreeMap::<Ipv4Addr, u32>::new();
            for record in &answer.answers {
                if let RData::A(address) = &record.data {
                    addresses
                        .entry(address.0)
                        .and_modify(|ttl| *ttl = (*ttl).min(record.ttl))
                        .or_insert(record.ttl);
                }
            }
            let mut decisions = Vec::new();
            for (ip, ttl) in addresses {
                let route = snapshot.resolver.decide(&domain, ip)?;
                let lifetime = Duration::from_secs(u64::from(ttl))
                    .checked_add(snapshot.config.grace)
                    .context("DNS TTL + grace overflow")?;
                decisions.push((
                    ip,
                    DnsIpRecord {
                        domain: domain.clone(),
                        target: route.target,
                        rule_id: route.rule_id,
                        expires_at: now.checked_add(lifetime).context("DNS expiry overflow")?,
                        generation: self.generation(),
                        published_at: SystemTime::now(),
                        previous: None,
                    },
                ));
            }
            let mut reverse = self
                .reverse
                .lock()
                .map_err(|_| anyhow!("DNS reverse lock poisoned"))?;
            for (ip, mut record) in decisions {
                // Metadata is bounded independently of the kernel LRU map. Missing
                // association is reported as unattributed by the API's map scan.
                if let Some(previous) = reverse
                    .get(&ip)
                    .filter(|previous| previous.expires_at > now)
                {
                    record.previous = previous.previous.clone();
                    if previous.domain != domain && previous.target != record.target {
                        record.previous = Some(DnsConflict {
                            generation: previous.generation,
                            domain: previous.domain.clone(),
                            target: previous.target,
                            observed_at: previous.published_at,
                        });
                        let _ = self.conflicts.try_update(
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                            |count| Some(count.saturating_add(1)),
                        );
                        tracing::debug!(%ip,domain,"DNS IP shared by different domains; most recent domain wins");
                    }
                }
                self.sink.upsert(ip, &record)?;
                self.count_decision(&record);
                reverse.insert_bounded(ip, record, self.cache_limit, now);
            }
        }
        answer.metadata.id = request.metadata.id;
        answer.metadata.recursion_desired = request.metadata.recursion_desired;
        answer.queries.clear();
        answer.add_query(query.clone());
        Ok((answer, upstream_label))
    }
}

fn validate_snapshot(snapshot: &DnsSnapshot) -> Result<()> {
    snapshot.config.validate_capacity()?;
    if !snapshot
        .config
        .upstreams
        .iter()
        .any(|upstream| upstream.name == snapshot.config.default_upstream)
    {
        bail!("DNS default upstream does not exist");
    }
    for upstream in &snapshot.config.upstreams {
        if upstream.servers.is_empty() {
            bail!("DNS upstream {} has no servers", upstream.name);
        }
        upstream.validate_servers()?;
    }
    for (pattern, upstream) in &snapshot.config.policy {
        // Validate and compile policy selectors before accepting the snapshot.
        snapshot.resolver.matches_policy(pattern, "")?;
        if !snapshot
            .config
            .upstreams
            .iter()
            .any(|candidate| &candidate.name == upstream)
        {
            bail!("DNS policy references unknown upstream {upstream}");
        }
    }
    Ok(())
}

fn select_upstream<'a>(snapshot: &'a DnsSnapshot, domain: &str) -> Result<&'a str> {
    for (pattern, upstream) in &snapshot.config.policy {
        if snapshot.resolver.matches_policy(pattern, domain)? {
            return Ok(upstream);
        }
    }
    Ok(&snapshot.config.default_upstream)
}

pub fn parse_server(address: &str) -> Result<SocketAddr> {
    if let Ok(address) = address.parse::<SocketAddr>() {
        return Ok(address);
    }
    if let Ok(address) = address.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(address, 53));
    }
    bail!("DNS server must be an IP address or IP:port: {address}")
}

pub(crate) fn decode_upstream(bytes: &[u8], request: &Message) -> Result<Message> {
    let answer = Message::from_vec(bytes)
        .context("decode upstream DNS answer")
        .context(failure::DnsFailure::Dns)?;
    if answer.metadata.message_type != MessageType::Response
        || answer.metadata.id != request.metadata.id
        || answer.metadata.op_code != request.metadata.op_code
        || answer.queries != request.queries
    {
        return Err(anyhow!("upstream DNS response does not match request")
            .context(failure::DnsFailure::Dns));
    }
    Ok(answer)
}

fn error_response(request: &Message, code: ResponseCode) -> Message {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = code;
    response.add_queries(request.queries.iter().cloned());
    response
}

fn age_ttls(message: &mut Message, elapsed: u64) {
    let elapsed = u32::try_from(elapsed).unwrap_or(u32::MAX);
    for record in &mut message.answers {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
    for record in &mut message.authorities {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
    for record in &mut message.additionals {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
}

fn cache_lifetime(message: &Message) -> Option<Duration> {
    if !matches!(
        message.metadata.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    ) || message.metadata.truncation
    {
        return None;
    }
    let ttl =
        if !message.answers.is_empty() && message.metadata.response_code == ResponseCode::NoError {
            message
                .answers
                .iter()
                .chain(&message.authorities)
                .chain(&message.additionals)
                .map(|record| record.ttl)
                .min()?
        } else {
            message
                .authorities
                .iter()
                .filter_map(|record| match &record.data {
                    RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                    _ => None,
                })
                .min()?
        };
    (ttl > 0).then(|| Duration::from_secs(u64::from(ttl)))
}

#[cfg(test)]
mod tests;
