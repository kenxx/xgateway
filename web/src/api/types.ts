/** API v1 wire types. Counters and revisions remain decimal strings. */
import type { Meta, Decimal, RuleCounters } from './contractTypes';
export type { Meta, Decimal, Snapshot, Page, RuleCounters, DnsCache } from './contractTypes';
export type { Traffic, TrafficPoint, TrafficTotals, TrafficClient, TrafficNode, TrafficStatus } from './contractTypes';
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type Query = Record<string, string | number | boolean | null | undefined>;
export type Role = 'read' | 'admin';
export interface ErrorBody {
  code: string;
  message: string;
  details?: unknown;
  request_id?: string;
  http_status?: number;
}
export interface Operation<T = unknown> {
  id: string;
  type: string;
  status: 'pending' | 'running' | 'succeeded' | 'failed';
  phase: string;
  actor: string;
  request_id: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  base_generation: number | null;
  target_generation: number | null;
  result: T | null;
  error: ErrorBody | null;
}
export interface AuthIdentity {
  actor: string;
  role: Role;
}
export interface GatewayEvent {
  id?: string;
  type: string;
  data: unknown;
  receivedAt: string;
}
export type EventStatus = 'idle' | 'connecting' | 'live' | 'reconnecting' | 'stopped';
export interface System {
  config_memory?: {
    accounting: 'estimated_unique_objects';
    budget_bytes: Decimal;
    used_estimated_bytes: Decimal;
    reserved_bytes: Decimal;
    available_estimated_bytes: Decimal;
    over_budget: boolean;
    retained_generations: number;
    retired_grace_ms: Decimal;
    preparations_available: number;
    reference_scan_pending: boolean;
  };
  version: string;
  git_commit: string;
  api_version: string;
  kernel: string | null;
  started_at: string;
  uptime_ms: number;
  meta: Meta;
  config: {
    path: string;
    generation: number;
    loaded_at: string | null;
    source_changed: boolean | null;
    dependency_changed: boolean | null;
    source_error?: string | null;
    source_sha256?: string | null;
    candidate_digest?: string | null;
  };
  interfaces: {
    lans?: Array<{ lan_id: string; name: string; interface: string; address: string; dhcp_enabled?: boolean }>;
    lan: { name: string; address: string } | null;
    wan: { name: string };
  };
  capabilities: {
    terminate_tcp: boolean;
    terminate_udp: boolean;
    candidate_commit: boolean;
    sse_replay: boolean;
    generation_scoped_stats: boolean;
  };
  events: { epoch: string; pruned_through: Decimal; published_frontier: Decimal };
  termination_guards: { used: number; capacity: number };
}
export interface Health {
  status: 'ok' | 'degraded' | 'failed';
  components: Record<
    string,
    {
      status: 'ok' | 'degraded' | 'failed';
      enabled?: boolean;
      message?: string | null;
      checked_at?: string | null;
      target_count?: number;
      unavailable_count?: number;
      warning_count?: number;
      affected_targets?: Array<{ name: string; up: boolean; consecutive_failures: number; error: string | null }>;
      affected_targets_truncated?: boolean;
      disk_bytes?: number;
      target_bytes?: number;
      reusable_bytes?: number;
      maintenance_required?: boolean;
    }
  >;
  meta: Meta;
}
export interface NodePreview {
  status: 'determined' | 'indeterminate' | 'unavailable' | 'not_applicable';
  node: string | null;
  target: { type: 'node' | 'direct' | 'reject'; name: string } | null;
  candidates: string[];
  missing_inputs: string[];
  reason: string | null;
  trace: Array<Record<string, Json>>;
}
export interface Group {
  name: string;
  config_generation: number;
  type: 'select' | 'auto' | 'fallback' | 'lb';
  members: string[];
  status: 'active' | 'draining';
  selected: string | null;
  selected_source: 'api' | 'default';
  selection_revision: Decimal | null;
  default?: string;
  drain_deadline: string | null;
  listen_port: number | null;
  proxy_sessions_open: number;
  flow_observations: { count: number | null; approximate: boolean };
  resolution: NodePreview;
  available_members?: string[];
  strategy?: 'consistent-hashing' | 'round-robin';
  interval_ms?: number;
  tolerance_ms?: number;
  probe_url?: string;
  meta?: Meta;
}
export interface Node {
  name: string;
  config_generation: number;
  status: 'active' | 'draining';
  definition_id: string | null;
  type: string;
  server: string;
  port: number | null;
  cipher: string;
  health: {
    up: boolean | null;
    latency_ms: number | null;
    consecutive_failures: number;
    last_checked_at: string | null;
    next_check_at: string | null;
    error: string | null;
  };
  used_by: string[];
  proxy_sessions_open: number | null;
  payload_from_client_total: Decimal | null;
  payload_to_client_total: Decimal | null;
  payload_from_client_sample?: Decimal | null;
  payload_to_client_sample?: Decimal | null;
  proxy_counters_complete?: boolean;
  meta?: Meta;
}
export type Target =
  | { type: 'group'; name: string }
  | { type: 'direct' | 'reject' | 'dns' | 'unknown'; encoded_target?: number };
export interface Flow {
  id: string;
  kind: 'proxy_session' | 'flow_observation';
  protocol: 'tcp' | 'udp';
  state: 'connecting' | 'active' | 'terminating' | 'closed' | 'observed';
  client: { ip: string; port: number };
  destination: { ip: string; port: number };
  domain: string | null;
  domain_source: string | null;
  target: Target;
  node: string | null;
  node_definition_id: string | null;
  config_generation: number | null;
  created_at: string | null;
  last_activity_at: string | null;
  first_observed_at: string | null;
  last_observed_at: string | null;
  cache_expires_at: string | null;
  can_terminate: boolean;
  termination_unavailable_reason: string | null;
  stale_generation: boolean | null;
  payload_from_client_total: Decimal | null;
  payload_to_client_total: Decimal | null;
  rule: { index: number; text: string } | null;
}
export type DhcpLease = {
  lan_id?: string;
  kind: 'lease' | 'reservation' | 'guard';
  lease_id: string | null;
  mac: string;
  ip: string;
  hostname: string | null;
  static_binding: boolean;
  can_revoke: boolean;
  degraded: boolean;
  granted_at: string | null;
  expires_at: string | null;
  hold_until: string | null;
  client_id_fingerprint: string | null;
};
export interface Rule {
  index: number;
  text: string;
  kind: string;
  config_generation: number;
  target: Target;
  counters: RuleCounters;
}
export type Provider = {
  name: string;
  type: string;
  behavior: string | null;
  source: { kind: 'file' | 'url'; path?: string | null; url?: string | null };
  via: string | null;
  loaded_sha256: string | null;
  loaded_at: string | null;
  last_attempt_at: string | null;
  next_update_at: string | null;
  interval_ms: number | null;
  entries: number | null;
  size_bytes: string | null;
  status: string;
  last_error: unknown;
};
export interface Config {
  config: Record<string, Json>;
  config_generation: number;
  loaded_at: string | null;
  source_sha256: string | null;
  candidate_digest: string | null;
  source_changed: boolean | null;
  dependency_changed: boolean | null;
  source_error?: string | null;
  persistent_overrides: Record<string, Json>;
  meta: Meta;
}
export interface Candidate {
  candidate_id: string;
  base_generation: number;
  source_sha256: string;
  candidate_digest: string;
  expires_at: string;
  restart_required: boolean;
  restart_fields?: string[];
  diagnostics: Array<{
    phase: string;
    code: string;
    message: string;
    source?: string | null;
    line?: number | null;
    column?: number | null;
    path?: string | null;
    severity: string;
  }>;
  diff: Record<string, Json>;
}
export interface Stats {
  meta: Meta;
  counter_epoch: string;
  counter_since: string;
  sample_started_at: string;
  sample_completed_at: string;
  proxy: {
    payload_from_client_total: Decimal;
    payload_to_client_total: Decimal;
    attribution_complete?: boolean;
    retired_detail_evictions_total?: Decimal;
    sessions_created_total: Decimal;
    sessions_closed_total: Decimal;
    stale_generation_sessions_open: number;
    sessions_open: Record<string, number>;
  };
  dns: {
    queries_total: Decimal;
    cache_hits_total: Decimal;
    decisions_total: Decimal;
    mapping_conflicts_total: Decimal;
    aaaa_suppressed_total: Decimal;
    decision_counts_complete: boolean;
    decision_overflow_total: Decimal;
  };
  dataplane: {
    packets_total: Decimal | null;
    l3_bytes_total: Decimal | null;
    scope: string;
    rule_counters_complete: boolean;
    unattributed_packets_total: Decimal | null;
    lost_packets_total: Decimal;
    lost_l3_bytes_total: Decimal;
    lost_flow_observations_created_total: Decimal;
  };
  dhcp: Record<string, Json>;
  flow_observations: Record<string, Json>;
  termination_guards: Record<string, Json>;
}
export type DnsMapping = {
  ip: string;
  domain: string | null;
  target: Target | null;
  config_generation: number;
  rule: { index: number; text: string } | null;
  published_at: string | null;
  expires_at: string | null;
  ttl_remaining_ms: number | null;
  conflict: boolean;
  previous: { domain: string; target: Target | null; observed_at: string } | null;
  attribution: string;
};
export type DnsUpstream = {
  name: string;
  via: string;
  servers: {
    address: string;
    up: boolean | null;
    last_response_at: string | null;
    latency_ms: number | null;
    queries_total: string | null;
    timeouts_total: string | null;
    failures_total: string | null;
    counter_epoch: string;
  }[];
};
export interface Change {
  id: Decimal;
  time: string;
  kind: string;
  action: string;
  actor: string;
  request_id: string | null;
  operation_id: string | null;
  config_generation: number;
  control_revision: Decimal;
  target: unknown;
  before: unknown;
  after: unknown;
  outcome: string;
  error: ErrorBody | null;
}
export interface Host {
  lan_interfaces?: Array<Record<string, Json>>;
  meta: Meta;
  checked_at: string;
  config_generation: number;
  in_sync: boolean | null;
  sysctl: Array<Record<string, Json>>;
  policy_routing: Record<string, Json>;
  nftables: Record<string, Json>;
  tc: Array<Record<string, Json>>;
  termination_enforcement: Record<string, Json>;
  bpf_maps: Array<Record<string, Json>>;
}
export interface RuleMatch {
  meta: Meta;
  match_status: string;
  matched: { index: number; text: string } | null;
  target: Target | null;
  node_preview: NodePreview;
  scope: string;
  missing_inputs: string[];
  post_decision_action: string;
  diagnostic?: DnsDiagnostic;
  [key: string]: unknown;
}
export interface DnsTransportAttempt {
  server: string;
  protocol: 'tcp' | 'udp' | 'dot' | 'doh';
  via: string;
  node: string | null;
  node_definition_id: string | null;
  status: 'succeeded' | 'failed';
  error_code: 'node_selection_failed' | 'transport_failed' | 'diagnostic_cancelled' | 'target_rejected' | null;
}
export interface DnsDiagnostic {
  upstream: string;
  used_nodes: string[];
  transport_attempts: DnsTransportAttempt[];
  transport_attempts_truncated: boolean;
}

export type DhcpPool = {
  lan_id?: string;
  start: string;
  end: string;
  size: number;
  active_dynamic: number;
  active_static_in_pool: number;
  offers: number;
  held_by_guards: number;
  reserved_in_pool: number;
  unavailable_unique_ips: number;
};

export type RulePreview = {
  meta: Meta;
  input: { domain?: string | null; ip?: string | null };
  config_generation: number;
  control_revision: string;
  match_status?: 'determined' | 'incomplete';
  scope: string;
  matched?: { index: number; text: string } | null;
  target?: Target | null;
  missing_inputs?: string[];
  blocking_rules?: number[];
  effective_source?: string;
  post_decision_action?: string;
  node_preview?: NodePreview;
  trace?: { group: string; type: string; member?: string; strategy?: string }[];
  answers?: RulePreview[];
  truncated?: boolean;
  diagnostic?: DnsDiagnostic;
};
