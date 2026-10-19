import type { Meta } from '../api/types';

export type Target = { type: string; name?: string | null };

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

export type DnsCache = {
  domain: string;
  type: string;
  class: string;
  upstream: string;
  answers: string[];
  recursion_desired: boolean;
  checking_disabled: boolean;
  dnssec_ok: boolean;
  edns_present: boolean;
  cached_at: string | null;
  expires_at: string | null;
  ttl_remaining_ms: number | null;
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

export type GatewayRule = {
  index: number;
  text: string;
  kind: string;
  config_generation: number;
  target: Target;
  counters: Record<string, string | number | null>;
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
  node_preview?: {
    status: string;
    node: string | null;
    candidates: string[];
    missing_inputs: string[];
    reason: string | null;
  };
  trace?: { group: string; type: string; member?: string; strategy?: string }[];
  answers?: RulePreview[];
  truncated?: boolean;
  diagnostic?: unknown;
};

export type RuleProvider = {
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
