import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { generated } from '../scripts/contract.mjs';
import { pageValue } from '../src/api/contract.ts';
const schemas = JSON.parse(readFileSync(new URL('../src/api/contract.json', import.meta.url), 'utf8'));
const time = '2026-10-20T00:00:00Z';
const page = () => ({
  items: [], next_cursor: null, total: null,
  meta: { instance_id: 'instance', config_generation: 1, control_revision: '1', observed_at: time, updating: false },
  snapshot: { id: 'snapshot', started_at: time, completed_at: time, expires_at: time, complete: true, consistency: 'bounded_scan', captured_count: 0, truncation_reason: null },
});
test('generated API models cannot drift from the shared OpenAPI contract', () => {
  assert.equal(readFileSync(new URL('../src/api/contractTypes.ts', import.meta.url), 'utf8'), generated);
});
test('list envelopes reject missing snapshot/items and malformed nullable fields', () => {
  assert.doesNotThrow(() => pageValue(page(), '/groups'));
  for (const field of ['snapshot', 'items', 'meta', 'next_cursor', 'total']) {
    const value = page();
    delete value[field];
    assert.throws(() => pageValue(value, '/groups'), /契约/);
  }
  assert.throws(() => pageValue({ ...page(), snapshot: { ...page().snapshot, complete: 'true' } }, '/groups'));
});
test('rule counters distinguish numeric gauges, boolean completeness and decimal totals', () => {
  const counters = Object.fromEntries(schemas.RuleCounters.required.map((name: string) => [name, null]));
  const rule = { counters: { ...counters, proxy_sessions_open: 2, dns_decisions_complete: false, dataplane_packets_total: '3' } };
  assert.doesNotThrow(() => pageValue({ ...page(), items: [rule] }, '/rules'));
  for (const [field, invalid] of [['proxy_sessions_open', '2'], ['dns_decisions_complete', 1], ['dataplane_packets_total', 3]]) {
    assert.throws(() => pageValue({ ...page(), items: [{ counters: { ...rule.counters, [field]: invalid } }] }, '/rules'));
  }
});
test('DNS cache answers are strings and query flags are required booleans', () => {
  const cache = {
    domain: 'example.test', type: 'A', class: 'IN', upstream: 'primary', answers: ['192.0.2.1'],
    recursion_desired: true, checking_disabled: false, dnssec_ok: false, edns_present: true,
    cached_at: time, expires_at: time, ttl_remaining_ms: 100,
  };
  assert.doesNotThrow(() => pageValue({ ...page(), items: [cache] }, '/dns/cache'));
  assert.throws(() => pageValue({ ...page(), items: [{ ...cache, answers: [42] }] }, '/dns/cache'));
  assert.throws(() => pageValue({ ...page(), items: [{ ...cache, edns_present: null }] }, '/dns/cache'));
});
