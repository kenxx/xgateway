const counters = () => ({ upload_bytes: '18446744073709551620', download_bytes: '5',
  total_bytes: '18446744073709551625', proxy_upload_bytes: '3', proxy_download_bytes: '2', proxy_total_bytes: '5' });
export const report = () => ({
  meta: { instance_id: 'inst', config_generation: 1, control_revision: '1', observed_at: '2026-10-22T00:00:00Z', updating: false },
  from: 1, to: 3600, interval_seconds: 3600, retention_days: 31, minute_retention_hours: 48, sample_seconds: 5,
  identity_kind: 'lan_ip', measures: { total: 'lan_ipv4_l3', proxy: 'client_payload', node: 'client_payload' },
  status: { last_collected_at: null, stale: true, attachments_complete: false, complete: false,
    l3_unattributed_upload_bytes: '0', l3_unattributed_download_bytes: '0', proxy_unattributed_upload_bytes: '0', proxy_unattributed_download_bytes: '0' },
  destinations: { items: [{ client_id: 'cip_example', lan_id: 'office', ip: '10.0.0.2', destination_ip: '203.0.113.1',
    domain: 'example.com', domain_source: 'dns_mapping_observed_at_collection', upload_bytes: '18446744073709551620', download_bytes: '5', total_bytes: '18446744073709551625' }],
    count: 1, truncated: false, upload_bytes: '18446744073709551620', download_bytes: '5', total_bytes: '18446744073709551625',
    started_at: 1, unattributed_upload_bytes: '0', unattributed_download_bytes: '0', available: true, complete: true },
  totals: counters(), lifetime: counters(), series: [{ at: 0, ...counters() }],
  clients: [{ client_id: 'cip_example', lan_id: 'office', ip: '10.0.0.2', mac: null, user_id: null,
    identity_kind: 'lan_ip', first_seen_at: 1, last_seen_at: 2, counters: counters(), lifetime: counters() }],
  nodes: [{ name: 'node-a', counters: counters(), lifetime: counters() }],
  client_count: 1, node_count: 1, clients_truncated: false, nodes_truncated: false,
});

