import assert from 'node:assert/strict';
import test from 'node:test';
import { trafficValue } from '../src/api/contract.ts';
import { formatBytes } from '../src/api/format.ts';

import { report } from './fixtures/traffic.ts';

test('traffic preserves decimal counters beyond u64 and nullable identities', () => {
  assert.doesNotThrow(() => trafficValue(report()));
  assert.equal(formatBytes('18446744073709551620'), '16 EiB');
});

test('traffic rejects numeric counters, malformed health and missing identity fields', () => {
  const wrongCounter = report();
  Object.assign(wrongCounter.totals, { upload_bytes: 99 });
  assert.throws(() => trafficValue(wrongCounter), /契约/);
  const incomplete = report();
  delete (incomplete.clients[0] as Partial<typeof incomplete.clients[0]>).user_id;
  assert.throws(() => trafficValue(incomplete), /契约/);
  const wrongStatus = report();
  Object.assign(wrongStatus.status, { complete: 'true' });
  assert.throws(() => trafficValue(wrongStatus), /契约/);
});
