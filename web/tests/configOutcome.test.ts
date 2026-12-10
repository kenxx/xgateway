import assert from 'node:assert/strict';
import { test } from 'node:test';
import { reloadEffects, reloadOutcome } from '../src/pages/configOutcome';

test('reload receipts distinguish unchanged, published, and inconsistent versions', () => {
  assert.equal(reloadOutcome({ changed: false, generation: { from: 42, to: 42 } }).kind, 'unchanged');
  const published = reloadOutcome({ changed: true, generation: { from: 42, to: 43 },
    overrides: { preserved: ['work'], invalidated: ['lab'] }, draining_groups: ['legacy'] });
  assert.deepEqual(published, { kind: 'published', from: 42, to: 43, preserved: ['work'], invalidated: ['lab'], draining: ['legacy'] });
  for (const value of [null, { changed: true }, { changed: true, generation: { from: 42, to: 42 } },
    { changed: false, generation: { from: 42, to: 43 } }]) assert.equal(reloadOutcome(value).kind, 'unknown');
});

test('confirmed and unknown publication effects are not conflated', () => {
  assert.deepEqual(reloadEffects({ confirmed_effects: ['previous routing configuration restored'],
    unknown_effects: ['connections and DNS replies observed while candidate routing was visible'] }),
  { recoveryRequired: false, confirmed: ['已恢复先前的路由配置'], unknown: ['候选短暂可见期间的连接与 DNS 回包'] });
  assert.equal(reloadEffects({ recovery_required: true }).recoveryRequired, true);
  assert.deepEqual(reloadEffects(null), { recoveryRequired: false, confirmed: [], unknown: [] });
});
