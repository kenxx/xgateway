import assert from 'node:assert/strict';
import test from 'node:test';
import { emptyInvalidations, invalidate, invalidationRevision } from '../src/api/invalidations.ts';
import { refreshQueue } from '../src/hooks/refreshQueue.ts';
import { readStream } from '../src/api/events.ts';

test('one SSE chunk invalidates every family even beyond the display log window', async () => {
  let state = emptyInvalidations();
  const groupBefore = invalidationRevision(state, '/groups');
  const dnsBefore = invalidationRevision(state, '/dns/cache');
  const bytes = new TextEncoder().encode([
    'event: group.switched\ndata: {}\n\n',
    'event: snapshot_required\ndata: {}\n\n',
    ...Array.from({ length: 300 }, () => 'event: dns.cache.cleared\ndata: {}\n\n'),
  ].join(''));
  await readStream(new Response(new ReadableStream({
    start(controller) { controller.enqueue(bytes); controller.close(); },
  })), new AbortController().signal, (event) => { state = invalidate(state, event.type); });
  assert.notEqual(invalidationRevision(state, '/groups'), groupBefore);
  assert.notEqual(invalidationRevision(state, '/dns/cache'), dnsBefore);
  assert.equal(state.families.selection, 1);
  assert.equal(state.families.dns, 300);
  assert.equal(state.resync, 1);
});

test('unrelated event families do not refresh frozen collections', () => {
  const before = emptyInvalidations();
  const after = invalidate(before, 'dns.cache.cleared');
  assert.equal(invalidationRevision(after, '/groups'), invalidationRevision(before, '/groups'));
});

test('slow requests finish under high frequency refreshes and coalesce to one follow-up', async () => {
  const releases: (() => void)[] = [];
  const published: number[] = [];
  let calls = 0;
  const queue = refreshQueue(async () => {
    const number = ++calls;
    await new Promise<void>((resolve) => releases.push(resolve));
    published.push(number);
  });
  const initial = queue.refresh();
  for (let i = 0; i < 50; i++) void queue.refresh();
  assert.equal(calls, 1);
  releases.shift()!();
  await new Promise(setImmediate);
  assert.deepEqual(published, [1]);
  assert.equal(calls, 2);
  releases.shift()!();
  await initial;
  assert.deepEqual(published, [1, 2]);
});

test('changing identity stops queued refreshes of the old query', async () => {
  let finish!: () => void;
  let calls = 0;
  const queue = refreshQueue(async () => {
    calls++;
    await new Promise<void>((resolve) => { finish = resolve; });
  });
  const initial = queue.refresh();
  void queue.refresh();
  queue.stop();
  finish();
  await initial;
  assert.equal(calls, 1);
});
