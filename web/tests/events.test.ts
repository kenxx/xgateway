import assert from 'node:assert/strict';
import test from 'node:test';
import { streamWatchdog, watchEvents } from '../src/api/events.ts';
import type { GatewayClient } from '../src/api/client.ts';

test('first frame deadline covers stalled headers and enters reconnecting', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  const lifetime = new AbortController();
  const statuses: string[] = [];
  const client = {
    eventResponse: (_id: string | undefined, signal: AbortSignal) => new Promise<Response>((_, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    }),
  } as GatewayClient;
  const watching = watchEvents(client, lifetime.signal, () => undefined, (status) => statuses.push(status), { firstFrameMs: 20, idleMs: 45 });
  t.mock.timers.tick(20);
  await new Promise(setImmediate);
  assert.equal(statuses.at(-1), 'reconnecting');
  lifetime.abort();
  await watching;
});

test('a ready stream with no heartbeat loses live status after the idle deadline', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  const lifetime = new AbortController();
  const statuses: string[] = [];
  let cancelled = false;
  const client = { eventResponse: async () => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('event: stream.ready\ndata: {}\n\n'));
    },
    cancel() { cancelled = true; },
  })) } as GatewayClient;
  const watching = watchEvents(client, lifetime.signal, () => undefined, (status) => statuses.push(status), { firstFrameMs: 20, idleMs: 45 });
  await new Promise(setImmediate);
  assert.equal(statuses.at(-1), 'live');
  t.mock.timers.tick(45);
  await new Promise(setImmediate);
  assert.equal(cancelled, true);
  assert.equal(statuses.at(-1), 'reconnecting');
  lifetime.abort();
  await watching;
});

test('heartbeats extend only the idle deadline; delayed timers recheck wall clock', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  const controller = new AbortController();
  const watchdog = streamWatchdog(controller, 20, 45);
  t.mock.timers.tick(15);
  watchdog.frame();
  t.mock.timers.tick(40);
  assert.equal(controller.signal.aborted, false);
  t.mock.timers.tick(5);
  assert.equal(controller.signal.aborted, true);
  watchdog.stop();
});
