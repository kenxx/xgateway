import { useCollection } from '../src/hooks/useQuery.ts';
import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { act, createElement, Fragment, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { MemoryRouter } from 'react-router-dom';
import { Window } from 'happy-dom';
import { GatewayProvider, useGateway } from '../src/hooks/useGateway.tsx';
import { useServiceMutation } from '../src/hooks/useServiceMutation.ts';
import TrafficPage from '../src/pages/TrafficPage.tsx';
import { MutationStatus } from '../src/pages/ServiceUi.tsx';
import { ApiError, OperationUnavailable, type Mutation } from '../src/api/client.ts';
import type { Operation } from '../src/api/types.ts';
import { report } from './fixtures/traffic.ts';

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

async function mountGateway(t: TestContext, child: () => ReactNode) {
  const browser = new Window({ url: 'http://localhost' });
  const original = new Map<string, PropertyDescriptor | undefined>();
  for (const [key, value] of Object.entries({
    window: browser, document: browser.document, IS_REACT_ACT_ENVIRONMENT: true,
  })) {
    original.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  const requests: Array<{ url: URL; signal: AbortSignal; response: ReturnType<typeof deferred<Response>> }> = [];
  t.mock.method(globalThis, 'fetch', async (input: string, init: RequestInit) => {
    const url = new URL(input);
    if (url.pathname.endsWith('/auth')) return Response.json({ actor: 'admin', role: 'admin' });
    if (url.pathname.endsWith('/system')) return Response.json({
      meta: report().meta,
      interfaces: { lans: [{ lan_id: 'office', interface: 'eth1', address: '10.0.0.1/24' }] },
    });
    if (url.pathname.endsWith('/events')) return new Response(new ReadableStream({
      start(controller) { controller.enqueue(new TextEncoder().encode(': heartbeat\n\n')); },
    }), { headers: { 'Content-Type': 'text/event-stream' } });
    const response = deferred<Response>();
    const signal = init.signal!;
    signal.addEventListener('abort', () => response.reject(signal.reason), { once: true });
    requests.push({ url, signal, response });
    return response.promise;
  });
  let gateway!: ReturnType<typeof useGateway>;
  function Probe() {
    gateway = useGateway();
    return child();
  }
  const container = browser.document.createElement('div');
  browser.document.body.append(container);
  const root = createRoot(container as unknown as HTMLElement);
  let unmounted = false;
  const unmount = async () => {
    if (!unmounted) { await act(async () => root.unmount()); unmounted = true; }
  };
  t.after(async () => {
    await unmount();
    await browser.happyDOM.abort();
    for (const [key, descriptor] of original) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else Reflect.deleteProperty(globalThis, key);
    }
  });
  const render = () => act(async () => root.render(createElement(GatewayProvider, null, createElement(Probe))));
  await render();
  await act(async () => { await gateway.connect({ endpoint: '/', token: 'test-token' }); });
  return { container, browser, requests, render, unmount, gateway: () => gateway };
}

test('traffic polling retains slow requests and displayed charts, while filter changes and unmount abort', async (t) => {
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now: Date.UTC(2026, 10, 12) });
  const app = await mountGateway(t, () => createElement(MemoryRouter, null, createElement(TrafficPage)));
  assert.equal(app.requests.length, 1);
  const first = app.requests[0];
  const firstEnd = Number(first.url.searchParams.get('to'));
  await act(async () => t.mock.timers.tick(45000));
  assert.equal(app.requests.length, 1, 'three ticks coalesce behind the unfinished request');
  assert.equal(first.signal.aborted, false);
  await act(async () => first.response.resolve(Response.json(report())));
  assert.equal(app.requests.length, 2);
  assert.equal(Number(app.requests[1].url.searchParams.get('to')), firstEnd + 45);
  const chart = app.container.querySelector('svg[role="img"]');
  assert.ok(chart, 'the finished request publishes even after multiple polling intervals');
  await act(async () => t.mock.timers.tick(15000));
  assert.equal(app.container.querySelector('svg[role="img"]'), chart, 'background refresh keeps the mounted chart');
  assert.equal(app.requests[1].signal.aborted, false);
  const lan = app.container.querySelector('select[aria-label="LAN"]')!;
  await act(async () => {
    Object.assign(lan, { value: 'office' });
    lan.dispatchEvent(new app.browser.Event('change', { bubbles: true }));
  });
  assert.equal(app.requests[1].signal.aborted, true, 'changing the actual filter cancels the old identity');
  assert.equal(app.requests.length, 3);
  assert.equal(app.requests[2].url.searchParams.get('lan'), 'office');
  assert.equal(app.container.querySelector('svg[role="img"]'), null, 'old filter data is hidden immediately');
  await act(async () => app.requests[2].response.resolve(Response.json(report())));
  assert.ok(app.container.querySelector('svg[role="img"]'));
  await act(async () => t.mock.timers.tick(15000));
  const beforeRangeChange = app.requests.at(-1)!;
  const week = [...app.container.querySelectorAll('button')].find((button) => button.textContent === '7 天')!;
  await act(async () => week.click());
  assert.equal(beforeRangeChange.signal.aborted, true);
  const latest = app.requests.at(-1)!;
  assert.equal(Number(latest.url.searchParams.get('to')) - Number(latest.url.searchParams.get('from')), 7 * 86400);
  assert.equal(app.container.querySelector('svg[role="img"]'), null, 'a new time range also isolates the old result');
  await app.unmount();
  assert.equal(latest.signal.aborted, true);
  const count = app.requests.length;
  t.mock.timers.tick(60000);
  assert.equal(app.requests.length, count, 'unmount removes the polling timer');
});

test('mutation hook prevents duplicate starts and ignores callbacks from an unmounted consumer', async (t) => {
  let mutation!: ReturnType<typeof useServiceMutation>;
  let route = 0;
  function Consumer() { mutation = useServiceMutation(); return null; }
  const app = await mountGateway(t, () => createElement(Fragment, null, createElement(Consumer, { key: route })));
  const pending = deferred<Operation>();
  let submissions = 0;
  app.gateway().client!.operation = async <T>() => {
    submissions++;
    return await pending.promise as Operation<T>;
  };
  const request: Mutation = { method: 'POST', path: '/nodes/example/healthcheck' };
  let oldAfter = 0;
  let newAfter = 0;
  let first!: ReturnType<typeof mutation.run>;
  await act(async () => {
    first = mutation.run(request, () => { oldAfter++; }, 'example');
    assert.equal(await mutation.run(request), undefined);
  });
  assert.equal(submissions, 1);
  assert.equal(mutation.busyKey, 'example');
  route++;
  await app.render();
  let resumed!: ReturnType<typeof mutation.run>;
  await act(async () => { resumed = mutation.run(request, () => { newAfter++; }); });
  assert.equal(submissions, 1, 'route consumers share the existing recovery owner');
  await act(async () => {
    pending.resolve({ id: 'op-one', request_id: 'req-one', status: 'succeeded', result: { ok: true } } as Operation);
    await Promise.all([first, resumed]);
  });
  assert.equal(oldAfter, 0);
  assert.equal(newAfter, 1);
  assert.equal(mutation.busy, false);
  assert.equal(mutation.operation?.id, 'op-one');
});

test('mutation hook exposes uncertain results and retries with the same recovery key', async (t) => {
  let mutation!: ReturnType<typeof useServiceMutation>;
  function Consumer() { mutation = useServiceMutation(); return null; }
  const app = await mountGateway(t, () => createElement(Consumer));
  const keys: Array<string | undefined> = [];
  app.gateway().client!.operation = async <T>(request: Mutation) => {
    keys.push(request.idempotencyKey);
    if (keys.length === 1) throw new ApiError({ code: 'network_error', message: 'lost acceptance' }, 0);
    return { id: 'op-retry', request_id: 'req-retry', status: 'succeeded', result: null } as Operation<T>;
  };
  const request: Mutation = { method: 'DELETE', path: '/flows/one' };
  await act(async () => { await mutation.run(request); });
  assert.equal(mutation.uncertain, true);
  assert.equal(mutation.busy, false);
  assert.ok(mutation.error);
  await act(async () => { await mutation.run(request); });
  assert.ok(keys[0]);
  assert.equal(keys[0], keys[1]);
  assert.equal(mutation.uncertain, false);
  assert.equal(mutation.error, undefined);
  assert.equal(mutation.operation?.status, 'succeeded');
});

test('a removed accepted task stops polling until the user explicitly starts a new operation', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let mutation!: ReturnType<typeof useServiceMutation>;
  function Consumer() {
    mutation = useServiceMutation();
    return createElement(MutationStatus, { mutation });
  }
  const app = await mountGateway(t, () => createElement(Consumer));
  const keys: Array<string | undefined> = [];
  const client = app.gateway().client!;
  client.operation = async <T>(request: Mutation) => {
    keys.push(request.idempotencyKey);
    return { id: keys.length === 1 ? 'old' : 'new', request_id: 'req',
      status: keys.length === 1 ? 'running' : 'succeeded', result: null } as Operation<T>;
  };
  let polls = 0;
  client.get = async (path) => {
    assert.equal(path, '/operations/old');
    polls++;
    throw new ApiError({ code: 'not_found', message: 'operation not found' }, 404);
  };
  const request: Mutation = { method: 'POST', path: '/nodes/example/healthcheck', idempotencyKey: 'original' };
  let task!: ReturnType<typeof mutation.run>;
  await act(async () => { task = mutation.run(request); });
  await act(async () => { t.mock.timers.tick(1000); await task; });
  assert.ok(mutation.error instanceof OperationUnavailable);
  await act(async () => { await mutation.run(request); });
  assert.equal(polls, 1);
  assert.deepEqual(keys, ['original']);
  const button = [...app.container.querySelectorAll('button')].find((item) => item.textContent === '确认后发起新操作');
  assert.ok(button);
  await act(async () => { button.click(); });
  assert.equal(mutation.operation?.id, 'new');
  assert.equal(keys.length, 2);
  assert.notEqual(keys[0], keys[1]);
});

test('changing connections cannot apply an old mutation callback or clear a new operation', async (t) => {
  let mutation!: ReturnType<typeof useServiceMutation>;
  function Consumer() { mutation = useServiceMutation(); return null; }
  const app = await mountGateway(t, () => createElement(Consumer));
  const oldResponse = deferred<Operation>();
  app.gateway().client!.operation = async <T>() => await oldResponse.promise as Operation<T>;
  const request: Mutation = { method: 'DELETE', path: '/flows/old' };
  let oldCallback = 0;
  let oldTask!: ReturnType<typeof mutation.run>;
  await act(async () => { oldTask = mutation.run(request, () => { oldCallback++; }, 'old'); });
  await act(async () => { await app.gateway().connect({ endpoint: '/', token: 'new-token' }); });
  const newResponse = deferred<Operation>();
  app.gateway().client!.operation = async <T>() => await newResponse.promise as Operation<T>;
  let newTask!: ReturnType<typeof mutation.run>;
  let newCallback = 0;
  await act(async () => {
    newTask = mutation.run({ ...request, path: '/flows/new' }, () => { newCallback++; }, 'new');
  });
  await act(async () => {
    oldResponse.resolve({ id: 'old', request_id: 'old', status: 'succeeded', result: null } as Operation);
    await oldTask;
  });
  assert.equal(oldCallback, 0);
  assert.equal(mutation.busy, true);
  assert.equal(mutation.busyKey, 'new');
  assert.equal(mutation.error, undefined);
  await act(async () => {
    newResponse.resolve({ id: 'new', request_id: 'new', status: 'succeeded', result: null } as Operation);
    await newTask;
  });
  assert.equal(newCallback, 1);
  assert.equal(mutation.operation?.id, 'new');
});

test('traffic landing scope is sent to the API and clearing removes the scope', async (t) => {
  const app = await mountGateway(t, () => createElement(MemoryRouter, {
    initialEntries: ['/traffic?lan=office&ip=10.0.0.20'],
  }, createElement(TrafficPage)));
  const first = app.requests[0];
  assert.equal(first.url.searchParams.get('lan'), 'office');
  assert.equal(first.url.searchParams.get('ip'), '10.0.0.20');
  assert.match(app.container.textContent ?? '', /IP：10\.0\.0\.20/);
  const clear = [...app.container.querySelectorAll('button')].find((node) => node.textContent === '清除筛选');
  assert.ok(clear);
  await act(async () => clear.click());
  assert.equal(first.signal.aborted, true);
  assert.equal(app.requests.length, 2);
  assert.equal(app.requests[1].url.searchParams.has('lan'), false);
  assert.equal(app.requests[1].url.searchParams.has('ip'), false);
});

test('a failed collection refresh preserves the current page and can go back', async (t) => {
  let list!: ReturnType<typeof useCollection<{ name: string }>>;
  function Probe() { list = useCollection('/groups'); return null; }
  const app = await mountGateway(t, () => createElement(Probe));
  const firstPage = (id: string, item: string, next: string | null) => ({
    meta: report().meta,
    snapshot: { id, started_at: new Date().toISOString(), completed_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 60000).toISOString(), complete: true,
      consistency: 'database_snapshot', captured_count: 2, truncation_reason: null },
    items: [{ name: item }], next_cursor: next, total: 2,
  });
  await act(async () => app.requests[0].response.resolve(Response.json(firstPage('a', 'first', 'next'))));
  await act(async () => list.next());
  assert.equal(app.requests[1].url.searchParams.get('cursor'), 'next');
  await act(async () => app.requests[1].response.resolve(Response.json(firstPage('a', 'second', null))));
  assert.equal(list.pageIndex, 1);
  await act(async () => list.refresh());
  assert.equal(list.pageIndex, 1);
  assert.equal(list.data?.items[0].name, 'second');
  await act(async () => app.requests[2].response.resolve(Response.json({ error: { code: 'gateway_error', message: 'unavailable' } }, { status: 502 })));
  assert.equal(list.pageIndex, 1);
  assert.equal(list.canPrevious, true);
  assert.ok(list.error);
  await act(async () => list.previous());
  assert.equal(list.pageIndex, 0);
  assert.equal(list.data?.items[0].name, 'first');
  await act(async () => list.refresh());
  await act(async () => app.requests[3].response.resolve(Response.json(firstPage('b', 'fresh', null))));
  assert.equal(list.error, null);
  assert.equal(list.canPrevious, false);
  assert.equal(list.data?.items[0].name, 'fresh');
});
