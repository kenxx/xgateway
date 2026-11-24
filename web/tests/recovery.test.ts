import assert from 'node:assert/strict';
import test from 'node:test';
import { MutationRecovery } from '../src/api/recovery.ts';
import { ApiError, OperationFailure, OperationUnavailable } from '../src/api/client.ts';
import type { Operation } from '../src/api/types.ts';

const request = { method: 'POST', path: '/dns/cache/clear', body: { domain: 'example.test' } } as const;
const operation = (status: Operation['status']): Operation => ({
  id: 'op-original', status, type: 'dns.cache.clear', phase: 'done', actor: 'admin',
  request_id: 'req', created_at: '', started_at: null, finished_at: null,
  base_generation: null, target_generation: null, result: {}, error: null,
});

test('lost acceptance survives route consumers and reuses exactly one operation', async () => {
  const recovery = new MutationRecovery();
  const accepted = new Map<string, Operation>();
  const keys: string[] = [];
  const submit = async (mutation: { idempotencyKey?: string }) => {
    const key = mutation.idempotencyKey!;
    keys.push(key);
    if (!accepted.has(key)) accepted.set(key, operation('succeeded'));
    if (keys.length === 1) throw new ApiError({ code: 'network_error', message: 'lost response' }, 0);
    return accepted.get(key)!;
  };
  await assert.rejects(recovery.execute(request, submit, async (value) => value));
  // The first route has unmounted; a new route only supplies business parameters.
  assert.equal((await recovery.execute({ ...request, idempotencyKey: 'new-route-key' }, submit, async (value) => value)).id, 'op-original');
  assert.equal(accepted.size, 1);
  assert.equal(keys[0], keys[1]);
  await recovery.execute(request, submit, async (value) => value);
  assert.notEqual(keys[1], keys[2], 'a confirmed terminal result permits a new intentional operation');
});

test('accepted operations survive polling failure and concurrent route requests share their owner', async () => {
  const recovery = new MutationRecovery();
  let submissions = 0;
  const submit = async () => { submissions++; return operation('running'); };
  await assert.rejects(recovery.execute(request, submit, async () => {
    throw new ApiError({ code: 'operation_pending', message: 'continue later' }, 202);
  }));
  let resolve!: (value: Operation) => void;
  const pending = new Promise<Operation>((done) => { resolve = done; });
  const finish = async (initial: Operation, accepted: (value: Operation) => void) => {
    assert.equal(initial.id, 'op-original');
    const result = await pending;
    accepted(result);
    return result;
  };
  const a = recovery.execute(request, submit, finish);
  const b = recovery.execute({ ...request, body: { domain: 'example.test' } }, submit, finish);
  assert.equal(a, b);
  resolve(operation('succeeded'));
  await a;
  assert.equal(submissions, 1);
});

test('terminal failure releases recovery while unknown polling errors retain acceptance', async () => {
  const recovery = new MutationRecovery();
  const keys: string[] = [];
  const submit = async (request: { idempotencyKey?: string }) => {
    keys.push(request.idempotencyKey!); return operation('failed');
  };
  const finish = async (value: Operation) => { throw new OperationFailure(value); };
  await assert.rejects(recovery.execute(request, submit, finish), OperationFailure);
  await assert.rejects(recovery.execute(request, submit, finish), OperationFailure);
  assert.notEqual(keys[0], keys[1]);
});

test('a missing accepted operation requires an explicit new request with a fresh key', async () => {
  const recovery = new MutationRecovery();
  const seeded = { ...request, idempotencyKey: 'seed' };
  const keys: string[] = [];
  let polls = 0;
  const submit = async (mutation: { idempotencyKey?: string }) => {
    keys.push(mutation.idempotencyKey!);
    return operation('running');
  };
  const finish = async (value: Operation, accepted: (value: Operation) => void) => {
    if (++polls === 1) throw new OperationUnavailable(value);
    const result = { ...value, status: 'succeeded' as const };
    accepted(result);
    return result;
  };
  await assert.rejects(recovery.execute(seeded, submit, finish), OperationUnavailable);
  await assert.rejects(recovery.execute(seeded, submit, finish), OperationUnavailable);
  assert.deepEqual(keys, ['seed']);
  assert.equal(polls, 1);
  assert.equal((await recovery.execute(seeded, submit, finish, true)).status, 'succeeded');
  assert.equal(keys.length, 2);
  assert.notEqual(keys[0], keys[1]);
});
