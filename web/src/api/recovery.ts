import { ApiError, OperationUnavailable, requestKey, uncertainResult, type Mutation } from './client';
import type { Operation } from './types';

export function mutationSignature(mutation: Mutation): string {
  const canonical = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === 'object')
      return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b))
        .map(([key, item]) => [key, canonical(item)]));
    return value;
  };
  const query = Object.fromEntries(Object.entries(mutation.query ?? {})
    .filter(([key, value]) => key !== 'wait' && value !== undefined && value !== null && value !== '')
    .map(([key, value]) => [key, String(value)]));
  return JSON.stringify(canonical([mutation.method, mutation.path, query, mutation.body ?? null]));
}

interface Recovery {
  key: string;
  operation?: Operation;
  pending?: Promise<Operation>;
  unavailable?: OperationUnavailable;
}

/** Owned by the connection, so a route change cannot discard an uncertain write. */
export class MutationRecovery {
  private entries = new Map<string, Recovery>();

  clear(): void { this.entries.clear(); }

  execute<T>(
    mutation: Mutation,
    submit: (mutation: Mutation) => Promise<Operation<T>>,
    finish: (operation: Operation<T>, accepted: (operation: Operation<T>) => void) => Promise<Operation<T>>,
    restartUnavailable = false,
  ): Promise<Operation<T>> {
    // A caller may seed a stable key for a new intent, but it cannot replace
    // recovery ownership while identical business parameters remain uncertain.
    const signature = mutationSignature(mutation);
    const previous = this.entries.get(signature);
    if (previous?.unavailable && !restartUnavailable) return Promise.reject(previous.unavailable);
    const entry: Recovery = previous?.unavailable ? { key: requestKey() }
      : previous ?? { key: mutation.idempotencyKey ?? requestKey() };
    this.entries.set(signature, entry);
    if (entry.pending) return entry.pending as Promise<Operation<T>>;
    const accepted = (operation: Operation<T>) => { entry.operation = operation; };
    const task = async () => {
      try {
        const operation = entry.operation as Operation<T> | undefined
          ?? await submit({ ...mutation, idempotencyKey: entry.key });
        accepted(operation);
        return await finish(operation, accepted);
      } catch (error) {
        if (error instanceof OperationUnavailable) {
          entry.unavailable = error;
        } else if (!entry.operation && error instanceof ApiError && !uncertainResult(error) && error.status !== 202
          && this.entries.get(signature) === entry) {
          this.entries.delete(signature);
        }
        throw error;
      } finally {
        entry.pending = undefined;
        if (entry.operation && ['succeeded', 'failed'].includes(entry.operation.status)
          && this.entries.get(signature) === entry)
          this.entries.delete(signature);
      }
    };
    entry.pending = Promise.resolve().then(task);
    return entry.pending as Promise<Operation<T>>;
  }
}
