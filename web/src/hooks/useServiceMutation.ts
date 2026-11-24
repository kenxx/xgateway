import { useEffect, useRef, useState } from 'react';
import { ApiError, OperationFailure, OperationUnavailable, uncertainResult, type Mutation } from '../api/client';
import type { Operation } from '../api/types';
import { useGateway } from './useGateway';

/** Page-local presentation state; durable retry ownership stays with GatewayProvider. */
export function useServiceMutation() {
  const { execute, client, connection } = useGateway();
  const [busy, setBusy] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<unknown>();
  const [operation, setOperation] = useState<Operation | undefined>();
  const [uncertain, setUncertain] = useState(false);
  const [restartUnavailable, setRestartUnavailable] = useState<(() => void) | null>(null);
  const clientRef = useRef(client);
  clientRef.current = client;
  const mounted = useRef(false);
  const ticket = useRef(0);
  const busyRef = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      ticket.current += 1;
    };
  }, []);
  useEffect(() => {
    ticket.current += 1;
    busyRef.current = false;
    setBusy(false);
    setBusyKey(null);
    setError(undefined);
    setOperation(undefined);
    setUncertain(false);
    setRestartUnavailable(null);
  }, [client]);
  async function run<T = unknown>(
    request: Mutation,
    after?: (operation: Operation<T>) => void,
    key?: string,
    startNew = false,
  ) {
    if (busyRef.current || !client || connection.role !== 'admin') return undefined;
    const origin = client;
    const sequence = ++ticket.current;
    const isCurrent = () =>
      mounted.current && clientRef.current === origin && ticket.current === sequence;
    busyRef.current = true;
    setBusy(true);
    setBusyKey(key ?? null);
    setError(undefined);
    setOperation(undefined);
    setUncertain(false);
    setRestartUnavailable(null);
    try {
      const result = await execute<T>(request, startNew);
      if (!isCurrent()) return undefined;
      setOperation(result);
      after?.(result);
      return result;
    } catch (cause) {
      if (!isCurrent()) return undefined;
      if (cause instanceof OperationFailure) {
        setOperation(cause.operation);
      } else if (cause instanceof OperationUnavailable) {
        setRestartUnavailable(() => () => {
          if (isCurrent()) void run(request, after, key, true);
        });
      } else if (!(cause instanceof ApiError) || uncertainResult(cause) || cause.status === 202) {
        // A repeated request keeps its original key until a final result is known.
        setUncertain(true);
      }
      setError(cause);
      return undefined;
    } finally {
      if (isCurrent()) {
        busyRef.current = false;
        setBusy(false);
        setBusyKey(null);
      }
    }
  }
  return { busy, busyKey, error, operation, uncertain, restartUnavailable, run };
}

