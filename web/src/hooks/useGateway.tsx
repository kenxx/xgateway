import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  ApiError,
  GatewayClient,
  OperationFailure,
  aborted,
  delay,
  operationValue,
  requestKey,
  uncertainResult,
  type Mutation,
} from '../api/client';
import { watchEvents } from '../api/events';
import type {
  AuthIdentity,
  EventStatus,
  GatewayEvent,
  Operation,
  Role,
  System,
} from '../api/types';

export interface Connection {
  status: 'disconnected' | 'connecting' | 'connected' | 'error';
  endpoint: string;
  actor: string | null;
  role: Role | null;
  system: System | null;
  error: unknown;
  eventStatus: EventStatus;
}
interface GatewayContextValue {
  client: GatewayClient | null;
  connection: Connection;
  connect: (options: { endpoint: string; token: string }) => Promise<void>;
  disconnect: () => void;
  events: GatewayEvent[];
  operations: Operation[];
  execute: <T = unknown>(mutation: Mutation) => Promise<Operation<T>>;
  refreshOperation: (id: string) => Promise<Operation>;
}
const disconnected: Connection = {
  status: 'disconnected',
  endpoint: '',
  actor: null,
  role: null,
  system: null,
  error: null,
  eventStatus: 'idle',
};
const Context = createContext<GatewayContextValue | null>(null);

function mutationSignature(mutation: Mutation): string {
  const canonical = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(canonical);
    if (value && typeof value === 'object')
      return Object.fromEntries(
        Object.entries(value)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([key, item]) => [key, canonical(item)]),
      );
    return value;
  };
  const query = Object.fromEntries(
    Object.entries(mutation.query ?? {})
      .filter(
        ([key, value]) => key !== 'wait' && value !== undefined && value !== null && value !== '',
      )
      .map(([key, value]) => [key, String(value)]),
  );
  return JSON.stringify(canonical([mutation.method, mutation.path, query, mutation.body ?? null]));
}

export function GatewayProvider({ children }: { children: ReactNode }) {
  const [client, setClient] = useState<GatewayClient | null>(null);
  const [connection, setConnection] = useState<Connection>(disconnected);
  const [events, setEvents] = useState<GatewayEvent[]>([]);
  const [operations, setOperations] = useState<Operation[]>([]);
  const active = useRef<{ client: GatewayClient; controller: AbortController } | null>(null);
  // Keep recovery keys in memory until an accepted operation is known.
  const recoveryKeys = useRef(new Map<string, string>());
  const previousOperationStates = useRef(new Map<string, string>());

  const pushEvent = useCallback(
    (event: GatewayEvent) => setEvents((previous) => [...previous.slice(-199), event]),
    [],
  );
  const recordOperation = useCallback(
    (operation: Operation) => {
      setOperations((previous) =>
        [operation, ...previous.filter((item) => item.id !== operation.id)].slice(0, 100),
      );
      const previous = previousOperationStates.current.get(operation.id);
      previousOperationStates.current.set(operation.id, operation.status);
      if (operation.status === 'succeeded' && previous !== 'succeeded') {
        pushEvent({
          type: 'operation.completed',
          data: { operation_id: operation.id },
          receivedAt: new Date().toISOString(),
        });
      }
    },
    [pushEvent],
  );

  const disconnect = useCallback(() => {
    active.current?.controller.abort();
    active.current?.client.destroy();
    active.current = null;
    recoveryKeys.current.clear();
    previousOperationStates.current.clear();
    setClient(null);
    setConnection(disconnected);
    setEvents([]);
    setOperations([]);
  }, []);

  const connect = useCallback(
    async ({ endpoint, token }: { endpoint: string; token: string }) => {
      disconnect();
      setConnection({ ...disconnected, status: 'connecting', endpoint });
      let next: GatewayClient | undefined;
      const controller = new AbortController();
      try {
        next = new GatewayClient(endpoint, token);
        active.current = { client: next, controller };
        const current = next;
        next.onUnauthorized = () => {
          if (active.current?.client !== current) return;
          current.destroy();
          controller.abort();
          active.current = null;
          setClient(null);
          recoveryKeys.current.clear();
          previousOperationStates.current.clear();
          setEvents([]);
          setOperations([]);
          setConnection((previous) => ({
            ...previous,
            status: 'error',
            role: null,
            actor: null,
            system: null,
            eventStatus: 'stopped',
            error: new ApiError({ code: 'unauthorized', message: '认证已失效，请重新连接。' }, 401),
          }));
        };
        let identity = await next.get<AuthIdentity>('/auth', undefined, {
          signal: controller.signal,
        });
        if (
          !identity ||
          !['admin', 'read'].includes(identity.role) ||
          typeof identity.actor !== 'string'
        )
          throw new ApiError(
            { code: 'invalid_identity', message: 'API 返回了无效身份，请确认 daemon 已更新。' },
            0,
          );
        if (active.current?.client !== current || controller.signal.aborted) return;
        // Start receiving events before initial views. stream.ready also invalidates reads.
        void watchEvents(
          next,
          controller.signal,
          (event) => {
            if (active.current?.client !== current) return;
            pushEvent(event);
            // Token role changes close SSE. Re-check authority when a new stream
            // becomes ready, so a downgraded credential stops showing admin tools.
            if (event.type === 'stream.ready') {
              void current
                .get<AuthIdentity>('/auth', undefined, { signal: controller.signal })
                .then((authorized) => {
                  if (
                    active.current?.client !== current ||
                    !authorized ||
                    !['admin', 'read'].includes(authorized.role) ||
                    typeof authorized.actor !== 'string'
                  )
                    return;
                  identity = authorized;
                  setConnection((previous) =>
                    previous.status === 'connected'
                      ? { ...previous, actor: authorized.actor, role: authorized.role }
                      : previous,
                  );
                })
                .catch(() => undefined);
            }
          },
          (eventStatus) => {
            if (active.current?.client === current)
              setConnection((previous) => ({ ...previous, eventStatus }));
          },
        );
        const system = await next.get<System>('/system', undefined, { signal: controller.signal });
        if (!system.meta?.instance_id || typeof system.meta.config_generation !== 'number')
          throw new ApiError({ code: 'invalid_response', message: 'API 返回了无效系统快照。' }, 0);
        if (active.current?.client !== current || controller.signal.aborted) return;
        setClient(next);
        setConnection((previous) => ({
          ...previous,
          status: 'connected',
          endpoint: current.endpoint,
          actor: identity.actor,
          role: identity.role,
          system,
          error: null,
        }));
      } catch (error) {
        if (aborted(error)) return;
        controller.abort();
        next?.destroy();
        if (!next || active.current?.client === next) {
          active.current = null;
          setClient(null);
          setConnection({ ...disconnected, status: 'error', endpoint, error });
        }
        throw error;
      }
    },
    [disconnect, pushEvent],
  );

  const refreshOperation = useCallback(
    async (id: string) => {
      if (!client || active.current?.client !== client)
        throw new ApiError({ code: 'disconnected', message: '请先连接网关。' }, 0);
      const operation = operationValue(
        await client.get<unknown>(`/operations/${encodeURIComponent(id)}`),
      );
      if (active.current?.client !== client) throw new DOMException('Aborted', 'AbortError');
      recordOperation(operation);
      return operation;
    },
    [client, recordOperation],
  );

  const execute = useCallback(
    async <T,>(mutation: Mutation): Promise<Operation<T>> => {
      if (!client || active.current?.client !== client)
        throw new ApiError({ code: 'disconnected', message: '请先连接网关。' }, 0);
      if (connection.role !== 'admin')
        throw new ApiError(
          { code: 'forbidden', message: '当前为只读身份，此操作需要 admin 权限。' },
          403,
        );
      const signal = active.current.controller.signal;
      const signature = mutationSignature(mutation);
      const key = mutation.idempotencyKey ?? recoveryKeys.current.get(signature) ?? requestKey();
      recoveryKeys.current.set(signature, key);
      let operation: Operation<T>;
      try {
        operation = await client.operation<T>({ ...mutation, idempotencyKey: key }, signal);
        if (active.current?.client !== client || signal.aborted)
          throw new DOMException('Aborted', 'AbortError');
        if (recoveryKeys.current.get(signature) === key) recoveryKeys.current.delete(signature);
      } catch (error) {
        // An uncertain transport result must retain the key for a manual retry.
        if (
          active.current?.client === client &&
          recoveryKeys.current.get(signature) === key &&
          error instanceof ApiError &&
          !uncertainResult(error)
        )
          recoveryKeys.current.delete(signature);
        throw error;
      }
      recordOperation(operation);
      const deadline = Date.now() + 30 * 60 * 1000;
      let polls = 0;
      while (operation.status === 'pending' || operation.status === 'running') {
        if (Date.now() > deadline)
          throw new ApiError(
            {
              code: 'operation_pending',
              message: '操作仍在执行，可在任务页面继续查看。',
              request_id: operation.request_id,
              details: { operation_id: operation.id },
            },
            202,
          );
        await delay(polls++ < 5 ? 1000 : 3000, signal);
        try {
          operation = operationValue<T>(
            await client.get<unknown>(
              `/operations/${encodeURIComponent(operation.id)}`,
              undefined,
              { signal },
            ),
          );
        } catch (error) {
          if (!uncertainResult(error)) throw error;
          await delay(Math.max(3000, ((error as ApiError).retryAfter ?? 0) * 1000), signal);
          continue;
        }
        if (active.current?.client !== client || signal.aborted)
          throw new DOMException('Aborted', 'AbortError');
        recordOperation(operation);
      }
      if (operation.status === 'failed') throw new OperationFailure(operation);
      return operation;
    },
    [client, connection.role, recordOperation],
  );

  useEffect(
    () => () => {
      active.current?.controller.abort();
      active.current?.client.destroy();
    },
    [],
  );
  const value = useMemo(
    () => ({
      client,
      connection,
      connect,
      disconnect,
      events,
      operations,
      execute,
      refreshOperation,
    }),
    [client, connection, connect, disconnect, events, operations, execute, refreshOperation],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useGateway(): GatewayContextValue {
  const context = useContext(Context);
  if (!context) throw new Error('useGateway must be used within GatewayProvider');
  return context;
}
