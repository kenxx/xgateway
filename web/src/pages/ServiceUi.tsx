import { useEffect, useRef, useState, type ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, LoaderCircle } from 'lucide-react';
import { ApiError, OperationFailure, requestKey, uncertainResult } from '../api/client';
import { formatCounter, formatDate, formatDuration } from '../api/format';
import type { Meta, Operation, Page, Query } from '../api/types';
import { Badge, ErrorState, JsonView, MetaLine, Pagination } from '../components';
import { useGateway } from '../hooks/useGateway';
import type { Target } from './serviceTypes';

export function counter(value: unknown): string {
  if (typeof value !== 'string' && typeof value !== 'number') return '—';
  return formatCounter(value);
}

export function targetLabel(target: Target | null | undefined): string {
  if (!target) return '—';
  if (target.type === 'group') return target.name ?? '—';
  return (
    ({ direct: '直连', reject: '拒绝', dns: 'DNS', unknown: '未知' } as Record<string, string>)[
      target.type
    ] ?? target.type
  );
}

export function dateLabel(value: string | null | undefined): string {
  return formatDate(value);
}

export function durationLabel(milliseconds: number | null | undefined): string {
  return formatDuration(milliseconds);
}

export function StatTile({ label, value, hint }: { label: string; value: unknown; hint?: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5">
      <p className="text-xs font-medium text-slate-500">{label}</p>
      <p className="mt-2 font-mono text-2xl font-semibold tracking-tight text-slate-900">
        {counter(value)}
      </p>
      {hint && <p className="mt-2 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

export type CollectionState<T> = {
  data: Page<T> | undefined;
  loading: boolean;
  error: unknown;
  refresh: () => void;
  next: () => void;
  previous: () => void;
  pageIndex: number;
  canPrevious: boolean;
  snapshotExpired: boolean;
  stale?: boolean;
};

export function CollectionView<T>({
  state,
  children,
}: {
  state: CollectionState<T>;
  children: ReactNode;
}) {
  return (
    <div aria-busy={state.loading}>
      {state.error != null && <ErrorState error={state.error} onRetry={state.refresh} />}
      {state.snapshotExpired && (
        <p className="mb-4 rounded-lg bg-amber-50 px-4 py-3 text-sm text-amber-800">
          分页快照已过期，请刷新后继续查看。
        </p>
      )}
      {state.stale && !state.snapshotExpired && (
        <p className="mb-4 rounded-lg bg-indigo-50 px-4 py-3 text-sm text-indigo-800">
          网关已有新的变更。当前页面保留原快照，刷新可读取最新状态。
        </p>
      )}
      {state.loading && !state.data ? (
        <div className="flex items-center justify-center gap-2 py-14 text-sm text-slate-500">
          <LoaderCircle className="size-4 animate-spin" />
          正在读取网关数据
        </div>
      ) : (
        children
      )}
      {state.data && (
        <div className="mt-4 space-y-3">
          <MetaLine meta={state.data.meta} />
          <Pagination
            pageIndex={state.pageIndex}
            hasNext={Boolean(state.data.next_cursor) && !state.snapshotExpired}
            canPrevious={state.canPrevious}
            loading={state.loading}
            onNext={state.next}
            onPrevious={state.previous}
            onRefresh={state.refresh}
            snapshot={state.data.snapshot}
          />
        </div>
      )}
    </div>
  );
}

export function ReadOnlyHint() {
  const { connection } = useGateway();
  return connection.role === 'read' ? <Badge tone="neutral">只读权限</Badge> : null;
}

export function usableGeneration(meta: Meta | undefined): number | undefined {
  return meta && !meta.updating ? meta.config_generation : undefined;
}

export function useServiceMutation() {
  const { execute, client, connection } = useGateway();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  const [operation, setOperation] = useState<Operation | undefined>();
  const [uncertain, setUncertain] = useState(false);
  const clientRef = useRef(client);
  clientRef.current = client;
  const mounted = useRef(false);
  const ticket = useRef(0);
  const busyRef = useRef(false);
  const recoveryKeys = useRef(new Map<string, string>());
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
    recoveryKeys.current.clear();
    setBusy(false);
    setError(undefined);
    setOperation(undefined);
    setUncertain(false);
  }, [client]);
  async function run(
    request: { method: 'POST' | 'PUT' | 'DELETE'; path: string; body?: unknown; query?: Query },
    after?: () => void,
  ) {
    if (busyRef.current || !client || connection.role !== 'admin') return undefined;
    const origin = client;
    const sequence = ++ticket.current;
    const isCurrent = () =>
      mounted.current && clientRef.current === origin && ticket.current === sequence;
    const signature = JSON.stringify([
      request.method,
      request.path,
      request.query ?? {},
      request.body ?? null,
    ]);
    const idempotencyKey = recoveryKeys.current.get(signature) ?? requestKey();
    recoveryKeys.current.set(signature, idempotencyKey);
    busyRef.current = true;
    setBusy(true);
    setError(undefined);
    setOperation(undefined);
    setUncertain(false);
    try {
      const result = await execute({ ...request, idempotencyKey });
      if (!isCurrent()) return undefined;
      recoveryKeys.current.delete(signature);
      setOperation(result);
      after?.();
      return result;
    } catch (cause) {
      if (!isCurrent()) return undefined;
      if (cause instanceof OperationFailure) {
        recoveryKeys.current.delete(signature);
        setOperation(cause.operation);
      } else if (
        cause instanceof ApiError &&
        !uncertainResult(cause) && cause.status !== 202
      ) {
        recoveryKeys.current.delete(signature);
      } else {
        // A repeated request keeps its original key until a final result is known.
        setUncertain(true);
      }
      setError(cause);
      return undefined;
    } finally {
      if (isCurrent()) {
        busyRef.current = false;
        setBusy(false);
      }
    }
  }
  return { busy, error, operation, uncertain, run };
}

export function MutationStatus({ mutation }: { mutation: ReturnType<typeof useServiceMutation> }) {
  const partial =
    mutation.operation?.result != null &&
    typeof mutation.operation.result === 'object' &&
    'partial' in mutation.operation.result &&
    mutation.operation.result.partial === true;
  const failed = mutation.operation?.status === 'failed';
  return (
    <>
      {mutation.error != null && <ErrorState error={mutation.error} />}
      {mutation.uncertain && (
        <p className="rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm leading-6 text-amber-900">
          暂未确认操作的最终结果。请查看任务记录；保持当前连接并重试相同请求时，会复用原幂等键以查询已有操作。
        </p>
      )}
      {mutation.operation && (
        <div
          className={`rounded-xl border p-4 text-sm ${failed ? 'border-rose-200 bg-rose-50 text-rose-900' : partial ? 'border-amber-200 bg-amber-50 text-amber-900' : 'border-emerald-200 bg-emerald-50 text-emerald-900'}`}
          role="status"
        >
          <div className="flex flex-wrap items-center gap-2">
            {failed || partial ? (
              <AlertTriangle className="size-4" />
            ) : (
              <CheckCircle2 className="size-4" />
            )}
            {failed
              ? '操作失败，请核对已确认的效果'
              : partial
                ? '操作已完成，部分项目未成功'
                : '操作已完成'}{' '}
            <span className="ml-auto break-all font-mono text-xs">{mutation.operation.id}</span>
          </div>
          {mutation.operation.result !== null && (
            <details className="mt-3" open={failed || partial}>
              <summary className="cursor-pointer text-xs">
                {failed || partial ? '已确认的操作结果' : '查看操作结果'}
              </summary>
              <div className="mt-2">
                <JsonView value={mutation.operation.result} />
              </div>
            </details>
          )}
        </div>
      )}
    </>
  );
}
