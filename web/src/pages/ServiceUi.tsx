import { errorOperationId, operationHref } from '../api/operationLinks';
import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, LoaderCircle } from 'lucide-react';
import { formatCounter, formatDate, formatDuration } from '../api/format';
import type { Meta, Page } from '../api/types';
import { Badge, Button, ErrorState, JsonView, MetaLine, Pagination } from '../components';
import { useGateway } from '../hooks/useGateway';
import type { useServiceMutation } from '../hooks/useServiceMutation';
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
    <div className="rounded-none border border-slate-200 bg-white p-3">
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
      {state.error != null && state.data && !state.stale && !state.snapshotExpired && (
        <p className="my-2 text-xs text-amber-900">读取失败，以下仍是上次成功读取的快照。</p>
      )}
      {state.snapshotExpired && (
        <p className="mb-2 rounded-none bg-amber-50 px-3 py-3 text-sm text-amber-800">
          分页快照已过期，请刷新后继续查看。
        </p>
      )}
      {state.stale && !state.snapshotExpired && (
        <p className="mb-2 rounded-none bg-cyan-50 px-3 py-3 text-sm text-cyan-900">
          网关已有新的变更。当前页面保留原快照，刷新可读取最新状态。
        </p>
      )}
      {state.loading && !state.data ? (
        <div className="flex items-center justify-center gap-2 py-14 text-sm text-slate-500">
          <LoaderCircle className="size-4 animate-spin" />
          正在读取网关数据
        </div>
      ) : state.data || state.error == null ? children : null}
      {state.data && (
        <div className="mt-2 space-y-3">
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

export function MutationStatus({ mutation, showSuccess = true }: { mutation: ReturnType<typeof useServiceMutation>; showSuccess?: boolean }) {
  const partial =
    mutation.operation?.result != null &&
    typeof mutation.operation.result === 'object' &&
    'partial' in mutation.operation.result &&
    mutation.operation.result.partial === true;
  const failed = mutation.operation?.status === 'failed';
  const knownId = mutation.operation?.id ?? errorOperationId(mutation.error);
  return (
    <>
      {mutation.error != null && <ErrorState error={mutation.error} />}
      {mutation.restartUnavailable && (
        <Button variant="secondary" disabled={mutation.busy} onClick={mutation.restartUnavailable}>
          确认后发起新操作
        </Button>
      )}
      {mutation.uncertain && (
        <p className="rounded-none border border-amber-200 bg-amber-50 p-3 text-sm leading-6 text-amber-900">
          暂未确认操作的最终结果。保持当前连接并重试相同请求时，会复用原幂等键以查询已有操作。
          <a className="ml-2 font-semibold underline" href={operationHref(knownId)}>查看操作状态</a>
        </p>
      )}
      {mutation.operation && (showSuccess || failed || partial) && (
        <div
          className={`rounded-none border p-3 text-sm ${failed ? 'border-rose-200 bg-rose-50 text-rose-900' : partial ? 'border-amber-200 bg-amber-50 text-amber-900' : 'border-emerald-200 bg-emerald-50 text-emerald-900'}`}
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
            <a className="ml-auto break-all font-mono text-xs underline" href={operationHref(mutation.operation.id)}>{mutation.operation.id}</a>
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
