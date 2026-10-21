import type { Json, Operation } from '../api/types';
import { ApiError, OperationFailure, uncertainResult } from '../api/client';
import { Badge, JsonView } from '../components';

export const statusLabels: Record<Operation['status'], string> = {
  pending: '排队中',
  running: '执行中',
  succeeded: '已完成',
  failed: '失败',
};

export function OperationBadge({ status }: { status: Operation['status'] }) {
  const tone = status === 'succeeded' ? 'success' : status === 'failed' ? 'danger' : 'info';
  return <Badge tone={tone}>{statusLabels[status]}</Badge>;
}

export function SyncBadge({ value }: { value: Json | undefined }) {
  return value === true ? (
    <Badge tone="success">一致</Badge>
  ) : value === false ? (
    <Badge tone="warning">存在漂移</Badge>
  ) : (
    <Badge tone="neutral">未确认</Badge>
  );
}

export function dateTime(value: string | null | undefined) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false });
}

export function objectValue(value: Json | undefined): Record<string, Json> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

export function scalar(value: unknown): string {
  if (value == null) return '—';
  if (typeof value === 'boolean') return value ? '是' : '否';
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

export function DetailJson({ title = '查看详细数据', value }: { title?: string; value: unknown }) {
  return (
    <details className="group rounded-none border border-slate-200 bg-slate-50">
      <summary className="cursor-pointer px-3 py-3 text-sm font-medium text-slate-600">
        {title}
      </summary>
      <div className="border-t border-slate-200 p-3">
        <JsonView value={value} />
      </div>
    </details>
  );
}

export function uncertainWrite(error: unknown) {
  return (
    error instanceof ApiError &&
    !(error instanceof OperationFailure) &&
    (uncertainResult(error) || error.code === 'operation_pending')
  );
}
