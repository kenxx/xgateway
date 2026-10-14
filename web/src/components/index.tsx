import {
  useEffect,
  useId,
  useRef,
  type ReactNode,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type SelectHTMLAttributes,
} from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Inbox,
  LoaderCircle,
  RefreshCw,
  X,
} from 'lucide-react';
import { ApiError, OperationFailure, errorMessage } from '../api/client';
import { formatDate } from '../api/format';
import type { Meta, Snapshot } from '../api/types';

export function Button({
  variant = 'primary',
  size = 'md',
  className = '',
  type = 'button',
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md';
}) {
  const styles = {
    primary: 'border-indigo-600 bg-indigo-600 text-white hover:bg-indigo-700 shadow-sm',
    secondary: 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50',
    danger: 'border-rose-600 bg-rose-600 text-white hover:bg-rose-700',
    ghost: 'border-transparent text-slate-500 hover:bg-slate-100',
  };
  return (
    <button
      type={type}
      className={`inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${size === 'sm' ? 'px-3 py-1.5 text-xs' : 'px-4 py-2.5 text-sm'} ${styles[variant]} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
export function Badge({
  tone = 'neutral',
  children,
  className = '',
}: {
  tone?: 'neutral' | 'success' | 'warning' | 'danger' | 'info';
  children: ReactNode;
  className?: string;
}) {
  const styles = {
    neutral: 'bg-slate-100 text-slate-600',
    success: 'bg-emerald-50 text-emerald-700',
    warning: 'bg-amber-50 text-amber-700',
    danger: 'bg-rose-50 text-rose-700',
    info: 'bg-indigo-50 text-indigo-600',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-[11px] font-medium ${styles[tone]} ${className}`}
    >
      {children}
    </span>
  );
}
export function Card({
  title,
  description,
  action,
  children,
  className = '',
}: {
  title?: ReactNode;
  description?: string;
  action?: ReactNode;
  children?: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`panel-shadow min-w-0 rounded-xl border border-slate-200/80 bg-white p-5 sm:p-6 ${className}`}
    >
      {(title || action) && (
        <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
          <div>
            {title && <h2 className="text-sm font-semibold text-slate-900">{title}</h2>}
            {description && (
              <p className="mt-1.5 max-w-3xl text-xs leading-6 text-slate-500">{description}</p>
            )}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}
export function PageHeader({
  title,
  eyebrow,
  description,
  actions,
}: {
  title: string;
  eyebrow?: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="mb-6 flex flex-wrap items-center justify-between gap-4">
      {' '}
      <div>
        {eyebrow && (
          <p className="mb-2 text-[11px] font-semibold tracking-widest text-indigo-500">
            {eyebrow}
          </p>
        )}
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{title}</h1>
        {description && (
          <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-500">{description}</p>
        )}
      </div>
      {actions}
    </header>
  );
}
export function Field({
  label,
  hint,
  children,
}: {
  label: ReactNode;
  hint?: ReactNode;
  children: ReactNode;
}) {
  return (
    <label className="block min-w-0">
      <span className="mb-2 block text-xs font-medium text-slate-600">{label}</span>
      {children}
      {hint && <span className="mt-1.5 block text-[11px] leading-5 text-slate-400">{hint}</span>}
    </label>
  );
}
const inputStyle =
  'w-full rounded-lg border border-slate-200 bg-white px-3 py-2.5 text-sm text-slate-800 transition-colors placeholder:text-slate-400 focus:border-indigo-400 disabled:bg-slate-50 disabled:text-slate-400';
export function Input({ className = '', ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={`${inputStyle} ${className}`} {...props} />;
}
export function Select({ className = '', ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={`${inputStyle} ${className}`} {...props} />;
}
export function EmptyState({
  title,
  description,
  icon,
}: {
  title: string;
  description?: string;
  icon?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-4 py-12 text-center">
      <span className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-slate-50 text-slate-400">
        {icon ?? <Inbox size={22} />}
      </span>
      <p className="text-sm font-medium text-slate-700">{title}</p>
      {description && (
        <p className="mt-2 max-w-lg text-xs leading-6 text-slate-500">{description}</p>
      )}
    </div>
  );
}
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800"
    >
      <div className="flex items-start gap-3">
        <AlertCircle className="mt-0.5 shrink-0" size={18} />
        <div className="min-w-0 flex-1">
          <p className="break-words leading-6">{errorMessage(error)}</p>
          {error instanceof ApiError && (
            <p className="mt-2 break-all font-mono text-[11px] opacity-75">
              {error.code}
              {error.requestId ? ` · 请求 ${error.requestId}` : ''}
              {error.retryAfter ? ` · ${error.retryAfter} 秒后可重试` : ''}
            </p>
          )}
          {error instanceof OperationFailure && error.operation.result != null && (
            <details className="mt-3">
              <summary className="cursor-pointer">查看已完成的部分结果</summary>
              <JsonView value={error.operation.result} />
            </details>
          )}
          {error instanceof ApiError && error.details != null && (
            <details className="mt-2">
              <summary className="cursor-pointer text-xs">错误详情</summary>
              <JsonView value={error.details} />
            </details>
          )}
        </div>
        {onRetry && (
          <Button variant="secondary" size="sm" onClick={onRetry}>
            <RefreshCw size={13} />
            重试
          </Button>
        )}
      </div>
    </div>
  );
}
export interface Column<T> {
  key: string;
  label: ReactNode;
  render: (row: T) => ReactNode;
  className?: string;
}
export function DataTable<T>({
  rows,
  rowKey,
  columns,
  empty,
}: {
  rows: T[];
  rowKey: (row: T) => string;
  columns: Column<T>[];
  empty?: ReactNode;
}) {
  if (!rows.length) return empty ?? <EmptyState title="暂无记录" />;
  return (
    <div className="max-w-full overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead>
          <tr className="border-b border-slate-200">
            {columns.map((column) => (
              <th
                key={column.key}
                scope="col"
                className={`whitespace-nowrap px-3 py-3 text-[11px] font-medium text-slate-400 ${column.className ?? ''}`}
              >
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.map((row) => (
            <tr key={rowKey(row)} className="transition-colors hover:bg-slate-50/70">
              {columns.map((column) => (
                <td
                  key={column.key}
                  className={`px-3 py-4 align-top text-xs leading-6 text-slate-600 ${column.className ?? ''}`}
                >
                  {column.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Pagination({
  pageIndex,
  hasNext,
  canPrevious,
  loading,
  onNext,
  onPrevious,
  onRefresh,
  snapshot,
}: {
  pageIndex: number;
  hasNext: boolean;
  canPrevious: boolean;
  loading: boolean;
  onNext: () => void;
  onPrevious: () => void;
  onRefresh: () => void;
  snapshot?: Snapshot;
}) {
  const expired = snapshot ? Date.parse(snapshot.expires_at) <= Date.now() : false;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs text-slate-500">
      <span>
        第 {pageIndex + 1} 页
        {snapshot &&
          ` · 快照 ${snapshot.complete ? '完整' : '有截断'}${expired ? ' · 已过期' : ''}`}
      </span>
      <div className="flex items-center gap-2">
        <Button variant="ghost" size="sm" onClick={onRefresh} disabled={loading}>
          <RefreshCw size={13} />
          新快照
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onClick={onPrevious}
          disabled={loading || !canPrevious}
        >
          <ArrowLeft size={13} />
          上一页
        </Button>
        <Button
          variant="secondary"
          size="sm"
          onClick={onNext}
          disabled={loading || !hasNext || expired}
        >
          下一页
          <ArrowRight size={13} />
        </Button>
      </div>
      {snapshot && !snapshot.complete && (
        <p className="w-full text-amber-600">
          服务端扫描已截断：{snapshot.truncation_reason ?? '未提供原因'}，捕获{' '}
          {snapshot.captured_count} 条。
        </p>
      )}
    </div>
  );
}
export function MetaLine({ meta }: { meta: Meta }) {
  return (
    <p className="mt-4 flex flex-wrap gap-x-4 gap-y-1 border-t border-slate-100 pt-3 text-[10px] text-slate-400">
      <span>
        配置 {meta.config_generation} · 控制修订 {meta.control_revision}
      </span>
      <span>采样于 {formatDate(meta.observed_at)}</span>
      {meta.updating && <span className="text-amber-600">配置正在更新，写操作暂不可用</span>}
    </p>
  );
}
export function JsonView({ value }: { value: unknown }) {
  let serialized: string;
  try {
    serialized =
      JSON.stringify(
        value,
        (_key, item: unknown) => (typeof item === 'bigint' ? item.toString() : item),
        2,
      ) ?? '—';
  } catch {
    serialized = '无法显示此内容';
  }
  return (
    <pre className="mt-2 max-h-[32rem] overflow-auto rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-6 text-slate-600">
      {serialized}
    </pre>
  );
}
export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = '确认',
  busy = false,
  confirmDisabled = false,
  danger = false,
  onConfirm,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  description?: string;
  confirmLabel?: string;
  busy?: boolean;
  confirmDisabled?: boolean;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
  onClose: () => void;
  children?: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const heading = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={heading}
      onCancel={(event) => {
        event.preventDefault();
        if (!busy) onClose();
      }}
      className="fixed inset-0 m-auto w-[calc(100%_-_2rem)] max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl backdrop:bg-slate-950/40"
    >
      <div className="flex items-start justify-between gap-4">
        <h2 id={heading} className="text-lg font-semibold text-slate-900">
          {title}
        </h2>
        <button
          aria-label="关闭"
          onClick={onClose}
          disabled={busy}
          className="rounded-md p-1 text-slate-400 hover:bg-slate-100"
        >
          <X size={18} />
        </button>
      </div>
      {description && <p className="mt-3 text-sm leading-7 text-slate-500">{description}</p>}
      {children && <div className="mt-4">{children}</div>}
      <div className="mt-6 flex justify-end gap-3">
        <Button variant="secondary" onClick={onClose} disabled={busy}>
          取消
        </Button>
        <Button
          variant={danger ? 'danger' : 'primary'}
          disabled={busy || confirmDisabled}
          onClick={() => void onConfirm()}
        >
          {busy && <LoaderCircle size={15} className="animate-spin" />}
          {busy ? '正在执行…' : confirmLabel}
        </Button>
      </div>
    </dialog>
  );
}
