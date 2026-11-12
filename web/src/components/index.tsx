import {
  Fragment,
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
    primary: 'border-[#126577] bg-[#126577] text-white hover:border-[#0c4f60] hover:bg-[#0c4f60]',
    secondary: 'border-[#c9d4dd] bg-white text-[#264156] hover:bg-[#edf3f6]',
    danger: 'border-rose-700 bg-rose-700 text-white hover:bg-rose-800',
    ghost: 'border-transparent text-[#466075] hover:bg-[#e8eff3]',
  };
  return (
    <button
      type={type}
      className={`inline-flex min-h-8 shrink-0 items-center justify-center gap-1.5 border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${size === 'sm' ? 'px-2.5 py-1 text-[11px]' : 'px-3 py-1.5 text-xs'} ${styles[variant]} ${className}`}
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
    neutral: 'border-[#d1dbe3] bg-[#f1f4f6] text-[#4b6171]',
    success: 'border-emerald-200 bg-emerald-50 text-emerald-800',
    warning: 'border-amber-200 bg-amber-50 text-amber-800',
    danger: 'border-rose-200 bg-rose-50 text-rose-800',
    info: 'border-cyan-200 bg-cyan-50 text-[#126577]',
  };
  return (
    <span
      className={`inline-flex min-h-5 items-center gap-1 border px-1.5 py-0.5 text-[10px] font-semibold leading-none ${styles[tone]} ${className}`}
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
      className={`min-w-0 border border-[#cbd6de] bg-white p-3 ${className}`}
    >
      {(title || action) && (
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2 border-b border-[#dce4e9] pb-2">
          <div className="min-w-0">
            {title && <h2 className="text-xs font-semibold text-[#20394c]">{title}</h2>}
            {description && (
              <p className="mt-1 max-w-3xl text-[11px] leading-4 text-slate-500">{description}</p>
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
    <header className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#cbd6de] pb-2">
      <div className="min-w-0">
        {eyebrow && (
          <p className="mb-1 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[#16788a]">
            {eyebrow}
          </p>
        )}
        <h1 className="text-lg font-semibold tracking-tight text-[#172f43]">{title}</h1>
        {description && (
          <p className="mt-0.5 max-w-4xl text-xs leading-5 text-slate-500">{description}</p>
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
      <span className="mb-1 block text-[11px] font-semibold text-[#486075]">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[10px] leading-4 text-slate-500">{hint}</span>}
    </label>
  );
}
const inputStyle =
  'min-h-8 w-full border border-[#c9d4dd] bg-white px-2.5 py-1.5 text-xs text-[#213447] transition-colors placeholder:text-slate-400 focus:border-[#087e8b] disabled:bg-[#f0f3f5] disabled:text-slate-400';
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
    <div className="flex flex-col items-center justify-center border border-dashed border-[#d8e1e7] px-3 py-6 text-center">
      <span className="mb-2 flex h-8 w-8 items-center justify-center border border-[#d8e1e7] bg-[#f3f6f8] text-slate-400">
        {icon ?? <Inbox size={16} />}
      </span>
      <p className="text-xs font-medium text-slate-700">{title}</p>
      {description && (
        <p className="mt-1 max-w-lg text-[11px] leading-4 text-slate-500">{description}</p>
      )}
    </div>
  );
}
export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="border border-rose-200 bg-rose-50 p-3 text-xs text-rose-800"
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
  renderExpandedRow,
}: {
  rows: T[];
  rowKey: (row: T) => string;
  columns: Column<T>[];
  empty?: ReactNode;
  renderExpandedRow?: (row: T) => ReactNode;
}) {
  if (!rows.length) return empty ?? <EmptyState title="暂无记录" />;
  return (
    <div className="max-w-full overflow-x-auto">
      <table className="w-max min-w-full text-left text-xs">
        <thead className="bg-[#edf2f5]">
          <tr className="border-y border-[#cbd6de]">
            {columns.map((column) => (
              <th
                key={column.key}
                scope="col"
                className={`whitespace-nowrap px-2.5 py-2 text-[10px] font-semibold uppercase tracking-wide text-[#51697a] ${column.className ?? ''}`}
              >
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-[#e1e7eb]">
          {rows.map((row) => {
            const details = renderExpandedRow?.(row);
            return (
              <Fragment key={rowKey(row)}>
                <tr className="transition-colors hover:bg-[#f2f7f8]">
                  {columns.map((column) => (
                    <td
                      key={column.key}
                      className={`px-2.5 py-2 align-top text-[11px] leading-4 text-[#354e61] ${column.className ?? ''}`}
                    >
                      {column.render(row)}
                    </td>
                  ))}
                </tr>
                {details != null && (
                  <tr className="bg-cyan-50/40">
                    <td colSpan={columns.length} className="px-2.5 py-3 text-xs text-[#354e61]">
                      {details}
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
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
    <div className="flex flex-wrap items-center justify-between gap-2 py-2 text-[11px] text-slate-500">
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
    <p className="mt-3 flex flex-wrap gap-x-3 gap-y-1 border-t border-[#dce4e9] pt-2 font-mono text-[10px] text-slate-500">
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
    <pre className="mt-2 max-h-[32rem] overflow-auto border border-[#cbd6de] bg-[#f4f7f9] p-3 font-mono text-[11px] leading-5 text-[#354e61]">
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
      className="fixed inset-0 m-auto w-[calc(100%_-_2rem)] max-w-lg border border-[#aebfcb] bg-white p-4 shadow-xl backdrop:bg-slate-950/50"
    >
      <div className="flex items-start justify-between gap-4">
        <h2 id={heading} className="text-lg font-semibold text-slate-900">
          {title}
        </h2>
        <button
          aria-label="关闭"
          onClick={onClose}
          disabled={busy}
          className="rounded-none p-1 text-slate-400 hover:bg-slate-100"
        >
          <X size={18} />
        </button>
      </div>
      {description && <p className="mt-2 text-xs leading-5 text-slate-500">{description}</p>}
      {children && <div className="mt-4">{children}</div>}
      <div className="mt-4 flex justify-end gap-2">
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
