import { useMemo, useState } from 'react';
import { Activity, Radio, RefreshCw, Search } from 'lucide-react';
import type { Change } from '../api/types';
import { useGateway } from '../hooks/useGateway';
import { useCollection } from '../hooks/useQuery';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  ErrorState,
  Field,
  Input,
  MetaLine,
  PageHeader,
  Pagination,
  Select,
} from '../components';
import { dateTime, DetailJson } from './controlHelpers';

const kindLabels: Record<string, string> = {
  config: '配置',
  selection: '代理选择',
  provider: '规则集',
  node: '节点',
  host: '宿主',
  flow: '连接',
  dns: 'DNS',
  dhcp: 'DHCP',
  operation: '操作',
};
const streamLabels: Record<string, string> = {
  idle: '未连接',
  connecting: '正在连接',
  live: '实时接收中',
  reconnecting: '正在重连',
  stopped: '已停止',
};

export default function ActivityPage() {
  const { connection, events } = useGateway();
  const [tab, setTab] = useState<'audit' | 'live'>('audit');
  const [draft, setDraft] = useState({ kind: '', actor: '', operation_id: '' });
  const [filters, setFilters] = useState(draft);
  const [expanded, setExpanded] = useState<string | null>(null);
  const params = useMemo(
    () => ({
      limit: 50,
      kind: filters.kind || undefined,
      actor: filters.actor || undefined,
      operation_id: filters.operation_id || undefined,
    }),
    [filters],
  );
  const query = useCollection<Change>('/changes', params, {
    eventFamilies: [],
    enabled: tab === 'audit',
  });
  const page = query.data;
  const live = events
    .filter((event) => !['operation.completed', 'snapshot_required'].includes(event.type))
    .reverse();

  return (
    <div className="space-y-3">
      <PageHeader
        title="活动与审计"
        eyebrow="变更记录"
        description="查询持久变更记录，查看当前连接收到的实时事件。"
        actions={
          <Badge
            tone={
              connection.eventStatus === 'live'
                ? 'success'
                : connection.eventStatus === 'reconnecting'
                  ? 'warning'
                  : 'neutral'
            }
          >
            <Radio size={13} />
            {streamLabels[connection.eventStatus] ?? connection.eventStatus}
          </Badge>
        }
      />
      <div
        className="console-tabs"
        role="tablist"
        aria-label="活动视图"
      >
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'audit'}
          onClick={() => setTab('audit')}
          className="console-tab"
        >
          <Activity size={16} />
          持久审计
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'live'}
          onClick={() => setTab('live')}
          className="console-tab"
        >
          <Radio size={16} />
          实时事件
          <span className="rounded-none bg-slate-100 px-1.5 py-0.5 text-xs text-slate-500">
            {live.length}
          </span>
        </button>
      </div>
      {tab === 'audit' ? (
        <>
          <Card
            title="筛选变更"
            description="查询按固定快照和持久变更 ID 分页；刷新后读取新的快照。"
          >
            <form
              onSubmit={(event) => {
                event.preventDefault();
                setFilters({
                  kind: draft.kind,
                  actor: draft.actor.trim(),
                  operation_id: draft.operation_id.trim(),
                });
                setExpanded(null);
              }}
              className="grid items-end gap-3 md:grid-cols-4"
            >
              <Field label="变更类型">
                <Select
                  value={draft.kind}
                  onChange={(event) => setDraft({ ...draft, kind: event.target.value })}
                >
                  <option value="">所有类型</option>
                  {Object.entries(kindLabels).map(([kind, label]) => (
                    <option key={kind} value={kind}>
                      {label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="操作身份">
                <Input
                  placeholder="例如 api:administrator"
                  value={draft.actor}
                  onChange={(event) => setDraft({ ...draft, actor: event.target.value })}
                />
              </Field>
              <Field label="操作 ID">
                <Input
                  placeholder="op_…"
                  value={draft.operation_id}
                  onChange={(event) => setDraft({ ...draft, operation_id: event.target.value })}
                />
              </Field>
              <div className="flex gap-2">
                <Button type="submit" disabled={query.loading}>
                  <Search size={16} />
                  查询
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    const empty = { kind: '', actor: '', operation_id: '' };
                    setDraft(empty);
                    setFilters(empty);
                    setExpanded(null);
                  }}
                >
                  重置
                </Button>
              </div>
            </form>
          </Card>
          {query.error != null && <ErrorState error={query.error} onRetry={query.refresh} />}
          {query.snapshotExpired && (
            <div className="rounded-none border border-amber-200 bg-amber-50 p-3 text-sm text-amber-800">
              当前审计快照已过期，请刷新后从第一页重新查询。
            </div>
          )}
          <Card
            title="变更记录"
            action={
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setExpanded(null);
                  query.refresh();
                }}
                disabled={query.loading}
              >
                <RefreshCw size={15} />
                刷新记录
              </Button>
            }
          >
            <DataTable
              rows={page?.items ?? []}
              rowKey={(row) => row.id}
              columns={[
                {
                  key: 'time',
                  label: '时间',
                  render: (row) => (
                    <div className="whitespace-nowrap text-xs">
                      <p className="text-slate-700">{dateTime(row.time)}</p>
                      <p className="mt-1 font-mono text-slate-400">#{row.id}</p>
                    </div>
                  ),
                },
                {
                  key: 'kind',
                  label: '类型',
                  render: (row) => <Badge>{kindLabels[row.kind] ?? row.kind}</Badge>,
                },
                {
                  key: 'action',
                  label: '动作',
                  render: (row) => (
                    <div>
                      <p className="font-medium text-slate-800">{row.action}</p>
                      {row.operation_id && (
                        <p className="mt-1 break-all font-mono text-xs text-slate-400">
                          {row.operation_id}
                        </p>
                      )}
                    </div>
                  ),
                },
                {
                  key: 'actor',
                  label: '身份',
                  render: (row) => <span className="break-all text-xs">{row.actor}</span>,
                },
                {
                  key: 'generation',
                  label: '配置 / 修订',
                  render: (row) => (
                    <span className="whitespace-nowrap font-mono text-xs">
                      {row.config_generation} / {row.control_revision}
                    </span>
                  ),
                },
                {
                  key: 'outcome',
                  label: '结果',
                  render: (row) => (
                    <Badge
                      tone={
                        row.error || row.outcome === 'failed'
                          ? 'danger'
                          : row.outcome === 'applied'
                            ? 'success'
                            : 'neutral'
                      }
                    >
                      {row.outcome}
                    </Badge>
                  ),
                },
                {
                  key: 'detail',
                  label: '详情',
                  render: (row) => (
                    <Button
                      variant="ghost"
                      size="sm"
                      aria-expanded={expanded === row.id}
                      aria-controls={expanded === row.id ? `audit-detail-${row.id}` : undefined}
                      aria-label={`${expanded === row.id ? '收起' : '查看'}变更 #${row.id} 详情`}
                      onClick={() => setExpanded((current) => current === row.id ? null : row.id)}
                    >
                      {expanded === row.id ? '收起' : '查看'}
                    </Button>
                  ),
                },
              ]}
              empty={
                <EmptyState
                  title={query.loading ? '正在读取审计记录…' : '此快照没有匹配记录'}
                  description="新的变更会在刷新后进入查询结果。"
                />
              }
              renderExpandedRow={(row) => row.id === expanded ? (
                <div
                  id={`audit-detail-${row.id}`}
                  role="region"
                  aria-label={`变更 #${row.id} 详情`}
                  className="max-w-5xl space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-800">
                      变更 #{row.id} · {row.action}
                    </h3>
                    <Button size="sm" variant="ghost" onClick={() => setExpanded(null)}>
                      关闭详情
                    </Button>
                  </div>
                  {row.error ? (
                    <div className="space-y-2 border border-rose-200 bg-rose-50 p-3 text-rose-800">
                      <Badge tone="danger">{row.error.code}</Badge>
                      <p className="whitespace-pre-wrap break-all leading-5">{row.error.message}</p>
                      {row.error.details != null && (
                        <DetailJson title="查看错误细节" value={row.error.details} />
                      )}
                    </div>
                  ) : row.outcome === 'failed' && (
                    <p className="text-amber-800">此记录未包含错误信息。</p>
                  )}
                  <div className="grid gap-3 lg:grid-cols-2">
                    <DetailJson title="变更前" value={row.before} />
                    <DetailJson title="变更后" value={row.after} />
                  </div>
                  <DetailJson
                    title="目标、操作与错误详情"
                    value={{
                      target: row.target,
                      operation_id: row.operation_id,
                      request_id: row.request_id,
                      error: row.error,
                    }}
                  />
                </div>
              ) : null}
            />
            <Pagination
              pageIndex={query.pageIndex}
              hasNext={!!page?.next_cursor}
              canPrevious={query.canPrevious}
              loading={query.loading}
              onNext={() => {
                setExpanded(null);
                query.next();
              }}
              onPrevious={() => {
                setExpanded(null);
                query.previous();
              }}
              onRefresh={query.refresh}
              snapshot={page?.snapshot}
            />
            {page?.snapshot && !page.snapshot.complete && (
              <p className="mt-3 text-xs text-amber-700">
                本次有界查询未覆盖全部记录：{page.snapshot.truncation_reason ?? '扫描受限'}
                。可增加筛选条件后重新查询。
              </p>
            )}
            {page && <MetaLine meta={page.meta} />}
          </Card>
        </>
      ) : (
        <Card
          title="实时事件"
          description="这里只显示当前浏览器连接实际收到的事件。持久历史请在审计记录中查询。"
          action={
            <Badge tone={connection.eventStatus === 'live' ? 'success' : 'neutral'}>
              {streamLabels[connection.eventStatus] ?? connection.eventStatus}
            </Badge>
          }
        >
          {connection.eventStatus !== 'live' && (
            <p className="mb-2 text-sm text-slate-500">
              事件流当前未实时接收。恢复连接后会使用已确认的事件水位重新订阅；需要重新同步时会刷新资源。
            </p>
          )}
          <div className="space-y-3">
            {live.length ? (
              live.map((event, index) => (
                <article
                  key={`${event.id ?? event.receivedAt}-${event.type}-${index}`}
                  className="rounded-none border border-slate-200 bg-white p-3"
                >
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="h-2 w-2 rounded-none bg-[#16838d]" />
                      <h3 className="text-sm font-medium text-slate-800">{event.type}</h3>
                    </div>
                    <time className="text-xs text-slate-400">{dateTime(event.receivedAt)}</time>
                  </div>
                  {event.id && (
                    <p className="mb-3 break-all font-mono text-xs text-slate-400">{event.id}</p>
                  )}
                  <DetailJson title="查看事件内容" value={event.data} />
                </article>
              ))
            ) : (
              <EmptyState
                title="尚未收到实时事件"
                description="网关产生变更后，事件会出现在这里。"
              />
            )}
          </div>
        </Card>
      )}
    </div>
  );
}
