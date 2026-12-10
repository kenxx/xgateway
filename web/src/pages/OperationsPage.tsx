import { useSearchParams } from 'react-router-dom';
import { useEffect, useRef, useState } from 'react';
import { CircleCheck, Clock3, ListChecks, RefreshCw, Search } from 'lucide-react';
import { useGateway } from '../hooks/useGateway';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  ErrorState,
  Field,
  Input,
  PageHeader,
} from '../components';
import { dateTime, DetailJson, OperationBadge } from './controlHelpers';

const phaseLabels: Record<string, string> = {
  queued: '等待执行',
  preparing: '准备中',
  committing: '提交中',
  executing: '执行中',
  done: '结束',
};

export default function OperationsPage() {
  const { client, connection, operations, refreshOperation } = useGateway();
  const activeClient = useRef(client);
  activeClient.current = client;
  const [params] = useSearchParams();
  const linkedId = params.get('id')?.trim().slice(0, 128) ?? '';
  const detail = useRef<HTMLSpanElement>(null);
  const [lookup, setLookup] = useState(linkedId);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const selected = operations.find((operation) => operation.id === selectedId);
  const running = operations.filter(
    (operation) => operation.status === 'pending' || operation.status === 'running',
  ).length;
  const succeeded = operations.filter((operation) => operation.status === 'succeeded').length;
  const failed = operations.filter((operation) => operation.status === 'failed').length;

  useEffect(() => {
    setLookup(linkedId);
    setSelectedId(linkedId || null);
    setError(null);
    setBusyId(null);
  }, [connection.endpoint, connection.actor, connection.status, linkedId]);
  useEffect(() => { if (selected?.id) detail.current?.focus(); }, [selected?.id]);

  async function refresh(id: string) {
    if (!id || busyId) return;
    const requestedClient = client;
    setBusyId(id);
    setError(null);
    try {
      const operation = await refreshOperation(id);
      if (activeClient.current !== requestedClient) return;
      setSelectedId(operation.id);
    } catch (failure) {
      if (activeClient.current === requestedClient) setError(failure);
    } finally {
      if (activeClient.current === requestedClient) setBusyId(null);
    }
  }

  return (
    <div className="space-y-3">
      <PageHeader
        title="操作中心"
        eyebrow="任务状态"
        description="跟踪本次连接发起的操作，也可通过操作 ID 查询服务端持久记录。"
      />
      <div className="grid gap-3 sm:grid-cols-3">
        <Card>
          <p className="flex items-center gap-2 text-[11px] text-slate-500">
            <Clock3 size={16} />
            排队或执行中
          </p>
          <p className="console-number mt-1 text-xl font-semibold text-[#126577]">{running}</p>
        </Card>
        <Card>
          <p className="flex items-center gap-2 text-[11px] text-slate-500">
            <CircleCheck size={16} />
            已完成
          </p>
          <p className="console-number mt-1 text-xl font-semibold text-[#20394c]">{succeeded}</p>
        </Card>
        <Card>
          <p className="flex items-center gap-2 text-[11px] text-slate-500">
            <ListChecks size={16} />
            执行失败
          </p>
          <p className="console-number mt-1 text-xl font-semibold text-[#20394c]">{failed}</p>
        </Card>
      </div>
      <Card
        title="查询持久操作"
        description="已结束操作默认在服务端保留 90 天。请粘贴操作 ID 查询状态和结果。"
      >
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void refresh(lookup.trim());
          }}
          className="flex flex-col items-stretch gap-3 sm:flex-row sm:items-end"
        >
          <div className="max-w-xl flex-1">
            <Field label="操作 ID">
              <Input
                value={lookup}
                onChange={(event) => setLookup(event.target.value)}
                placeholder="op_…"
                spellCheck={false}
                autoComplete="off"
              />
            </Field>
          </div>
          <Button
            type="submit"
            disabled={!lookup.trim() || !!busyId || connection.status !== 'connected'}
          >
            <Search size={16} />
            {busyId === lookup.trim() ? '正在查询…' : '查询操作'}
          </Button>
        </form>
      </Card>
      {error != null && <ErrorState error={error} />}
      {selected && (
        <Card
          title={<span ref={detail} tabIndex={-1}>操作详情</span>}
          action={
            <div className="flex items-center gap-3">
              <OperationBadge status={selected.status} />
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void refresh(selected.id)}
                disabled={!!busyId}
              >
                <RefreshCw size={14} />
                刷新状态
              </Button>
            </div>
          }
        >
          <p className="mb-3 break-all font-mono text-xs text-slate-500">{selected.id}</p>
          <dl className="grid gap-x-8 gap-y-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
            {[
              ['操作类型', selected.type],
              ['当前阶段', phaseLabels[selected.phase] ?? selected.phase],
              ['操作身份', selected.actor],
              ['创建时间', dateTime(selected.created_at)],
              ['开始时间', dateTime(selected.started_at)],
              ['结束时间', dateTime(selected.finished_at)],
              ['基准版本', selected.base_generation ?? '—'],
              ['目标版本', selected.target_generation ?? '—'],
              ['请求 ID', selected.request_id],
            ].map(([label, value]) => (
              <div key={label}>
                <dt className="text-slate-400">{label}</dt>
                <dd className="mt-1.5 break-all font-medium text-slate-800">{value}</dd>
              </div>
            ))}
          </dl>
          {selected.status === 'pending' || selected.status === 'running' ? (
            <p className="mt-3 rounded-none bg-cyan-50 p-3 text-sm text-cyan-900">
              服务端仍在处理此操作。客户端停止等待不会取消操作，可稍后刷新持久状态。
            </p>
          ) : null}
          {selected.error && (
            <div className="mt-3 rounded-none border border-rose-200 bg-rose-50 p-3">
              <div className="mb-2 flex flex-wrap gap-2">
                <Badge tone="danger">{selected.error.code}</Badge>
                {selected.error.http_status && <Badge>HTTP {selected.error.http_status}</Badge>}
              </div>
              <p className="text-sm leading-6 text-rose-800">{selected.error.message}</p>
              {selected.error.details != null && (
                <div className="mt-3">
                  <DetailJson title="查看错误细节" value={selected.error.details} />
                </div>
              )}
            </div>
          )}
          <div className="mt-3">
            <DetailJson
              title={
                selected.status === 'failed' && selected.result
                  ? '查看已完成的部分结果'
                  : '查看业务结果'
              }
              value={selected.result}
            />
          </div>
        </Card>
      )}
      <Card
        title="当前连接的操作"
        description="已接受的后台任务不会因浏览器停止等待而取消。此列表只包含本次连接发起或主动查询的操作。"
      >
        <DataTable
          rows={operations}
          rowKey={(operation) => operation.id}
          columns={[
            {
              key: 'type',
              label: '操作',
              render: (operation) => (
                <div>
                  <p className="font-medium text-slate-800">{operation.type}</p>
                  <p className="mt-1 break-all font-mono text-xs text-slate-400">{operation.id}</p>
                </div>
              ),
            },
            {
              key: 'status',
              label: '状态',
              render: (operation) => <OperationBadge status={operation.status} />,
            },
            {
              key: 'phase',
              label: '阶段',
              render: (operation) => phaseLabels[operation.phase] ?? operation.phase,
            },
            {
              key: 'created_at',
              label: '创建时间',
              render: (operation) => (
                <span className="whitespace-nowrap text-xs">{dateTime(operation.created_at)}</span>
              ),
            },
            {
              key: 'generation',
              label: '基准 / 目标版本',
              render: (operation) => (
                <span className="whitespace-nowrap font-mono text-xs">
                  {operation.base_generation ?? '—'} / {operation.target_generation ?? '—'}
                </span>
              ),
            },
            {
              key: 'actions',
              label: '查看',
              render: (operation) => (
                <div className="flex items-center gap-1">
                  <Button variant="ghost" size="sm" onClick={() => setSelectedId(operation.id)}>
                    详情
                  </Button>
                  <Button
                    aria-label={`刷新操作 ${operation.id}`}
                    variant="ghost"
                    size="sm"
                    onClick={() => void refresh(operation.id)}
                    disabled={!!busyId}
                  >
                    <RefreshCw
                      size={14}
                      className={busyId === operation.id ? 'animate-spin' : undefined}
                    />
                  </Button>
                </div>
              ),
            },
          ]}
          empty={
            <EmptyState
              title="当前连接尚无操作"
              description="控制代理选择、校验配置或执行其他管理操作后，会在这里看到持久任务状态。"
            />
          }
        />
      </Card>
    </div>
  );
}
