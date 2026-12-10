import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpRight, Info, RefreshCw, Search, Unplug, X } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import type { Flow, Query } from '../api/types';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DataTable,
  ErrorState,
  Field,
  Input,
  MetaLine,
  PageHeader,
  Pagination,
  Select,
} from '../components';
import { useGateway } from '../hooks/useGateway';
import { useServiceMutation } from '../hooks/useServiceMutation';
import { MutationStatus } from './ServiceUi';
import { useCollection } from '../hooks/useQuery';
import {
  canTerminate,
  flowStateLabel,
  targetLabel,
  trafficBytes,
  trafficTime,
  unavailableTermination,
} from './trafficUtils';

interface Filters {
  kind: string;
  protocol: string;
  state: string;
  stale: string;
  client_ip: string;
  destination_ip: string;
  target: string;
  node: string;
  config_generation: string;
}

const emptyFilters: Filters = {
  kind: '',
  protocol: '',
  state: '',
  stale: '',
  client_ip: '',
  destination_ip: '',
  target: '',
  node: '',
  config_generation: '',
};

function endpoint(flow: Flow, side: 'client' | 'destination') {
  return `${flow[side].ip}:${flow[side].port}`;
}

function stateTone(flow: Flow): 'success' | 'warning' | 'neutral' | 'info' {
  if (flow.state === 'active') return 'success';
  if (flow.state === 'terminating') return 'warning';
  if (flow.state === 'connecting') return 'info';
  return 'neutral';
}

export default function FlowsPage() {
  const { connection } = useGateway();
  const mutation = useServiceMutation();
  const [params, setParams] = useSearchParams();
  const sourceIp = params.get('client_ip') ?? '';
  const [filters, setFilters] = useState<Filters>(() => ({ ...emptyFilters, client_ip: sourceIp }));
  const [applied, setApplied] = useState<Filters>(() => ({ ...emptyFilters, client_ip: sourceIp }));
  const detailHeading = useRef<HTMLSpanElement>(null);
  const detailTrigger = useRef<HTMLButtonElement | null>(null);
  const query = useMemo<Query>(() => {
    const result: Query = { limit: 50 };
    for (const [key, raw] of Object.entries(applied)) {
      const value = raw.trim();
      if (!value) continue;
      result[key] = key === 'config_generation' ? Number(value) : value;
    }
    return result;
  }, [applied]);
  const collection = useCollection<Flow>('/flows', query, { eventFamilies: ['flow', 'config'] });
  const [selected, setSelected] = useState<Flow | null>(null);
  const [pending, setPending] = useState<Flow | null>(null);
  const busy = mutation.busy;
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState('');
  const data = collection.data;
  const isAdmin = connection.role === 'admin';

  useEffect(() => {
    setFilters({ ...emptyFilters, client_ip: sourceIp });
    setApplied({ ...emptyFilters, client_ip: sourceIp });
    setSelected(null);
  }, [sourceIp]);
  useEffect(() => { if (selected) detailHeading.current?.focus(); }, [selected]);

  function openDetails(flow: Flow, trigger: HTMLButtonElement) {
    detailTrigger.current = trigger;
    setSelected(flow);
  }
  function closeDetails() {
    setSelected(null);
    detailTrigger.current?.focus();
  }

  function update(key: keyof Filters, value: string) {
    setFilters((current) => ({
      ...current,
      [key]: value,
      ...(key === 'kind' ? { state: '' } : {}),
    }));
  }

  function applyFilters() {
    if (
      filters.config_generation &&
      (!/^\d+$/.test(filters.config_generation) || Number(filters.config_generation) > 4294967295)
    ) {
      setError(new Error('配置版本必须是 0 到 4294967295 的整数。'));
      return;
    }
    setError(null);
    setApplied({ ...filters });
    setSelected(null);
  }

  async function terminate() {
    if (!pending || !isAdmin || !canTerminate(pending) || busy) return;
    setError(null);
    setNotice('');
    setPending(null);
    await mutation.run({ method: 'DELETE', path: `/flows/${encodeURIComponent(pending.id)}` }, () => {
      setNotice(
        `代理会话 ${endpoint(pending, 'client')} → ${endpoint(pending, 'destination')} 的终止操作已完成。`,
      );
      if (selected?.id === pending.id) setSelected(null);
      collection.refresh();
    });
  }

  return (
    <div className="space-y-3">
      <PageHeader
        eyebrow="实时观察"
        title="连接与会话"
        description="代理会话来自服务端会话注册表；缓存观察表示 BPF 已观测到的流量。"
        actions={
          <Button
            variant="secondary"
            onClick={() => void collection.refresh()}
            disabled={collection.loading}
          >
            <RefreshCw size={15} />
            刷新快照
          </Button>
        }
      />
      <Card>
        <form
          className="space-y-2"
          onSubmit={(event) => {
            event.preventDefault();
            applyFilters();
          }}
        >
          {sourceIp && <p className="text-xs text-slate-600">从设备或流量带入客户端 IP。这里查询当前记录，不按原 LAN 或历史时段筛选。</p>}
          <div className="grid gap-2 sm:grid-cols-2">
            <Field label="客户端 IPv4">
              <Input
                value={filters.client_ip}
                placeholder="例如 10.88.0.10"
                onChange={(event) => update('client_ip', event.target.value)}
              />
            </Field>
            <Field label="目的 IPv4">
              <Input
                value={filters.destination_ip}
                placeholder="按完整 IPv4 查询"
                onChange={(event) => update('destination_ip', event.target.value)}
              />
            </Field>
          </div>
          <details className="border-t border-slate-200 pt-1">
            <summary className="cursor-pointer py-2 text-xs font-semibold text-[#126577]">
              高级筛选{Object.entries(applied).filter(([key, value]) => value && !['client_ip', 'destination_ip'].includes(key)).length || '' }
            </summary>
            <div className="space-y-2 pb-2">
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Field label="记录类型">
              <Select value={filters.kind} onChange={(event) => update('kind', event.target.value)}>
                <option value="">全部记录</option>
                <option value="proxy_session">代理会话</option>
                <option value="flow_observation">缓存观察</option>
              </Select>
            </Field>
            <Field label="协议">
              <Select
                value={filters.protocol}
                onChange={(event) => update('protocol', event.target.value)}
              >
                <option value="">全部协议</option>
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
              </Select>
            </Field>
            <Field label="状态">
              <Select
                value={filters.state}
                onChange={(event) => update('state', event.target.value)}
              >
                <option value="">默认：未关闭记录</option>
                {filters.kind !== 'flow_observation' && (
                  <>
                    <option value="connecting">正在连接</option>
                    <option value="active">活跃</option>
                    <option value="terminating">正在终止</option>
                    <option value="closed">最近关闭（60 秒）</option>
                  </>
                )}
                {filters.kind !== 'proxy_session' && <option value="observed">缓存观察</option>}
              </Select>
            </Field>
            <Field label="配置归属">
              <Select
                value={filters.stale}
                onChange={(event) => update('stale', event.target.value)}
              >
                <option value="">全部版本</option>
                <option value="false">当前配置版本</option>
                <option value="true">旧配置版本</option>
              </Select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Field label="目标策略">
              <Input
                value={filters.target}
                placeholder="策略组名，或 DIRECT / REJECT"
                onChange={(event) => update('target', event.target.value)}
              />
            </Field>
            <Field label="实际节点">
              <Input
                value={filters.node}
                placeholder="按完整节点名称查询"
                onChange={(event) => update('node', event.target.value)}
              />
            </Field>
          </div>
            <div className="w-full sm:max-w-56">
              <Field label="指定配置版本">
                <Input
                  type="number"
                  min="0"
                  max="4294967295"
                  step="1"
                  value={filters.config_generation}
                  placeholder="不指定"
                  onChange={(event) => update('config_generation', event.target.value)}
                />
              </Field>
            </div>
            </div>
          </details>
          <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setParams({}, { replace: true });
                  setFilters({ ...emptyFilters });
                  setApplied({ ...emptyFilters });
                  setSelected(null);
                  setError(null);
                }}
              >
                重置筛选
              </Button>
              <Button type="submit">
                <Search size={15} />
                查询
              </Button>
          </div>
        </form>
      </Card>
      <div className="flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-500">
        <span className="flex items-center gap-1.5">
          <Badge tone="info">代理会话</Badge>按运行能力支持终止
        </span>
        <span className="flex items-center gap-1.5">
          <Badge>缓存观察</Badge>可查看，不可终止
        </span>
        {!isAdmin && <span>当前账户只读</span>}
      </div>
      {notice && (
        <div
          role="status"
          className="rounded-none border border-emerald-200 bg-emerald-50 px-3 py-3 text-sm text-emerald-800"
        >
          {notice}
        </div>
      )}
      {error != null && (
        <ErrorState
          error={error}
          onRetry={() => {
            setError(null);
            void collection.refresh();
          }}
        />
      )}
      <MutationStatus mutation={mutation} showSuccess={false} />
      {busy && <p role="status" className="text-xs text-slate-500">正在终止代理会话…</p>}
      {collection.error != null && (
        <ErrorState error={collection.error} onRetry={() => void collection.refresh()} />
      )}
      {collection.snapshotExpired && (
        <p className="rounded-none border border-amber-200 bg-amber-50 px-3 py-3 text-sm text-amber-800">
          分页快照已过期，请刷新后继续翻页。
        </p>
      )}
      {collection.stale && !collection.snapshotExpired && (
        <p className="rounded-none border border-cyan-200 bg-cyan-50 px-3 py-3 text-sm text-cyan-900">
          网关已有新的变更。当前页保留原快照，刷新可采集最新连接状态。
        </p>
      )}
      <Card
        title="快照记录"
        description="分页保留采集时的记录，翻页不会持续采样；需要最新状态时请刷新快照。"
        action={
          data ? (
            <Badge>
              {data.total == null
                ? `已采集 ${data.snapshot.captured_count} 条`
                : `共 ${data.total} 条`}
            </Badge>
          ) : undefined
        }
      >
        {collection.loading && !data ? (
          <p className="py-3 text-sm text-slate-500">正在采集连接与会话…</p>
        ) : (
          <>
          {!!data?.items.length && <ul aria-label="连接记录" className="divide-y divide-slate-200 lg:hidden">
            {data.items.map((flow) => <li key={flow.id} className="py-3">
              <button type="button" className="w-full space-y-2 text-left text-sm" onClick={(event) => openDetails(flow, event.currentTarget)}>
                <span className="flex flex-wrap items-center gap-2">
                  <Badge tone={stateTone(flow)}>{flow.kind === 'proxy_session' ? '代理会话' : '缓存观察'} · {flowStateLabel[flow.state]}</Badge>
                  <span className="text-xs uppercase text-slate-600">{flow.protocol}</span>
                </span>
                <span className="block break-words font-mono text-xs">{endpoint(flow, 'client')} → {endpoint(flow, 'destination')}</span>
                <span className="block break-words text-xs text-slate-700">{targetLabel(flow.target)} · 实际节点：{flow.node ?? '未知'}</span>
                <span className="block text-xs font-semibold text-[#126577]">查看记录详情</span>
              </button>
              {isAdmin && canTerminate(flow) && <Button variant="ghost" size="sm" className="mt-1" disabled={busy}
                onClick={() => setPending(flow)}>终止会话</Button>}
            </li>)}
          </ul>}
          <div className={data?.items.length ? 'hidden lg:block' : ''}>
          <DataTable<Flow>
            rows={data?.items ?? []}
            rowKey={(flow) => flow.id}
            columns={[
              {
                key: 'kind',
                label: '类型 / 状态',
                render: (flow) => (
                  <div className="space-y-1.5">
                    <Badge tone={flow.kind === 'proxy_session' ? 'info' : 'neutral'}>
                      {flow.kind === 'proxy_session' ? '代理会话' : '缓存观察'}
                    </Badge>
                    <div>
                      <Badge tone={stateTone(flow)}>{flowStateLabel[flow.state]}</Badge>
                      <span className="ml-2 text-xs uppercase text-slate-400">{flow.protocol}</span>
                    </div>
                  </div>
                ),
              },
              {
                key: 'endpoints',
                label: '客户端 → 目的地',
                render: (flow) => (
                  <div className="min-w-48 text-xs">
                    <p className="font-mono text-slate-500">{endpoint(flow, 'client')}</p>
                    <p className="mt-1.5 flex items-center gap-1.5 font-mono text-slate-800">
                      <ArrowUpRight size={12} className="text-slate-400" />
                      {endpoint(flow, 'destination')}
                    </p>
                    {flow.domain && (
                      <p className="mt-1 max-w-64 truncate text-slate-500" title={flow.domain}>
                        {flow.domain}
                      </p>
                    )}
                  </div>
                ),
              },
              {
                key: 'route',
                label: '策略 / 节点',
                render: (flow) => (
                  <div className="min-w-24 text-sm text-slate-800">
                    <p>{targetLabel(flow.target)}</p>
                    <p className="mt-1 text-xs text-slate-500">{flow.node ?? '节点未知'}</p>
                  </div>
                ),
              },
              {
                key: 'payload',
                label: '累计载荷',
                render: (flow) =>
                  flow.kind === 'flow_observation' ? (
                    <span className="text-xs text-slate-400">未采集</span>
                  ) : (
                    <div className="space-y-1 whitespace-nowrap text-xs tabular-nums text-slate-600">
                      <p className="flex items-center gap-1.5">
                        <ArrowUp size={12} className="text-[#16838d]" />
                        {trafficBytes(flow.payload_from_client_total)}
                      </p>
                      <p className="flex items-center gap-1.5">
                        <ArrowDown size={12} className="text-emerald-500" />
                        {trafficBytes(flow.payload_to_client_total)}
                      </p>
                    </div>
                  ),
              },
              {
                key: 'generation',
                label: '配置版本',
                render: (flow) => (
                  <div className="space-y-1.5 text-xs tabular-nums">
                    <p>{flow.config_generation ?? '未知'}</p>
                    {flow.stale_generation === true && <Badge tone="warning">旧版本</Badge>}
                    {flow.config_generation != null && flow.stale_generation === false && (
                      <Badge tone="neutral">当前版本</Badge>
                    )}
                  </div>
                ),
              },
              {
                key: 'activity',
                label: '最近活动',
                render: (flow) => (
                  <span className="whitespace-nowrap text-xs text-slate-500">
                    {trafficTime(flow.last_activity_at)}
                  </span>
                ),
              },
              {
                key: 'actions',
                label: '操作',
                render: (flow) => (
                  <div className="flex items-center gap-1">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={(event) => openDetails(flow, event.currentTarget)}
                      aria-label={`查看 ${flow.id} 的详情`}
                    >
                      <Info size={14} />
                      详情
                    </Button>
                    {isAdmin &&
                      canTerminate(flow) &&
                      flow.state !== 'closed' &&
                      flow.state !== 'terminating' && (
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={busy}
                          onClick={() => setPending(flow)}
                        >
                          <Unplug size={14} className="text-rose-500" />
                          终止
                        </Button>
                      )}
                  </div>
                ),
              },
            ]}
          />
          </div>
          </>
        )}
      </Card>
      {selected && (
        <Card
          title={<span ref={detailHeading} tabIndex={-1}>记录详情</span>}
          description="以下字段来自当前页的冻结快照。"
          action={
            <Button
              variant="ghost"
              size="sm"
              onClick={closeDetails}
              aria-label="关闭记录详情"
            >
              <X size={16} />
            </Button>
          }
        >
          <dl className="grid gap-x-8 gap-y-4 text-sm sm:grid-cols-2 xl:grid-cols-3">
            <Detail label="记录 ID" value={selected.id} mono />
            <Detail
              label="记录类型"
              value={selected.kind === 'proxy_session' ? '代理会话' : 'BPF 缓存观察'}
            />
            <Detail
              label="协议 / 状态"
              value={`${selected.protocol.toUpperCase()} · ${flowStateLabel[selected.state]}`}
            />
            <Detail label="客户端" value={endpoint(selected, 'client')} mono />
            <Detail label="目的地" value={endpoint(selected, 'destination')} mono />
            <Detail label="关联域名" value={selected.domain ?? '未知'} />
            <Detail label="创建时目标" value={targetLabel(selected.target)} />
            <Detail label="实际叶节点" value={selected.node ?? '未知'} />
            <Detail
              label="配置版本"
              value={selected.config_generation?.toString() ?? '无法确认归属'}
            />
            {selected.kind === 'proxy_session' ? (
              <Detail label="创建时间" value={trafficTime(selected.created_at)} />
            ) : (
              <>
                <Detail label="最近观察" value={trafficTime(selected.last_observed_at)} />
                <Detail label="缓存到期" value={trafficTime(selected.cache_expires_at)} />
              </>
            )}
            <Detail label="最近活动" value={trafficTime(selected.last_activity_at)} />
            {selected.kind === 'proxy_session' && (
              <Detail
                label="是否支持终止"
                value={
                  canTerminate(selected)
                    ? '支持'
                    : (unavailableTermination[selected.termination_unavailable_reason ?? ''] ??
                      '当前不可终止')
                }
              />
            )}
          </dl>
          <Link className="mt-3 inline-block py-2 text-xs font-semibold text-[#126577] underline"
            to={{pathname:'/rules',search:new URLSearchParams({
              client_ip:selected.client.ip, ip:selected.destination.ip, protocol:selected.protocol, dst_port:String(selected.destination.port),
            }).toString()}}>普通规则预览（不含设备固定出口）</Link>
          {selected.rule && (
            <div className="mt-3 border-t border-slate-100 pt-4">
              <p className="mb-1.5 text-xs text-slate-500">
                创建时匹配的规则 · 索引 {selected.rule.index}
              </p>
              <p className="break-all font-mono text-xs text-slate-700">{selected.rule.text}</p>
            </div>
          )}
        </Card>
      )}
      {data && (
        <>
          <Pagination
            pageIndex={collection.pageIndex}
            hasNext={Boolean(data.next_cursor) && !collection.snapshotExpired}
            canPrevious={collection.canPrevious}
            loading={collection.loading}
            onNext={() => void collection.next()}
            onPrevious={() => void collection.previous()}
            onRefresh={() => void collection.refresh()}
            snapshot={data.snapshot}
          />
          <MetaLine meta={data.meta} />
        </>
      )}
      <ConfirmDialog
        open={pending != null}
        title="终止这条代理会话？"
        description={
          pending?.protocol === 'tcp'
            ? '服务端将关闭该 TCP 代理会话并保护旧连接数据包。客户端需要重新建立连接。'
            : '服务端将取消该 UDP association。后续数据报可以按当前策略重新建立会话。'
        }
        confirmLabel="确认终止"
        danger
        busy={busy}
        onConfirm={() => void terminate()}
        onClose={() => {
          if (!busy) setPending(null);
        }}
      >
        {pending && (
          <div className="rounded-none bg-slate-50 p-3 text-sm text-slate-700">
            <p className="break-all font-mono text-xs">
              {endpoint(pending, 'client')} → {endpoint(pending, 'destination')}
            </p>
            <p className="mt-2">
              {targetLabel(pending.target)} · {pending.node ?? '节点未知'}
            </p>
            <p className="mt-2 break-all font-mono text-xs text-slate-400">{pending.id}</p>
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}

function Detail({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="text-xs text-slate-500">{label}</dt>
      <dd className={`mt-1 break-all text-slate-800 ${mono ? 'font-mono text-xs' : ''}`}>
        {value}
      </dd>
    </div>
  );
}
