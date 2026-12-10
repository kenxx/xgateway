import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, ArrowDown, ArrowUp, RefreshCw, Server } from 'lucide-react';
import type { Node, Query } from '../api/types';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  ErrorState,
  Field,
  MetaLine,
  PageHeader,
  Pagination,
  Select,
} from '../components';
import { useGateway } from '../hooks/useGateway';
import { useServiceMutation } from '../hooks/useServiceMutation';
import { MutationStatus } from './ServiceUi';
import { useCollection } from '../hooks/useQuery';
import HealthcheckResults from './HealthcheckResults';
import { trafficBytes, trafficTime, type HealthcheckResult } from './trafficUtils';

function healthPresentation(node: Node) {
  if (node.health?.up == null) return { tone: 'neutral', label: '尚未探测' } as const;
  if (!node.health.up) return { tone: 'danger', label: '不可用' } as const;
  if (node.health.consecutive_failures > 0) return { tone: 'warning', label: '探测失败 · 仍可选用' } as const;
  return { tone: 'success', label: '可用' } as const;
}
function NodeHealth({ node }: { node: Node }) {
  const { tone, label } = healthPresentation(node);
  return <div className="space-y-1">
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <Badge tone={tone}>{label}</Badge>
      <span className="text-xs tabular-nums text-slate-600">
        {node.health?.latency_ms == null ? '延迟未知' : `${node.health.latency_ms} ms`}
      </span>
    </div>
    {node.health?.error && <p className="break-words text-xs text-rose-700">{node.health.error}</p>}
  </div>;
}
function NodeGroups({ groups }: { groups: string[] }) {
  return <span className="flex min-w-0 flex-wrap gap-1">
    {groups.length ? groups.map((group) => <Badge key={group} className="max-w-full break-all">{group}</Badge>)
      : <span className="text-xs text-slate-500">无关联组</span>}
  </span>;
}
function NodeProbeTime({ node }: { node: Node }) {
  return <div className="space-y-1 text-xs text-slate-600">
    <p>{trafficTime(node.health?.last_checked_at)}</p>
    {(node.health?.consecutive_failures ?? 0) > 0 && <p>连续失败 {node.health.consecutive_failures} 次</p>}
    {node.health?.next_check_at && <p>下次：{trafficTime(node.health.next_check_at)}</p>}
  </div>;
}
const keyForNode = (node: Node) => `${node.config_generation}:${node.definition_id ?? node.name}`;

export default function NodesPage() {
  const { connection } = useGateway();
  const mutation = useServiceMutation();
  const [status, setStatus] = useState('active');
  const [health, setHealth] = useState('');
  const query = useMemo<Query>(
    () => ({
      status,
      health: health === 'unknown' ? 'unknown' : undefined,
      up: health === 'up' ? true : health === 'down' ? false : undefined,
      limit: 50,
    }),
    [status, health],
  );
  const collection = useCollection<Node>('/nodes', query, {
    eventFamilies: ['config', 'health', 'selection', 'node'],
  });
  const busy = mutation.busyKey;
  const [checks, setChecks] = useState<HealthcheckResult | null>(null);
  const [checkedNode, setCheckedNode] = useState('');
  const resultAnchor = useRef<HTMLDivElement>(null);
  const data = collection.data;
  const isAdmin = connection.role === 'admin';

  function canProbe(node: Node) {
    return !!data && isAdmin && busy == null && !collection.loading && !collection.snapshotExpired &&
      !data.meta.updating && node.status === 'active' && node.config_generation === data.meta.config_generation;
  }
  useEffect(() => { if (checks) resultAnchor.current?.focus(); }, [checks]);

  function probeAction(node: Node) {
    if (node.status === 'draining') return <Badge tone="warning">排空中</Badge>;
    if (!isAdmin) return null;
    return <Button variant="secondary" size="sm" disabled={!canProbe(node)}
      aria-label={busy === node.name ? `正在测速 ${node.name}` : `测速 ${node.name}`}
      onClick={() => void healthcheck(node)}>
      <Activity size={14} aria-hidden="true" />
      {busy === node.name ? '测速中…' : '测速'}
    </Button>;
  }

  async function healthcheck(node: Node) {
    if (!data || !canProbe(node)) return;
    await mutation.run<HealthcheckResult>({
      method: 'POST',
      path: `/nodes/${encodeURIComponent(node.name)}/healthcheck`,
      body: { expected_generation: data.meta.config_generation },
    }, (operation) => {
      setChecks(operation.result);
      setCheckedNode(node.name);
      collection.refresh();
    }, node.name);
  }

  return (
    <div className="space-y-3">
      <PageHeader
        eyebrow="代理出口"
        title="节点"
        description="查看节点健康、关联策略组与实际代理流量，按需触发服务端测速。"
        actions={
          <Button
            variant="secondary"
            onClick={() => void collection.refresh()}
            disabled={collection.loading}
          >
            <RefreshCw size={15} />
            刷新
          </Button>
        }
      />
      <Card>
        <div className="grid grid-cols-2 gap-2 sm:gap-3 lg:max-w-2xl">
          <Field label="生命周期">
            <Select value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="active">当前生效</option>
              <option value="draining">旧版排空</option>
            </Select>
          </Field>
          <Field label="健康状态">
            <Select value={health} onChange={(event) => setHealth(event.target.value)}>
              <option value="">全部状态</option>
              <option value="up">可用</option>
              <option value="down">不可达</option>
              <option value="unknown">尚未探测</option>
            </Select>
          </Field>
        </div>
      </Card>
      {!isAdmin && <p className="text-sm text-slate-500">当前为只读账户，可查看节点和测速结果。</p>}
      {data?.meta.updating && (
        <div className="rounded-none border border-amber-200 bg-amber-50 px-3 py-3 text-sm text-amber-800">
          配置正在发布，暂时无法启动测速。
        </div>
      )}
      <MutationStatus mutation={mutation} showSuccess={false} />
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
          网关已有新的变更。当前页保留原快照，刷新可读取最新健康状态。
        </p>
      )}
      {collection.error != null && data && !collection.stale && !collection.snapshotExpired && (
        <p className="text-xs text-amber-900">读取失败，以下仍是上次成功读取的节点快照。</p>
      )}
      {checks && <div ref={resultAnchor} role="region" aria-label="节点测速结果" tabIndex={-1} className="scroll-mt-16">
        <HealthcheckResults result={checks} title={`「${checkedNode}」测速结果`} />
      </div>}
      {(data || collection.error == null) && (
      <Card
        title="节点列表"
        description="健康状态来自最近一次读取的快照。代理载荷不包含探测流量。"
        action={data?.total != null ? <Badge>{data.total} 个节点</Badge> : undefined}
      >
        {collection.loading && !data ? (
          <p className="py-3 text-sm text-slate-500">正在读取节点…</p>
        ) : !data?.items.length ? (
          <EmptyState title="没有匹配的节点" description="试试切换生命周期或健康状态。" />
        ) : (<>
          <ul aria-label="节点状态" className="divide-y divide-slate-200 lg:hidden">
            {data.items.map((node) => (
              <li key={keyForNode(node)} className="space-y-2 py-3 first:pt-0 last:pb-0">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 space-y-1">
                    <h3 className="break-words text-sm font-semibold text-[#20394c]">{node.name}</h3>
                    <NodeHealth node={node} />
                  </div>
                  <div className="shrink-0">{probeAction(node)}</div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-600">
                  <span>关联策略组</span><NodeGroups groups={node.used_by} />
                </div>
                <details className="border-t border-slate-100 pt-1 text-xs">
                  <summary className="cursor-pointer py-2 text-[#126577]">探测时间、连接与流量</summary>
                  <dl className="grid gap-2 pb-2 text-slate-700 sm:grid-cols-2">
                    <div><dt className="font-semibold">最近探测</dt><dd><NodeProbeTime node={node} /></dd></div>
                    <div><dt className="font-semibold">服务端</dt><dd className="break-all font-mono">{node.server}{node.port != null ? `:${node.port}` : ''}</dd>
                      <dd className="break-words">{node.type} · {node.cipher} · 版本 {node.config_generation}</dd></div>
                    <div><dt className="font-semibold">打开的会话</dt><dd>{node.proxy_sessions_open?.toLocaleString('zh-CN') ?? '—'}</dd></div>
                    <div><dt className="font-semibold">累计代理载荷</dt>
                      <dd>上传 {trafficBytes(node.payload_from_client_total)} · 下载 {trafficBytes(node.payload_to_client_total)}</dd></div>
                  </dl>
                </details>
              </li>
            ))}
          </ul>
          <div className="hidden lg:block">
          <DataTable<Node>
            rows={data.items}
            rowKey={keyForNode}
            columns={[
              {
                key: 'name',
                label: '节点 / 服务地址',
                render: (node) => (
                  <div className="min-w-40">
                    <div className="flex items-center gap-2 font-medium text-slate-900">
                      <Server size={14} className="shrink-0 text-slate-400" />
                      {node.name}
                    </div>
                    <p className="mt-1 font-mono text-xs text-slate-500">
                      {node.server}
                      {node.port != null ? `:${node.port}` : ''}
                    </p>
                    <p className="mt-1 text-xs text-slate-400">
                      {node.type} · {node.cipher} · 版本 {node.config_generation}
                    </p>
                  </div>
                ),
              },
              {
                key: 'health',
                label: '健康 / 延迟',
                render: (node) => <div className="min-w-28 max-w-56"><NodeHealth node={node} /></div>,
              },
              {
                key: 'used_by',
                label: '关联策略组',
                render: (node) => <div className="max-w-56"><NodeGroups groups={node.used_by} /></div>,
              },
              {
                key: 'sessions',
                label: '打开的会话',
                render: (node) => (
                  <span className="tabular-nums">
                    {node.proxy_sessions_open?.toLocaleString('zh-CN') ?? '—'}
                  </span>
                ),
              },
              {
                key: 'traffic',
                label: '累计载荷',
                render: (node) => (
                  <div className="space-y-1 whitespace-nowrap text-xs tabular-nums text-slate-600">
                    <p className="flex items-center gap-1.5">
                      <ArrowUp size={12} className="text-[#16838d]" />
                      {trafficBytes(node.payload_from_client_total)}
                    </p>
                    <p className="flex items-center gap-1.5">
                      <ArrowDown size={12} className="text-emerald-500" />
                      {trafficBytes(node.payload_to_client_total)}
                    </p>
                  </div>
                ),
              },
              {
                key: 'checked',
                label: '最近探测',
                render: (node) => <div className="min-w-36"><NodeProbeTime node={node} /></div>,
              },
              { key: 'action', label: '操作', render: probeAction },
            ]}
          />
          </div>
        </>)}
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
    </div>
  );
}
