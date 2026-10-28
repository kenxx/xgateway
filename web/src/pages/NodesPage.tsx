import { useMemo, useState } from 'react';
import { Activity, ArrowDown, ArrowUp, RefreshCw, Server } from 'lucide-react';
import type { Node, Query } from '../api/types';
import {
  Badge,
  Button,
  Card,
  DataTable,
  ErrorState,
  Field,
  MetaLine,
  PageHeader,
  Pagination,
  Select,
} from '../components';
import { useGateway } from '../hooks/useGateway';
import { useCollection } from '../hooks/useQuery';
import HealthcheckResults from './HealthcheckResults';
import { trafficBytes, trafficTime, type HealthcheckResult } from './trafficUtils';

export default function NodesPage() {
  const { connection, execute } = useGateway();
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
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [checks, setChecks] = useState<HealthcheckResult | null>(null);
  const [checkedNode, setCheckedNode] = useState('');
  const data = collection.data;
  const isAdmin = connection.role === 'admin';

  async function healthcheck(node: Node) {
    if (
      !data ||
      !isAdmin ||
      busy ||
      data.meta.updating ||
      node.status !== 'active' ||
      node.config_generation !== data.meta.config_generation
    )
      return;
    setBusy(node.name);
    setError(null);
    try {
      const operation = await execute<HealthcheckResult>({
        method: 'POST',
        path: `/nodes/${encodeURIComponent(node.name)}/healthcheck`,
        body: { expected_generation: data.meta.config_generation },
      });
      setChecks(operation.result);
      setCheckedNode(node.name);
      await collection.refresh();
    } catch (reason) {
      setError(reason);
    } finally {
      setBusy(null);
    }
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
        <div className="grid gap-3 sm:grid-cols-2 lg:max-w-2xl">
          <Field label="生命周期">
            <Select value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="active">当前生效</option>
              <option value="draining">旧版本排空中</option>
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
      {error != null && (
        <ErrorState
          error={error}
          onRetry={() => {
            setError(null);
            void collection.refresh();
          }}
        />
      )}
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
      <Card
        title="节点列表"
        description="流量为客户端代理载荷累计值，不包含健康探测；未知值显示为 —。"
        action={data?.total != null ? <Badge>{data.total} 个节点</Badge> : undefined}
      >
        {collection.loading && !data ? (
          <p className="py-3 text-sm text-slate-500">正在读取节点…</p>
        ) : (
          <DataTable<Node>
            rows={data?.items ?? []}
            rowKey={(node) => `${node.config_generation}:${node.definition_id ?? node.name}`}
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
                render: (node) => (
                  <div className="min-w-28">
                    <Badge
                      tone={
                        node.health?.up == null ? 'neutral' : !node.health.up ? 'danger'
                          : node.health.consecutive_failures > 0 ? 'warning' : 'success'
                      }
                    >
                      {node.health?.up == null ? '尚未探测' : !node.health.up ? '不可用'
                        : node.health.consecutive_failures > 0 ? '探测失败 · 仍可选用' : '可用'}
                    </Badge>
                    <p className="mt-1.5 text-xs tabular-nums text-slate-500">
                      {node.health?.latency_ms == null
                        ? '延迟未知'
                        : `${node.health.latency_ms} ms`}
                    </p>
                    {node.health?.error && (
                      <p className="mt-1 max-w-56 break-words text-xs text-rose-600">
                        {node.health.error}
                      </p>
                    )}
                  </div>
                ),
              },
              {
                key: 'used_by',
                label: '关联策略组',
                render: (node) => (
                  <div className="flex max-w-56 flex-wrap gap-1">
                    {node.used_by.length ? (
                      node.used_by.map((group) => <Badge key={group}>{group}</Badge>)
                    ) : (
                      <span className="text-slate-400">—</span>
                    )}
                  </div>
                ),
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
                render: (node) => (
                  <div className="min-w-36 text-xs text-slate-500">
                    <p>{trafficTime(node.health?.last_checked_at)}</p>
                    {node.health?.consecutive_failures != null && (
                      <p className="mt-1">连续失败 {node.health.consecutive_failures} 次</p>
                    )}
                    {node.health?.next_check_at && (
                      <p className="mt-1">下次：{trafficTime(node.health.next_check_at)}</p>
                    )}
                  </div>
                ),
              },
              {
                key: 'action',
                label: '操作',
                render: (node) =>
                  node.status === 'draining' ? (
                    <Badge tone="warning">排空中</Badge>
                  ) : isAdmin ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={
                        busy != null ||
                        !data ||
                        data.meta.updating ||
                        node.config_generation !== data.meta.config_generation
                      }
                      onClick={() => void healthcheck(node)}
                    >
                      <Activity size={14} />
                      {busy === node.name ? '测速中…' : '测速'}
                    </Button>
                  ) : (
                    <span className="text-xs text-slate-400">只读</span>
                  ),
              },
            ]}
          />
        )}
      </Card>
      <HealthcheckResults result={checks} title={`「${checkedNode}」测速结果`} />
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
