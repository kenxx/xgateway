import { useEffect } from 'react';
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Clock3,
  Globe2,
  Layers3,
  Network,
  RefreshCw,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { useGateway } from '../hooks/useGateway';
import { useQuery, useCollection } from '../hooks/useQuery';
import type { Group, Health, Stats, System } from '../api/types';
import { formatBytes, formatCounter, formatDate, formatDuration } from '../api/format';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  ErrorState,
  MetaLine,
  PageHeader,
} from '../components';

export default function OverviewPage() {
  const { connection, events, operations } = useGateway();
  const system = useQuery<System>('/system', undefined, { eventFamilies: ['config', 'host'] });
  const health = useQuery<Health>('/system/health', undefined, {
    eventFamilies: ['config', 'host', 'node'],
  });
  const stats = useQuery<Stats>('/stats', undefined, { eventFamilies: ['config'] });
  const groups = useCollection<Group>('/groups', { status: 'active', limit: 5 });
  useEffect(() => {
    const statsTimer = setInterval(() => {
      if (document.visibilityState === 'visible') stats.refresh();
    }, 5000);
    const systemTimer = setInterval(() => {
      if (document.visibilityState === 'visible') {
        system.refresh();
        health.refresh();
      }
    }, 15000);
    return () => {
      clearInterval(statsTimer);
      clearInterval(systemTimer);
    };
  }, [stats.refresh, system.refresh, health.refresh]);
  const data = system.data;
  const sample = stats.data;
  const lans = data?.interfaces.lans ?? (data?.interfaces.lan ? [{ ...data.interfaces.lan, interface: data.interfaces.lan.name, lan_id: 'default' }] : []);
  const openSessions = sample
    ? Object.values(sample.proxy.sessions_open).reduce((sum, value) => sum + value, 0)
    : null;
  let hitRatio = '—';
  try {
    if (sample && BigInt(sample.dns.queries_total) > 0n) {
      const tenths =
        (BigInt(sample.dns.cache_hits_total) * 1000n) / BigInt(sample.dns.queries_total);
      hitRatio = `${tenths / 10n}.${tenths % 10n}%`;
    }
  } catch {
    /* malformed counters remain unknown */
  }
  function refresh() {
    system.refresh();
    health.refresh();
    stats.refresh();
  }
  const cards = [
    {
      label: '代理会话',
      value: formatCounter(openSessions),
      hint: '当前 TCP + UDP 代理会话',
      icon: Activity,
      color: 'text-[#126577]',
    },
    {
      label: '累计接收',
      value: formatBytes(sample?.proxy.payload_to_client_total),
      hint: '代理有效载荷 · 发往客户端',
      icon: ArrowDownLeft,
      color: 'text-[#126577]',
    },
    {
      label: '累计发送',
      value: formatBytes(sample?.proxy.payload_from_client_total),
      hint: '代理有效载荷 · 来自客户端',
      icon: ArrowUpRight,
      color: 'text-[#126577]',
    },
    {
      label: 'DNS 缓存命中',
      value: hitRatio,
      hint: `${formatCounter(sample?.dns.queries_total)} 次累计查询`,
      icon: Globe2,
      color: 'text-[#126577]',
    },
  ];
  const liveEvents = events
    .filter(
      (event) => !['stream.ready', 'snapshot_required', 'operation.completed'].includes(event.type),
    )
    .slice(-5)
    .reverse();
  return (
    <div className="space-y-3 animate-rise">
      <PageHeader
        eyebrow="GATEWAY OVERVIEW"
        title="网关概览"
        description="查看运行状态、代理流量与当前网络策略。"
        actions={
          <Button
            variant="secondary"
            disabled={system.loading || health.loading || stats.loading}
            onClick={refresh}
          >
            <RefreshCw size={15} />
            刷新状态
          </Button>
        }
      />
      <div className="flex flex-wrap items-center justify-between gap-2 border border-[#cbd6de] border-l-[3px] border-l-[#16838d] bg-white px-3 py-2">
        <div className="flex items-center gap-2">
          <span
            className={`flex size-7 items-center justify-center border ${health.data?.status === 'ok' ? 'border-emerald-200 bg-emerald-50 text-emerald-700' : 'border-slate-200 bg-slate-100 text-slate-500'}`}
          >
            <ShieldCheck size={15} />
          </span>
          <div>
            <p className="text-xs font-semibold text-[#20394c]">
              {health.data?.status === 'ok'
                ? '网关运行正常'
                : health.data?.status === 'degraded'
                  ? '部分组件需要关注'
                  : health.data?.status === 'failed'
                    ? '网关健康检查失败'
                    : '正在读取网关状态'}
            </p>
            <p className="mt-0.5 font-mono text-[10px] text-slate-500">
              {data
                ? `xgateway ${data.version} · ${data.kernel ?? '内核版本未提供'}`
                : '以 API 返回的运行状态为准'}
            </p>
          </div>
        </div>
        <Badge tone={connection.eventStatus === 'live' ? 'success' : 'warning'}>
          <span className="size-1.5 bg-current" />
          {connection.eventStatus === 'live' ? '事件连接正常' : '事件正在连接'}
        </Badge>
      </div>
      {[system, health, stats]
        .filter((query) => query.error != null)
        .map((query, index) => (
          <ErrorState key={index} error={query.error} onRetry={query.refresh} />
        ))}
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map(({ label, value, hint, icon: Icon, color }) => (
          <Card key={label}>
            <div className="flex items-center justify-between">
              <p className="text-[11px] font-semibold text-[#51697a]">{label}</p>
              <span className={color}>
                <Icon size={14} />
              </span>
            </div>
            <p className="console-number mt-2 break-words text-2xl font-semibold leading-none text-[#172f43]">
              {value}
            </p>
            <p className="mt-2 border-t border-[#e3e9ed] pt-1.5 text-[10px] text-slate-500">{hint}</p>
          </Card>
        ))}
      </div>
      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1.6fr)_minmax(300px,1fr)]">
        <Card
          title={
            <span className="flex items-center gap-2">
              <Layers3 size={14} className="text-[#126577]" />
              出口策略
            </span>
          }
          description="当前策略组的实际选择。切换只影响新连接。"
          action={
            <Link
              to="/groups"
              className="text-[11px] font-semibold text-[#126577] hover:text-[#0b4c5c]"
            >
              管理策略组 →
            </Link>
          }
        >
          {groups.error != null && <ErrorState error={groups.error} onRetry={groups.refresh} />}
          {groups.data ? (
            <DataTable
              rows={groups.data.items}
              rowKey={(group) => group.name}
              columns={[
                {
                  key: 'name',
                  label: '策略组',
                  render: (group) => (
                    <span className="font-medium text-slate-800">{group.name}</span>
                  ),
                },
                { key: 'type', label: '类型', render: (group) => <Badge>{group.type}</Badge> },
                {
                  key: 'selected',
                  label: '当前出口',
                  render: (group) => (
                    <span className="font-medium text-[#126577]">
                      {group.selected ?? group.resolution.node ?? '—'}
                    </span>
                  ),
                },
                {
                  key: 'sessions',
                  label: '会话',
                  render: (group) => formatCounter(group.proxy_sessions_open),
                },
              ]}
              empty={
                <EmptyState
                  title="尚未配置策略组"
                  description="DIRECT 网关可以正常运行，无需代理策略组。"
                />
              }
            />
          ) : (
            <p className="py-4 text-center text-xs text-slate-500">正在读取策略组…</p>
          )}
          {groups.stale && (
            <p className="mt-3 text-xs text-amber-600">
              策略已变化，
              <button className="underline" onClick={groups.refresh}>
                读取新快照
              </button>
              。
            </p>
          )}
        </Card>
        <Card
          title={
            <span className="flex items-center gap-2">
              <Server size={14} className="text-[#126577]" />
              运行信息
            </span>
          }
          action={data && <Badge tone="info">配置 v{data.meta.config_generation}</Badge>}
        >
          <dl className="divide-y divide-[#e3e9ed] text-[11px]">
            {[
              ['LAN 网络', lans.length ? lans.map((lan) => `${lan.lan_id} (${lan.interface})`).join('、') : undefined],
              ['网关地址', lans.length ? lans.map((lan) => `${lan.lan_id}: ${lan.address}`).join('、') : undefined],
              ['WAN 接口', data?.interfaces.wan.name],
              ['运行时间', data ? formatDuration(data.uptime_ms) : undefined],
              ['启动时间', data ? formatDate(data.started_at) : undefined],
              [
                '访问身份',
                `${connection.actor ?? '—'} · ${connection.role === 'admin' ? '管理员' : '只读'}`,
              ],
            ].map(([label, value]) => (
              <div
                key={label}
                className="grid grid-cols-[84px_minmax(0,1fr)] gap-2 py-1.5"
              >
                <dt className="text-slate-500">{label}</dt>
                <dd className="break-all text-right font-medium text-[#354e61]">{value ?? '—'}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </div>
      {data?.config_memory && (
        <Card
          title="配置内存估算"
          description="共享规则按对象计费，此估算值用于热更新准入。"
          action={<Badge tone={data.config_memory.over_budget ? 'danger' : 'neutral'}>{data.config_memory.over_budget ? '超出预算' : '预算内'}</Badge>}
        >
          <div className="grid gap-3 text-xs sm:grid-cols-4">
            {[
              ['估算占用', formatBytes(data.config_memory.used_estimated_bytes)],
              ['预算上限', formatBytes(data.config_memory.budget_bytes)],
              ['准备预留', formatBytes(data.config_memory.reserved_bytes)],
              ['可用额度', formatBytes(data.config_memory.available_estimated_bytes)],
            ].map(([label, value]) => <div key={label}><p className="text-slate-500">{label}</p><p className="mt-1 font-mono font-semibold">{value}</p></div>)}
          </div>
          {data.config_memory.reference_scan_pending && <p className="mt-3 text-xs text-amber-700">正在确认连接引用，旧版本暂缓回收。</p>}
        </Card>
      )}
      <div className="grid items-start gap-3 xl:grid-cols-2">
        <Card
          title={
            <span className="flex items-center gap-2">
              <Network size={14} className="text-[#126577]" />
              组件健康
            </span>
          }
          description="状态来自 daemon 的最新检查。"
        >
          {health.data ? (
            <div className="grid gap-2 sm:grid-cols-2">
              {Object.entries(health.data.components).map(([name, component]) => (
                <div key={name} className="border border-[#dce4e9] bg-[#fbfcfd] p-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-slate-700">
                      {name === 'nodes' ? 'SS 节点' : name === 'direct' ? 'DIRECT 直连' : name}
                    </span>
                    <Badge
                      tone={
                        component.status === 'ok'
                          ? 'success'
                          : component.status === 'failed'
                            ? 'danger'
                            : 'warning'
                      }
                    >
                      {component.status === 'ok'
                        ? '正常'
                        : component.status === 'failed'
                          ? '失败'
                          : '降级'}
                    </Badge>
                  </div>
                  {component.message && (
                    <p className="mt-1 break-words text-[10px] leading-4 text-slate-500">
                      {component.message}
                    </p>
                  )}
                  {component.target_count != null && (
                    <p className="mt-1 text-[10px] leading-4 text-slate-500">
                      共 {component.target_count} 个出口，{component.unavailable_count ?? 0} 个不可用
                      {!!component.warning_count && `，${component.warning_count} 个最近探测失败（仍可选用）`}
                    </p>
                  )}
                  {component.disk_bytes != null && (
                    <p className="mt-1 text-[10px] leading-4 text-slate-500">
                      数据库及日志 {formatBytes(component.disk_bytes)}
                      {component.target_bytes != null && ` · 容量目标 ${formatBytes(component.target_bytes)}`}
                    </p>
                  )}
                  {component.affected_targets?.map((target) => (
                    <p key={target.name} className="mt-1 break-words text-[10px] leading-4 text-amber-700">
                      {target.name} · 连续失败 {target.consecutive_failures} 次
                      {target.error && ` · ${target.error}`}
                    </p>
                  ))}
                  {component.affected_targets_truncated && (
                    <Link to="/nodes" className="mt-1 text-[10px] text-[#126577]">查看其余节点 →</Link>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="尚未获取健康状态" />
          )}
        </Card>
        <Card
          title={
            <span className="flex items-center gap-2">
              <Clock3 size={14} className="text-[#126577]" />
              最近活动
            </span>
          }
          description={`本次连接已跟踪 ${operations.length} 个操作。`}
          action={
            <Link to="/activity" className="text-[11px] font-semibold text-[#126577]">
              查看活动 →
            </Link>
          }
        >
          {liveEvents.length ? (
            <div className="divide-y divide-[#e3e9ed]">
              {liveEvents.map((event, index) => (
                <div
                  key={`${event.id ?? event.receivedAt}-${index}`}
                  className="flex items-center gap-2 py-1.5"
                >
                  <span className="size-1.5 shrink-0 bg-[#16838d]" />
                  <p className="min-w-0 flex-1 truncate text-[11px] font-medium text-[#354e61]">{event.type}</p>
                  <p className="shrink-0 font-mono text-[10px] text-slate-500">{formatDate(event.receivedAt)}</p>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState
              title="等待新的网关事件"
              description="事件会在配置、选择、租约等状态变化时出现。历史记录可在活动页查询。"
            />
          )}
        </Card>
      </div>
      {sample && (
        <div>
          <p className="text-[10px] leading-4 text-slate-500">
            流量为当前计数周期的累计代理有效载荷，不包括 DIRECT 流量。周期开始于{' '}
            {formatDate(sample.counter_since)}。
          </p>
          <MetaLine meta={sample.meta} />
        </div>
      )}
    </div>
  );
}
