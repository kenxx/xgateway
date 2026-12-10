import { operationHref } from '../api/operationLinks';
import { useEffect, useRef, useState } from 'react';
import { ClipboardCheck, Cpu, Network, RefreshCw, Shield, Wrench } from 'lucide-react';
import type { Host, Json, Operation } from '../api/types';
import { OperationFailure } from '../api/client';
import { useGateway } from '../hooks/useGateway';
import { useQuery } from '../hooks/useQuery';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  DataTable,
  EmptyState,
  ErrorState,
  MetaLine,
  PageHeader,
} from '../components';
import { dateTime, DetailJson, scalar, SyncBadge, uncertainWrite } from './controlHelpers';

interface ReconcileResult {
  dry_run: boolean;
  config_generation: number;
  in_sync: boolean | null;
  planned: Array<Record<string, Json>>;
  applied: Array<Record<string, Json>>;
  failed: Array<Record<string, Json>>;
  change_ids: string[];
}

const actionLabels: Record<string, string> = {
  sysctl: '内核参数',
  nftables: '防火墙规则',
  policy_rule: '策略路由规则',
  local_route: '本地路由',
  tc_attach: '重新挂载 TC 程序',
  lan_address: '配置 LAN 地址',
  lan_link_up: '启用 LAN 接口',
};

function planTarget(action: Record<string, Json>) {
  if (action.kind === 'lan_address') return `${scalar(action.interface)} · ${scalar(action.address)}`;
  return scalar(action.key ?? action.interface ?? action.table ?? 'xgateway 所属资源');
}

export default function HostPage() {
  const { client, connection, execute, operations } = useGateway();
  const activeClient = useRef(client);
  activeClient.current = client;
  const query = useQuery<Host>('/system/host', undefined, { eventFamilies: ['host', 'config'] });
  const [busy, setBusy] = useState<'preview' | 'apply' | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [plan, setPlan] = useState<ReconcileResult | null>(null);
  const [planInstance, setPlanInstance] = useState<string | null>(null);
  const [previewOperation, setPreviewOperation] = useState<string | null>(null);
  const [applyResult, setApplyResult] = useState<Operation<ReconcileResult> | null>(null);
  const [applyKey, setApplyKey] = useState<string | null>(null);
  const [applyUncertain, setApplyUncertain] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const admin = connection.role === 'admin';
  const host = query.data;
  const driftCount = host?.sysctl.filter((item) => item.in_sync === false).length ?? 0;
  const planValid =
    !!host &&
    !!plan &&
    host.config_generation === plan.config_generation &&
    host.meta.instance_id === planInstance &&
    !host.meta.updating;

  useEffect(() => {
    setPlan(null);
    setPreviewOperation(null);
    setApplyResult(null);
    setApplyKey(null);
    setApplyUncertain(false);
    setConfirmOpen(false);
    setError(null);
    setAcknowledged(false);
    setBusy(null);
  }, [connection.endpoint, connection.actor, connection.status]);
  useEffect(() => {
    if (!previewOperation) return;
    const operation = operations.find((item) => item.id === previewOperation);
    if (operation?.status === 'succeeded' && operation.result)
      setPlan(operation.result as ReconcileResult);
  }, [operations, previewOperation]);

  async function preview() {
    if (!host) return;
    const requestedClient = client;
    setBusy('preview');
    setError(null);
    setPlan(null);
    setPreviewOperation(null);
    setApplyResult(null);
    setApplyKey(null);
    setApplyUncertain(false);
    setAcknowledged(false);
    setPlanInstance(host.meta.instance_id);
    try {
      const operation = await execute<ReconcileResult>({
        method: 'POST',
        path: '/system/host/reconcile',
        body: {
          dry_run: true,
          expected_generation: host.config_generation,
        },
      });
      if (activeClient.current !== requestedClient) return;
      setPreviewOperation(operation.id);
      setApplyKey(`reconcile-${operation.id}`);
      if (operation.status === 'succeeded' && operation.result) setPlan(operation.result);
    } catch (failure) {
      if (activeClient.current === requestedClient) setError(failure);
    } finally {
      if (activeClient.current === requestedClient) setBusy(null);
    }
  }

  async function apply() {
    if (!plan || !applyKey || (!planValid && !applyUncertain) || !admin || !acknowledged || busy)
      return;
    const requestedClient = client;
    setBusy('apply');
    setError(null);
    setPreviewOperation(null);
    try {
      const operation = await execute<ReconcileResult>({
        method: 'POST',
        path: '/system/host/reconcile',
        body: {
          dry_run: false,
          expected_generation: plan.config_generation,
        },
        idempotencyKey: applyKey,
      });
      if (activeClient.current !== requestedClient) return;
      setApplyResult(operation);
      setPlan(null);
      setApplyUncertain(false);
      setConfirmOpen(false);
      setAcknowledged(false);
      query.refresh();
    } catch (failure) {
      if (activeClient.current !== requestedClient) return;
      if (failure instanceof OperationFailure)
        setApplyResult(failure.operation as Operation<ReconcileResult>);
      setError(failure);
      setApplyUncertain(uncertainWrite(failure));
      if (!uncertainWrite(failure)) setPlan(null);
      setConfirmOpen(false);
      setAcknowledged(false);
      query.refresh();
    } finally {
      if (activeClient.current === requestedClient) setBusy(null);
    }
  }

  return (
    <div className="space-y-3">
      <PageHeader
        title="宿主状态"
        eyebrow="系统资源"
        description="检查网关拥有的系统资源，审阅实际状态与期望状态的差异。"
        actions={
          <Button variant="secondary" onClick={query.refresh} disabled={query.loading}>
            <RefreshCw size={16} />
            重新检查
          </Button>
        }
      />
      {query.error != null && <ErrorState error={query.error} onRetry={query.refresh} />}
      {error != null && <ErrorState error={error} />}
      {host ? (
        <>
          <div className="grid gap-3 sm:grid-cols-3">
            <Card>
              <p className="flex items-center gap-2 text-[11px] text-slate-500">
                <Shield size={14} />
                总体一致性
              </p>
              <div className="mt-2">
                <SyncBadge value={host.in_sync} />
              </div>
              <p className="mt-1 text-[10px] text-slate-500">检查于 {dateTime(host.checked_at)}</p>
            </Card>
            <Card>
              <p className="flex items-center gap-2 text-[11px] text-slate-500">
                <Cpu size={14} />
                内核参数漂移
              </p>
              <p className="console-number mt-1 text-xl font-semibold text-[#20394c]">
                {driftCount}
                <span className="ml-2 text-sm font-normal text-slate-400">
                  / {host.sysctl.length} 项
                </span>
              </p>
            </Card>
            <Card>
              <p className="flex items-center gap-2 text-[11px] text-slate-500">
                <Network size={14} />
                期望配置版本
              </p>
              <p className="console-number mt-1 text-xl font-semibold text-[#20394c]">{host.config_generation}</p>
              <p className="mt-1 text-[10px] text-slate-500">未完成的检查项会明确显示为未确认</p>
            </Card>
          </div>
          {host.lan_interfaces && (
            <Card title="LAN 接口" description="检查每个 LAN 的网关地址、接口状态和资源归属。">
              <DataTable
                rows={host.lan_interfaces}
                rowKey={(row) => `${scalar(row.name)}:${scalar(row.interface)}`}
                columns={[
                  { key: 'name', label: 'LAN', render: (row) => scalar(row.name) },
                  { key: 'interface', label: '接口', render: (row) => scalar(row.interface) },
                  { key: 'address', label: '网关地址', render: (row) => scalar(row.expected_address) },
                  { key: 'address_present', label: '地址已配置', render: (row) => scalar(row.address_present) },
                  { key: 'link_up', label: '接口已启用', render: (row) => scalar(row.link_up) },
                  { key: 'ownership', label: '地址 / 接口归属', render: (row) => `${scalar(row.address_owned)} / ${scalar(row.link_owned)}` },
                  {
                    key: 'state', label: '状态', render: (row) => (
                      <div className="space-y-1">
                        <SyncBadge value={typeof row.in_sync === 'boolean' ? row.in_sync : null} />
                        {row.error && <p className="max-w-xs text-xs text-rose-600">{scalar(row.error)}</p>}
                      </div>
                    ),
                  },
                ]}
                empty={<EmptyState title="未返回 LAN 接口记录" />}
              />
            </Card>
          )}
          <Card title="内核参数" description="同时展示期望值、实际值和首次修改前记录的值。">
            <DataTable
              rows={host.sysctl}
              rowKey={(row) => scalar(row.key)}
              columns={[
                {
                  key: 'key',
                  label: '参数',
                  render: (row) => (
                    <span className="break-all font-mono text-xs">{scalar(row.key)}</span>
                  ),
                },
                { key: 'expected', label: '期望', render: (row) => scalar(row.expected) },
                { key: 'actual', label: '实际', render: (row) => scalar(row.actual) },
                { key: 'original', label: '初始记录', render: (row) => scalar(row.original) },
                {
                  key: 'state',
                  label: '状态',
                  render: (row) => (
                    <div className="space-y-1">
                      <SyncBadge value={row.in_sync} />
                      {row.error && (
                        <p className="max-w-xs text-xs text-rose-600">{scalar(row.error)}</p>
                      )}
                    </div>
                  ),
                },
              ]}
            />
          </Card>
          <div className="grid gap-3 lg:grid-cols-2">
            <Card title="策略路由" action={<SyncBadge value={host.policy_routing.in_sync} />}>
              <dl className="mb-2 grid grid-cols-2 gap-3 text-sm">
                <div>
                  <dt className="text-slate-500">策略规则已存在</dt>
                  <dd className="mt-2 font-medium">{scalar(host.policy_routing.rule_present)}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">本地路由已存在</dt>
                  <dd className="mt-2 font-medium">{scalar(host.policy_routing.route_present)}</dd>
                </div>
              </dl>
              {host.policy_routing.error && (
                <p className="mb-3 text-sm text-rose-600">{scalar(host.policy_routing.error)}</p>
              )}
              <DetailJson title="查看期望规则与实际路由" value={host.policy_routing} />
            </Card>
            <Card title="防火墙" action={<SyncBadge value={host.nftables.in_sync} />}>
              <dl className="mb-2 grid grid-cols-2 gap-3 text-sm">
                <div>
                  <dt className="text-slate-500">所属规则表</dt>
                  <dd className="mt-2 font-mono text-xs">{scalar(host.nftables.table)}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">已存在</dt>
                  <dd className="mt-2 font-medium">{scalar(host.nftables.present)}</dd>
                </div>
              </dl>
              {host.nftables.error && (
                <p className="mb-3 text-sm text-rose-600">{scalar(host.nftables.error)}</p>
              )}
              <DetailJson title="查看规则规范摘要" value={host.nftables} />
            </Card>
          </div>
          <Card title="eBPF 挂载" description="数据面流量分类程序与连接终止保护分别检查。">
            <DataTable
              rows={host.tc}
              rowKey={(row) =>
                `${scalar(row.interface)}-${scalar(row.direction)}-${scalar(row.program)}`
              }
              columns={[
                { key: 'lan', label: 'LAN', render: (row) => scalar(row.lan_id) },
                {
                  key: 'interface',
                  label: '接口',
                  render: (row) => <span className="font-medium">{scalar(row.interface)}</span>,
                },
                { key: 'direction', label: '方向', render: (row) => scalar(row.direction) },
                { key: 'program', label: '程序', render: (row) => scalar(row.program) },
                { key: 'attach_type', label: '挂载方式', render: (row) => scalar(row.attach_type) },
                {
                  key: 'attached',
                  label: '挂载',
                  render: (row) => (
                    <div>
                      <Badge
                        tone={
                          row.attached === true
                            ? 'success'
                            : row.attached === false
                              ? 'danger'
                              : 'neutral'
                        }
                      >
                        {row.attached === true
                          ? '已挂载'
                          : row.attached === false
                            ? '未挂载'
                            : '未确认'}
                      </Badge>
                      {row.error && (
                        <p className="mt-1 max-w-xs text-xs text-rose-600">{scalar(row.error)}</p>
                      )}
                    </div>
                  ),
                },
              ]}
              empty={<EmptyState title="未返回 TC 挂载记录" />}
            />
            <div className="mt-2">
              <DetailJson title="连接终止保护状态" value={host.termination_enforcement} />
            </div>
          </Card>
          <Card
            title="eBPF 映射表"
            description="条目计数来自有界扫描，扫描不完整时不会当作完整统计。"
          >
            <DataTable
              rows={host.bpf_maps}
              rowKey={(row) => scalar(row.name)}
              columns={[
                {
                  key: 'name',
                  label: '映射表',
                  render: (row) => <span className="font-mono text-xs">{scalar(row.name)}</span>,
                },
                { key: 'type', label: '类型', render: (row) => scalar(row.type) },
                {
                  key: 'entries',
                  label: '条目 / 容量',
                  render: (row) => `${scalar(row.entries)} / ${scalar(row.max_entries)}`,
                },
                {
                  key: 'count_complete',
                  label: '扫描状态',
                  render: (row) => (
                    <Badge tone={row.count_complete === true ? 'success' : 'neutral'}>
                      {row.count_complete === true ? '完整' : '不完整 / 未确认'}
                    </Badge>
                  ),
                },
                {
                  key: 'counted_at',
                  label: '采样时间',
                  render: (row) =>
                    dateTime(typeof row.counted_at === 'string' ? row.counted_at : null),
                },
              ]}
              empty={<EmptyState title="未返回 Map 记录" />}
            />
          </Card>
          <Card
            title="漂移修复"
            description="先生成只读检查计划，确认后修复当前配置版本所属的系统资源。"
            action={
              <Button
                variant="secondary"
                onClick={preview}
                disabled={!admin || !!busy || applyUncertain || host.meta.updating}
              >
                <ClipboardCheck size={16} />
                {busy === 'preview' ? '正在检查…' : '预览修复计划'}
              </Button>
            }
          >
            <p className="text-sm leading-6 text-slate-500">
              修复范围包含内核参数、策略路由、防火墙和可重新挂载的程序。只处理 xgateway
              明确拥有的资源。修复不会加载服务器磁盘上的新配置。
            </p>
            {!admin && (
              <p className="mt-3 text-sm text-slate-500">
                当前为只读权限，预览与修复需要管理员凭证。
              </p>
            )}
            {plan && (
              <div className="mt-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-sm font-medium">
                    基于配置版本 {plan.config_generation}，共 {plan.planned.length} 项计划
                  </p>
                  <Badge tone={applyUncertain ? 'warning' : 'info'}>
                    {applyUncertain ? '提交结果未确认' : '仅预览，尚未修改'}
                  </Badge>
                </div>
                <DataTable
                  rows={plan.planned}
                  rowKey={(row) => `${scalar(row.kind)}-${planTarget(row)}`}
                  columns={[
                    {
                      key: 'kind',
                      label: '资源',
                      render: (row) => actionLabels[scalar(row.kind)] ?? scalar(row.kind),
                    },
                    { key: 'target', label: '目标', render: planTarget },
                    {
                      key: 'before',
                      label: '当前值',
                      render: (row) => (
                        <span className="max-w-sm break-all">{scalar(row.before)}</span>
                      ),
                    },
                    {
                      key: 'after',
                      label: '期望值',
                      render: (row) => (
                        <span className="max-w-sm break-all">
                          {scalar(row.after ?? row.fwmark)}
                        </span>
                      ),
                    },
                  ]}
                  empty={<EmptyState title="当前检查没有需要修复的项目" />}
                />
                <DetailJson title="查看完整修复计划" value={plan} />
                {applyUncertain ? (
                  <p className="rounded-none bg-amber-50 p-3 text-sm leading-6 text-amber-800">
                    本次修复的最终结果尚未确认。可在操作中心查询已接受的任务，或手动重试原请求。重试保留原配置版本与幂等标识，已接受的请求会返回原操作。
                  </p>
                ) : (
                  !planValid && (
                    <p className="text-sm text-rose-600">实例或配置已变化，请重新生成计划。</p>
                  )
                )}
                <div className="flex justify-end">
                  <Button
                    variant="danger"
                    onClick={() => {
                      setConfirmOpen(true);
                      setAcknowledged(false);
                    }}
                    disabled={
                      !admin ||
                      (!planValid && !applyUncertain) ||
                      !!busy ||
                      plan.planned.length === 0
                    }
                  >
                    <Wrench size={16} />
                    {applyUncertain ? '重试同一次修复' : '审阅并修复漂移'}
                  </Button>
                </div>
              </div>
            )}
            {applyResult && (
              <div className="mt-3 rounded-none border border-slate-200 p-3">
                <div className="mb-3 flex items-center gap-3">
                  <h3 className="text-sm font-semibold">修复结果</h3>
                  <Badge tone={applyResult.status === 'succeeded' ? 'success' : 'danger'}>
                    {applyResult.status === 'succeeded' ? '执行完成' : '执行失败'}
                  </Badge>
                </div>
                {applyResult.result && (
                  <p className="mb-3 text-sm text-slate-600">
                    已完成 {applyResult.result.applied.length} 项，失败{' '}
                    {applyResult.result.failed.length} 项。
                  </p>
                )}
                <a className="mb-2 inline-block text-sm text-[#126577] underline" href={operationHref(applyResult.id)}>查看持久操作</a>
                <DetailJson title="查看已完成、失败与验证结果" value={applyResult.result} />
              </div>
            )}
            <MetaLine meta={host.meta} />
          </Card>
        </>
      ) : !query.loading && !query.error ? (
        <EmptyState title="尚未读取宿主状态" description="连接到网关后即可检查系统资源。" />
      ) : null}
      <ConfirmDialog
        open={confirmOpen}
        title={applyUncertain ? '重试原宿主修复' : '确认修复宿主漂移'}
        description={
          applyUncertain
            ? '重试使用原配置版本与相同幂等标识。已接受的请求返回原操作；尚未接受时仍会检查原基准版本。'
            : '服务端会重新检查并修复当前配置版本的全部所属资源。执行期间可能影响网络，且多项系统命令无法保证整体回滚。'
        }
        danger
        confirmLabel={
          acknowledged ? (applyUncertain ? '确认重试' : '确认修复') : '请先确认影响范围'
        }
        busy={busy === 'apply'}
        confirmDisabled={!admin || !acknowledged || (!planValid && !applyUncertain)}
        onConfirm={apply}
        onClose={() => setConfirmOpen(false)}
      >
        <div className="space-y-2">
          <p className="text-sm text-slate-600">
            预览涉及 {plan?.planned.length ?? 0} 项资源，基准配置版本{' '}
            {plan?.config_generation ?? '—'}。实际执行时会重新检查当前状态。
          </p>
          <label className="flex cursor-pointer items-start gap-3 rounded-none bg-amber-50 p-3 text-sm leading-6 text-amber-900">
            <Checkbox
              checked={acknowledged}
              onChange={(event) => setAcknowledged(event.target.checked)}
              className="mt-1"
            />
            我已审阅计划，确认修复范围与网络影响，并允许修改宿主资源。
          </label>
          {!planValid && !applyUncertain && (
            <p className="text-sm text-rose-600">计划已失效，请关闭并重新预览。</p>
          )}
        </div>
      </ConfirmDialog>
    </div>
  );
}
