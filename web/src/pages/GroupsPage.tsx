import { useMemo, useState } from 'react';
import { Activity, Check, ChevronRight, Layers3, RefreshCw, RotateCcw } from 'lucide-react';
import type { Group, Query } from '../api/types';
import type { Mutation } from '../api/client';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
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
import HealthcheckResults from './HealthcheckResults';
import { trafficTime, type HealthcheckResult } from './trafficUtils';

const typeLabels: Record<Group['type'], string> = {
  select: '手动选择',
  auto: '自动测速',
  fallback: '故障转移',
  lb: '负载均衡',
};
const resolutionLabels: Record<Group['resolution']['status'], string> = {
  determined: '已确定出口',
  indeterminate: '按新连接分配',
  unavailable: '当前不可用',
  not_applicable: '无需节点',
};

function memberLabel(member: string): string {
  if (member === 'DIRECT') return 'DIRECT · 直连';
  if (member === 'REJECT') return 'REJECT · 拒绝';
  return member;
}

export default function GroupsPage() {
  const { connection } = useGateway();
  const mutation = useServiceMutation();
  const [status, setStatus] = useState('active');
  const [type, setType] = useState('');
  const [name, setName] = useState('');
  const [appliedName, setAppliedName] = useState('');
  const query = useMemo<Query>(
    () => ({ status, type: type || undefined, name: appliedName || undefined, limit: 30 }),
    [status, type, appliedName],
  );
  const collection = useCollection<Group>('/groups', query, {
    eventFamilies: ['selection', 'config', 'health', 'node'],
  });
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const busy = mutation.busyKey;
  const [error, setError] = useState<unknown>(null);
  const [notice, setNotice] = useState('');
  const [checks, setChecks] = useState<HealthcheckResult | null>(null);
  const [checkedGroup, setCheckedGroup] = useState('');
  const [selection, setSelection] = useState<{ group: Group; action: 'select' | 'reset'; member: string } | null>(null);
  const data = collection.data;
  const isAdmin = connection.role === 'admin';

  const latestSelection = selection && data?.items.find((group) =>
    group.name === selection.group.name && group.config_generation === selection.group.config_generation);
  const canApply = Boolean(selection && latestSelection && isAdmin && data && !busy &&
    !collection.loading && !collection.snapshotExpired && !data.meta.updating && latestSelection.status === 'active' &&
    latestSelection.selection_revision != null &&
    latestSelection.selection_revision === selection.group.selection_revision &&
    latestSelection.config_generation === data.meta.config_generation &&
    (selection.action === 'reset' ? latestSelection.selected_source === 'api' : latestSelection.members.includes(selection.member)));

  async function act(group: Group, action: 'select' | 'reset' | 'check', confirmedMember?: string) {
    if (!data || busy || !isAdmin || data.meta.updating || group.status !== 'active') return;
    if (group.config_generation !== data.meta.config_generation) return;
    if (action !== 'check' && group.selection_revision == null) return;
    setError(null);
    setNotice('');
    const path = `/groups/${encodeURIComponent(group.name)}`;
    const member = confirmedMember ?? drafts[`${group.config_generation}:${group.name}`] ?? group.selected ?? group.default;
    if (action === 'select' && (!member || !group.members.includes(member))) {
      setError(new Error('请选择当前策略组中的有效成员。'));
      return;
    }
    let request: Mutation;
    if (action === 'check') {
      request = {
        method: 'POST', path: `${path}/healthcheck`,
        body: { expected_generation: data.meta.config_generation },
      };
    } else if (action === 'reset') {
      request = {
        method: 'DELETE', path: `${path}/selection`,
        query: {
          expected_generation: data.meta.config_generation,
          expected_selection_revision: group.selection_revision,
        },
      };
    } else {
      request = {
        method: 'PUT', path: `${path}/selection`,
        body: {
          member, expected_generation: data.meta.config_generation,
          expected_selection_revision: group.selection_revision,
        },
      };
    }
    await mutation.run<HealthcheckResult>(request, (operation) => {
      if (action === 'check') {
        setChecks(operation.result);
        setCheckedGroup(group.name);
      } else if (action === 'reset') {
        setNotice(`已恢复「${group.name}」的配置默认选择。`);
        setDrafts((current) => {
          const next = { ...current };
          delete next[`${group.config_generation}:${group.name}`];
          return next;
        });
      } else {
        setNotice(`「${group.name}」已选择「${member}」，新连接将使用该选择。`);
      }
      collection.refresh();
    }, `${group.name}:${action}`);
  }

  return (
    <div className="space-y-3">
      <PageHeader
        eyebrow="流量路由"
        title="策略组"
        description="查看实际选择与出口解析，控制新连接直连、代理或拒绝。"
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
        <form
          className="grid items-end gap-2 sm:grid-cols-2 xl:grid-cols-[180px_180px_minmax(0,1fr)_auto]"
          onSubmit={(event) => {
            event.preventDefault();
            setAppliedName(name.trim());
          }}
        >
          <Field label="生命周期">
            <Select value={status} onChange={(event) => setStatus(event.target.value)}>
              <option value="active">当前生效</option>
              <option value="draining">旧版本排空中</option>
            </Select>
          </Field>
          <Field label="组类型">
            <Select value={type} onChange={(event) => setType(event.target.value)}>
              <option value="">全部类型</option>
              {Object.entries(typeLabels).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="策略组名称">
            <Input
              value={name}
              placeholder="输入策略组名称"
              aria-describedby="group-name-search-hint"
              onChange={(event) => setName(event.target.value)}
            />
          </Field>
          <Button type="submit" variant="secondary">
            查询
          </Button>
          <p id="group-name-search-hint" className="control-hint col-span-full mt-0">按完整名称精确查询</p>
        </form>
      </Card>
      {!isAdmin && <p className="text-sm text-slate-500">当前为只读账户，可查看策略和状态。</p>}
      {data?.meta.updating && (
        <div className="rounded-none border border-amber-200 bg-amber-50 px-3 py-3 text-sm text-amber-800">
          配置正在发布，暂时无法修改选择或启动测速。
        </div>
      )}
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
          网关已有新的变更。当前页保留原快照，刷新可读取最新选择和健康状态。
        </p>
      )}
      {collection.loading && !data && (
        <Card>
          <p className="text-sm text-slate-500">正在读取策略组…</p>
        </Card>
      )}
      {data && data.items.length === 0 && (
        <Card>
          <EmptyState
            title="没有匹配的策略组"
            description="调整筛选条件，或在服务端配置文件中定义策略组。"
          />
        </Card>
      )}
      <div className="grid gap-3 2xl:grid-cols-2">
        {data?.items.map((group) => {
          const key = `${group.config_generation}:${group.name}`;
          const writable =
            isAdmin &&
            group.status === 'active' &&
            !data.meta.updating &&
            !collection.loading && !collection.snapshotExpired &&
            group.config_generation === data.meta.config_generation &&
            !busy;
          const selectable =
            writable && group.type === 'select' && group.selection_revision != null;
          const selected = drafts[key] ?? group.selected ?? group.default ?? '';
          return (
            <Card
              key={key}
              title={
                <span className="flex items-center gap-2">
                  <Layers3 size={17} className="text-[#16838d]" />
                  <span className="break-all">{group.name}</span>
                </span>
              }
              action={
                <Badge tone={group.status === 'active' ? 'info' : 'warning'}>
                  {group.status === 'active' ? '生效中' : '排空中'}
                </Badge>
              }
            >
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <Badge>{typeLabels[group.type]}</Badge>
                <span className="font-mono text-[10px] text-slate-500">配置版本 {group.config_generation}</span>
                {group.listen_port != null && (
                  <span className="font-mono text-[10px] text-slate-500">监听端口 {group.listen_port}</span>
                )}
              </div>
              <div className="grid grid-cols-2 divide-x divide-[#dce4e9] border-y border-[#dce4e9] bg-[#f7f9fa] py-2">
                <div className="px-2">
                  <p className="text-[10px] text-slate-500">代理会话</p>
                  <p className="console-number mt-0.5 text-lg font-semibold text-[#20394c]">
                    {group.proxy_sessions_open.toLocaleString('zh-CN')}
                  </p>
                </div>
                <div className="px-2">
                  <p className="text-[10px] text-slate-500">FLOW 观察 · 近似</p>
                  <p className="console-number mt-0.5 text-lg font-semibold text-[#20394c]">
                    {group.flow_observations.count?.toLocaleString('zh-CN') ?? '—'}
                  </p>
                </div>
              </div>
              <div className="mt-2 border border-[#dce4e9] bg-[#fbfcfd] px-2.5 py-2">
                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <span className="text-slate-500">当前解析</span>
                  <ChevronRight size={13} className="text-slate-400" />
                  <span className="font-semibold text-[#20394c]">
                    {group.resolution.target
                      ? memberLabel(group.resolution.target.name)
                      : group.resolution.status === 'determined'
                        ? group.resolution.node
                        : resolutionLabels[group.resolution.status]}
                  </span>
                </div>
                {group.resolution.status === 'indeterminate' && (
                  <p className="mt-1 break-words text-[10px] text-slate-500">
                    候选出口：{group.resolution.candidates.map(memberLabel).join('、') || '无'}
                    {group.strategy === 'round-robin' || group.resolution.reason === 'nested_group_depends_on_future_sessions'
                      ? '；由下一条连接的轮询结果决定。'
                      : '；需要连接来源和目的信息才能确定。'}
                  </p>
                )}
                {group.resolution.status === 'unavailable' && (
                  <p className="mt-1 text-[10px] text-rose-700">
                    当前选择无法解析到可用出口，请检查成员健康状态。
                  </p>
                )}
              </div>
              <div className="mt-2 flex flex-wrap gap-2">
                {group.members.map((member) => (
                  <span
                    key={member}
                    className={`inline-flex max-w-full items-center gap-1 rounded-none border px-2 py-1 text-xs ${group.selected === member ? 'border-cyan-200 bg-cyan-50 font-medium text-[#126577]' : 'border-slate-200 text-slate-600'}`}
                  >
                    {group.selected === member && <Check size={12} />}
                    <span className="truncate">{memberLabel(member)}</span>
                  </span>
                ))}
              </div>
              {group.type === 'select' && (
                <div className="mt-2 space-y-3">
                  <p className="text-xs text-slate-500">
                    当前来源：{group.selected_source === 'api' ? 'API 持久选择' : '配置默认'} ·
                    配置默认：{group.default ?? '—'}
                  </p>
                  {isAdmin && group.status === 'active' && (
                    <div className="flex flex-col gap-2 sm:flex-row">
                      <Select
                        aria-label={`选择 ${group.name} 的成员`}
                        value={selected}
                        disabled={!selectable}
                        onChange={(event) =>
                          setDrafts((current) => ({ ...current, [key]: event.target.value }))
                        }
                      >
                        {group.members.map((member) => (
                          <option key={member} value={member}>
                            {memberLabel(member)}
                          </option>
                        ))}
                      </Select>
                      <Button
                        disabled={!selectable || !group.members.includes(selected)}
                        onClick={() => setSelection({ group, action: 'select', member: selected })}
                      >
                        <Check size={14} />
                        {busy === `${group.name}:select` ? '正在切换…' : '应用选择'}
                      </Button>
                      <Button
                        variant="secondary"
                        disabled={!selectable || group.selected_source !== 'api'}
                        onClick={() => setSelection({ group, action: 'reset', member: group.default ?? '' })}
                      >
                        <RotateCcw size={14} />
                        {busy === `${group.name}:reset` ? '正在恢复…' : '恢复默认'}
                      </Button>
                    </div>
                  )}
                </div>
              )}
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-[#dce4e9] pt-2">
                <p className="text-[10px] text-slate-500">
                  {group.status === 'draining'
                    ? `排空截止：${trafficTime(group.drain_deadline)}`
                    : '选择只影响新连接；组测速包含直连与代理节点，REJECT 无需测速。'}
                </p>
                {isAdmin && group.status === 'active' && (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={!writable}
                    onClick={() => void act(group, 'check')}
                  >
                    <Activity size={14} />
                    {busy === `${group.name}:check` ? '正在测速…' : '组测速'}
                  </Button>
                )}
              </div>
            </Card>
          );
        })}
      </div>
      <HealthcheckResults result={checks} title={`「${checkedGroup}」测速结果`} />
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
      <ConfirmDialog open={selection !== null}
        title={selection?.action === 'reset' ? '恢复策略组默认选择？' : '切换策略组出口？'}
        description="仅影响之后匹配此策略组的新连接，不会把现有连接迁移到新出口。"
        confirmLabel="确认更改策略" danger={selection?.member === 'REJECT'}
        confirmDisabled={!canApply} busy={!!busy} onClose={() => setSelection(null)}
        onConfirm={() => {
          if (!selection || !latestSelection || !canApply) return;
          setSelection(null);
          void act(latestSelection, selection.action, selection.member);
        }}>
        {selection && <div className="space-y-2 break-words bg-slate-50 p-3 text-sm">
          <p>策略组：<strong>{selection.group.name}</strong></p>
          <p>当前选择：{selection.group.selected ? memberLabel(selection.group.selected) : '未指定'}</p>
          <p>新选择：<strong>{selection.member ? memberLabel(selection.member) : '服务端配置默认'}</strong></p>
          {!canApply && <p className="text-amber-800">快照正在刷新或配置、选择已变化，请重新查看后再操作。</p>}
        </div>}
      </ConfirmDialog>
    </div>
  );
}
