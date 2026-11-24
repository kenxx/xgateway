import { useEffect, useRef, useState } from 'react';
import { Check, FileCheck2, FileText, RefreshCw, ShieldCheck } from 'lucide-react';
import type { Candidate, Config, Json, Operation } from '../api/types';
import { OperationUnavailable } from '../api/client';
import { useGateway } from '../hooks/useGateway';
import { useQuery } from '../hooks/useQuery';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DataTable,
  EmptyState,
  ErrorState,
  MetaLine,
  PageHeader,
} from '../components';
import { dateTime, DetailJson, objectValue, scalar, uncertainWrite } from './controlHelpers';

function Changes({ value }: { value: Json | undefined }) {
  const change = objectValue(value);
  const names: Record<string, string> = { added: '新增', removed: '移除', changed: '修改' };
  return (
    <div className="space-y-3">
      {Object.entries(names).map(([key, label]) => (
        <div key={key} className="flex flex-wrap items-start gap-2 text-sm">
          <span className="w-10 shrink-0 pt-0.5 text-slate-500">{label}</span>
          {Array.isArray(change[key]) && change[key].length > 0 ? (
            change[key].map((name, index) => (
              <Badge key={`${scalar(name)}-${index}`} tone={key === 'removed' ? 'warning' : 'info'}>
                {scalar(name)}
              </Badge>
            ))
          ) : (
            <span className="text-slate-400">无</span>
          )}
        </div>
      ))}
    </div>
  );
}

export default function ConfigPage() {
  const { client, connection, execute, operations } = useGateway();
  const activeClient = useRef(client);
  activeClient.current = client;
  const query = useQuery<Config>('/config', undefined, { eventFamilies: ['config', 'selection'] });
  const [candidate, setCandidate] = useState<Candidate | null>(null);
  const [candidateInstance, setCandidateInstance] = useState<string | null>(null);
  const [validateOperation, setValidateOperation] = useState<string | null>(null);
  const [validateUnavailable, setValidateUnavailable] = useState(false);
  const [busy, setBusy] = useState<'validate' | 'reload' | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [reloadResult, setReloadResult] = useState<Operation | null>(null);
  const [reloadUncertain, setReloadUncertain] = useState(false);
  const [now, setNow] = useState(Date.now());
  const admin = connection.role === 'admin';
  const config = query.data;

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    setCandidate(null);
    setCandidateInstance(null);
    setValidateOperation(null);
    setValidateUnavailable(false);
    setConfirmOpen(false);
    setReloadResult(null);
    setReloadUncertain(false);
    setError(null);
    setBusy(null);
  }, [connection.endpoint, connection.actor, connection.status]);
  useEffect(() => {
    if (!validateOperation) return;
    const operation = operations.find((item) => item.id === validateOperation);
    if (operation?.status === 'succeeded' && operation.result) {
      setCandidate(operation.result as Candidate);
    }
  }, [operations, validateOperation]);

  const expires = candidate ? Date.parse(candidate.expires_at) : NaN;
  const expired = !!candidate && (!Number.isFinite(expires) || now >= expires);
  const conflict =
    !!candidate &&
    (!config ||
      candidate.base_generation !== config.config_generation ||
      candidateInstance !== config.meta.instance_id);
  const canSubmit =
    admin &&
    !!candidate &&
    !busy &&
    (reloadUncertain ||
      (!candidate.restart_required && !expired && !conflict && !config?.meta.updating));

  async function validate(startNew = false) {
    if (!config || !admin || busy) return;
    const requestedClient = client;
    setBusy('validate');
    setError(null);
    setCandidate(null);
    setReloadResult(null);
    setValidateOperation(null);
    setValidateUnavailable(false);
    setReloadUncertain(false);
    setCandidateInstance(config.meta.instance_id);
    try {
      const operation = await execute<Candidate>({
        method: 'POST',
        path: '/config/validate',
        body: {},
      }, startNew);
      if (activeClient.current !== requestedClient) return;
      setValidateOperation(operation.id);
      if (operation.status === 'succeeded' && operation.result) setCandidate(operation.result);
    } catch (failure) {
      if (activeClient.current === requestedClient) {
        setError(failure);
        setValidateUnavailable(failure instanceof OperationUnavailable);
      }
    } finally {
      if (activeClient.current === requestedClient) setBusy(null);
    }
  }

  async function reload() {
    if (!candidate || !canSubmit) return;
    const requestedClient = client;
    setBusy('reload');
    setError(null);
    setValidateOperation(null);
    try {
      const operation = await execute({
        method: 'POST',
        path: '/config/reload',
        body: {
          candidate_id: candidate.candidate_id,
          expected_generation: candidate.base_generation,
        },
        idempotencyKey: `reload-${candidate.candidate_id}`,
      });
      if (activeClient.current !== requestedClient) return;
      setReloadResult(operation);
      setCandidate(null);
      setReloadUncertain(false);
      setConfirmOpen(false);
      query.refresh();
    } catch (failure) {
      if (activeClient.current !== requestedClient) return;
      setError(failure);
      setReloadUncertain(uncertainWrite(failure));
      if (!uncertainWrite(failure)) setCandidate(null);
      setConfirmOpen(false);
      query.refresh();
    } finally {
      if (activeClient.current === requestedClient) setBusy(null);
    }
  }

  const overrideRows = config
    ? Object.entries(config.persistent_overrides).map(([name, value]) => ({
        name,
        member: objectValue(value).member,
        revision: objectValue(value).revision,
      }))
    : [];
  const sections: Record<string, string> = {
    lans: 'LAN 网络与 DHCP',
    lan: 'LAN 网络',
    wan: 'WAN 网络',
    dns: 'DNS 设置',
    dhcp: 'DHCP 设置',
    routing: '策略路由',
    proxy: '代理监听',
    flow: '连接生命周期',
    api: '管理 API',
  };

  return (
    <div className="space-y-3">
      <PageHeader
        title="配置管理"
        eyebrow="配置与变更"
        description="审阅当前生效配置，准备并提交服务器上的配置变更。"
        actions={
          <Button variant="secondary" onClick={query.refresh} disabled={query.loading}>
            <RefreshCw size={16} />
            刷新
          </Button>
        }
      />
      {query.error != null && <ErrorState error={query.error} onRetry={query.refresh} />}
      {error != null && <ErrorState error={error} />}
      {validateUnavailable && admin && (
        <Button variant="secondary" disabled={Boolean(busy)} onClick={() => void validate(true)}>
          发起新的配置校验
        </Button>
      )}
      {config ? (
        <>
          <div className="grid gap-3 sm:grid-cols-3">
            <Card>
              <p className="text-[11px] text-slate-500">当前配置版本</p>
              <p className="console-number mt-1 text-xl font-semibold text-[#20394c]">
                {config.config_generation}
              </p>
              <p className="mt-1 text-[10px] text-slate-500">加载于 {dateTime(config.loaded_at)}</p>
            </Card>
            <Card>
              <p className="text-[11px] text-slate-500">服务器源文件</p>
              <div className="mt-2">
                <Badge
                  tone={
                    config.source_changed === true
                      ? 'warning'
                      : config.source_changed === false
                        ? 'success'
                        : 'neutral'
                  }
                >
                  {config.source_changed === true
                    ? '存在待提交变更'
                    : config.source_changed === false
                      ? '与生效配置相同'
                      : '尚未确认'}
                </Badge>
              </div>
            </Card>
            <Card>
              <p className="text-[11px] text-slate-500">依赖文件</p>
              <div className="mt-2">
                <Badge
                  tone={
                    config.dependency_changed === true
                      ? 'warning'
                      : config.dependency_changed === false
                        ? 'success'
                        : 'neutral'
                  }
                >
                  {config.dependency_changed === true
                    ? '存在待提交变更'
                    : config.dependency_changed === false
                      ? '与生效依赖相同'
                      : '尚未确认'}
                </Badge>
              </div>
            </Card>
          </div>
          {config.source_error && (
            <div className="rounded-none border border-amber-200 bg-amber-50 p-3 text-sm text-amber-800">
              源文件检查未完成：{config.source_error}
            </div>
          )}
          <Card
            title="准备配置候选"
            description="先在服务器修改配置文件，再校验并检查差异。校验只读取服务器已配置的路径。"
            action={
              <Button
                onClick={() => void validate()}
                disabled={!admin || !!busy || reloadUncertain || config.meta.updating}
              >
                <FileCheck2 size={16} />
                {busy === 'validate' ? '正在准备…' : '校验服务器配置'}
              </Button>
            }
          >
            <ol className="grid gap-3 sm:grid-cols-3">
              {[
                ['1', '修改服务器配置', '配置文件与依赖保留在服务器'],
                ['2', '准备候选并审阅', '查看节点、规则与结构变更'],
                ['3', '确认后生效', '使用候选 ID 与配置版本提交'],
              ].map(([step, title, detail]) => (
                <li key={step} className="flex gap-3 rounded-none bg-slate-50 p-3">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-none bg-white text-sm font-semibold text-[#126577] ring-1 ring-slate-200">
                    {step}
                  </span>
                  <div>
                    <p className="text-sm font-medium text-slate-800">{title}</p>
                    <p className="mt-1 text-xs leading-5 text-slate-500">{detail}</p>
                  </div>
                </li>
              ))}
            </ol>
            {!admin && (
              <p className="mt-2 text-sm text-slate-500">
                当前凭证为只读，配置校验与提交需要管理员权限。
              </p>
            )}
          </Card>
          {candidate && (
            <Card
              title={
                <span className="flex items-center gap-2">
                  <FileText size={18} />
                  配置候选
                </span>
              }
              description={`基于配置版本 ${candidate.base_generation}，有效期至 ${dateTime(candidate.expires_at)}`}
              action={
                <Badge
                  tone={
                    candidate.restart_required
                      ? 'warning'
                      : expired || conflict
                        ? 'danger'
                        : 'success'
                  }
                >
                  {candidate.restart_required
                    ? '需要重启'
                    : expired
                      ? '候选已过期'
                      : conflict
                        ? '基准已变化'
                        : '可热更新'}
                </Badge>
              }
            >
              <div className="grid gap-3 lg:grid-cols-2">
                {candidate.diff.lans && (
                  <div className="rounded-none border border-slate-200 p-3">
                    <h3 className="mb-3 text-sm font-medium">LAN 网络与 DHCP 变更</h3>
                    <Changes value={candidate.diff.lans} />
                  </div>
                )}
                <div className="rounded-none border border-slate-200 p-3">
                  <h3 className="mb-3 text-sm font-medium">节点变更</h3>
                  <Changes value={candidate.diff.nodes} />
                </div>
                <div className="rounded-none border border-slate-200 p-3">
                  <h3 className="mb-3 text-sm font-medium">代理组变更</h3>
                  <Changes value={candidate.diff.groups} />
                </div>
              </div>
              <div className="my-5 flex flex-wrap gap-x-8 gap-y-3 text-sm text-slate-600">
                <span>
                  规则数量：{scalar(objectValue(candidate.diff.rules).before_count)} →{' '}
                  {scalar(objectValue(candidate.diff.rules).after_count)}
                </span>
                <span>DNS 映射重新归类：{scalar(candidate.diff.dns_ip_reclassification)}</span>
                <span>宿主结构变化：{scalar(objectValue(candidate.diff.host).changed)}</span>
              </div>
              {candidate.diagnostics.length > 0 && (
                <div className="mb-2 space-y-2">
                  {candidate.diagnostics.map((diagnostic, index) => (
                    <div key={index} className="rounded-none bg-amber-50 p-3 text-sm text-amber-900">
                      <strong>{diagnostic.code}</strong> · {diagnostic.message}
                      {diagnostic.source && (
                        <p className="mt-1 text-xs">
                          {diagnostic.source}
                          {diagnostic.line && `:${diagnostic.line}`}
                          {diagnostic.path && ` · ${diagnostic.path}`}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              )}
              {candidate.restart_required && (
                <div className="mb-2 rounded-none bg-amber-50 p-3 text-sm leading-6 text-amber-800">
                  此候选包含不能热更新的字段，需在服务器安排服务重启。
                  {candidate.restart_fields?.length ? (
                    <p className="mt-1 break-words font-mono text-xs">
                      {candidate.restart_fields.join('、')}
                    </p>
                  ) : null}
                </div>
              )}
              {reloadUncertain ? (
                <p className="mb-2 rounded-none bg-amber-50 p-3 text-sm leading-6 text-amber-800">
                  本次提交的最终结果尚未确认。可在操作中心查询已接受的任务，或手动重试同一次提交；重试使用相同幂等标识，已接受的请求会返回原操作。
                </p>
              ) : (
                (expired || conflict) && (
                  <p className="mb-2 text-sm text-rose-600">
                    {expired
                      ? '候选已过期，请重新校验。'
                      : '实例或生效配置版本已变化，请刷新后重新校验。'}
                  </p>
                )
              )}
              <DetailJson title="查看完整差异与候选摘要" value={candidate} />
              <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
                <p className="break-all font-mono text-xs text-slate-400">
                  {candidate.candidate_id}
                </p>
                <Button onClick={() => setConfirmOpen(true)} disabled={!canSubmit}>
                  <Check size={16} />
                  {reloadUncertain ? '重试同一次提交' : '审阅完成，提交生效'}
                </Button>
              </div>
            </Card>
          )}
          {reloadResult && (
            <Card title="配置提交完成" action={<Badge tone="success">已生效</Badge>}>
              <DetailJson title="查看提交结果" value={reloadResult.result} />
            </Card>
          )}
          <Card
            title={
              <span className="flex items-center gap-2">
                <ShieldCheck size={18} />
                当前生效配置
              </span>
            }
            description="秘密已由服务端脱敏；以下内容来自已提交的配置快照。"
          >
            <div className="grid gap-3 md:grid-cols-2">
              {Object.entries(sections)
                .filter(([key]) => config.config[key] != null &&
                  (!Array.isArray(config.config.lans) || !['lan', 'dhcp'].includes(key)))
                .map(([key, label]) => (
                  <DetailJson key={key} title={label} value={config.config[key]} />
                ))}
            </div>
            <div className="mt-2">
              <DetailJson title="查看完整脱敏配置" value={config.config} />
            </div>
            <MetaLine meta={config.meta} />
          </Card>
          <Card
            title="持久选择覆盖"
            description="通过 API 设置的代理组选择，会在配置重载时保留仍然有效的成员。"
          >
            <DataTable
              rows={overrideRows}
              rowKey={(row) => row.name}
              columns={[
                {
                  key: 'name',
                  label: '代理组',
                  render: (row) => <span className="font-medium">{row.name}</span>,
                },
                { key: 'member', label: '已选成员', render: (row) => scalar(row.member) },
                {
                  key: 'revision',
                  label: '选择修订',
                  render: (row) => <span className="font-mono">{scalar(row.revision)}</span>,
                },
              ]}
              empty={
                <EmptyState
                  title="没有持久选择覆盖"
                  description="当前代理组使用配置中的默认选择或自动策略。"
                />
              }
            />
          </Card>
        </>
      ) : !query.loading && !query.error ? (
        <EmptyState title="尚未读取配置" description="连接到网关后即可查看当前生效配置。" />
      ) : null}
      <ConfirmDialog
        open={confirmOpen}
        title={reloadUncertain ? '重试原配置提交' : '提交配置候选'}
        description={
          reloadUncertain
            ? '将使用原候选、原基准配置版本和相同幂等标识重试。已接受的请求会返回原操作。'
            : '将经过审阅的候选应用到网关。现有连接会按服务端的生命周期策略处理。'
        }
        confirmLabel={reloadUncertain ? '确认重试' : '确认提交'}
        busy={busy === 'reload'}
        confirmDisabled={!canSubmit}
        onConfirm={reload}
        onClose={() => setConfirmOpen(false)}
      >
        {candidate && (
          <div className="space-y-2 rounded-none bg-slate-50 p-3 text-sm">
            <p>
              基准配置版本：<strong>{candidate.base_generation}</strong>
            </p>
            <p className="break-all">
              候选 ID：<span className="font-mono text-xs">{candidate.candidate_id}</span>
            </p>
            <p>有效期至：{dateTime(candidate.expires_at)}</p>
            {!canSubmit && <p className="text-rose-600">候选已不可提交，请关闭并重新校验。</p>}
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}
