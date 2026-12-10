import { useSearchParams } from 'react-router-dom';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ChevronRight, Search } from 'lucide-react';
import type { Query } from '../api/types';
import { aborted } from '../api/client';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ErrorState,
  Field,
  Input,
  JsonView,
  MetaLine,
  Select,
} from '../components';
import { useGateway } from '../hooks/useGateway';
import { targetLabel } from './ServiceUi';
import type { RulePreview } from './serviceTypes';

const scopeLabels: Record<string, string> = {
  ordered_rule_decision: '有序规则判定',
  domain_only: '仅域名预览',
  rule_lookup: 'IP 规则查找',
  packet_preview: '新流数据包预览',
  diagnostic_dns_resolution: '主动 DNS 诊断',
};
const sourceLabels: Record<string, string> = {
  ordered_rules: '有序规则',
  dns_ip: '现有域名映射',
  packet_exception: '数据包例外',
  cidr: 'IP 网段规则',
  default: '默认规则',
};
const actionLabels: Record<string, string> = {
  normal: '按规则目标处理',
  pass_gateway_lan: '放行网关 LAN 地址',
  pass_lan_route: '按系统路由转发 LAN 流量',
  undetermined: '等待完整数据包信息',
  assign_dns_listener: '转交本机 DNS',
  drop_quic: '丢弃代理目标 QUIC',
};
const inputLabels: Record<string, string> = {
  ip: '目的 IPv4',
  client_ip: '客户端 IPv4',
  domain: '域名',
};

export default function RuleMatchPreview() {
  const [params] = useSearchParams();
  return <Preview params={params} key={params.toString()} />;
}
function Preview({ params }: { params: URLSearchParams }) {
  const { client, connection } = useGateway();
  const [draft, setDraft] = useState({
    domain: '',
    ip: params.get('ip') ?? '',
    client_ip: params.get('client_ip') ?? '',
    protocol: params.get('protocol') ?? '',
    dst_port: params.get('dst_port') ?? '',
    resolve: false,
  });
  const [result, setResult] = useState<RulePreview | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController | null>(null);
  const clientRef = useRef(client);
  clientRef.current = client;
  useEffect(() => {
    request.current?.abort();
    setResult(null);
    setError(null);
    setBusy(false);
    setDraft((previous) => ({ ...previous, resolve: false }));
    return () => request.current?.abort();
  }, [client]);

  async function preview(event: FormEvent) {
    event.preventDefault();
    if (!client || busy) return;
    const domain = draft.domain.trim();
    const ip = draft.ip.trim();
    if (!domain && !ip) {
      setError(new Error('请填写域名或目的 IPv4。'));
      return;
    }
    if (draft.resolve && (connection.role !== 'admin' || !domain || ip)) {
      setError(new Error('主动解析需要管理员权限和域名，且不能同时指定目的 IPv4。'));
      return;
    }
    const query: Query = {
      domain: domain || undefined,
      ip: ip || undefined,
      client_ip: draft.client_ip.trim() || undefined,
      protocol: draft.protocol || undefined,
      dst_port: draft.dst_port ? Number(draft.dst_port) : undefined,
      resolve: draft.resolve,
    };
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    const origin = client;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const response = await origin.get<RulePreview>('/rules/match', query, {
        signal: controller.signal,
      });
      if (!controller.signal.aborted && clientRef.current === origin) setResult(response);
    } catch (reason) {
      if (!controller.signal.aborted && clientRef.current === origin && !aborted(reason))
        setError(reason);
    } finally {
      if (!controller.signal.aborted && clientRef.current === origin) setBusy(false);
    }
  }

  return (
    <Card title="规则匹配预览" description="只预览普通规则，不含设备固定出口；现有会话保留创建时的路由。">
      <form onSubmit={(event) => void preview(event)} className="space-y-2">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          <Field label="域名">
            <Input
              value={draft.domain}
              placeholder="example.com"
              onChange={(event) => setDraft({ ...draft, domain: event.target.value })}
            />
          </Field>
          <Field label="目的 IPv4">
            <Input
              value={draft.ip}
              disabled={draft.resolve}
              placeholder="可与域名一起填写"
              onChange={(event) => setDraft({ ...draft, ip: event.target.value })}
            />
          </Field>
          <Field label="客户端 IPv4（可选）" hint="供一致性哈希预览使用">
            <Input
              value={draft.client_ip}
              placeholder="10.88.0.10"
              onChange={(event) => setDraft({ ...draft, client_ip: event.target.value })}
            />
          </Field>
          <Field label="协议（可选）">
            <Select
              value={draft.protocol}
              onChange={(event) => setDraft({ ...draft, protocol: event.target.value })}
            >
              <option value="">不指定</option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </Select>
          </Field>
          <Field label="目的端口（可选）">
            <Input
              type="number"
              min="1"
              max="65535"
              step="1"
              value={draft.dst_port}
              placeholder="443"
              onChange={(event) => setDraft({ ...draft, dst_port: event.target.value })}
            />
          </Field>
          <div className="flex flex-col justify-end gap-3">
            {connection.role === 'admin' && (
              <label className="flex items-center gap-2 text-xs text-slate-500">
                <Checkbox
                  checked={draft.resolve}
                  disabled={busy}
                  onChange={(event) =>
                    setDraft({
                      ...draft,
                      resolve: event.target.checked,
                      ip: event.target.checked ? '' : draft.ip,
                    })
                  }
                />
                主动解析域名（会产生诊断网络请求）
              </label>
            )}
            <Button type="submit" disabled={busy || !client}>
              <Search size={15} />
              {busy ? '正在预览…' : '预览匹配'}
            </Button>
          </div>
        </div>
      </form>
      {error != null && (
        <div className="mt-2">
          <ErrorState error={error} />
        </div>
      )}
      {result && (
        <div className="mt-3 space-y-2 border-t border-slate-100 pt-5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="info">{scopeLabels[result.scope] ?? result.scope}</Badge>
            <span className="text-xs text-slate-500">配置版本 {result.config_generation}</span>
            {result.truncated && <Badge tone="warning">解析结果已截断</Badge>}
          </div>
          {result.scope === 'diagnostic_dns_resolution' ? (
            <>
              <p className="text-xs text-slate-500">
                解析使用独立诊断状态，结果不写入正式 DNS 缓存或连接状态。
              </p>
              {result.answers?.length ? (
                result.answers.map((answer, index) => (
                  <PreviewResult key={`${answer.input.ip ?? ''}:${index}`} result={answer} />
                ))
              ) : (
                <p className="text-sm text-slate-500">诊断未返回可用于判定的 A 记录。</p>
              )}
              {result.diagnostic != null && (
                <details className="rounded-none border border-slate-200 p-3">
                  <summary className="cursor-pointer text-xs text-slate-500">查看诊断详情</summary>
                  <div className="mt-2">
                    <JsonView value={result.diagnostic} />
                  </div>
                </details>
              )}
            </>
          ) : (
            <PreviewResult result={result} />
          )}
          <MetaLine meta={result.meta} />
        </div>
      )}
    </Card>
  );
}

function PreviewResult({ result }: { result: RulePreview }) {
  const incomplete = result.match_status === 'incomplete';
  return (
    <div className="space-y-3 rounded-none border border-slate-200 bg-slate-50 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={incomplete ? 'warning' : 'success'}>
          {incomplete ? '缺少判定信息' : '已确定判定'}
        </Badge>
        {result.input.ip && (
          <span className="font-mono text-xs text-slate-500">{result.input.ip}</span>
        )}
        {result.effective_source && (
          <span className="text-xs text-slate-500">
            来源：{sourceLabels[result.effective_source] ?? result.effective_source}
          </span>
        )}
      </div>
      {incomplete ? (
        <p className="text-sm text-amber-800">
          需要补充{' '}
          {(result.missing_inputs ?? []).map((input) => inputLabels[input] ?? input).join('、') ||
            '目的地址'}
          ，才能排除更早的规则。
          {Boolean(result.blocking_rules?.length) &&
            `待确认规则索引：${result.blocking_rules?.join('、')}。`}
        </p>
      ) : (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-medium text-slate-900">{targetLabel(result.target)}</span>
          <ChevronRight size={14} className="text-slate-400" />
          <span className="text-slate-600">
            {actionLabels[result.post_decision_action ?? 'normal'] ?? result.post_decision_action}
          </span>
        </div>
      )}
      {result.matched && (
        <p className="break-all font-mono text-xs text-slate-600">
          规则 {result.matched.index}：{result.matched.text}
        </p>
      )}
      {result.node_preview && (
        <p className="break-words text-xs text-slate-500">
          出口预览：
          {result.node_preview.target?.type === 'direct'
            ? 'DIRECT · 直连'
            : result.node_preview.target?.type === 'reject'
              ? 'REJECT · 拒绝'
              : result.node_preview.status === 'determined'
                ? (result.node_preview.node ?? '未知')
                : result.node_preview.status === 'indeterminate'
                  ? `${result.node_preview.reason === 'round_robin_depends_on_future_sessions' || result.node_preview.reason === 'nested_group_depends_on_future_sessions' ? '由后续新连接的分配结果决定' : `需要补充 ${result.node_preview.missing_inputs.map((input) => inputLabels[input] ?? input).join('、') || '连接信息'}`}；候选 ${result.node_preview.candidates.join('、') || '无'}`
                  : result.node_preview.status === 'unavailable'
                    ? '当前没有可用出口'
                    : '无需代理节点'}
        </p>
      )}
      {Boolean(result.trace?.length) && (
        <p className="break-words text-xs text-slate-500">
          选择链：
          {result.trace
            ?.map((entry) => `${entry.group}${entry.member ? ` → ${entry.member}` : ''}`)
            .join(' / ')}
        </p>
      )}
    </div>
  );
}
