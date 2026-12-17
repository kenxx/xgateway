import { Tabs } from '../components/Tabs';
import { useEffect, useState, type FormEvent } from 'react';
import { Database, Globe2, ListFilter, RefreshCw, Trash2 } from 'lucide-react';
import type { Query } from '../api/types';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  DataTable,
  EmptyState,
  Field,
  Input,
  PageHeader,
  Select,
} from '../components';
import { useGateway } from '../hooks/useGateway';
import { useServiceMutation } from '../hooks/useServiceMutation';
import { useCollection } from '../hooks/useQuery';
import {
  CollectionView,
  MutationStatus,
  ReadOnlyHint,
  counter,
  dateLabel,
  durationLabel,
  targetLabel,
} from './ServiceUi';
import type { DnsCache, DnsMapping, DnsUpstream } from './serviceTypes';
import DnsUpstreamList from './DnsUpstreamList';

type Tab = 'mappings' | 'cache' | 'upstreams';
type DnsRow = DnsMapping | DnsCache | DnsUpstream;
const tabs = [
  { key: 'mappings', label: '域名映射', icon: Globe2 },
  { key: 'cache', label: '响应缓存', icon: Database },
  { key: 'upstreams', label: 'DNS 上游', icon: ListFilter },
] as const;

export default function DnsPage() {
  const { connection, client } = useGateway();
  const [tab, setTab] = useState<Tab>('mappings');
  const [filters, setFilters] = useState<Query>({ limit: 100 });
  const [draft, setDraft] = useState({
    domain: '',
    ip: '',
    type: '',
    upstream: '',
    conflict: '',
    limit: '100',
  });
  const list = useCollection<DnsRow>(`/dns/${tab}`, filters, { eventFamilies: ['dns', 'config'] });
  const mutation = useServiceMutation();
  const [clearOpen, setClearOpen] = useState(false);
  const [clearDomain, setClearDomain] = useState('');
  const [clearType, setClearType] = useState('');
  const [clearAll, setClearAll] = useState(false);
  const admin = connection.role === 'admin';
  useEffect(() => {
    setClearOpen(false);
    setClearDomain('');
    setClearType('');
    setClearAll(false);
  }, [client]);

  function changeTab(value: Tab) {
    if (value === tab) return;
    setTab(value);
    setFilters({ limit: Number(draft.limit) });
    setDraft((previous) => ({
      ...previous,
      domain: '',
      ip: '',
      type: '',
      upstream: '',
      conflict: '',
    }));
  }
  function applyFilters(event: FormEvent) {
    event.preventDefault();
    const query: Query = { limit: Number(draft.limit) };
    if (tab !== 'upstreams' && draft.domain.trim()) query.domain = draft.domain.trim();
    if (tab === 'mappings') {
      if (draft.ip.trim()) query.ip = draft.ip.trim();
      if (draft.conflict) query.conflict = draft.conflict;
    }
    if (tab === 'cache') {
      if (draft.type.trim()) query.type = draft.type.trim().toUpperCase();
      if (draft.upstream.trim()) query.upstream = draft.upstream.trim();
    }
    setFilters(query);
  }
  async function clearCache() {
    if (!admin || mutation.busy || (!clearAll && !clearDomain.trim())) return;
    const query: Query = clearAll ? { all: true } : { domain: clearDomain.trim() };
    if (!clearAll && clearType.trim()) query.type = clearType.trim().toUpperCase();
    const result = await mutation.run(
      { method: 'DELETE', path: '/dns/cache', query },
      list.refresh,
    );
    if (result) setClearOpen(false);
  }

  return (
    <div className="space-y-3">
      <PageHeader
        eyebrow="网络服务"
        title="DNS"
        description="查看解析映射、响应缓存和上游运行状态。"
        actions={
          <>
            <ReadOnlyHint />
            <Button variant="secondary" onClick={list.refresh} disabled={list.loading}>
              <RefreshCw className="size-4" />
              刷新
            </Button>
            {admin && (
              <Button
                variant="secondary"
                disabled={mutation.busy}
                onClick={() => {
                  setClearDomain('');
                  setClearType('');
                  setClearAll(false);
                  setClearOpen(true);
                }}
              >
                <Trash2 className="size-4" />
                清理缓存
              </Button>
            )}
          </>
        }
      />
      <MutationStatus mutation={mutation} />
      <Tabs label="DNS 资源" items={tabs.map(({ key, label, icon: Icon }) =>
        ({ key, label: <><Icon className="size-4" />{label}</> }))}
        value={tab} onChange={changeTab}>
      {tab === 'upstreams' && (
        <details className="rounded-none border border-slate-200 bg-white p-3 text-sm text-slate-600">
          <summary className="cursor-pointer font-medium text-slate-800">
            上游协议与配置
          </summary>
          <div className="mt-3 space-y-3 leading-6">
            <p>
              servers 支持 udp://、tcp://、tls://（DoT）和 https://（DoH）。显式指定协议后，
              UDP 客户端也可使用 TCP、DoT 或 DoH 上游。裸 IP 保持兼容行为，上游 UDP/TCP
              跟随客户端。
            </p>
            <pre className="overflow-x-auto rounded-none bg-slate-50 p-3 font-mono text-xs leading-6 text-slate-700">
              {`- name: global
  servers:
    - tcp://1.1.1.1:53
    - https://cloudflare-dns.com/dns-query
  via: proxy`}
            </pre>
            <p>
              via 填 DIRECT 或已配置的代理组名。UDP 使用 SS UDP，TCP、DoT 和 DoH 使用 SS TCP。
              名称区分大小写，失败后按配置顺序尝试下一服务器。
            </p>
            <p>
              DIRECT 域名上游及所有 UDP 域名上游需配置 bootstrap，例如 cloudflare-dns.com:
              [1.1.1.1]。经代理的 TCP、DoH、DoT 上游没有 bootstrap 时由 SS 服务端解析域名。
              TLS 使用内置 Mozilla 根证书校验原始域名的证书。
            </p>
            <p className="text-xs text-slate-500">
              在服务器配置文件的 dns.upstreams 中修改，再到“配置管理”校验并提交生效。
            </p>
          </div>
        </details>
      )}
      <Card
        title={tabs.find((item) => item.key === tab)?.label}
        description={`本次快照共 ${counter(list.data?.total)} 条记录`}
      >
        <form
          onSubmit={applyFilters}
          className="mb-3 grid items-end gap-2 sm:grid-cols-2 xl:grid-cols-5"
        >
          {tab !== 'upstreams' && (
            <Field label="域名后缀">
              <Input
                value={draft.domain}
                placeholder="example.com"
                onChange={(e) => setDraft({ ...draft, domain: e.target.value })}
              />
            </Field>
          )}
          {tab === 'mappings' && (
            <>
              <Field label="IP 地址">
                <Input
                  value={draft.ip}
                  placeholder="精确匹配 IPv4"
                  onChange={(e) => setDraft({ ...draft, ip: e.target.value })}
                />
              </Field>
              <Field label="映射冲突">
                <Select
                  value={draft.conflict}
                  onChange={(e) => setDraft({ ...draft, conflict: e.target.value })}
                >
                  <option value="">全部</option>
                  <option value="true">有冲突</option>
                  <option value="false">无冲突</option>
                </Select>
              </Field>
            </>
          )}
          {tab === 'cache' && (
            <>
              <Field label="记录类型">
                <Input
                  value={draft.type}
                  placeholder="如 A、AAAA"
                  onChange={(e) => setDraft({ ...draft, type: e.target.value })}
                />
              </Field>
              <Field label="上游名称">
                <Input
                  value={draft.upstream}
                  placeholder="精确匹配名称"
                  onChange={(e) => setDraft({ ...draft, upstream: e.target.value })}
                />
              </Field>
            </>
          )}
          <Field label="每页条数">
            <Select
              value={draft.limit}
              onChange={(e) => setDraft({ ...draft, limit: e.target.value })}
            >
              <option value="100">100 条</option>
              <option value="250">250 条</option>
              <option value="500">500 条</option>
            </Select>
          </Field>
          <Button type="submit" variant="secondary" disabled={list.loading}>
            <ListFilter className="size-4" />
            应用筛选
          </Button>
        </form>
        <CollectionView state={list}>
          {tab === 'mappings' && (
            <DataTable<DnsMapping>
              rows={(list.data?.items ?? []) as DnsMapping[]}
              rowKey={(row) => row.ip}
              empty={
                <EmptyState
                  title="没有匹配的域名映射"
                  description="映射会在客户端解析 IPv4 地址后出现。"
                />
              }
              columns={[
                {
                  key: 'domain',
                  label: '域名 / IP',
                  render: (row) => (
                    <div>
                      <p className="font-medium text-slate-900">{row.domain ?? '—'}</p>
                      <p className="mt-1 font-mono text-xs text-slate-500">{row.ip}</p>
                    </div>
                  ),
                },
                {
                  key: 'target',
                  label: '路由目标',
                  render: (row) => (
                    <div>
                      <Badge tone="info">{targetLabel(row.target)}</Badge>
                      <p className="mt-1 text-xs text-slate-500">
                        配置代次 {row.config_generation ?? '—'}
                      </p>
                    </div>
                  ),
                },
                {
                  key: 'rule',
                  label: '匹配规则',
                  render: (row) => (
                    <span className="font-mono text-xs" title={row.rule?.text}>
                      {row.rule?.text ?? '归属未知'}
                    </span>
                  ),
                },
                {
                  key: 'ttl',
                  label: '剩余有效期',
                  render: (row) => (
                    <div>
                      {durationLabel(row.ttl_remaining_ms)}
                      <p className="mt-1 text-xs text-slate-400">{dateLabel(row.expires_at)}</p>
                    </div>
                  ),
                },
                {
                  key: 'conflict',
                  label: '映射状态',
                  render: (row) => (
                    <div>
                      <Badge
                        tone={
                          row.conflict
                            ? 'warning'
                            : row.attribution === 'unattributed'
                              ? 'neutral'
                              : 'success'
                        }
                      >
                        {row.conflict
                          ? '覆盖冲突'
                          : row.attribution === 'unattributed'
                            ? '归属未知'
                            : '正常'}
                      </Badge>
                      {row.previous && (
                        <p
                          className="mt-1 text-xs text-slate-500"
                          title={`${row.previous.domain} → ${targetLabel(row.previous.target)}`}
                        >
                          前次：{row.previous.domain}
                        </p>
                      )}
                    </div>
                  ),
                },
              ]}
            />
          )}
          {tab === 'cache' && (
            <DataTable<DnsCache>
              rows={(list.data?.items ?? []) as DnsCache[]}
              rowKey={(row) =>
                JSON.stringify([
                  row.domain,
                  row.type,
                  row.class,
                  row.upstream,
                  row.recursion_desired,
                  row.checking_disabled,
                  row.dnssec_ok,
                  row.edns_present,
                ])
              }
              empty={
                <EmptyState
                  title="没有匹配的响应缓存"
                  description="首次查询和缓存到期时可能暂时没有记录。"
                />
              }
              columns={[
                {
                  key: 'domain',
                  label: '域名',
                  render: (row) => <span className="font-medium text-slate-900">{row.domain}</span>,
                },
                {
                  key: 'type',
                  label: '类型 / 类别',
                  render: (row) => (
                    <div>
                      <Badge>{row.type}</Badge>
                      <span className="ml-2 text-xs text-slate-500">{row.class}</span>
                      <p className="mt-1 text-xs text-slate-400">
                        RD {row.recursion_desired ? '开' : '关'} · CD{' '}
                        {row.checking_disabled ? '开' : '关'} · DO {row.dnssec_ok ? '开' : '关'}
                      </p>
                    </div>
                  ),
                },
                {
                  key: 'answers',
                  label: '应答',
                  render: (row) => (
                    <div className="max-w-sm break-all font-mono text-xs">
                      {row.answers.length
                        ? row.answers.map((answer, index) => <p key={index}>{answer}</p>)
                        : '无应答记录'}
                    </div>
                  ),
                },
                { key: 'upstream', label: '上游', render: (row) => row.upstream },
                {
                  key: 'ttl',
                  label: '剩余有效期',
                  render: (row) => (
                    <div>
                      {durationLabel(row.ttl_remaining_ms)}
                      <p className="mt-1 text-xs text-slate-400">{dateLabel(row.expires_at)}</p>
                    </div>
                  ),
                },
              ]}
            />
          )}
          {tab === 'upstreams' && (
            <DnsUpstreamList rows={(list.data?.items ?? []) as DnsUpstream[]} />
          )}
        </CollectionView>
      </Card>
      <p className="text-xs leading-5 text-slate-400">
        域名映射解释最近一次解析，不代表已有连接的固定路由。清理响应缓存后，下一次客户端查询会按当前策略重新解析。
      </p>
      </Tabs>
      <ConfirmDialog
        open={clearOpen}
        title="清理 DNS 响应缓存"
        description="操作不会移除域名映射或断开现有连接。"
        danger
        confirmLabel={clearAll ? "确认清理全部缓存" : "确认清理"}
        confirmDisabled={!clearAll && !clearDomain.trim()}
        busy={mutation.busy}
        onClose={() => {
          if (!mutation.busy) setClearOpen(false);
        }}
        onConfirm={clearCache}
      >
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-sm">
            <Checkbox
              disabled={mutation.busy}
              checked={clearAll}
              onChange={(e) => setClearAll(e.target.checked)}
            />
            清理全部域名及记录类型
          </label>
          <Field label="精确域名" hint="这里是精确匹配，和列表中的后缀筛选不同。">
            <Input
              disabled={clearAll || mutation.busy}
              value={clearDomain}
              onChange={(e) => setClearDomain(e.target.value)}
              placeholder="example.com"
              required={!clearAll}
            />
          </Field>
          <Field label="记录类型（可选）">
            <Input
              disabled={clearAll || mutation.busy}
              value={clearType}
              onChange={(e) => setClearType(e.target.value)}
              placeholder="留空清理所有记录类型"
            />
          </Field>
          {clearAll && <p className="text-sm font-semibold text-rose-800">范围：所有域名、所有记录类型。</p>}
          {!clearAll && clearDomain.trim() && <p className="break-words text-sm text-slate-700">
            范围：{clearDomain.trim()} · {clearType.trim().toUpperCase() || '所有记录类型'}
          </p>}
          {!clearAll && !clearDomain.trim() && (
            <p className="text-xs text-amber-700">请填写精确域名，或勾选清理全部域名。</p>
          )}
          <MutationStatus mutation={mutation} />
        </div>
      </ConfirmDialog>
    </div>
  );
}
