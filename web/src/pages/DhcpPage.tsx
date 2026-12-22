import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { ListFilter, RefreshCw, ShieldBan } from 'lucide-react';
import type { Query, System } from '../api/types';
import {
  Badge,
  Button,
  Card,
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
import { useCollection, useQuery } from '../hooks/useQuery';
import {
  CollectionView,
  MutationStatus,
  ReadOnlyHint,
  StatTile,
  counter,
  dateLabel,
} from './ServiceUi';
import type { DhcpLease } from './serviceTypes';

const kindLabels = { lease: '有效租约', reservation: '未领用的静态保留', guard: '撤销保护' };

function leaseKey(row: DhcpLease) {
  return JSON.stringify([row.lan_id, row.kind, row.ip, row.mac, row.lease_id]);
}

function LeaseTrafficLink({ row }: { row: DhcpLease }) {
  const search = new URLSearchParams({ ip: row.ip });
  if (row.lan_id) search.set('lan', row.lan_id);
  return <Link className="inline-flex min-h-8 items-center font-semibold text-[#126577] hover:underline"
    to={{ pathname: '/traffic', search: search.toString() }}>查看此 IP 流量</Link>;
}

export default function DhcpPage() {
  const { connection, client } = useGateway();
  const admin = connection.role === 'admin';
  const [filters, setFilters] = useState<Query>({ limit: 100 });
  const [draft, setDraft] = useState({ lan: '', mac: '', ip: '', kind: '', limit: '100' });
  const list = useCollection<DhcpLease>('/dhcp/leases', filters, {
    eventFamilies: ['dhcp', 'config'],
  });
  const system = useQuery<System>('/system', undefined, { eventFamilies: ['config'] });
  const [revoking, setRevoking] = useState<DhcpLease | null>(null);
  const mutation = useServiceMutation();
  const pools = list.data?.pools ?? (list.data?.pool ? [list.data.pool] : []);
  const networks = system.data?.interfaces.lans ?? [];
  const lanNames = networks.length
    ? networks.map((lan) => lan.lan_id)
    : pools.flatMap((pool) => typeof pool.lan_id === 'string' ? [pool.lan_id] : []);
  const disabledLans = networks.filter((lan) => lan.dhcp_enabled === false);
  const pool = pools.length === 1 ? pools[0] : null;
  function poolTotal(field: string) {
    if (!pools.length) return undefined;
    return pools.reduce((sum, item) => {
      const value = item[field];
      return sum + (typeof value === 'number' ? value : 0);
    }, 0);
  }
  const canRevoke = (row: DhcpLease) =>
    admin && row.kind === 'lease' && row.can_revoke && !row.static_binding && Boolean(row.lease_id);
  useEffect(() => {
    setRevoking(null);
  }, [client]);

  function applyFilters(event: FormEvent) {
    event.preventDefault();
    setFilters({
      limit: Number(draft.limit),
      lan: draft.lan || undefined,
      mac: draft.mac.trim() || undefined,
      ip: draft.ip.trim() || undefined,
      kind: draft.kind || undefined,
    });
  }
  async function revokeLease() {
    if (!revoking || !canRevoke(revoking) || mutation.busy) return;
    const result = await mutation.run(
      {
        method: 'DELETE',
        path: `/dhcp/leases/${encodeURIComponent(revoking.mac)}`,
        query: { lan: revoking.lan_id, expected_lease_id: revoking.lease_id },
      },
      list.refresh,
    );
    if (result) setRevoking(null);
  }

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <PageHeader
        eyebrow="网络服务"
        title="设备与 DHCP 租约"
        description="按 LAN、IP 或 MAC 查找设备，核对地址和租约。"
        actions={
          <>
            <ReadOnlyHint />
            <Button variant="secondary" disabled={list.loading} onClick={list.refresh}>
              <RefreshCw className="size-4" />
              刷新
            </Button>
          </>
        }
      />
      {disabledLans.length > 0 && (
        <Card
          title={disabledLans.length === networks.length ? "DHCP 未启用" : "部分 LAN 未启用 DHCP"}
          description="这些 LAN 仍可通过静态配置或其他 DHCP 服务器使用网关。"
        >
          <ul className="flex flex-wrap gap-2 text-sm text-slate-600">
            {disabledLans.map((lan) => (
              <li key={lan.lan_id} className="max-w-full break-all">{lan.lan_id}</li>
            ))}
          </ul>
        </Card>
      )}
      <div className="order-last min-w-0 space-y-3 sm:order-none">
        <div className="grid grid-cols-2 gap-2 xl:grid-cols-4">
          <StatTile
            label="地址池容量"
            value={poolTotal('size')}
            hint={
              typeof pool?.start === 'string' && typeof pool?.end === 'string'
                ? `${pool.start} – ${pool.end}`
                : pools.length > 1 ? `${pools.length} 个 LAN 地址池` : '从网关读取地址池'
            }
          />
          <StatTile label="动态租约" value={poolTotal('active_dynamic')} hint="当前地址池中的动态分配" />
          <StatTile
            label="不可用地址"
            value={poolTotal('unavailable_unique_ips')}
            hint="按 IP 去重，包含保留与撤销保护"
          />
          <StatTile
            label="撤销保护"
            value={poolTotal('held_by_guards')}
            hint="保护期间地址不会分配给其他客户端"
          />
        </div>
        {pools.length > 1 && (
          <Card title="LAN 地址池">
            <DataTable
              rows={pools}
              rowKey={(row) => String(row.lan_id)}
              columns={[
                { key: 'lan', label: 'LAN', render: (row) => String(row.lan_id ?? '—') },
                { key: 'range', label: '地址范围', render: (row) => `${row.start} – ${row.end}` },
                { key: 'size', label: '容量', render: (row) => counter(row.size) },
                { key: 'active', label: '动态租约', render: (row) => counter(row.active_dynamic) },
                { key: 'guards', label: '撤销保护', render: (row) => counter(row.held_by_guards) },
              ]}
            />
          </Card>
        )}
      </div>
      <MutationStatus mutation={mutation} />
      <Card title="租约与保留地址" description={`本次快照共 ${counter(list.data?.total)} 条记录`}>
        <form
          onSubmit={applyFilters}
          className="mb-3 grid grid-cols-2 items-end gap-2 sm:max-w-2xl"
        >
          <Field label="LAN 网络">
            <Select value={draft.lan} onChange={(e) => setDraft({ ...draft, lan: e.target.value })}>
              <option value="">全部 LAN</option>
              {lanNames.map((name) => <option key={name} value={name}>{name}</option>)}
            </Select>
          </Field>
          <Field label="IP 地址">
            <Input
              value={draft.ip}
              placeholder="精确匹配 IPv4"
              onChange={(e) => setDraft({ ...draft, ip: e.target.value })}
            />
          </Field>
          <div className="col-span-2 flex flex-wrap items-center gap-2">
            <Button type="submit" variant="secondary" disabled={list.loading}>
              <ListFilter className="size-4" />应用筛选
            </Button>
            {Object.keys(filters).some((key) => key !== 'limit' && Boolean(filters[key])) || filters.limit !== 100 ? (
              <Button variant="ghost" onClick={() => {
                setDraft({ lan: '', mac: '', ip: '', kind: '', limit: '100' }); setFilters({ limit: 100 });
              }}>清除筛选</Button>
            ) : null}
          </div>
          <details className="col-span-2 border-t border-slate-200 pt-1">
            <summary className="min-h-8 cursor-pointer py-2 text-xs font-semibold text-[#126577]">更多筛选（MAC、类型、每页条数）</summary>
            <div className="mb-2 grid gap-2 sm:grid-cols-3">
              <Field label="MAC 地址">
                <Input
                  value={draft.mac}
                  placeholder="aa:bb:cc:dd:ee:ff"
                  onChange={(e) => setDraft({ ...draft, mac: e.target.value })}
                />
              </Field>
              <Field label="记录类型">
                <Select
                  value={draft.kind}
                  onChange={(e) => setDraft({ ...draft, kind: e.target.value })}
                >
                  <option value="">全部类型</option>
                  <option value="lease">有效租约</option>
                  <option value="reservation">未领用的静态保留</option>
                  <option value="guard">撤销保护</option>
                </Select>
              </Field>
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
            </div>
            <Button type="submit" variant="secondary" disabled={list.loading}>
              <ListFilter className="size-4" />应用更多筛选
            </Button>
          </details>
        </form>
        <CollectionView state={list}>
          <div className="md:hidden">
            {list.data?.items.length ? (
              <ul aria-label="设备租约" className="divide-y divide-slate-200 border-y border-slate-200">
                {list.data.items.map((row) => (
                  <li key={leaseKey(row)} className="py-2">
                    <details>
                      <summary className="cursor-pointer marker:text-[#126577]">
                        <span className="inline-grid w-[calc(100%-1.5rem)] grid-cols-[minmax(0,1fr)_auto] items-start gap-x-2 gap-y-1 align-top">
                          <span className="break-words text-sm font-semibold text-[#20394c]">{row.hostname || '未提供主机名'}</span>
                          <span className="text-right font-mono text-xs text-[#20394c]">{row.ip}</span>
                          <span className="min-w-0 break-words text-xs text-slate-600">{row.lan_id ?? '默认 LAN'} · {kindLabels[row.kind]}</span>
                          <span className="text-right text-xs text-slate-600">{row.static_binding ? '静态绑定' : ''}</span>
                        </span>
                      </summary>
                      <div className="mt-2 space-y-2 border-l-2 border-slate-200 pl-3 text-xs leading-5 text-slate-700">
                        <p className="break-words">MAC：<span className="font-mono">{row.mac}</span></p>
                        {row.client_id_fingerprint && <p className="break-all">客户端标识：{row.client_id_fingerprint}</p>}
                        <p>分配时间：{dateLabel(row.granted_at)}</p>
                        <p>{row.kind === 'guard' ? '保护至' : '到期'}：{dateLabel(row.kind === 'guard' ? row.hold_until : row.expires_at)}</p>
                        {row.kind === 'lease' && row.hold_until && row.expires_at && Date.parse(row.hold_until) > Date.parse(row.expires_at) &&
                          <p className="text-amber-800">地址保留至 {dateLabel(row.hold_until)}</p>}
                        {row.degraded && <p className="text-amber-800">时钟未校准，保护期限保守计算</p>}
                        <div className="flex flex-wrap items-center gap-2">
                          <LeaseTrafficLink row={row} />
                          {canRevoke(row) && <Button type="button" size="sm" variant="ghost" disabled={mutation.busy} onClick={() => setRevoking(row)}>
                            <ShieldBan className="size-3.5" />撤销租约
                          </Button>}
                        </div>
                      </div>
                    </details>
                  </li>
                ))}
              </ul>
            ) : <EmptyState title="没有匹配的 DHCP 记录" />}
          </div>
          <div className="hidden md:block">
            <DataTable<DhcpLease>
              rows={list.data?.items ?? []}
              rowKey={leaseKey}
              empty={
                <EmptyState
                  title="没有匹配的 DHCP 记录"
                  description="已领用的固定 IP 会与对应租约显示在同一条记录。"
                />
              }
              columns={[

                {
                  key: 'client',
                  label: '客户端',
                  render: (row) => (
                    <div>
                      <p className="font-medium text-slate-900">{row.hostname || '未提供主机名'}</p>
                      <p className="mt-1 font-mono text-xs text-slate-500">{row.mac}</p>
                      <p className="mt-1 text-slate-600">{row.lan_id ?? '默认 LAN'}</p>
                      {row.client_id_fingerprint && (
                        <p
                          className="mt-1 font-mono text-[10px] text-slate-400"
                          title={row.client_id_fingerprint}
                        >
                          客户端标识：{row.client_id_fingerprint}
                        </p>
                      )}
                    </div>
                  ),
                },
                {
                  key: 'ip',
                  label: 'IP 地址',
                  render: (row) => <span className="font-mono text-sm">{row.ip}</span>,
                },
                {
                  key: 'kind',
                  label: '类型',
                  render: (row) => (
                    <div>
                      <Badge
                        tone={
                          row.kind === 'guard'
                            ? 'warning'
                            : row.kind === 'reservation'
                              ? 'info'
                              : 'success'
                        }
                      >
                        {kindLabels[row.kind]}
                      </Badge>
                      {row.kind === 'lease' && row.static_binding && (
                        <p className="mt-1 text-xs text-slate-500">静态绑定租约</p>
                      )}
                      {row.degraded && (
                        <p className="mt-1 text-xs text-amber-700">时钟未校准，保护期限保守计算</p>
                      )}
                    </div>
                  ),
                },
                { key: 'granted', label: '分配时间', render: (row) => dateLabel(row.granted_at) },
                {
                  key: 'expires',
                  label: '到期 / 保护期限',
                  render: (row) => (
                    <div>
                      {dateLabel(row.kind === 'guard' ? row.hold_until : row.expires_at)}
                      {row.kind === 'lease' && row.hold_until && row.expires_at &&
                        Date.parse(row.hold_until) > Date.parse(row.expires_at) && (
                        <p className="mt-1 text-xs text-amber-700">
                          地址保留至 {dateLabel(row.hold_until)}
                        </p>
                      )}
                      {row.kind === 'guard' && (
                        <p className="mt-1 text-xs text-slate-400">保护期间保留占用</p>
                      )}
                    </div>
                  ),
                },
                {
                  key: 'action',
                  label: '操作',
                  render: (row) => <div className="flex flex-wrap items-center gap-2">
                    <LeaseTrafficLink row={row} />
                    {canRevoke(row) ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={mutation.busy}
                        onClick={() => setRevoking(row)}
                      >
                        <ShieldBan className="size-3.5" />
                        撤销租约
                      </Button>
                    ) : (
                      <span className="text-xs text-slate-400">
                        {row.static_binding || row.kind === 'reservation'
                          ? '由配置文件管理'
                          : !admin
                            ? '只读'
                            : '不可撤销'}
                      </span>
                    )}</div>,
                },
              ]}
            />
          </div>
        </CollectionView>
      </Card>
      <ConfirmDialog
        open={Boolean(revoking)}
        title="撤销 DHCP 租约"
        description="服务端将拒绝该租约的后续续租，并保留地址占用至原租约到期后 60 秒。"
        danger
        confirmLabel="确认撤销"
        busy={mutation.busy}
        onClose={() => {
          if (!mutation.busy) setRevoking(null);
        }}
        onConfirm={revokeLease}
      >
        {revoking && (
          <div className="space-y-2">
            <dl className="grid grid-cols-2 gap-3 rounded-none bg-slate-50 p-3 text-sm">
              <dt className="text-slate-500">LAN 网络</dt>
              <dd className="font-medium">{revoking.lan_id ?? '默认 LAN'}</dd>
              <dt className="text-slate-500">客户端</dt>
              <dd className="font-medium">{revoking.hostname || revoking.mac}</dd>
              <dt className="text-slate-500">IP 地址</dt>
              <dd className="font-mono">{revoking.ip}</dd>
              <dt className="text-slate-500">租约身份</dt>
              <dd className="break-all font-mono text-xs">{revoking.lease_id}</dd>
            </dl>
            <p className="text-sm leading-6 text-amber-800">
              撤销不会主动收回客户端已经配置的 IP，也不会隔离客户端网络。
            </p>
            <MutationStatus mutation={mutation} />
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}
