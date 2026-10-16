import { Badge, EmptyState } from '../components';
import { counter, dateLabel } from './ServiceUi';
import type { DnsUpstream } from './serviceTypes';

function protocolLabel(address: string) {
  address = address.toLowerCase();
  if (address.startsWith('udp://')) return 'UDP';
  if (address.startsWith('tcp://')) return 'TCP';
  if (address.startsWith('tls://') || address.startsWith('dot://')) return 'DoT';
  if (address.startsWith('https://')) return 'DoH';
  return 'UDP / TCP（兼容）';
}

export default function DnsUpstreamList({ rows }: { rows: DnsUpstream[] }) {
  if (!rows.length)
    return <EmptyState title="没有 DNS 上游" description="上游由网关的配置文件定义。" />;
  return (
    <div className="space-y-4">
      {rows.map((row) => (
        <section key={row.name} className="overflow-hidden rounded-xl border border-slate-200">
          <div className="flex items-center justify-between gap-3 bg-slate-50 px-4 py-3">
            <h3 className="text-sm font-semibold text-slate-900">{row.name}</h3>
            <Badge tone="info">经由 {row.via}</Badge>
          </div>
          <div className="divide-y divide-slate-100">
            {row.servers.map((server) => (
              <div key={server.address} className="grid gap-4 p-4 sm:grid-cols-2 xl:grid-cols-6">
                <div className="xl:col-span-2">
                  <div className="mb-2">
                    <Badge tone="neutral">{protocolLabel(server.address)}</Badge>
                  </div>
                  <p className="break-all font-mono text-sm text-slate-800">{server.address}</p>
                  <p className="mt-2 text-xs text-slate-400">
                    最后响应：{dateLabel(server.last_response_at)}
                  </p>
                </div>
                <div>
                  <Badge
                    tone={
                      server.up === true ? 'success' : server.up === false ? 'danger' : 'neutral'
                    }
                  >
                    {server.up === true ? '正常' : server.up === false ? '不可用' : '尚未观测'}
                  </Badge>
                  <p className="mt-2 text-xs text-slate-500">
                    延迟 {server.latency_ms == null ? '—' : `${server.latency_ms} ms`}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">请求尝试</p>
                  <p className="mt-2 font-mono text-sm">{counter(server.queries_total)}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">超时</p>
                  <p className="mt-2 font-mono text-sm">{counter(server.timeouts_total)}</p>
                </div>
                <div>
                  <p className="text-xs text-slate-400">失败</p>
                  <p className="mt-2 font-mono text-sm">{counter(server.failures_total)}</p>
                </div>
              </div>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}
