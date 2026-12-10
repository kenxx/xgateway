import { TableScroll } from '../components/TableScroll';
import { Badge, EmptyState } from '../components';
import { counter, dateLabel } from './ServiceUi';
import type { DnsUpstream } from './serviceTypes';

function protocolLabel(address: string) {
  address = address.toLowerCase();
  if (address.startsWith('udp://')) return 'UDP';
  if (address.startsWith('tcp://')) return 'TCP';
  if (address.startsWith('tls://') || address.startsWith('dot://')) return 'DoT';
  if (address.startsWith('https://')) return 'DoH';
  return 'UDP / TCP';
}

export default function DnsUpstreamList({ rows }: { rows: DnsUpstream[] }) {
  if (!rows.length)
    return <EmptyState title="没有 DNS 上游" description="上游由网关的配置文件定义。" />;
  return (
    <div className="space-y-2">
      {rows.map((row) => (
        <section key={row.name} className="border border-[#cbd6de] bg-white">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#cbd6de] bg-[#edf2f5] px-2.5 py-1.5">
            <h3 className="text-[11px] font-semibold text-[#20394c]">{row.name}</h3>
            <Badge tone="info">经由 {row.via}</Badge>
          </div>
          <TableScroll label={row.name + ' 的上游服务器'}>
            <table className="w-full min-w-[760px] text-left text-[11px]">
              <thead className="bg-[#f5f8fa] text-[10px] font-semibold uppercase tracking-wide text-[#51697a]">
                <tr className="border-b border-[#dce4e9]">
                  <th scope="col" className="px-2.5 py-1.5">协议</th>
                  <th scope="col" className="px-2.5 py-1.5">服务器</th>
                  <th scope="col" className="px-2.5 py-1.5">状态</th>
                  <th scope="col" className="px-2.5 py-1.5 text-right">延迟</th>
                  <th scope="col" className="px-2.5 py-1.5 text-right">请求</th>
                  <th scope="col" className="px-2.5 py-1.5 text-right">超时</th>
                  <th scope="col" className="px-2.5 py-1.5 text-right">失败</th>
                  <th scope="col" className="px-2.5 py-1.5">最后响应</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#e3e9ed]">
                {row.servers.map((server) => (
                  <tr key={server.address} className="hover:bg-[#f2f7f8]">
                    <td className="whitespace-nowrap px-2.5 py-1.5">
                      <Badge tone="neutral">{protocolLabel(server.address)}</Badge>
                    </td>
                    <td className="max-w-sm break-all px-2.5 py-1.5 font-mono text-[#20394c]">
                      {server.address}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-1.5">
                      <Badge tone={server.up === true ? 'success' : server.up === false ? 'danger' : 'neutral'}>
                        {server.up === true ? '正常' : server.up === false ? '不可用' : '尚未观测'}
                      </Badge>
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-1.5 text-right font-mono">
                      {server.latency_ms == null ? '—' : `${server.latency_ms} ms`}
                    </td>
                    <td className="px-2.5 py-1.5 text-right font-mono">{counter(server.queries_total)}</td>
                    <td className="px-2.5 py-1.5 text-right font-mono">{counter(server.timeouts_total)}</td>
                    <td className="px-2.5 py-1.5 text-right font-mono">{counter(server.failures_total)}</td>
                    <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-slate-500">
                      {dateLabel(server.last_response_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        </section>
      ))}
    </div>
  );
}
