import { useEffect, useId, useMemo, useState } from 'react';
import { ArrowUpRight, RefreshCw } from 'lucide-react';
import { Badge, Button, Card, ErrorState, PageHeader } from '../components';
import { formatBytes } from '../api/format';
import type { Traffic, TrafficPoint, System } from '../api/types';
import { useQuery } from '../hooks/useQuery';

const ranges = [
  { label: '1 小时', seconds: 3600, interval: 60 },
  { label: '24 小时', seconds: 86400, interval: 3600 },
  { label: '7 天', seconds: 7 * 86400, interval: 3600 },
  { label: '30 天', seconds: 30 * 86400, interval: 86400 },
];
const time = (at: number) => new Date(at * 1000).toLocaleString('zh-CN', {
  month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
});
const headerClass = 'whitespace-nowrap px-3 py-2 text-left text-[10px] font-semibold text-[#51697a]';
const cellClass = 'whitespace-nowrap px-3 py-2 text-[11px] text-[#264156]';
const inputClass = 'min-h-8 border border-[#c9d4dd] bg-white px-2 text-xs text-[#264156]';

function TrafficChart({ points, proxy }: { points: TrafficPoint[]; proxy: boolean }) {
  const id = useId();
  const [selected, setSelected] = useState<number | null>(null);
  const values = points.map((point) => ({
    up: Number(proxy ? point.proxy_upload_bytes : point.upload_bytes),
    down: Number(proxy ? point.proxy_download_bytes : point.download_bytes),
  }));
  const max = Math.max(1, ...values.flatMap((point) => [point.up, point.down]));
  const x = (index: number) => 76 + index * 864 / Math.max(1, points.length - 1);
  const y = (value: number) => 184 - value * 152 / max;
  const path = (direction: 'up' | 'down') => values.map((value, index) =>
    (index ? 'L' : 'M') + x(index) + ',' + y(value[direction])).join(' ');
  const point = selected === null ? undefined : points[selected];
  const details = (item: TrafficPoint) => time(item.at) + ' · 上传 ' +
    formatBytes(proxy ? item.proxy_upload_bytes : item.upload_bytes) + ' · 下载 ' +
    formatBytes(proxy ? item.proxy_download_bytes : item.download_bytes);
  return <div>
    <div className="mb-2 flex justify-end gap-3 text-[10px]">
      <span className="text-[#16838d]">● 上传</span><span className="text-[#c58b28]">● 下载</span>
    </div>
    <svg viewBox="0 0 960 222" className="w-full" role="img" aria-labelledby={id}>
      <title id={id}>{proxy ? '代理有效载荷' : 'IPv4 总流量'}上下行趋势</title>
      {[0, 0.5, 1].map((fraction) => <g key={fraction}>
        <line x1="76" x2="940" y1={y(max * fraction)} y2={y(max * fraction)} stroke="#e3e9ed" />
        <text x="68" y={y(max * fraction) + 4} textAnchor="end" fontSize="11" fill="#657c8c">{formatBytes(BigInt(Math.floor(max * fraction)).toString())}</text>
      </g>)}
      <path d={path('up')} fill="none" stroke="#16838d" strokeWidth="2" />
      <path d={path('down')} fill="none" stroke="#c58b28" strokeWidth="2" />
      {points.map((item, index) => <rect key={item.at}
        x={x(index) - Math.max(3, 432 / Math.max(1, points.length - 1))} y="25"
        width={Math.max(6, 864 / Math.max(1, points.length - 1))} height="162"
        fill="transparent" tabIndex={0} role="button" aria-label={details(item)}
        onMouseEnter={() => setSelected(index)} onMouseLeave={() => setSelected(null)}
        onFocus={() => setSelected(index)} onBlur={() => setSelected(null)} onClick={() => setSelected(index)} />)}
      {point && selected !== null && <line x1={x(selected)} x2={x(selected)} y1="25" y2="187" stroke="#7894a4" strokeDasharray="3 3" pointerEvents="none" />}
      {[0, Math.floor((points.length - 1) / 2), points.length - 1]
        .filter((value, index, all) => value >= 0 && all.indexOf(value) === index)
        .map((index) => <text key={index} x={x(index)} y="211"
          textAnchor={index === 0 ? 'start' : index === points.length - 1 ? 'end' : 'middle'}
          fontSize="11" fill="#657c8c">{time(points[index].at)}</text>)}
    </svg>
    <p aria-live="polite" className="min-h-6 border-t border-[#e3e9ed] pt-2 text-[10px] text-slate-500">
      {point ? details(point) : '悬停、点击或使用键盘聚焦数据点查看用量。'}
    </p>
  </div>;
}

export default function TrafficPage() {
  const [range, setRange] = useState(1);
  const [lan, setLan] = useState('');
  const [ipDraft, setIpDraft] = useState('');
  const [ip, setIp] = useState('');
  const [client, setClient] = useState('');
  const [node, setNode] = useState('');
  const [end, setEnd] = useState(() => Math.floor(Date.now() / 1000) + 1);
  const selectedRange = ranges[range];
  const query = useMemo(() => ({
    from: end - selectedRange.seconds, to: end, interval: selectedRange.interval,
    top: 200, lan, ip, client_id: client, node,
  }), [end, selectedRange, lan, ip, client, node]);
  const data = useQuery<Traffic>('/traffic', query);
  const system = useQuery<System>('/system', undefined, { eventFamilies: ['config'] });
  useEffect(() => {
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') setEnd(Math.floor(Date.now() / 1000) + 1);
    }, 15000);
    return () => clearInterval(timer);
  }, []);
  const report = data.data;
  function clear() { setLan(''); setIp(''); setIpDraft(''); setClient(''); setNode(''); }
  return <div className="space-y-3 animate-rise">
    <PageHeader eyebrow="TRAFFIC ACCOUNTING" title="流量统计"
      description="查看客户端和代理节点的历史用量、上下行趋势与持久累计。"
      actions={<Button variant="secondary" disabled={data.loading}
        onClick={() => setEnd(Math.floor(Date.now() / 1000) + 1)}><RefreshCw size={14} />刷新</Button>} />
    <Card>
      <form className="flex flex-wrap items-center gap-2" onSubmit={(event) => {
        event.preventDefault(); setClient(''); setIp(ipDraft.trim());
      }}>
        <div className="mr-2 flex">{ranges.map((value, index) =>
          <Button key={value.label} variant={range === index ? 'primary' : 'secondary'}
            onClick={() => { setRange(index); setEnd(Math.floor(Date.now() / 1000) + 1); }}>{value.label}</Button>)}</div>
        <select aria-label="LAN" className={inputClass} value={lan}
          onChange={(event) => { setLan(event.target.value); setClient(''); }}>
          <option value="">全部 LAN</option>{(system.data?.interfaces.lans ?? []).map((value) =>
            <option key={value.lan_id} value={value.lan_id}>{value.lan_id}</option>)}
        </select>
        <input aria-label="客户端 IP" placeholder="客户端 IPv4 地址" className={inputClass}
          value={ipDraft} onChange={(event) => setIpDraft(event.target.value)} />
        <Button type="submit" variant="secondary">筛选 IP</Button>
        <select aria-label="代理节点" className={inputClass} value={node} onChange={(event) => setNode(event.target.value)}>
          <option value="">全部代理节点</option>
          {node && !report?.nodes.some((value) => value.name === node) && <option value={node}>{node}</option>}
          {report?.nodes.map((value) => <option key={value.name} value={value.name}>{value.name}</option>)}
        </select>
        {(lan || ip || client || node) && <Button variant="ghost" onClick={clear}>清除筛选</Button>}
        {client && <Badge tone="info">已选客户端 {report?.clients.find((value) => value.client_id === client)?.ip ?? client.slice(0, 16)}</Badge>}
      </form>
      <p className="mt-2 text-[10px] leading-5 text-slate-500">
        总量统计 LAN 侧 IPv4 字节，覆盖直连与代理；代理和节点统计有效载荷，两种口径不能直接相减。
        按 LAN + IP 归属，MAC 为最近观测值；地址重新分配后，该 IP 的历史仍保留在同一条记录中。
        {node && '当前已筛选节点，仅显示其代理用量。'}
      </p>
    </Card>
    {data.error != null && <ErrorState error={data.error} onRetry={data.refresh} />}
    {report ? <>
      <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-500">
        <span>{time(report.from)} — {time(report.to)} · 分钟明细 {report.minute_retention_hours} 小时 · 小时汇总 {report.retention_days} 天</span>
        <Badge tone={report.status.stale || !report.status.complete ? 'warning' : 'success'}>
          {report.status.stale ? '采集延迟 / 尚未采集' : report.status.attribution_limited ? '身份容量已满，部分流量未归属' : report.status.history_complete === false ? '部分历史已按容量清理' : report.status.complete ? '采集正常' : '存在未归属流量或采集点缺失'}
        </Badge>
      </div>
      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">{[
        ['所选时间 · IPv4 总量', report.totals.total_bytes, '上传 ' + formatBytes(report.totals.upload_bytes) + ' / 下载 ' + formatBytes(report.totals.download_bytes)],
        ['所选时间 · 代理有效载荷', report.totals.proxy_total_bytes, '上传 ' + formatBytes(report.totals.proxy_upload_bytes) + ' / 下载 ' + formatBytes(report.totals.proxy_download_bytes)],
        ['持久累计 · IPv4 总量', report.lifetime.total_bytes, '上传 ' + formatBytes(report.lifetime.upload_bytes) + ' / 下载 ' + formatBytes(report.lifetime.download_bytes)],
        ['持久累计 · 代理有效载荷', report.lifetime.proxy_total_bytes, '上传 ' + formatBytes(report.lifetime.proxy_upload_bytes) + ' / 下载 ' + formatBytes(report.lifetime.proxy_download_bytes)],
      ].map(([label, value, hint]) => <Card key={label}>
        <p className="text-[11px] font-semibold text-[#51697a]">{label}</p>
        <p className="console-number my-2 text-2xl font-semibold text-[#172f43]">{formatBytes(value)}</p>
        <p className="border-t border-[#e3e9ed] pt-2 text-[10px] text-slate-500">{hint}</p>
      </Card>)}</div>
      <div className="grid gap-3 xl:grid-cols-2">
        <Card title="IPv4 总流量趋势" description={(selectedRange.interval === 86400 ? '每天' : selectedRange.interval === 60 ? '每分钟' : '每小时') + '上下行用量，包含 IP 和传输层头部。'}>
          <TrafficChart points={report.series} proxy={false} />
        </Card>
        <Card title="代理有效载荷趋势" description="实际代理节点的业务字节，不含加密封装与重传。">
          <TrafficChart points={report.series} proxy />
        </Card>
      </div>
      <Card title={'客户端用量 · ' + report.client_count} description="点击 IP 查看该客户端趋势；累计值不随历史保留期清零。">
        <div className="overflow-x-auto"><table className="w-full">
          <thead className="bg-[#f1f4f6]"><tr>{['客户端 / LAN', 'MAC', '上传', '下载', '总量', '代理上传', '代理下载', '代理总量', '累计总量', '累计代理']
            .map((label) => <th key={label} className={headerClass}>{label}</th>)}</tr></thead>
          <tbody>{report.clients.map((value) => <tr key={value.client_id} className="border-b border-[#e3e9ed] hover:bg-[#f6fafb]">
            <td className={cellClass}><button className="font-mono font-semibold text-[#126577] underline decoration-dotted"
              title={value.client_id} onClick={() => { setClient(value.client_id); setNode(''); }}>{value.ip}</button>
              <span className="ml-2 text-[10px] text-slate-500">{value.lan_id}</span>
              {value.user_id && <span className="ml-2">{value.user_id}</span>}</td>
            <td className={cellClass + ' font-mono text-slate-500'}>{value.mac ?? '—'}</td>
            {[value.counters.upload_bytes, value.counters.download_bytes, value.counters.total_bytes,
              value.counters.proxy_upload_bytes, value.counters.proxy_download_bytes, value.counters.proxy_total_bytes,
              value.lifetime.total_bytes, value.lifetime.proxy_total_bytes]
              .map((bytes, index) => <td key={index} className={cellClass + ' font-mono'}>{formatBytes(bytes)}</td>)}
          </tr>)}</tbody>
        </table>{!report.clients.length && <p className="py-8 text-center text-xs text-slate-500">当前筛选范围尚无客户端流量。</p>}</div>
        {report.clients_truncated && <p className="mt-2 text-xs text-amber-700">显示前 {report.clients.length} 个客户端，请使用 LAN 或 IP 筛选；汇总包含全部匹配客户端。</p>}
      </Card>
      <Card title={'代理节点用量 · ' + report.node_count} description="按实际选中的节点名称累计，DIRECT 成员不计入代理用量。">
        <div className="overflow-x-auto"><table className="w-full">
          <thead className="bg-[#f1f4f6]"><tr>{['节点', '用量分布', '上传', '下载', '总量', '累计上传', '累计下载', '累计总量']
            .map((label) => <th key={label} className={headerClass}>{label}</th>)}</tr></thead>
          <tbody>{report.nodes.map((value) => <tr key={value.name} className="border-b border-[#e3e9ed]">
            <td className={cellClass}><button className="font-semibold text-[#126577]" onClick={() => setNode(value.name)}>{value.name}</button></td>
            <td className={cellClass + ' min-w-32'}><div className="h-2 bg-[#edf3f6]">
              <div className="h-2 bg-[#16838d]" style={{ width: Math.min(100,
                100 * Number(value.counters.proxy_total_bytes) / Math.max(1, Number(report.totals.proxy_total_bytes))) + '%' }} />
            </div></td>
            {[value.counters.proxy_upload_bytes, value.counters.proxy_download_bytes, value.counters.proxy_total_bytes,
              value.lifetime.proxy_upload_bytes, value.lifetime.proxy_download_bytes, value.lifetime.proxy_total_bytes]
              .map((bytes, index) => <td key={index} className={cellClass + ' font-mono'}>{formatBytes(bytes)}</td>)}
          </tr>)}</tbody>
        </table>{!report.nodes.length && <p className="py-8 text-center text-xs text-slate-500">当前筛选范围尚无代理节点流量。</p>}</div>
        {report.nodes_truncated && <p className="mt-2 text-xs text-amber-700">显示前 {report.nodes.length} 个节点，请使用节点筛选查看其余记录。</p>}
      </Card>
    </> : data.error == null && <Card><p className="flex items-center gap-2 py-8 text-xs text-slate-500"><ArrowUpRight size={16} />正在读取历史流量…</p></Card>}
  </div>;
}
