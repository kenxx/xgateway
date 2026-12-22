import { TableScroll } from '../components/TableScroll';
import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { ArrowUpRight, RefreshCw } from 'lucide-react';
import { Badge, Button, Card, ErrorState, Input, PageHeader, Select } from '../components';
import { formatBytes } from '../api/format';
import type { Query, Traffic, TrafficPoint, System } from '../api/types';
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

function TrafficChart({ points, proxy, interval }: { points: TrafficPoint[]; proxy: boolean; interval: number }) {
  const legendId = useId();
  const [selectedAt, setSelectedAt] = useState<number | null>(null);
  if (!points.length) return <p className="py-8 text-center text-sm text-slate-600">所选时段没有可绘制的采样数据。</p>;
  const kind = proxy ? '代理有效载荷' : 'IPv4 总流量';
  const retained = points.findIndex((point) => point.at === selectedAt);
  const selected = retained >= 0 ? retained : points.length - 1;
  const point = points[selected];
  const first = points[0].at;
  const last = points.at(-1)!.at;
  const x = (at: number) => first === last ? 500 : (at - first) * 1000 / (last - first);
  const bytes = (item: TrafficPoint, upload: boolean) => proxy
    ? (upload ? item.proxy_upload_bytes : item.proxy_download_bytes)
    : (upload ? item.upload_bytes : item.download_bytes);
  const max = Math.max(1, ...points.flatMap((item) => [Number(bytes(item, true)), Number(bytes(item, false))]));
  const y = (value: number) => 126 - value * 116 / max;
  const path = (upload: boolean) => points.map((item, index) => {
    const joined = index > 0 && item.at - points[index - 1].at <= interval;
    return (joined ? 'L' : 'M') + x(item.at) + ',' + y(Number(bytes(item, upload)));
  }).join(' ');
  const label = time(point.at) + ' · 上传 ' + formatBytes(bytes(point, true)) + ' · 下载 ' + formatBytes(bytes(point, false));
  const selectAtPosition = (fraction: number) => {
    const at = first + fraction * (last - first);
    setSelectedAt(points.reduce((best, item) =>
      Math.abs(item.at - at) < Math.abs(best.at - at) ? item : best).at);
  };
  return <div>
    <div className="mb-1 flex flex-wrap justify-end gap-x-3 gap-y-1 text-xs">
      <span className="text-[#126577]">● 上传</span><span className="text-[#915808]">◆ 下载</span>
    </div>
    <div className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2">
      <div aria-hidden="true" className="flex h-36 flex-col justify-between py-1 text-right font-mono text-[11px] text-slate-600">
        {[1, 0.5, 0].map((n) => <span key={n}>{formatBytes(BigInt(Math.floor(max * n)).toString())}</span>)}
      </div>
      <div className="min-w-0">
        <div className="relative">
          <svg viewBox="0 0 1000 136" preserveAspectRatio="none" className="h-36 w-full cursor-crosshair"
            role="img" aria-label={kind + '上下行趋势'}
            onPointerMove={(event) => {
              if (event.pointerType !== 'mouse') return;
              const rect = event.currentTarget.getBoundingClientRect();
              selectAtPosition((event.clientX - rect.left) / rect.width);
            }}
            onClick={(event) => {
              const rect = event.currentTarget.getBoundingClientRect();
              selectAtPosition((event.clientX - rect.left) / rect.width);
            }}>
            {[0, 0.5, 1].map((n) => <line key={n} x1="0" x2="1000" y1={y(max * n)} y2={y(max * n)} stroke="#dce4e9" />)}
            <path d={path(true)} fill="none" stroke="#16838d" strokeWidth="2" vectorEffect="non-scaling-stroke" />
            <path d={path(false)} fill="none" stroke="#ad751b" strokeWidth="2" strokeDasharray="4 2" vectorEffect="non-scaling-stroke" />
            <line x1={x(point.at)} x2={x(point.at)} y1="5" y2="132" stroke="#64748b" strokeDasharray="3 3" vectorEffect="non-scaling-stroke" />
          </svg>
          {[true, false].map((upload) => <span key={String(upload)} aria-hidden="true"
            className={`pointer-events-none absolute size-1.5 -translate-x-1/2 -translate-y-1/2 ${upload ? 'bg-[#16838d]' : 'bg-[#ad751b]'}`}
            style={{ left: x(point.at) / 10 + '%', top: y(Number(bytes(point, upload))) / 136 * 100 + '%' }} />)}
        </div>
        <div className="flex flex-wrap justify-between gap-x-2 text-[11px] text-slate-600">
          <time dateTime={new Date(first * 1000).toISOString()}>{time(first)}</time>
          {first !== last && <time dateTime={new Date(last * 1000).toISOString()}>{time(last)}</time>}
        </div>
      </div>
    </div>
    {points.length > 1 && <input type="range" min={0} max={points.length - 1} value={selected}
      aria-label={kind + '时间点'} aria-valuetext={label} aria-describedby={legendId}
      className="mt-1 h-8 w-full accent-[#126577]"
      onChange={(event) => setSelectedAt(points[Number(event.target.value)].at)} />}
    <p id={legendId} className="border-t border-[#e3e9ed] pt-2 text-xs leading-5 text-slate-700">{label}</p>
  </div>;
}

export default function TrafficPage() {
  const [range, setRange] = useState(1);
  const [params, setParams] = useSearchParams();
  const lan = params.get('lan') ?? '';
  const ip = params.get('ip') ?? '';
  const [ipDraft, setIpDraft] = useState(ip);
  useEffect(() => { setIpDraft(ip); }, [ip]);
  function updateScope(nextLan: string, nextIp: string) {
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      if (nextLan) next.set('lan', nextLan); else next.delete('lan');
      if (nextIp) next.set('ip', nextIp); else next.delete('ip');
      return next;
    }, { replace: true });
  }
  const [client, setClient] = useState('');
  const [node, setNode] = useState('');
  const [targetDraft, setTargetDraft] = useState('');
  const [domainDraft, setDomainDraft] = useState('');
  const [destinationIp, setDestinationIp] = useState('');
  const [domain, setDomain] = useState('');
  const selectedRange = ranges[range];
  const query = useMemo(() => ({
    interval: selectedRange.interval,
    top: 200, lan, ip, client_id: client, node, destination_ip: destinationIp, domain,
  }), [selectedRange, lan, ip, client, node, destinationIp, domain]);
  const prepareQuery = useCallback((parameters: Query): Query => {
    const to = Math.floor(Date.now() / 1000) + 1;
    return { ...parameters, from: to - selectedRange.seconds, to };
  }, [selectedRange]);
  const data = useQuery<Traffic>('/traffic', query, { prepareQuery, refreshIntervalMs: 15000, retainRefreshError: true });
  const system = useQuery<System>('/system', undefined, { eventFamilies: ['config'] });
  const report = data.data;
  const ipv4Available = !node;
  const readFailed = data.error != null;
  function clearTargets() { setDestinationIp(''); setTargetDraft(''); setDomain(''); setDomainDraft(''); }
  function clear() { updateScope('', ''); setIpDraft(''); setClient(''); setNode(''); clearTargets(); }
  return <div className="space-y-3 animate-rise">
    <PageHeader eyebrow="运行监控" title="流量统计"
      description="查看客户端、访问域名 / 目标 IP 和代理节点的上下行用量。"
      actions={<Button variant="secondary" disabled={data.loading}
        onClick={data.refresh}><RefreshCw size={14} />刷新</Button>} />
    <Card>
      <div role="group" aria-label="流量时间范围" className="grid grid-cols-4 gap-1 sm:flex">
        {ranges.map((value, index) =>
          <Button key={value.label} size="sm" className="justify-center !px-1.5 whitespace-nowrap sm:!px-3"
            aria-pressed={range === index} variant={range === index ? 'primary' : 'secondary'}
            onClick={() => { if (range === index) data.refresh(); else setRange(index); }}>{value.label}</Button>)}
      </div>
      <form className="mt-2 grid gap-2" onSubmit={(event) => {
        event.preventDefault(); setClient(''); updateScope(lan, ipDraft.trim());
      }}>
        <div className="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] gap-2 sm:grid-cols-2">
          <Input aria-label="客户端 IP" placeholder="客户端 IPv4 地址" className="min-w-0" value={ipDraft}
            onChange={(event) => setIpDraft(event.target.value)} />
          <Button type="submit" variant="secondary" className="justify-self-start">筛选 IP</Button>
        </div>
        <details className="border-t border-slate-200 pt-1">
          <summary className="min-h-8 cursor-pointer py-2 text-xs font-semibold text-[#126577]">LAN 与节点筛选</summary>
          <div className="grid gap-2 sm:grid-cols-2">
            <Select aria-label="LAN" className="min-w-0" value={lan}
              onChange={(event) => { updateScope(event.target.value, ip); setClient(''); }}>
              <option value="">全部 LAN</option>
              {lan && !system.data?.interfaces.lans?.some((value) => value.lan_id === lan) && <option value={lan}>{lan}</option>}
              {(system.data?.interfaces.lans ?? []).map((value) =>
                <option key={value.lan_id} value={value.lan_id}>{value.lan_id}</option>)}
            </Select>
            <Select aria-label="代理节点" className="min-w-0" value={node} onChange={(event) => setNode(event.target.value)}>
              <option value="">全部代理节点</option>
              {node && !report?.nodes.some((value) => value.name === node) && <option value={node}>{node}</option>}
              {report?.nodes.map((value) => <option key={value.name} value={value.name}>{value.name}</option>)}
            </Select>
          </div>
        </details>
      </form>
      {(lan || ip || client || node) && <div className="mt-2 flex flex-wrap items-center gap-2" aria-label="已应用流量筛选">
        {lan && <Badge tone="info" className="min-w-0 max-w-full"><span className="break-all">LAN：{lan}</span></Badge>}
        {ip && <Badge tone="info">IP：{ip}</Badge>}
        {node && <Badge tone="info" className="min-w-0 max-w-full"><span className="break-all">节点：{node}</span></Badge>}
        {client && <Badge tone="info">客户端：{report?.clients.find((value) => value.client_id === client)?.ip ?? client.slice(0, 16)}</Badge>}
        <Button size="sm" variant="ghost" onClick={clear}>清除筛选</Button>
        {ip && <Link className="py-2 text-xs font-semibold text-[#126577] underline"
          to={{pathname:'/flows',search:new URLSearchParams({client_ip:ip}).toString()}}>查看该 IP 的当前连接</Link>}
      </div>}
    </Card>
    {data.error != null && <ErrorState error={data.error} onRetry={data.refresh} />}
    {report ? <>
      <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-500">
        <span>{time(report.from)} — {time(report.to)} · 分钟明细 {report.minute_retention_hours} 小时 · 小时汇总 {report.retention_days} 天</span>
        {readFailed ? <Badge tone="warning">上次成功读取：{data.receivedAt == null ? '时间未知' : time(data.receivedAt / 1000)}</Badge> :
        <Badge tone={report.status.stale || !report.status.complete || report.status.attribution_limited || report.status.history_complete === false ? 'warning' : 'success'}>
          {report.status.stale ? '采集延迟 / 尚未采集' : report.status.attribution_limited ? '身份容量已满，部分流量未归属' : report.status.history_complete === false ? '部分历史已按容量清理' : report.status.complete ? '采集正常' : '存在未归属流量或采集点缺失'}
        </Badge>}
      </div>
      {!ipv4Available && <p className="border border-cyan-200 bg-cyan-50 p-3 text-xs text-cyan-900">IPv4 总量不按节点统计</p>}
      <div className={`grid gap-2 ${ipv4Available ? 'grid-cols-2' : 'grid-cols-1'}`}>{[
        ...(ipv4Available ? [['所选时间 · IPv4 总量', report.totals.total_bytes, '上传 ' + formatBytes(report.totals.upload_bytes) + ' / 下载 ' + formatBytes(report.totals.download_bytes)]] : []),
        ['所选时间 · 代理有效载荷', report.totals.proxy_total_bytes, '上传 ' + formatBytes(report.totals.proxy_upload_bytes) + ' / 下载 ' + formatBytes(report.totals.proxy_download_bytes)],
      ].map(([label, value, hint]) => <Card key={label}>
        <p className="text-[11px] font-semibold text-[#51697a]">{label}</p>
        <p className="console-number my-2 break-words text-xl sm:text-2xl font-semibold text-[#172f43]">{formatBytes(value)}</p>
        <p className="border-t border-[#e3e9ed] pt-2 text-[10px] text-slate-500">{hint}</p>
      </Card>)}</div>
      <div className={`grid gap-3 ${ipv4Available ? 'xl:grid-cols-2' : ''}`}>
        {ipv4Available && <Card title="IPv4 总流量趋势" description={(report.interval_seconds === 86400 ? '每天' : report.interval_seconds === 60 ? '每分钟' : '每小时') + '上下行用量，包含 IP 和传输层头部。'}>
          <TrafficChart points={report.series} interval={report.interval_seconds} proxy={false} />
        </Card>}
        <Card title="代理有效载荷趋势" description="实际代理节点的业务字节，不含加密封装与重传。">
          <TrafficChart points={report.series} interval={report.interval_seconds} proxy />
        </Card>
      </div>
      <details className="border border-[#cbd6de] bg-white px-3">
        <summary className="min-h-10 cursor-pointer py-2.5 text-xs font-semibold text-[#126577]">累计用量与统计口径</summary>
        <div className="space-y-1 border-t border-slate-200 py-3 text-xs leading-5 text-slate-700">
          <p>持久累计：{ipv4Available && <>IPv4 总量 {formatBytes(report.lifetime.total_bytes)} · </>}代理有效载荷 {formatBytes(report.lifetime.proxy_total_bytes)}</p>
          <p>IPv4 总量含直连和代理；代理只计算有效载荷，两者不能直接相减。客户端按 LAN 和 IP 归属，IP 重新分配后仍保留该地址的历史。</p>
          {node && <p>已筛选节点，只显示该节点可归属的代理用量。</p>}
        </div>
      </details>
      <Card title={'客户端用量 · ' + report.client_count} description="点击 IP 查看该客户端趋势；累计值不随历史保留期清零。">
        <TableScroll label="客户端用量"><table className="w-full">
          <thead className="bg-[#f1f4f6]"><tr>{['客户端 / LAN', 'MAC', ...(ipv4Available ? ['上传', '下载', '总量'] : []), '代理上传', '代理下载', '代理总量', ...(ipv4Available ? ['累计总量'] : []), '累计代理']
            .map((label) => <th scope="col" key={label} className={headerClass}>{label}</th>)}</tr></thead>
          <tbody>{report.clients.map((value) => <tr key={value.client_id} className="border-b border-[#e3e9ed] hover:bg-[#f6fafb]">
            <td className={cellClass}><button className="font-mono font-semibold text-[#126577] underline decoration-dotted"
              title={value.client_id} onClick={() => { setClient(value.client_id); setNode(''); }}>{value.ip}</button>
              <span className="ml-2 text-[10px] text-slate-500">{value.lan_id}</span>
              {value.user_id && <span className="ml-2">{value.user_id}</span>}</td>
            <td className={cellClass + ' font-mono text-slate-500'}>{value.mac ?? '—'}</td>
            {[...(ipv4Available ? [value.counters.upload_bytes, value.counters.download_bytes, value.counters.total_bytes] : []),
              value.counters.proxy_upload_bytes, value.counters.proxy_download_bytes, value.counters.proxy_total_bytes,
              ...(ipv4Available ? [value.lifetime.total_bytes] : []), value.lifetime.proxy_total_bytes]
              .map((bytes, index) => <td key={index} className={cellClass + ' font-mono'}>{formatBytes(bytes)}</td>)}
          </tr>)}</tbody>
        </table>{!report.clients.length && <p className="py-8 text-center text-xs text-slate-500">当前筛选范围尚无客户端流量。</p>}</TableScroll>
        {report.clients_truncated && <p className="mt-2 text-xs text-amber-700">显示前 {report.clients.length} 个客户端，请使用 LAN 或 IP 筛选；汇总包含全部匹配客户端。</p>}
      </Card>
    </> : data.error == null && <Card><p role="status" className="flex items-center gap-2 py-8 text-xs text-slate-500"><ArrowUpRight size={16} />正在读取历史流量…</p></Card>}
    <Card title={report ? '访问目标用量 · ' + report.destinations.count : '访问目标用量'}
        description="按客户端 IP、目标 IPv4 和采样时的 DNS 域名推测统计，上下行均为 LAN 侧 IPv4 字节。">
        <form className="mb-3 grid gap-2 sm:grid-cols-2" onSubmit={(event) => {
          event.preventDefault(); setDestinationIp(targetDraft.trim());
          setDomain(domainDraft.trim().replace(/\.$/, '').toLowerCase());
        }}>
          <Input aria-label="目标 IP" placeholder="目标 IPv4 地址" className="min-w-0"
            value={targetDraft} onChange={(event) => setTargetDraft(event.target.value)} />
          <Input aria-label="访问域名" placeholder="完整域名，如 example.com" className="min-w-0"
            value={domainDraft} onChange={(event) => setDomainDraft(event.target.value)} />
          <div className="col-span-full flex flex-wrap gap-2">
            <Button type="submit" variant="secondary">筛选访问目标</Button>
            {(destinationIp || domain) && <Button variant="ghost" onClick={clearTargets}>清除目标筛选</Button>}
          </div>
          <span className="col-span-full text-xs text-slate-500">仅筛选此明细；客户端与时间范围沿用上方条件。</span>
        </form>
        {report && <>
        {!report.destinations.available ? <p className="py-6 text-xs text-slate-500">目标 IP 明细覆盖直连与代理，无法按代理节点或用户拆分；请清除对应筛选后查看。</p> : <>
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span>匹配用量：上传 {formatBytes(report.destinations.upload_bytes)} / 下载 {formatBytes(report.destinations.download_bytes)} / 总量 {formatBytes(report.destinations.total_bytes)}</span>
            <Badge tone={report.destinations.complete ? 'success' : 'warning'}>{report.destinations.complete ? '目标明细完整' : '目标明细覆盖不完整'}</Badge>
          </div>
          <TableScroll label="访问目标用量"><table className="w-full">
            <thead className="bg-[#f1f4f6]"><tr>{['客户端 / LAN', '访问域名（DNS 推测）', '目标 IP', '上传', '下载', '总量']
              .map((label) => <th scope="col" key={label} className={headerClass}>{label}</th>)}</tr></thead>
            <tbody>{report.destinations.items.map((value) => <tr
              key={JSON.stringify([value.lan_id, value.ip, value.destination_ip, value.domain])}
              className="border-b border-[#e3e9ed] hover:bg-[#f6fafb]">
              <td className={cellClass}><button className="font-mono font-semibold text-[#126577] underline decoration-dotted"
                onClick={() => { setClient(value.client_id); setNode(''); }}>{value.ip}</button>
                <span className="ml-2 text-[10px] text-slate-500">{value.lan_id}</span></td>
              <td className={cellClass}>{value.domain ? <button className="text-[#126577] underline decoration-dotted"
                title="采样时的 DNS 关联，仅作推测，不能确认实际访问网站"
                onClick={() => { setDomain(value.domain!); setDomainDraft(value.domain!); }}>{value.domain}</button> : '未识别域名'}</td>
              <td className={cellClass + ' font-mono'}><button className="text-[#126577] underline decoration-dotted"
                onClick={() => { setDestinationIp(value.destination_ip); setTargetDraft(value.destination_ip); }}>{value.destination_ip}</button></td>
              {[value.upload_bytes, value.download_bytes, value.total_bytes].map((bytes, index) =>
                <td key={index} className={cellClass + ' font-mono'}>{formatBytes(bytes)}</td>)}
            </tr>)}</tbody>
          </table>{!report.destinations.items.length && <p className="py-8 text-center text-xs text-slate-500">当前筛选范围尚无访问目标流量。</p>}</TableScroll>
          {report.destinations.truncated && <p className="mt-2 text-xs text-amber-700">显示前 {report.destinations.items.length} 条，请按客户端、域名或目标 IP 筛选；匹配用量包含全部结果。</p>}
        </>}
        <p className="mt-3 text-[10px] leading-5 text-slate-500">
          {report.destinations.started_at ? '目标统计从 ' + time(report.destinations.started_at) + ' 开始，之前的流量无法补算。' : '尚未开始采集目标流量。'}
          域名使用采样时的 DNS 关联，共享 IP、CDN、加密 DNS 或缓存过期可能造成误判或无法识别；同一 IP 可出现在多个域名记录中。
          明细不额外叠加到客户端总量，保留期和容量清理可能使明细覆盖不完整。
          {(report.destinations.unattributed_upload_bytes !== '0' || report.destinations.unattributed_download_bytes !== '0') &&
            '目标容量不足或 LAN 无法归属的累计流量：上传 ' + formatBytes(report.destinations.unattributed_upload_bytes) + ' / 下载 ' + formatBytes(report.destinations.unattributed_download_bytes) + '。'}
        </p>
        </>}
      </Card>
      {report && <Card title={'代理节点用量 · ' + report.node_count} description="按实际选中的节点名称累计，DIRECT 成员不计入代理用量。">
        <TableScroll label="代理节点用量"><table className="w-full">
          <thead className="bg-[#f1f4f6]"><tr>{['节点', '用量分布', '上传', '下载', '总量', '累计上传', '累计下载', '累计总量']
            .map((label) => <th scope="col" key={label} className={headerClass}>{label}</th>)}</tr></thead>
          <tbody>{report.nodes.map((value) => <tr key={value.name} className="border-b border-[#e3e9ed]">
            <td className={cellClass}><button className="font-semibold text-[#126577]" onClick={() => setNode(value.name)}>{value.name}</button></td>
            <td className={cellClass + ' min-w-32'}><NodeShare bytes={value.counters.proxy_total_bytes} total={report.totals.proxy_total_bytes} /></td>
            {[value.counters.proxy_upload_bytes, value.counters.proxy_download_bytes, value.counters.proxy_total_bytes,
              value.lifetime.proxy_upload_bytes, value.lifetime.proxy_download_bytes, value.lifetime.proxy_total_bytes]
              .map((bytes, index) => <td key={index} className={cellClass + ' font-mono'}>{formatBytes(bytes)}</td>)}
          </tr>)}</tbody>
        </table>{!report.nodes.length && <p className="py-8 text-center text-xs text-slate-500">当前筛选范围尚无代理节点流量。</p>}</TableScroll>
        {report.nodes_truncated && <p className="mt-2 text-xs text-amber-700">显示前 {report.nodes.length} 个节点，请使用节点筛选查看其余记录。</p>}
      </Card>}
  </div>;
}

function NodeShare({ bytes, total }: { bytes: string; total: string }) {
  if (total === '0') return <span className="text-slate-500">—</span>;
  const share = Math.min(100, 100 * Number(bytes) / Number(total));
  return <div className="flex items-center gap-2">
    <div className="h-2 flex-1 bg-[#edf3f6]" aria-hidden="true">
      <div className="h-2 bg-[#16838d]" style={{ width: share + '%' }} />
    </div>
    <span className="min-w-9 whitespace-nowrap text-right tabular-nums">{share > 0 && share < 0.1 ? '<0.1' : share.toFixed(1)}%</span>
  </div>;
}
