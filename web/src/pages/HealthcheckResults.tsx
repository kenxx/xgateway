import { CheckCircle2 } from 'lucide-react';
import { Badge, Card } from '../components';
import type { HealthcheckResult } from './trafficUtils';

export default function HealthcheckResults({
  result,
  title,
}: {
  result: HealthcheckResult | null;
  title: string;
}) {
  if (!result) return null;
  return (
    <Card
      title={
        <span className="flex items-center gap-2">
          <CheckCircle2 size={16} className="text-emerald-600" />
          {title}
        </span>
      }
      description={`探测基于配置版本 ${result.config_generation}；网络不可达也属于有效的探测结果。`}
    >
      <div className="divide-y divide-slate-100">
        {result.checks.map((check) => (
          <div key={check.definition_id} className="flex flex-wrap items-center gap-3 py-3 text-sm">
            <span className="min-w-28 font-medium text-slate-900">
              {check.target?.type === 'direct' ? 'DIRECT · 直连' : (check.node ?? check.target?.name ?? '未知出口')}
            </span>
            <Badge tone={check.up == null ? 'neutral' : check.up ? 'success' : 'danger'}>
              {check.reason === 'local_resource_exhausted' && check.up != null ? '此前' : ''}
              {check.up == null ? '状态未知' : check.up ? '可用' : '不可达'}
            </Badge>
            <span className="text-slate-500">
              {check.latency_ms == null ? '延迟未知' : `${check.latency_ms} ms`}
            </span>
            {!check.applied && (
              <Badge tone="warning">
                未应用：
                {check.reason === 'stale_generation'
                  ? '配置已变化'
                  : check.reason === 'local_resource_exhausted'
                    ? '本机资源不足，保留健康状态'
                    : '节点定义已变化'}
              </Badge>
            )}
            {check.error && (
              <span className="basis-full break-words text-sm text-rose-700">{check.error}</span>
            )}
          </div>
        ))}
        {result.checks.length === 0 && (
          <p className="py-3 text-sm text-slate-500">没有需要探测的出口；REJECT 是拒绝动作，不进行测速。</p>
        )}
      </div>
    </Card>
  );
}
