import type { Flow, Target } from '../api/types';
export { formatBytes as trafficBytes } from '../api/format';

export function trafficTime(value: string | null | undefined): string {
  if (!value) return '未记录';
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? '时间未知'
    : date.toLocaleString('zh-CN', { hour12: false });
}

export function targetLabel(target: Target): string {
  if (target.type === 'group') return target.name;
  return { direct: '直连', reject: '拒绝', dns: 'DNS', unknown: '未知' }[target.type];
}

export function canTerminate(flow: Flow): boolean {
  return flow.kind === 'proxy_session' && flow.can_terminate && flow.target.type === 'group';
}

export const flowStateLabel: Record<Flow['state'], string> = {
  connecting: '正在连接',
  active: '活跃',
  terminating: '正在终止',
  closed: '已关闭',
  observed: '缓存观察',
};

export const unavailableTermination: Record<string, string> = {
  continuous_tcp_guard_not_enabled: '持续 TCP 保护尚未启用',
  feature_unavailable: '当前运行环境不支持终止',
  already_closed: '会话已关闭',
  session_closed: '会话已关闭',
  flow_incarnation_unknown: '无法确认连接身份',
  flow_not_registered: '连接尚未关联内核观察',
};

export interface HealthcheckResult {
  config_generation: number;
  checks: Array<{
    node: string | null;
    target?: { type: 'node' | 'direct' | 'reject'; name: string };
    definition_id: string;
    up: boolean | null;
    latency_ms: number | null;
    applied: boolean;
    reason: string | null;
    error: string | null;
  }>;
}
