export function record(value: unknown): Record<string, unknown> {
  return value != null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : {};
}

export function names(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

export function reloadOutcome(value: unknown) {
  const result = record(value);
  const generation = record(result.generation);
  const from = generation.from;
  const to = generation.to;
  const kind = typeof from === 'number' && typeof to === 'number'
    ? result.changed === false && from === to ? 'unchanged'
      : result.changed === true && to > from ? 'published' : 'unknown'
    : 'unknown';
  const overrides = record(result.overrides);
  return { kind, from, to, preserved: names(overrides.preserved),
    invalidated: names(overrides.invalidated), draining: names(result.draining_groups) };
}

const effectLabels: Record<string, string> = {
  'previous routing configuration restored': '已恢复先前的路由配置',
  'candidate DHCP configuration was not activated': '候选 DHCP 配置未激活',
  'connections and DNS replies observed while candidate routing was visible': '候选短暂可见期间的连接与 DNS 回包',
  'configuration publication attempted': '网关已尝试发布配置',
  'runtime and durable publication agreement': '运行配置和持久化配置是否一致',
  'connections, DHCP leases, and DNS replies observed during publication': '发布期间的连接、DHCP 租约和 DNS 回包',
};

export function reloadEffects(value: unknown) {
  const details = record(value);
  const labels = (items: unknown) => names(items).map((effect) => effectLabels[effect] ?? effect);
  return { recoveryRequired: details.recovery_required === true,
    confirmed: labels(details.confirmed_effects), unknown: labels(details.unknown_effects) };
}
