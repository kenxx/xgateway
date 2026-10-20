export interface Invalidations {
  all: number;
  resync: number;
  families: Record<string, number>;
}

export function emptyInvalidations(): Invalidations {
  return { all: 0, resync: 0, families: {} };
}

export function invalidate(previous: Invalidations, type: string): Invalidations {
  if (['snapshot_required', 'stream.ready', 'operation.completed'].includes(type))
    return { ...previous, all: previous.all + 1, resync: previous.resync + Number(type === 'snapshot_required') };
  const family = type === 'group.switched' ? 'selection'
    : type.startsWith('rule_provider.') ? 'provider' : type.split('.')[0];
  return { ...previous, families: { ...previous.families, [family]: (previous.families[family] ?? 0) + 1 } };
}

function inferredFamily(path: string): string {
  if (path.startsWith('/groups')) return 'selection';
  if (path.startsWith('/rule-providers')) return 'provider';
  if (path.startsWith('/nodes')) return 'node';
  if (path.startsWith('/rules')) return 'config';
  if (path.startsWith('/system/host')) return 'host';
  if (path.startsWith('/flows')) return 'flow';
  if (path.startsWith('/operations')) return 'operation';
  return path.split('/')[1] ?? '';
}

export function invalidationRevision(state: Invalidations, path: string, families?: string[]): string {
  return JSON.stringify([state.all, ...(families ?? [inferredFamily(path), 'config'])
    .map((family) => state.families[family] ?? 0)]);
}
