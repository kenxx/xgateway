/** Do not coerce u64 API strings through Number: display and scale using BigInt. */
export function formatCounter(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '—';
  try {
    return BigInt(value).toLocaleString('zh-CN');
  } catch {
    return String(value);
  }
}
export function formatBytes(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '—';
  try {
    const bytes = BigInt(value);
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
    let scale = 1n;
    let unit = 0;
    while (unit < units.length - 1 && bytes >= scale * 1024n) {
      scale *= 1024n;
      unit++;
    }
    const whole = bytes / scale;
    const tenth = ((bytes % scale) * 10n) / scale;
    return `${whole.toLocaleString('zh-CN')}${unit && tenth ? `.${tenth}` : ''} ${units[unit]}`;
  } catch {
    return String(value);
  }
}
export function formatDate(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false });
}
export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${ms} ms`;
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds} 秒`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} 分钟`;
  const hours = Math.floor(minutes / 60);
  return hours < 24
    ? `${hours} 小时 ${minutes % 60} 分钟`
    : `${Math.floor(hours / 24)} 天 ${hours % 24} 小时`;
}
export function targetName(target: { type: string; name?: string } | null | undefined): string {
  if (!target) return '—';
  return target.type === 'group' ? (target.name ?? '—') : target.type.toUpperCase();
}
