import { ApiError, aborted, delay, type GatewayClient } from './client';
import type { EventStatus, GatewayEvent } from './types';

/** EventSource cannot attach a Bearer header; use an abortable Fetch stream. */
export async function readStream(
  response: Response,
  signal: AbortSignal,
  onEvent: (event: GatewayEvent) => void,
  onFrame: () => void = () => undefined,
): Promise<void> {
  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let type = '';
  let id: string | undefined;
  let data: string[] = [];
  const line = (value: string) => {
    if (!value) {
      onFrame();
      if (data.length) {
        const text = data.join('\n');
        let parsed: unknown;
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = text;
        }
        onEvent({
          type: type || 'message',
          id,
          data: parsed,
          receivedAt: new Date().toISOString(),
        });
      }
      type = '';
      data = [];
      id = undefined;
      return;
    }
    if (value.startsWith(':')) return;
    const colon = value.indexOf(':');
    const field = colon < 0 ? value : value.slice(0, colon);
    let text = colon < 0 ? '' : value.slice(colon + 1);
    if (text.startsWith(' ')) text = text.slice(1);
    if (field === 'event') type = text;
    else if (field === 'data') data.push(text);
    else if (field === 'id' && !text.includes('\0')) id = text;
  };
  const cancel = () => { void reader.cancel().catch(() => undefined); };
  signal.addEventListener('abort', cancel, { once: true });
  try {
    while (!signal.aborted) {
      const chunk = await reader.read();
      if (chunk.done) break;
      buffer += decoder.decode(chunk.value, { stream: true });
      if (buffer.length + data.reduce((sum, value) => sum + value.length, 0) > 2 * 1024 * 1024)
        throw new ApiError(
          { code: 'event_too_large', message: '事件缓冲区超出限制，需要重新读取快照。' },
          0,
        );
      for (;;) {
        const index = buffer.search(/[\r\n]/);
        if (index < 0 || (buffer[index] === '\r' && index === buffer.length - 1)) break;
        const width = buffer[index] === '\r' && buffer[index + 1] === '\n' ? 2 : 1;
        line(buffer.slice(0, index));
        buffer = buffer.slice(index + width);
      }
    }
    if (signal.aborted) throw signal.reason;
  } finally {
    signal.removeEventListener('abort', cancel);
    await reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

/** Re-check wall time on visibility changes because background timers may pause. */
export function streamWatchdog(controller: AbortController, firstFrameMs: number, idleMs: number) {
  let deadline = Date.now() + firstFrameMs;
  let timer: ReturnType<typeof setTimeout>;
  const check = () => {
    clearTimeout(timer);
    if (Date.now() >= deadline) {
      controller.abort(new ApiError({ code: 'event_timeout', message: '事件连接已超时，正在重新连接。' }, 0));
    } else timer = setTimeout(check, deadline - Date.now());
  };
  check();
  if (typeof document !== 'undefined') document.addEventListener('visibilitychange', check);
  return {
    frame: () => { deadline = Date.now() + idleMs; check(); },
    stop: () => {
      clearTimeout(timer);
      if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', check);
    },
  };
}

export async function watchEvents(
  client: GatewayClient,
  signal: AbortSignal,
  onEvent: (event: GatewayEvent) => void,
  onStatus: (status: EventStatus) => void,
  timing = { firstFrameMs: 20000, idleMs: 45000 },
): Promise<void> {
  let lastEventId: string | undefined;
  let failures = 0;
  while (!signal.aborted) {
    let connectedAt = 0;
    const stream = new AbortController();
    const streamSignal = AbortSignal.any([signal, stream.signal]);
    const watchdog = streamWatchdog(stream, timing.firstFrameMs, timing.idleMs);
    onStatus(failures ? 'reconnecting' : 'connecting');
    try {
      const response = await client.eventResponse(lastEventId, streamSignal);
      connectedAt = Date.now();
      await readStream(response, streamSignal, (event) => {
        if (event.id !== undefined) lastEventId = event.id || undefined;
        if (event.type === 'stream.ready') onStatus('live');
        if (['resync-required', 'snapshot_required', 'snapshot-required'].includes(event.type)) {
          lastEventId = undefined;
          onEvent({ ...event, type: 'snapshot_required' });
          return;
        }
        if (event.type !== 'heartbeat' && event.type !== 'stream.checkpoint') onEvent(event);
      }, watchdog.frame);
    } catch (error) {
      if (signal.aborted || (aborted(error) && !stream.signal.aborted)) break;
      if (error instanceof ApiError && [401, 403].includes(error.status)) {
        onStatus('stopped');
        return;
      }
      if (
        error instanceof ApiError &&
        ['event_history_expired', 'event_epoch_mismatch', 'event_too_large'].includes(error.code)
      ) {
        lastEventId = undefined;
        onEvent({
          type: 'snapshot_required',
          data: { code: error.code },
          receivedAt: new Date().toISOString(),
        });
      }
      failures = connectedAt && Date.now() - connectedAt > 30000 ? 1 : failures + 1;
      onStatus('reconnecting');
      watchdog.stop();
      try {
        await delay(
          Math.max(
            Math.min(30000, 1000 * 2 ** Math.min(failures, 5)),
            error instanceof ApiError ? (error.retryAfter ?? 0) * 1000 : 0,
          ),
          signal,
        );
      } catch {
        break;
      }
      continue;
    } finally {
      watchdog.stop();
      stream.abort();
    }
    // Even a server that repeatedly closes a successful stream gets backoff.
    failures = Date.now() - connectedAt > 30000 ? 1 : failures + 1;
    onStatus('reconnecting');
    try {
      await delay(Math.min(30000, 1000 * 2 ** Math.min(failures, 5)), signal);
    } catch {
      break;
    }
  }
  onStatus('idle');
}
