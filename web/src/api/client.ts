import type { ErrorBody, Operation, Query } from './types';

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly requestId?: string;
  readonly retryAfter?: number;
  readonly details?: unknown;

  constructor(body: ErrorBody, status: number, retryAfter?: number) {
    super(body.message);
    this.name = 'ApiError';
    this.code = body.code;
    this.status = status;
    this.requestId = body.request_id;
    this.retryAfter = retryAfter;
    this.details = body.details;
  }
}

export class OperationFailure extends ApiError {
  readonly operation: Operation;
  constructor(operation: Operation) {
    super(
      {
        ...(operation.error ?? { code: 'operation_failed', message: '操作执行失败' }),
        request_id: operation.request_id,
      },
      operation.error?.http_status ?? 500,
    );
    this.name = 'OperationFailure';
    this.operation = operation;
  }
}

export class OperationUnavailable extends ApiError {
  constructor(operation: Operation) {
    super({
      code: 'operation_unavailable',
      message: '网关已无法查询原任务。请先核对已生效的结果，再决定是否发起新操作。',
      request_id: operation.request_id,
      details: { operation_id: operation.id },
    }, 410);
    this.name = 'OperationUnavailable';
  }
}

export interface Mutation {
  method: 'POST' | 'PUT' | 'DELETE';
  path: string;
  body?: unknown;
  query?: Query;
  idempotencyKey?: string;
}

export function normalizeEndpoint(endpoint: string): string {
  const value = endpoint.trim() || '/';
  const url = new URL(value, window.location.origin);
  if (
    !['http:', 'https:'].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    throw new ApiError(
      {
        code: 'invalid_endpoint',
        message: 'API 地址只能包含 HTTP(S) 来源与基础路径，不能包含凭据、查询或片段。',
      },
      0,
    );
  }
  if (window.location.protocol === 'https:' && url.protocol !== 'https:') {
    throw new ApiError(
      { code: 'mixed_content', message: 'HTTPS 面板需要通过 HTTPS 接入 API。' },
      0,
    );
  }
  if (url.origin !== window.location.origin) {
    throw new ApiError(
      {
        code: 'cross_origin_endpoint',
        message:
          '管理面板仅连接同源 API。独立部署时请把 /api/v1 反向代理到网关；可填写同源基础路径。',
      },
      0,
    );
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
}

/** getRandomValues also works on a directly hosted HTTP management address. */
export function requestKey(): string {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
}

export function uncertainResult(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.status === 0 ||
      error.status === 429 ||
      error.status >= 500 ||
      error.code === 'invalid_response')
  );
}

export function operationValue<T = unknown>(value: unknown): Operation<T> {
  if (
    typeof value !== 'object' ||
    value === null ||
    !('id' in value) ||
    typeof value.id !== 'string' ||
    !value.id ||
    !('status' in value) ||
    typeof value.status !== 'string' ||
    !['pending', 'running', 'succeeded', 'failed'].includes(value.status) ||
    !('request_id' in value) ||
    typeof value.request_id !== 'string'
  ) {
    throw new ApiError(
      {
        code: 'invalid_response',
        message: 'API 没有返回有效操作状态；请保留当前请求并用相同参数重试。',
      },
      200,
    );
  }
  return value as Operation<T>;
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return typeof error === 'string' ? error : '请求失败，请重试。';
}

export function aborted(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError';
}

export function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
      return;
    }
    const abort = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
      reject(signal?.reason ?? new DOMException('Aborted', 'AbortError'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', abort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', abort, { once: true });
  });
}

function retrySeconds(header: string | null): number | undefined {
  if (!header) return undefined;
  if (/^\d+$/.test(header)) return Math.min(Number(header), 300);
  const date = Date.parse(header);
  return Number.isNaN(date)
    ? undefined
    : Math.min(300, Math.max(0, Math.ceil((date - Date.now()) / 1000)));
}

export class GatewayClient {
  readonly endpoint: string;
  private token: string;
  private lifetime = new AbortController();
  onUnauthorized?: () => void;

  constructor(endpoint: string, token: string) {
    this.endpoint = normalizeEndpoint(endpoint);
    this.token = token.trim();
    if (!this.token || /[\r\n]/.test(this.token))
      throw new ApiError({ code: 'invalid_token', message: '请输入有效的 Bearer token。' }, 0);
  }

  destroy(): void {
    this.lifetime.abort();
    this.token = '';
  }

  url(path: string, query?: Query): string {
    if (
      !path.startsWith('/') ||
      path.startsWith('//') ||
      /[?#\\]/.test(path) ||
      path.split('/').some((part) => part === '.' || part === '..')
    ) {
      throw new ApiError({ code: 'invalid_path', message: '无效的 API 路径。' }, 0);
    }
    const url = new URL(`${this.endpoint}/api/v1${path}`);
    for (const [key, value] of Object.entries(query ?? {}))
      if (value !== undefined && value !== null && value !== '')
        url.searchParams.set(key, String(value));
    return url.toString();
  }

  async request<T>(
    method: string,
    path: string,
    query?: Query,
    body?: unknown,
    options: { signal?: AbortSignal; idempotencyKey?: string; timeoutMs?: number } = {},
  ): Promise<T> {
    const signals = [this.lifetime.signal, AbortSignal.timeout(options.timeoutMs ?? 45000)];
    if (options.signal) signals.push(options.signal);
    const headers = new Headers({
      Accept: 'application/json',
      Authorization: `Bearer ${this.token}`,
      'X-Request-ID': requestKey(),
    });
    if (body !== undefined) headers.set('Content-Type', 'application/json');
    if (options.idempotencyKey) headers.set('Idempotency-Key', options.idempotencyKey);
    let response: Response;
    try {
      response = await fetch(this.url(path, query), {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.any(signals),
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      });
    } catch (error) {
      if (this.lifetime.signal.aborted || options.signal?.aborted)
        throw new DOMException('Aborted', 'AbortError');
      throw new ApiError(
        {
          code: 'network_error',
          message: '无法连接 API。请检查网关状态、地址和同源反向代理配置。',
        },
        0,
      );
    }
    if (response.status === 401) {
      this.onUnauthorized?.();
      throw new ApiError(
        {
          code: 'unauthorized',
          message: '认证已失效，请重新连接。',
          request_id: response.headers.get('X-Request-ID') ?? undefined,
        },
        401,
      );
    }
    let value: unknown;
    try {
      value = await response.json();
    } catch {
      if (this.lifetime.signal.aborted || options.signal?.aborted)
        throw new DOMException('Aborted', 'AbortError');
      throw new ApiError(
        {
          code: 'invalid_response',
          message: 'API 没有返回有效 JSON。请检查代理是否正确转发 /api/v1。',
          request_id: response.headers.get('X-Request-ID') ?? undefined,
        },
        response.status,
      );
    }
    if (!response.ok) {
      // Health is a readable resource: HTTP 503 is also its documented failed state.
      if (
        path === '/system/health' &&
        response.status === 503 &&
        typeof value === 'object' &&
        value !== null &&
        'status' in value &&
        value.status === 'failed'
      )
        return value as T;
      const envelope = value as { error?: ErrorBody };
      throw new ApiError(
        envelope?.error ?? { code: 'http_error', message: `API 返回 HTTP ${response.status}` },
        response.status,
        retrySeconds(response.headers.get('Retry-After')),
      );
    }
    return value as T;
  }

  get<T>(path: string, query?: Query, options?: { signal?: AbortSignal }): Promise<T> {
    return this.request('GET', path, query, undefined, options);
  }

  async operation<T = unknown>(mutation: Mutation, signal?: AbortSignal): Promise<Operation<T>> {
    // A retry uses the exact same method, path, query, body and key.
    const key = mutation.idempotencyKey ?? requestKey();
    const { method, path } = mutation;
    // Freeze wire parameters before retrying so caller state cannot change a
    // request that may already have been accepted under this idempotency key.
    const query = { ...mutation.query, wait: 30 };
    const body =
      mutation.body === undefined
        ? undefined
        : (JSON.parse(JSON.stringify(mutation.body)) as unknown);
    for (let attempt = 0; ; attempt++) {
      try {
        return operationValue<T>(
          await this.request<unknown>(method, path, query, body, { signal, idempotencyKey: key }),
        );
      } catch (error) {
        if (
          !uncertainResult(error) ||
          attempt >= 2 ||
          this.lifetime.signal.aborted ||
          signal?.aborted
        )
          throw error;
        await delay(
          Math.max(1000 * 2 ** attempt, ((error as ApiError).retryAfter ?? 0) * 1000),
          signal,
        );
      }
    }
  }

  async eventResponse(lastEventId: string | undefined, signal: AbortSignal): Promise<Response> {
    const headers = new Headers({
      Accept: 'text/event-stream',
      Authorization: `Bearer ${this.token}`,
    });
    if (lastEventId) headers.set('Last-Event-ID', lastEventId);
    const response = await fetch(this.url('/events'), {
      headers,
      signal: AbortSignal.any([signal, this.lifetime.signal]),
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
    });
    if (response.status === 401) {
      this.onUnauthorized?.();
      throw new ApiError({ code: 'unauthorized', message: '认证已失效，请重新连接。' }, 401);
    }
    if (!response.ok) {
      const envelope = (await response.json().catch(() => null)) as { error?: ErrorBody } | null;
      throw new ApiError(
        envelope?.error ?? {
          code: 'stream_unavailable',
          message: `事件连接返回 HTTP ${response.status}`,
        },
        response.status,
        retrySeconds(response.headers.get('Retry-After')),
      );
    }
    if (!response.headers.get('Content-Type')?.includes('text/event-stream') || !response.body)
      throw new ApiError(
        { code: 'invalid_event_stream', message: '服务器没有返回有效事件流。' },
        0,
      );
    return response;
  }
}
