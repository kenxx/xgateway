/** Local demonstration server. Never connects to or changes a real gateway. */
import { createServer } from 'node:http';
import { readFile, realpath, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve, sep, extname } from 'node:path';
import { randomUUID } from 'node:crypto';
import { createPreviewData } from './data.ts';

const directory = await realpath(fileURLToPath(new URL('../dist-demo/', import.meta.url))).catch(
  () => {
    throw new Error('Demo build missing. Run pnpm --dir web build:demo first.');
  },
);
const { resources, collections } = createPreviewData();
const snapshots = new Map();
const connections = new Set();
const meta = resources['/system'].meta;
const started = Date.now();
const port = Number(process.env.PORT ?? 8080);
const host = process.env.HOST ?? '127.0.0.1';
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be 1–65535');

function json(response, status, value) {
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  response.end(JSON.stringify(value));
}
function fail(response, status, code, message) {
  json(response, status, { error: { code, message, request_id: `demo-${randomUUID()}` } });
}
function targetName(target) {
  return target?.type === 'group' ? target.name : target?.type?.toUpperCase();
}
function filter(path, rows, parameters) {
  return rows.filter((row) => {
    for (const [key, value] of parameters) {
      if (!value || ['limit', 'cursor'].includes(key)) continue;
      const values = {
        name: row.name,
        type: row.type,
        kind: row.kind,
        status: row.status,
        state: row.state,
        protocol: row.protocol,
        node: row.node,
        client_ip: row.client?.ip,
        destination_ip: row.destination?.ip,
        domain: row.domain,
        ip: row.ip,
        mac: row.mac,
        upstream: row.upstream,
        conflict: row.conflict,
        stale_generation: row.stale_generation,
        target: targetName(row.target),
        actor: row.actor,
        operation_id: row.operation_id,
        generation: row.config_generation,
        config_generation: row.config_generation,
        stale: row.stale_generation,
        up: row.health?.up,
        health: row.health?.up == null ? 'unknown' : row.health.up ? 'up' : 'down',
      };
      if (!(key in values)) continue;
      const actual = values[key];
      if (key === 'domain' && path.startsWith('/dns/')) {
        const domain = String(actual ?? '').toLowerCase();
        const suffix = value.toLowerCase().replace(/\.$/, '');
        if (domain !== suffix && !domain.endsWith(`.${suffix}`)) return false;
      } else if (String(actual ?? '').toLowerCase() !== value.toLowerCase()) return false;
    }
    return true;
  });
}
function collection(response, path, parameters) {
  for (const [id, snapshot] of snapshots) if (snapshot.expires <= Date.now()) snapshots.delete(id);
  let saved;
  let offset = 0;
  const cursor = parameters.get('cursor');
  if (cursor) {
    let parsed;
    try {
      parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString());
    } catch {
      return fail(response, 400, 'invalid_cursor', '演示游标无效。');
    }
    saved = snapshots.get(parsed.id);
    if (!saved || saved.path !== path)
      return fail(response, 410, 'snapshot_expired', '演示快照已过期，请读取新快照。');
    offset = parsed.offset;
    if (!Number.isInteger(offset) || offset < 0 || offset > saved.rows.length)
      return fail(response, 400, 'invalid_cursor', '演示游标无效。');
  } else {
    const limit = Number(parameters.get('limit') ?? 50);
    if (!Number.isInteger(limit) || limit < 1 || limit > 500)
      return fail(response, 400, 'invalid_limit', 'limit 必须为 1–500。');
    const now = new Date().toISOString();
    saved = {
      id: randomUUID(),
      path,
      rows: structuredClone(filter(path, collections[path], parameters)),
      limit,
      expires: Date.now() + 60000,
      now,
    };
    if (snapshots.size >= 100) snapshots.delete(snapshots.keys().next().value);
    snapshots.set(saved.id, saved);
  }
  const next = offset + saved.limit;
  json(response, 200, {
    items: saved.rows.slice(offset, next),
    total: saved.rows.length,
    next_cursor:
      next < saved.rows.length
        ? Buffer.from(JSON.stringify({ id: saved.id, offset: next })).toString('base64url')
        : null,
    snapshot: {
      id: saved.id,
      started_at: saved.now,
      completed_at: saved.now,
      expires_at: new Date(saved.expires).toISOString(),
      complete: true,
      consistency: 'config_snapshot',
      captured_count: saved.rows.length,
      truncation_reason: null,
    },
    meta: { ...meta, observed_at: saved.now },
    ...(path === '/dhcp/leases' ? { pool: resources['/dhcp/pool'] } : {}),
  });
}
function events(request, response) {
  response.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-store',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  connections.add(response);
  response.write(
    `event: stream.ready\ndata: ${JSON.stringify({ preview: true, message: '演示事件流，非真实网关状态。' })}\n\n`,
  );
  const heartbeat = setInterval(() => response.write(': demo heartbeat\n\n'), 15000);
  response.on('close', () => {
    clearInterval(heartbeat);
    connections.delete(response);
  });
}
const mime = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};
const server = createServer(async (request, response) => {
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  );
  response.setHeader('Referrer-Policy', 'no-referrer');
  try {
    const url = new URL(request.url, 'http://preview.local');
    if (url.pathname.startsWith('/api/')) {
      if (!url.pathname.startsWith('/api/v1/'))
        return fail(response, 404, 'not_found', '演示 API 不存在。');
      if (request.method !== 'GET')
        return fail(response, 403, 'preview_read_only', '演示环境只读，不会执行写操作。');
      if (request.headers.authorization !== 'Bearer demo-preview')
        return fail(
          response,
          401,
          'unauthorized',
          '请使用页面上的演示入口，不要输入真实网关 token。',
        );
      const path = url.pathname.slice('/api/v1'.length);
      if (path === '/events') return events(request, response);
      if (path === '/rules/match')
        return fail(
          response,
          422,
          'preview_diagnostic_unavailable',
          '演示环境不执行规则诊断或 DNS 解析。请连接真实网关。',
        );
      if (path in collections) return collection(response, path, url.searchParams);
      const detail = path.match(/^\/(flows|groups|nodes|rule-providers)\/([^/]+)$/);
      if (detail) {
        const value = collections[`/${detail[1]}`].find(
          (row) => (detail[1] === 'flows' ? row.id : row.name) === decodeURIComponent(detail[2]),
        );
        if (value)
          return json(response, 200, {
            ...value,
            meta: { ...meta, observed_at: new Date().toISOString() },
          });
      }
      if (path in resources && path !== '/dhcp/pool') {
        const value = structuredClone(resources[path]);
        if (value.meta) value.meta.observed_at = new Date().toISOString();
        if (path === '/system') value.uptime_ms += Date.now() - started;
        return json(response, 200, value);
      }
      return fail(response, 404, 'not_found', '此演示资源不存在。');
    }
    if (!['GET', 'HEAD'].includes(request.method)) {
      response.writeHead(405, { Allow: 'GET, HEAD' });
      return response.end();
    }
    const path = decodeURIComponent(url.pathname);
    if (path !== '/' && path !== '/index.html' && !path.startsWith('/assets/')) {
      response.writeHead(404);
      return response.end();
    }
    const candidate = resolve(directory, path === '/' ? 'index.html' : `.${path}`);
    const file = await realpath(candidate);
    if (!file.startsWith(directory + sep)) {
      response.writeHead(404);
      return response.end();
    }
    const info = await stat(file);
    if (!info.isFile() || info.size > 16 * 1024 * 1024 || !mime[extname(file)]) {
      response.writeHead(404);
      return response.end();
    }
    response.writeHead(200, {
      'Content-Type': mime[extname(file)],
      'Cache-Control': 'no-store',
      'Content-Length': info.size,
    });
    response.end(request.method === 'HEAD' ? undefined : await readFile(file));
  } catch {
    if (!response.headersSent) fail(response, 404, 'not_found', '演示资源不存在。');
    else response.destroy();
  }
});
server.listen(port, host, () =>
  console.log(`xgateway demo: http://${host}:${port}/ (sample data, read only)`),
);
function stop() {
  for (const response of connections) response.end();
  server.close();
}
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
