import { useState, type FormEvent } from 'react';
import {
  ArrowRight,
  Cable,
  KeyRound,
  LoaderCircle,
  ShieldCheck,
  Terminal,
  Waypoints,
} from 'lucide-react';
import { useGateway } from '../hooks/useGateway';
import { Button, ErrorState, Field, Input } from '../components';

export default function ConnectPage() {
  const { connection, connect } = useGateway();
  const [endpoint, setEndpoint] = useState(window.location.origin);
  const [token, setToken] = useState('');
  const [showEndpoint, setShowEndpoint] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const busy = connection.status === 'connecting';

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    try {
      await connect({ endpoint, token });
      setToken('');
    } catch (failure) {
      setToken('');
      if (failure instanceof Error && 'code' in failure && ['invalid_endpoint', 'mixed_content', 'cross_origin_endpoint'].includes(String(failure.code))) setShowEndpoint(true);
      setError(failure);
    }
  }

  return (
    <div className="grid min-h-dvh grid-rows-[auto_1fr] bg-[#eef2f5] lg:grid-rows-1 lg:grid-cols-[minmax(320px,0.8fr)_minmax(420px,1.2fr)]">
      <header className="auth-grid flex items-center gap-3 border-b border-[#1c4554] bg-[#142b3d] px-4 py-3 text-white sm:px-8 lg:min-h-screen lg:flex-col lg:items-start lg:justify-center lg:border-b-0 lg:border-r lg:px-12">
        <span className="flex size-9 shrink-0 items-center justify-center border border-[#4d8d99] bg-[#1d4857] text-[#b4ebed] lg:size-12">
          <Waypoints size={21} strokeWidth={1.8} />
        </span>
        <div>
          <p className="text-base font-semibold tracking-tight lg:text-3xl">xgateway</p>
          <p className="text-xs text-[#b9d1dc] lg:mt-2">网关管理控制台</p>
        </div>
        <p className="mt-4 hidden max-w-xs text-sm leading-6 text-[#b9d1dc] lg:block">检查连接、流量和出口策略，先查看，再决定是否改动配置。</p>
      </header>

      <main className="flex items-start justify-center p-4 sm:p-8 lg:items-center">
        <div className="w-full max-w-md border border-[#cbd6de] bg-white">
          <div className="flex items-center justify-between border-b border-[#cbd6de] bg-[#f4f7f9] px-4 py-2.5">
            <span className="font-mono text-[10px] font-semibold tracking-[0.14em] text-[#527084]">
              访问验证
            </span>
            <Cable size={15} className="text-[#126577]" />
          </div>
          <div className="p-4 sm:p-5">
            <h1 className="text-lg font-semibold text-[#172f43]">连接网关</h1>
            <p className="mt-1 text-xs leading-5 text-slate-500">
              使用管理员或只读 token 连接，权限由网关验证。
            </p>
            <form onSubmit={(event) => void submit(event)} className="mt-5 space-y-3">
              <Field
                label={
                  <span className="flex items-center gap-1.5">
                    <KeyRound size={12} /> Bearer token
                  </span>
                }
                hint="token 仅保存在当前页面内存，刷新后需重新输入。"
              >
                <Input
                  type="password"
                  value={token}
                  onChange={(event) => setToken(event.target.value)}
                  placeholder="粘贴网关访问 token"
                  disabled={busy}
                  required
                  autoComplete="off"
                  spellCheck={false}
                  aria-label="Bearer token"
                />
              </Field>
              <details open={showEndpoint} onToggle={(event) => setShowEndpoint(event.currentTarget.open)}>
                <summary className="cursor-pointer break-all py-2 text-xs text-[#126577]">
                  API 地址 · {endpoint === window.location.origin ? '当前站点' : endpoint || '当前站点'}
                </summary>
                <div className="mt-2">
              <Field label="API 基础地址" hint="默认使用当前站点；独立部署时请代理 /api/v1。">
                <Input
                  value={endpoint}
                  onChange={(event) => setEndpoint(event.target.value)}
                  disabled={busy}
                  spellCheck={false}
                  autoComplete="off"
                  aria-label="API 基础地址"
                />
              </Field>
                </div>
              </details>
              {(error || connection.error) != null && (
                <ErrorState error={error ?? connection.error} />
              )}
              <Button type="submit" className="w-full" disabled={busy || !token.trim()}>
                {busy ? (
                  <>
                    <LoaderCircle size={14} className="animate-spin" /> 正在连接…
                  </>
                ) : (
                  <>
                    连接网关 <ArrowRight size={14} />
                  </>
                )}
              </Button>
            </form>
          </div>
          <div className="border-t border-[#dce4e9] bg-[#f7f9fa] px-4 py-3 sm:px-5">
            <details className="group">
              <summary className="flex cursor-pointer items-center gap-2 text-[11px] font-semibold text-[#354e61]">
                <Terminal size={13} /> 首次连接与 Web 启用
              </summary>
              <p className="mt-2 text-[11px] leading-5 text-slate-500">已有配置的网关运行：</p>
              <code className="mt-1 block overflow-x-auto whitespace-nowrap border border-[#dce4e9] bg-white p-2 font-mono text-[10px] text-[#354e61]">
                {'sudo xgateway-setup --enable-web \\'}
                <br /> --web-listen 127.0.0.1:9091
              </code>
              <p className="mt-2 text-[11px] leading-5 text-slate-500">
                按命令输出读取 token；远程访问使用 SSH 隧道或 HTTPS 代理。
              </p>
            </details>
            <p className="mt-3 flex items-center gap-1.5 text-[10px] text-slate-500">
              <ShieldCheck size={12} /> 只读身份可查看状态，管理员可执行控制操作。
            </p>
          </div>
        </div>
      </main>
    </div>
  );
}
