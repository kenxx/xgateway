import { useState, type FormEvent } from 'react';
import {
  ArrowRight,
  Cable,
  Check,
  KeyRound,
  LoaderCircle,
  ShieldCheck,
  Terminal,
  Waypoints,
} from 'lucide-react';
import { useGateway } from '../hooks/useGateway';
import { Button, ErrorState, Field, Input } from '../components';
import { DEMO_MODE } from '../demo';

export default function ConnectPage() {
  const { connection, connect } = useGateway();
  const [endpoint, setEndpoint] = useState(window.location.origin);
  const [token, setToken] = useState('');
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
      setError(failure);
    }
  }
  if (DEMO_MODE) {
    return (
      <main className="auth-grid flex min-h-screen items-center justify-center bg-[#11182a] px-6 py-12">
        <section className="w-full max-w-md rounded-2xl bg-white p-8 shadow-2xl">
          <Waypoints size={32} className="text-indigo-500" />
          <p className="mt-6 text-xs font-semibold tracking-widest text-amber-600">DEMO PREVIEW</p>
          <h1 className="mt-3 text-2xl font-semibold text-slate-900">预览 xgateway 后台</h1>
          <p className="mt-4 text-sm leading-7 text-slate-500">
            使用示例数据浏览管理界面。这是只读演示环境，不会连接或操作真实网关，也不需要真实 token。
          </p>
          {connection.error != null && (
            <div className="mt-5">
              <ErrorState error={connection.error} />
            </div>
          )}
          <Button
            className="mt-7 w-full"
            disabled={busy}
            onClick={() => {
              void connect({ endpoint: window.location.origin, token: 'demo-preview' }).catch(
                () => undefined,
              );
            }}
          >
            {busy ? (
              <>
                <LoaderCircle size={16} className="animate-spin" />
                正在进入…
              </>
            ) : (
              <>
                进入演示控制台
                <ArrowRight size={16} />
              </>
            )}
          </Button>
          <p className="mt-5 text-xs leading-6 text-slate-400">
            策略组、连接、DNS、DHCP、规则、配置及宿主页面使用同一套前端代码。
          </p>
        </section>
      </main>
    );
  }
  return (
    <div className="min-h-screen bg-white lg:grid lg:grid-cols-[1.05fr_1fr]">
      <section className="auth-grid relative flex min-h-[300px] flex-col overflow-hidden bg-[#11182a] px-8 py-8 text-white lg:min-h-screen lg:px-16 lg:py-12">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-indigo-400/30 bg-indigo-500/20 text-indigo-300">
            <Waypoints size={23} />
          </span>
          <span className="text-xl font-semibold tracking-tight">
            xgateway
            <span className="ml-2 text-xs font-normal tracking-wide text-slate-400">CONSOLE</span>
          </span>
        </div>
        <div className="relative z-10 my-auto max-w-lg py-12 lg:py-20">
          <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-indigo-400/20 bg-indigo-500/10 px-3 py-1.5 text-[11px] tracking-widest text-indigo-300">
            <span className="h-1.5 w-1.5 rounded-full bg-indigo-400" />
            网络控制，尽在一处
          </div>
          <h1 className="text-4xl font-semibold leading-[1.35] tracking-tight sm:text-5xl">
            看清每一条路径。
            <br />
            <span className="text-indigo-300">掌控你的网关。</span>
          </h1>
          <p className="mt-6 max-w-sm text-sm leading-7 text-slate-400">
            从出口选择到 DNS、DHCP 和连接状态，直接管理正在运行的 xgateway。
          </p>
          <div className="mt-9 hidden space-y-4 text-sm text-slate-300 sm:block">
            {['查看真实状态与流量统计', '切换策略组，管理代理会话', '审阅配置变更与操作结果'].map(
              (item) => (
                <p key={item} className="flex items-center gap-3">
                  <Check size={16} className="text-indigo-400" />
                  {item}
                </p>
              ),
            )}
          </div>
        </div>
        <div className="absolute -right-24 bottom-12 h-80 w-80 rounded-full border border-indigo-400/10">
          <div className="absolute inset-8 rounded-full border border-indigo-400/10" />
          <div className="absolute inset-16 rounded-full border border-indigo-400/10" />
          <div className="absolute inset-24 rounded-full bg-indigo-400/5" />
        </div>
        <p className="relative z-10 text-[11px] tracking-widest text-slate-500">
          LINUX GATEWAY · IPv4 · SS2022
        </p>
      </section>
      <main className="flex items-center justify-center px-6 py-12 sm:px-12 lg:py-20">
        <div className="animate-rise w-full max-w-sm">
          <div className="mb-6 flex h-12 w-12 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
            <Cable size={24} />
          </div>
          <p className="text-[11px] font-semibold tracking-widest text-indigo-500">连接管理 API</p>
          <h2 className="mt-3 text-2xl font-semibold tracking-tight text-slate-900">
            进入网关控制台
          </h2>
          <p className="mt-3 text-sm leading-6 text-slate-500">
            使用管理员或只读 token 连接，权限由网关验证。
          </p>
          <form onSubmit={(event) => void submit(event)} className="mt-8 space-y-5">
            <Field
              label="API 基础地址"
              hint="默认使用当前站点。独立部署时，将 /api/v1 反向代理到网关。"
            >
              <Input
                value={endpoint}
                onChange={(event) => setEndpoint(event.target.value)}
                disabled={busy}
                required
                spellCheck={false}
                autoComplete="off"
                aria-label="API 基础地址"
              />
            </Field>
            <Field
              label={
                <span className="flex items-center gap-2">
                  <KeyRound size={13} />
                  Bearer token
                </span>
              }
              hint="token 仅保存在当前页面内存，刷新页面后需要重新输入。"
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
            {(error || connection.error) != null && (
              <ErrorState error={error ?? connection.error} />
            )}
            <Button type="submit" className="w-full" disabled={busy || !token.trim()}>
              {busy ? (
                <>
                  <LoaderCircle size={16} className="animate-spin" />
                  正在连接…
                </>
              ) : (
                <>
                  连接网关
                  <ArrowRight size={16} />
                </>
              )}
            </Button>
          </form>
          <div className="mt-8 rounded-xl border border-slate-200 bg-slate-50 p-4">
            <p className="flex items-center gap-2 text-xs font-medium text-slate-700">
              <Terminal size={14} />
              首次连接
            </p>
            <p className="mt-2 text-xs leading-6 text-slate-500">已有配置的网关运行：</p>
            <code className="mt-2 block overflow-x-auto whitespace-nowrap text-[11px] text-slate-600">
              {'sudo xgateway-setup --enable-web \\'}
              <br /> --web-listen 127.0.0.1:9091
            </code>
            <p className="mt-2 text-xs leading-6 text-slate-500">
              按命令输出的说明读取 token。通过 SSH 隧道或 HTTPS 代理访问远程网关。
            </p>
          </div>
          <p className="mt-6 flex items-center gap-2 text-[11px] text-slate-400">
            <ShieldCheck size={14} />
            只读身份可查看状态；管理员可执行控制操作。
          </p>
        </div>
      </main>
    </div>
  );
}
