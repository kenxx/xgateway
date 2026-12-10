import { lazy, Suspense, useEffect, useLayoutEffect, useRef } from 'react';
import {
  Activity,
  ArrowUpRight,
  Cable,
  ChevronRight,
  CircleHelp,
  FileCode2,
  Globe2,
  HardDrive,
  History,
  Layers3,
  LayoutDashboard,
  ListFilter,
  ListTodo,
  LogOut,
  Menu,
  Network,
  Radio,
  Server,
  ShieldCheck,
  Waypoints,
  X,
  type LucideIcon,
} from 'lucide-react';
import { NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useGateway } from './hooks/useGateway';
import { Badge, Button, Card, IconButton, PageHeader } from './components';
import { PageBoundary } from './components/PageBoundary';
import OverviewPage from './pages/OverviewPage';
import ConnectPage from './pages/ConnectPage';
const GroupsPage = lazy(() => import('./pages/GroupsPage'));
const NodesPage = lazy(() => import('./pages/NodesPage'));
const FlowsPage = lazy(() => import('./pages/FlowsPage'));
const TrafficPage = lazy(() => import('./pages/TrafficPage'));
const DnsPage = lazy(() => import('./pages/DnsPage'));
const DhcpPage = lazy(() => import('./pages/DhcpPage'));
const RulesPage = lazy(() => import('./pages/RulesPage'));
const ProvidersPage = lazy(() => import('./pages/ProvidersPage'));
const ConfigPage = lazy(() => import('./pages/ConfigPage'));
const HostPage = lazy(() => import('./pages/HostPage'));
const ActivityPage = lazy(() => import('./pages/ActivityPage'));
const OperationsPage = lazy(() => import('./pages/OperationsPage'));

const sections: { label: string; items: { path: string; label: string; icon: LucideIcon; page: typeof OverviewPage | typeof GroupsPage }[] }[] = [
  {
    label: '工作空间',
    items: [{ path: '/', label: '网关概览', icon: LayoutDashboard, page: OverviewPage }],
  },
  {
    label: '流量与策略',
    items: [
      { path: '/groups', label: '策略组', icon: Layers3, page: GroupsPage },
      { path: '/nodes', label: '代理节点', icon: Server, page: NodesPage },
      { path: '/flows', label: '连接与会话', icon: Activity, page: FlowsPage },
      { path: '/traffic', label: '流量统计', icon: ArrowUpRight, page: TrafficPage },
    ],
  },
  {
    label: '网络服务',
    items: [
      { path: '/dns', label: 'DNS 管理', icon: Globe2, page: DnsPage },
      { path: '/dhcp', label: 'DHCP 租约', icon: Network, page: DhcpPage },
      { path: '/rules', label: '路由规则', icon: ListFilter, page: RulesPage },
      { path: '/providers', label: '规则集', icon: HardDrive, page: ProvidersPage },
    ],
  },
  {
    label: '系统管理',
    items: [
      { path: '/config', label: '配置管理', icon: FileCode2, page: ConfigPage },
      { path: '/host', label: '宿主状态', icon: ShieldCheck, page: HostPage },
      { path: '/activity', label: '活动记录', icon: History, page: ActivityPage },
      { path: '/operations', label: '操作中心', icon: ListTodo, page: OperationsPage },
    ],
  },
];
const pages = sections.flatMap((section) => section.items);
function ConnectionPage() {
  const { connection, disconnect } = useGateway();
  return (
    <div className="space-y-3">
      <PageHeader eyebrow="CONNECTION" title="连接设置" description="当前控制台会话与访问权限。" />
      <Card title="当前连接" action={<Badge tone="success">已认证</Badge>}>
        <dl className="space-y-2 text-xs">
          {[
            ['API 地址', connection.endpoint],
            ['身份', connection.actor],
            ['权限', connection.role === 'admin' ? '管理员' : '只读'],
            ['运行版本', connection.system?.version],
          ].map(([label, value]) => (
            <div
              key={label}
              className="grid gap-2 border-b border-[#dce4e9] py-2 sm:grid-cols-[120px_1fr]"
            >
              <dt className="text-slate-400">{label}</dt>
              <dd className="break-all text-slate-700">{value ?? '—'}</dd>
            </div>
          ))}
        </dl>
        <p className="my-3 text-[11px] leading-5 text-slate-500">
          token
          仅保存在页面内存中。断开连接会清除当前身份、事件与操作列表；服务器已接受的后台操作会继续执行。
        </p>
        <Button variant="secondary" onClick={disconnect}>
          <LogOut size={15} />
          断开并更换连接
        </Button>
      </Card>
    </div>
  );
}
export default function App() {
  const { connection, disconnect } = useGateway();
  const location = useLocation();
  const mobile = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const desktop = window.matchMedia('(min-width: 1024px)');
    const closeOnDesktop = () => { if (desktop.matches) mobile.current?.close(); };
    desktop.addEventListener('change', closeOnDesktop);
    return () => desktop.removeEventListener('change', closeOnDesktop);
  }, []);
  useLayoutEffect(() => {
    mobile.current?.close();
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
  }, [location.pathname]);
  if (connection.status !== 'connected') return <ConnectPage />;
  const current = pages.find((page) => page.path === location.pathname);
  const closeMenu = () => mobile.current?.close();
  const sidebar = (compact: boolean) => (
    <>
        <div className="flex h-12 shrink-0 items-center gap-2 border-b border-white/15 px-3">
          <span className="flex size-7 items-center justify-center border border-[#397585] bg-[#1d4857] text-[#a8e3e6]">
            <Waypoints size={16} strokeWidth={1.8} />
          </span>
          <div className="min-w-0 leading-none">
            <span className="block text-[13px] font-semibold tracking-tight text-white">xgateway</span>
            <span className="mt-1 block font-mono text-[9px] tracking-[0.14em] text-[#7ea1ae]">CONTROL PLANE</span>
          </div>
          {compact && <IconButton
            aria-label="关闭导航"
            className="ml-auto min-h-11 min-w-11 text-slate-400 hover:bg-white/10 hover:text-white lg:hidden"
            onClick={closeMenu}
          >
            <X size={18} />
          </IconButton>}
        </div>
        <nav aria-label="主导航" className="scrollbar-thin flex-1 overflow-y-auto px-2 py-2">
          {sections.map((section) => (
            <div key={section.label} className="mb-2">
              <p className="border-b border-white/10 px-2 py-1.5 font-mono text-[9px] font-semibold tracking-[0.12em] text-[#7894a4]">
                {section.label}
              </p>
              {section.items.map(({ path, label, icon: Icon }) => (
                <NavLink
                  key={path}
                  to={path}
                  end={path === '/'}
                  onClick={closeMenu}
                  className={({ isActive }) =>
                    `my-0.5 flex min-h-11 items-center gap-2 border-l-2 px-2 text-sm lg:min-h-8 lg:text-xs transition-colors ${isActive ? 'border-[#51cad2] bg-[#25485a] font-semibold text-white' : 'border-transparent text-[#a8bac7] hover:bg-white/5 hover:text-white'}`
                  }
                >
                  <Icon size={14} strokeWidth={1.8} />
                  {label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="shrink-0 border-t border-white/15 p-2">
          <NavLink
            to="/connection"
            onClick={closeMenu}
            className="flex items-center gap-2 p-1.5 text-[11px] hover:bg-white/5"
          >
            <span className="flex size-7 items-center justify-center border border-white/15 bg-white/5 text-[#aed9df]">
              <Cable size={14} />
            </span>
            <div className="min-w-0">
              <p className="truncate text-slate-200">{connection.actor}</p>
              <p className="mt-0.5 text-[9px] text-[#839cac]">
                {connection.role === 'admin' ? '管理员' : '只读身份'} · 连接设置
              </p>
            </div>
            <ChevronRight size={14} className="ml-auto text-slate-500" />
          </NavLink>
          <div className="mt-1 flex items-center justify-between border-t border-white/10 px-1.5 pt-2 font-mono text-[9px] text-[#8ea7b5]">
            <span>v{connection.system?.version ?? '—'}</span>
            <span
              className={`flex items-center gap-1.5 ${connection.eventStatus === 'live' ? 'text-emerald-300' : 'text-amber-300'}`}
            >
              <span className="size-1.5 bg-current" />
              {connection.eventStatus === 'live' ? '事件在线' : '事件重连中'}
            </span>
          </div>
        </div>
    </>
  );
  return (
    <div className="min-h-screen bg-[#eef2f5]">
      <a href="#main-content" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:bg-white focus:p-3 focus:text-sm focus:text-[#126577]"
        onClick={(event) => { event.preventDefault(); document.getElementById('main-content')?.focus(); }}>
        跳到主内容
      </a>
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-52 flex-col border-r border-[#0c2639] bg-[#142b3d] text-[#b1c2ce] lg:flex">
        {sidebar(false)}
      </aside>
      <dialog
        ref={mobile}
        id="mobile-navigation"
        aria-label="主导航"
        onClick={(event) => { if (event.target === event.currentTarget) closeMenu(); }}
        className="fixed inset-y-0 left-0 m-0 h-dvh max-h-none w-[min(82vw,18rem)] max-w-none overflow-visible border-r border-[#0c2639] bg-[#142b3d] p-0 text-[#b1c2ce] backdrop:bg-slate-950/55 lg:hidden"
      >
        <div className="flex h-full flex-col">{sidebar(true)}</div>
      </dialog>
      <div className="min-w-0 lg:ml-52">
        <header className="sticky top-0 z-20 flex h-12 items-center justify-between gap-2 border-b border-[#cbd6de] bg-white px-3 sm:px-4">
          <div className="flex min-w-0 items-center gap-2">
            <IconButton
              aria-label="打开导航"
              aria-haspopup="dialog"
              aria-controls="mobile-navigation"
              onClick={() => mobile.current?.showModal()}
              className="min-h-11 min-w-11 text-slate-600 hover:text-[#126577] lg:hidden"
            >
              <Menu size={21} />
            </IconButton>
            <span className="hidden font-mono text-[10px] uppercase tracking-[0.12em] text-[#678091] sm:inline">工作台</span>
            <ChevronRight size={12} className="hidden text-[#b5c5cf] sm:inline" />
            <span className="truncate text-xs font-semibold text-[#20394c]">
              {current?.label ?? '连接设置'}
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-3">
            <Badge tone={connection.role === 'admin' ? 'info' : 'neutral'}>
              <ShieldCheck size={12} />
              {connection.role === 'admin' ? '管理员' : '只读'}
            </Badge>
            <a
              href="https://github.com/kenxx/xgateway"
              target="_blank"
              rel="noreferrer"
              aria-label="项目文档"
              className="text-[#657c8c] hover:text-[#126577]"
            >
              <CircleHelp size={18} />
            </a>
            <IconButton
              onClick={disconnect}
              aria-label="断开连接"
              title="断开连接"
              className="text-[#657c8c] hover:text-rose-700"
            >
              <LogOut size={17} />
            </IconButton>
          </div>
        </header>
        <main id="main-content" tabIndex={-1} className="mx-auto max-w-[1920px] scroll-mt-16 p-3 sm:p-4">
          <PageBoundary key={location.pathname}>
            <Suspense fallback={<div role="status" className="border border-slate-200 bg-white p-4 text-sm text-slate-600">正在加载此页面…</div>}>
          <Routes>
            {pages.map(({ path, page: Page }) => (
              <Route key={path} path={path} element={<Page />} />
            ))}
            <Route path="/connection" element={<ConnectionPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
            </Suspense>
          </PageBoundary>
          <footer className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-[#cbd6de] pt-2 font-mono text-[9px] text-[#718796]">
            <span className="flex items-center gap-1.5">
              <Radio size={12} />
              xgateway · 网络控制台
            </span>
            <a
              href="https://github.com/kenxx/xgateway"
              target="_blank"
              rel="noreferrer"
              className="flex items-center gap-1 hover:text-[#126577]"
            >
              项目与文档
              <ArrowUpRight size={12} />
            </a>
          </footer>
        </main>
      </div>
    </div>
  );
}
