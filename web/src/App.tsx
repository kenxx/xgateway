import { useState } from 'react';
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
} from 'lucide-react';
import { NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useGateway } from './hooks/useGateway';
import { Badge, Button, Card, PageHeader } from './components';
import { DEMO_MODE } from './demo';
import OverviewPage from './pages/OverviewPage';
import ConnectPage from './pages/ConnectPage';
import GroupsPage from './pages/GroupsPage';
import NodesPage from './pages/NodesPage';
import FlowsPage from './pages/FlowsPage';
import DnsPage from './pages/DnsPage';
import DhcpPage from './pages/DhcpPage';
import RulesPage from './pages/RulesPage';
import ProvidersPage from './pages/ProvidersPage';
import ConfigPage from './pages/ConfigPage';
import HostPage from './pages/HostPage';
import ActivityPage from './pages/ActivityPage';
import OperationsPage from './pages/OperationsPage';

const sections = [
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
    <div className="space-y-6">
      <PageHeader eyebrow="CONNECTION" title="连接设置" description="当前控制台会话与访问权限。" />
      <Card title="当前连接" action={<Badge tone="success">已认证</Badge>}>
        <dl className="space-y-4 text-sm">
          {[
            ['API 地址', connection.endpoint],
            ['身份', connection.actor],
            ['权限', connection.role === 'admin' ? '管理员' : '只读'],
            ['运行版本', connection.system?.version],
          ].map(([label, value]) => (
            <div
              key={label}
              className="grid gap-2 border-b border-slate-100 pb-4 sm:grid-cols-[140px_1fr]"
            >
              <dt className="text-slate-400">{label}</dt>
              <dd className="break-all text-slate-700">{value ?? '—'}</dd>
            </div>
          ))}
        </dl>
        <p className="my-5 text-xs leading-6 text-slate-500">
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
  const [mobileOpen, setMobileOpen] = useState(false);
  if (connection.status !== 'connected') return <ConnectPage />;
  const current = pages.find((page) => page.path === location.pathname);
  return (
    <div className="min-h-screen bg-[#f4f6fa]">
      {mobileOpen && (
        <button
          aria-label="关闭导航"
          onClick={() => setMobileOpen(false)}
          className="fixed inset-0 z-30 bg-slate-950/50 lg:hidden"
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-60 flex-col bg-[#11182a] text-slate-300 transition-transform lg:translate-x-0 ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}`}
      >
        <div className="flex h-[76px] shrink-0 items-center gap-3 border-b border-white/5 px-6">
          <Waypoints size={27} className="text-indigo-400" />
          <span className="text-lg font-semibold tracking-tight text-white">
            xgateway<span className="ml-1 text-indigo-400">.</span>
          </span>
          <button
            aria-label="关闭导航"
            className="ml-auto text-slate-400 lg:hidden"
            onClick={() => setMobileOpen(false)}
          >
            <X size={18} />
          </button>
        </div>
        <nav aria-label="主导航" className="flex-1 overflow-y-auto px-3 py-4">
          {sections.map((section) => (
            <div key={section.label} className="mb-5">
              <p className="mb-2 px-3 text-[10px] tracking-widest text-slate-500">
                {section.label}
              </p>
              {section.items.map(({ path, label, icon: Icon }) => (
                <NavLink
                  key={path}
                  to={path}
                  end={path === '/'}
                  onClick={() => setMobileOpen(false)}
                  className={({ isActive }) =>
                    `my-1 flex items-center gap-3 rounded-lg px-3 py-2.5 text-[13px] transition-colors ${isActive ? 'bg-indigo-500/15 font-medium text-indigo-300' : 'text-slate-400 hover:bg-white/5 hover:text-slate-200'}`
                  }
                >
                  <Icon size={17} strokeWidth={1.7} />
                  {label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="shrink-0 border-t border-white/5 p-4">
          <NavLink
            to="/connection"
            onClick={() => setMobileOpen(false)}
            className="flex items-center gap-3 rounded-lg p-2 text-xs hover:bg-white/5"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-700/40 text-slate-300">
              <Cable size={17} />
            </span>
            <div className="min-w-0">
              <p className="truncate text-slate-200">{connection.actor}</p>
              <p className="mt-1 text-[10px] text-slate-500">
                {connection.role === 'admin' ? '管理员' : '只读身份'} · 连接设置
              </p>
            </div>
            <ChevronRight size={14} className="ml-auto text-slate-500" />
          </NavLink>
          <div className="mt-4 flex items-center justify-between px-2 text-[10px] text-slate-500">
            <span>v{connection.system?.version ?? '—'}</span>
            <span
              className={`flex items-center gap-1.5 ${connection.eventStatus === 'live' ? 'text-emerald-400/80' : 'text-amber-400/80'}`}
            >
              <span className="h-1 w-1 rounded-full bg-current" />
              {connection.eventStatus === 'live' ? '事件在线' : '事件重连中'}
            </span>
          </div>
        </div>
      </aside>
      <div className="lg:ml-60">
        {DEMO_MODE && (
          <div
            role="status"
            className="border-b border-amber-200 bg-amber-50 px-5 py-3 text-center text-xs leading-6 text-amber-800"
          >
            演示预览 · 所有数据均为示例 · 只读，不连接或控制真实网关
          </div>
        )}
        <header className="sticky top-0 z-20 flex h-[76px] items-center justify-between gap-4 border-b border-slate-200/80 bg-white/95 px-5 backdrop-blur sm:px-8">
          <div className="flex items-center gap-3">
            <button
              aria-label="打开导航"
              onClick={() => setMobileOpen(true)}
              className="text-slate-500 lg:hidden"
            >
              <Menu size={21} />
            </button>
            <span className="hidden text-xs text-slate-400 sm:inline">控制台</span>
            <ChevronRight size={13} className="hidden text-slate-300 sm:inline" />
            <span className="text-xs font-medium text-slate-600">
              {current?.label ?? '连接设置'}
            </span>
          </div>
          <div className="flex items-center gap-4">
            {DEMO_MODE && <Badge tone="warning">演示数据</Badge>}
            <Badge tone={connection.role === 'admin' ? 'info' : 'neutral'}>
              <ShieldCheck size={12} />
              {connection.role === 'admin' ? '管理员' : '只读'}
            </Badge>
            <a
              href="https://github.com/kenxx/xgateway"
              target="_blank"
              rel="noreferrer"
              aria-label="项目文档"
              className="text-slate-400 hover:text-indigo-600"
            >
              <CircleHelp size={18} />
            </a>
            <button
              onClick={disconnect}
              aria-label="断开连接"
              title="断开连接"
              className="text-slate-400 hover:text-rose-600"
            >
              <LogOut size={17} />
            </button>
          </div>
        </header>
        <main className="mx-auto max-w-[1600px] p-5 sm:p-8">
          <Routes>
            {pages.map(({ path, page: Page }) => (
              <Route key={path} path={path} element={<Page />} />
            ))}
            <Route path="/connection" element={<ConnectionPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
          <footer className="mt-10 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-5 text-[10px] text-slate-400">
            <span className="flex items-center gap-1.5">
              <Radio size={12} />
              xgateway · 网络控制台
            </span>
            <a
              href="https://github.com/kenxx/xgateway"
              target="_blank"
              rel="noreferrer"
              className="flex items-center gap-1 hover:text-indigo-500"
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
