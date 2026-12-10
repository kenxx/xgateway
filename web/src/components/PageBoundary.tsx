import { Component, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Button } from './controls';

export class PageBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return <section role="alert" className="border border-amber-200 bg-white p-4 text-sm">
      <h1 className="font-semibold text-[#172f43]">此页面未能加载</h1>
      <p className="my-2 text-slate-600">可以返回概览。若刚更新控制台，可以重新加载；之后需要再次输入 token。</p>
      <div className="flex flex-wrap items-center gap-3">
        <Link className="font-semibold text-[#126577] underline" to="/">返回概览</Link>
        <Button variant="secondary" onClick={() => window.location.reload()}>重新加载控制台</Button>
      </div>
    </section>;
  }
}
