import { useEffect, useId, useRef, useState, type ReactNode } from 'react';

export function TableScroll({ children, label = '表格数据' }: { children: ReactNode; label?: string }) {
  const viewport = useRef<HTMLDivElement>(null);
  const hint = useId();
  const [overflow, setOverflow] = useState(false);
  useEffect(() => {
    const element = viewport.current;
    if (!element) return;
    const measure = () => setOverflow(element.scrollWidth > element.clientWidth + 1);
    measure();
    if (!window.ResizeObserver) return;
    const observer = new window.ResizeObserver(measure);
    observer.observe(element);
    const table = element.querySelector('table');
    if (table) observer.observe(table);
    return () => observer.disconnect();
  }, []);
  return <div className="min-w-0 max-w-full">
    {overflow && <p id={hint} className="mb-1 text-xs text-slate-600">横滑或用方向键查看更多列</p>}
    <div ref={viewport} className="max-w-full overflow-x-auto" tabIndex={overflow ? 0 : undefined}
      role={overflow ? 'region' : undefined} aria-label={overflow ? label : undefined}
      aria-describedby={overflow ? hint : undefined}>
      {children}
    </div>
  </div>;
}
