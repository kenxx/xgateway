import { useId, useRef, type KeyboardEvent, type ReactNode } from 'react';

interface Tab<T extends string> { key: T; label: ReactNode }

export function Tabs<T extends string>({ label, items, value, onChange, children }:{
  label: string;
  items: ReadonlyArray<Tab<T>>;
  value: T;
  onChange: (value: T) => void;
  children: ReactNode;
}) {
  const id = useId();
  const buttons = useRef<Array<HTMLButtonElement | null>>([]);
  function move(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    let target: number;
    if (event.key === 'ArrowRight') target = (index + 1) % items.length;
    else if (event.key === 'ArrowLeft') target = (index - 1 + items.length) % items.length;
    else if (event.key === 'Home') target = 0;
    else if (event.key === 'End') target = items.length - 1;
    else return;
    event.preventDefault();
    buttons.current[target]?.focus();
  }
  return <>
    <div className="console-tabs" role="tablist" aria-label={label}>
      {items.map((item, index) => <button key={item.key} type="button" role="tab"
        id={`${id}-tab-${item.key}`} aria-controls={`${id}-panel-${item.key}`}
        aria-selected={item.key === value} tabIndex={item.key === value ? 0 : -1}
        ref={(button) => { buttons.current[index] = button; }}
        className="console-tab" onClick={() => onChange(item.key)} onKeyDown={(event) => move(event, index)}>
        {item.label}
      </button>)}
    </div>
    {items.map((item) => <div key={item.key} role="tabpanel" id={`${id}-panel-${item.key}`}
      aria-labelledby={`${id}-tab-${item.key}`} hidden={item.key !== value} tabIndex={0} className="space-y-3">
      {item.key === value && children}
    </div>)}
  </>;
}
