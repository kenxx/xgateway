import type {
  ButtonHTMLAttributes,
  InputHTMLAttributes,
  ReactNode,
  Ref,
  SelectHTMLAttributes,
} from 'react';

type ControlSize = 'sm' | 'md';
type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: ControlSize;
  ref?: Ref<HTMLButtonElement>;
};

export function Button({
  variant = 'primary',
  size = 'md',
  className = '',
  type = 'button',
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={`control control-${size} button-control button-${variant} ${className}`}
      {...props}
    />
  );
}

export function IconButton({
  variant = 'ghost',
  className = '',
  ...props
}: Omit<ButtonProps, 'size'> & { 'aria-label': string }) {
  return <Button size="sm" variant={variant} className={`icon-control ${className}`} {...props} />;
}

export function Field({
  label,
  hint,
  children,
}: {
  label: ReactNode;
  hint?: ReactNode;
  children: ReactNode;
}) {
  return (
    <label className="block min-w-0">
      <span className="control-label">{label}</span>
      {children}
      {hint && <span className="control-hint">{hint}</span>}
    </label>
  );
}

// Keep the native numeric `size` attribute available for inputs and list boxes.
export function Input({
  controlSize = 'md',
  className = '',
  ...props
}: InputHTMLAttributes<HTMLInputElement> & { controlSize?: ControlSize }) {
  return <input className={`control control-${controlSize} form-control ${className}`} {...props} />;
}

export function Select({
  controlSize = 'md',
  className = '',
  multiple,
  size,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement> & { controlSize?: ControlSize }) {
  const dropdown = !multiple && (size === undefined || size <= 1);
  return (
    <select
      multiple={multiple}
      size={size}
      className={`control control-${controlSize} form-control ${dropdown ? 'select-control' : ''} ${className}`}
      {...props}
    />
  );
}

export function Checkbox({
  className = '',
  ...props
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'type'>) {
  return <input {...props} type="checkbox" className={`checkbox-control ${className}`} />;
}
