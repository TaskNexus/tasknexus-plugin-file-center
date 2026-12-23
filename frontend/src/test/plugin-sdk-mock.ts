import {
  createElement,
  type InputHTMLAttributes,
  type ReactNode,
  type TextareaHTMLAttributes,
} from 'react'

export function definePlugin<T>(plugin: T): T {
  return plugin
}

export const http = {
  get: async () => ({ data: {} }),
  post: async () => ({ data: {} }),
  patch: async () => ({ data: {} }),
  put: async () => ({ data: {} }),
  delete: async () => ({ data: {} }),
}

export function errorMessage(error: unknown, fallback = ''): string {
  if (error instanceof Error && error.message) return error.message
  return fallback || String(error ?? '')
}

export function formatDateTime(value: string | null | undefined): string {
  return value ?? ''
}

export const toast = {
  success: () => {},
  error: () => {},
}

export async function copyToClipboard(_text: string): Promise<void> {}

export function usePermission(): boolean {
  return true
}

export function Badge({ children }: { children?: ReactNode }) {
  return createElement('span', null, children)
}

export function StatusDot() {
  return createElement('span')
}

export function Button({
  children,
  onClick,
  disabled,
  loading,
}: {
  children?: ReactNode
  onClick?: () => void
  disabled?: boolean
  loading?: boolean
}) {
  return createElement(
    'button',
    {
      type: 'button',
      disabled: Boolean(disabled || loading),
      'data-loading': loading ? 'true' : 'false',
      onClick,
    },
    children,
  )
}

export function Card({ children }: { children?: ReactNode }) {
  return createElement('div', null, children)
}

export function Panel({ children }: { children?: ReactNode }) {
  return createElement('div', null, children)
}

export function PageHeader({ title }: { title: string; description?: string }) {
  return createElement('header', null, createElement('h1', null, title))
}

export function PageBody({ children }: { children?: ReactNode }) {
  return createElement('main', null, children)
}

export function Loading({ label }: { label?: string }) {
  return createElement('div', null, label)
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: ReactNode
  icon?: string
  description?: ReactNode
  action?: ReactNode
}) {
  return createElement('div', null, createElement('div', null, title), description, action)
}

export function Field({
  label,
  hint,
  children,
}: {
  label?: ReactNode
  hint?: ReactNode
  required?: boolean
  children?: ReactNode
}) {
  return createElement('label', null, createElement('span', null, label), children, hint)
}

export function Input(props: InputHTMLAttributes<HTMLInputElement>) {
  return createElement('input', props)
}

export function Textarea(props: TextareaHTMLAttributes<HTMLTextAreaElement> & { mono?: boolean }) {
  const { mono: _mono, ...rest } = props
  return createElement('textarea', rest)
}

export function Select({
  value,
  options,
  onChange,
}: {
  value: string
  options: Array<{ value: string; label: string }>
  onChange: (value: string) => void
}) {
  return createElement(
    'select',
    {
      value,
      onChange: (event: { target: { value: string } }) => onChange(event.target.value),
    },
    options.map((option) =>
      createElement('option', { key: option.value, value: option.value }, option.label),
    ),
  )
}

export function Switch({
  checked,
  onChange,
}: {
  checked: boolean
  onChange: (checked: boolean) => void
}) {
  return createElement('input', {
    type: 'checkbox',
    checked,
    onChange: (event: { target: { checked: boolean } }) => onChange(event.target.checked),
  })
}

export function Dialog({
  open,
  title,
  children,
  footer,
}: {
  open: boolean
  title: string
  onOpenChange: (open: boolean) => void
  children?: ReactNode
  footer?: ReactNode
}) {
  if (!open) return null
  return createElement(
    'div',
    { role: 'dialog', 'aria-label': title },
    createElement('h2', null, title),
    children,
    footer,
  )
}

export function Drawer({
  open,
  title,
  description,
  children,
  footer,
}: {
  open: boolean
  title?: ReactNode
  description?: ReactNode
  children?: ReactNode
  footer?: ReactNode
}) {
  if (!open) return null
  return createElement(
    'div',
    { role: 'dialog', 'aria-label': typeof title === 'string' ? title : undefined },
    createElement('h2', null, title),
    description,
    children,
    footer,
  )
}

export function SettingSwitch({
  title,
  description,
  checked,
  disabled,
  onChange,
}: {
  title: ReactNode
  description?: ReactNode
  checked: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
}) {
  return createElement(
    'label',
    null,
    createElement('span', null, title),
    description,
    createElement('input', {
      type: 'checkbox',
      checked,
      disabled,
      onChange: (event: { target: { checked: boolean } }) => onChange(event.target.checked),
    }),
  )
}

export function SecretField({
  label,
  value,
  configured,
  placeholder,
  onChange,
}: {
  label: string
  value: string
  configured?: boolean
  placeholder?: string
  onChange: (value: string) => void
}) {
  return createElement(
    'label',
    null,
    createElement('span', null, label),
    configured ? createElement('span', null, 'configured') : null,
    createElement('input', {
      type: 'password',
      value,
      placeholder,
      onChange: (event: { target: { value: string } }) => onChange(event.target.value),
    }),
  )
}

export function ResourceToolbar({
  search,
  onSearchChange,
  searchPlaceholder,
  filters,
  summary,
  actions,
}: {
  search?: string
  onSearchChange?: (value: string) => void
  searchPlaceholder?: string
  filters?: ReactNode
  summary?: ReactNode
  actions?: ReactNode
}) {
  return createElement(
    'div',
    null,
    onSearchChange
      ? createElement('input', {
          value: search ?? '',
          placeholder: searchPlaceholder,
          onChange: (event: { target: { value: string } }) => onSearchChange(event.target.value),
        })
      : null,
    filters,
    summary,
    actions,
  )
}

export function SettingsQueryGuard({
  isLoading,
  isError,
  errorTitle,
  onRetry,
  children,
}: {
  isLoading: boolean
  isError: boolean
  errorTitle?: ReactNode
  onRetry?: () => void
  children: ReactNode
}) {
  if (isLoading) {
    return createElement('div', null, 'loading')
  }
  if (isError) {
    return createElement(
      'div',
      { role: 'alert' },
      errorTitle,
      onRetry ? createElement('button', { type: 'button', onClick: onRetry }, 'retry') : null,
    )
  }
  return createElement('div', null, children)
}

export async function confirm(): Promise<boolean> {
  return true
}

export function Pagination({
  page,
  pageSize,
  total,
  onChange,
  pageSizeOptions = [10, 20, 50, 100],
}: {
  page: number
  pageSize: number
  total: number
  onChange: (page: number, pageSize: number) => void
  pageSizeOptions?: number[]
  className?: string
}) {
  const pageCount = Math.max(1, Math.ceil(total / pageSize))
  return createElement(
    'nav',
    { 'aria-label': '分页' },
    createElement('span', null, `共 ${total} 条`),
    createElement(
      'button',
      {
        type: 'button',
        'aria-label': '上一页',
        disabled: page <= 1,
        onClick: () => onChange(page - 1, pageSize),
      },
      '上一页',
    ),
    createElement('span', null, `${page}/${pageCount}`),
    createElement(
      'button',
      {
        type: 'button',
        'aria-label': '下一页',
        disabled: page >= pageCount,
        onClick: () => onChange(page + 1, pageSize),
      },
      '下一页',
    ),
    createElement(
      'select',
      {
        'aria-label': '每页条数',
        value: String(pageSize),
        onChange: (event: { target: { value: string } }) => onChange(1, Number(event.target.value)),
      },
      pageSizeOptions.map((size) =>
        createElement('option', { key: size, value: String(size) }, `${size} 条/页`),
      ),
    ),
  )
}
