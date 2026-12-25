'use client'

import { Check, Copy } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { copyText } from '@/lib/pe/clipboard'
import { SEVERITY_STYLE } from '@/lib/pe/format'
import type { Severity } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { NAV_BY_ID, type ViewId } from './nav'

export function Panel({ children, className }: { children: ReactNode; className?: string }) {
  return <section className={cn('min-w-0 rounded-lg border border-border bg-card', className)}>{children}</section>
}

export function PanelHeader({
  title,
  icon,
  meta,
  action,
}: {
  title: ReactNode
  icon?: ReactNode
  meta?: ReactNode
  action?: ReactNode
}) {
  return (
    <header className="flex items-center gap-3 border-b border-border px-4 py-3">
      {icon}
      <h2 className="min-w-0 truncate text-sm font-semibold tracking-tight text-foreground">{title}</h2>
      {meta ? <p className="hidden truncate font-mono text-xs text-faint sm:block">{meta}</p> : null}
      {action ? <div className="ml-auto flex shrink-0 items-center gap-2">{action}</div> : null}
    </header>
  )
}

export function CopyButton({
  value,
  label,
  variant = 'icon',
  className,
}: {
  value: string
  label: string
  variant?: 'icon' | 'button'
  className?: string
}) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current)
    },
    [],
  )

  async function copy() {
    const ok = await copyText(value)
    setCopied(ok)
    if (ok) {
      if (timer.current) clearTimeout(timer.current)
      timer.current = setTimeout(() => setCopied(false), 1500)
    }
  }

  const icon = copied ? (
    <Check className="size-3.5 text-sev-low" aria-hidden="true" />
  ) : (
    <Copy className="size-3.5" aria-hidden="true" />
  )

  if (variant === 'button') {
    return (
      <button
        type="button"
        onClick={copy}
        aria-label={label}
        title={label}
        className={cn(
          'inline-flex h-8 items-center gap-2 rounded-md border border-border bg-well px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:border-line-strong hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary',
          className,
        )}
      >
        {icon}
        <span>{copied ? 'Copied' : label}</span>
      </button>
    )
  }

  return (
    <button
      type="button"
      onClick={copy}
      aria-label={copied ? `${label} (copied)` : label}
      title={label}
      className={cn(
        'inline-flex size-6 shrink-0 items-center justify-center rounded-sm text-faint transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary',
        className,
      )}
    >
      {icon}
    </button>
  )
}

export function Tag({
  children,
  title,
  className,
}: {
  children: ReactNode
  title?: string
  className?: string
}) {
  return (
    <span
      title={title}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-sm border border-border bg-well px-1.5 py-0.5 font-mono text-xs text-muted-foreground',
        className,
      )}
    >
      {children}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const style = SEVERITY_STYLE[severity]
  return (
    <span
      className={cn(
        'inline-flex w-fit shrink-0 items-center gap-1.5 rounded-sm border px-1.5 py-0.5 font-mono text-xs uppercase tracking-wide',
        style.chip,
      )}
    >
      <span className={cn('size-1.5 rounded-full', style.dot)} aria-hidden="true" />
      {severity}
    </span>
  )
}

export function Eyebrow({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <p className={cn('font-mono text-xs uppercase tracking-[0.14em] text-faint', className)}>{children}</p>
  )
}

export function ViewHeader({ id, meta }: { id: ViewId; meta?: ReactNode }) {
  const item = NAV_BY_ID[id]
  return (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-foreground">{item.label}</h1>
        <p className="mt-1 max-w-2xl text-sm leading-relaxed text-muted-foreground">{item.blurb}</p>
      </div>
      {meta ? <div className="flex flex-wrap items-center gap-2">{meta}</div> : null}
    </header>
  )
}

export function EmptyState({
  title = '(none)',
  hint,
  className,
}: {
  title?: string
  hint?: string
  className?: string
}) {
  return (
    <div
      className={cn(
        'flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border px-6 py-10 text-center',
        className,
      )}
    >
      <p className="font-mono text-sm text-muted-foreground">{title}</p>
      {hint ? <p className="max-w-lg text-sm leading-relaxed text-faint">{hint}</p> : null}
    </div>
  )
}

export function LinkButton({
  children,
  onClick,
  className,
}: {
  children: ReactNode
  onClick: () => void
  className?: string
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'inline-flex items-center gap-1 rounded-sm text-xs font-medium text-primary transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary',
        className,
      )}
    >
      {children}
    </button>
  )
}

export function FieldRow({
  label,
  jsonKey,
  value,
}: {
  label: ReactNode
  jsonKey: string
  value: ReactNode
}) {
  return (
    <div className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-6">
      <dt className="min-w-0">
        <span className="block text-sm text-foreground">{label}</span>
        <span className="mt-0.5 block font-mono text-xs break-all text-faint">{jsonKey}</span>
      </dt>
      <dd className="min-w-0 font-mono text-sm break-words text-foreground tabular-nums sm:text-right">{value}</dd>
    </div>
  )
}

export function FilterGroup({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div
      role="group"
      aria-label={label}
      className="inline-flex w-fit max-w-full flex-wrap rounded-md border border-border bg-well p-0.5"
    >
      {children}
    </div>
  )
}

export function FilterTab({
  active,
  onClick,
  children,
}: {
  active: boolean
  onClick: () => void
  children: ReactNode
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        'inline-flex h-8 items-center gap-1.5 rounded-[4px] px-2.5 font-mono text-xs whitespace-nowrap transition-colors focus-visible:outline-2 focus-visible:outline-primary',
        active ? 'bg-accent text-foreground' : 'text-muted-foreground hover:text-foreground',
      )}
    >
      {children}
    </button>
  )
}
