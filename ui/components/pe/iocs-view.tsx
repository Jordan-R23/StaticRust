'use client'

import { Radar } from 'lucide-react'
import { useState } from 'react'
import { defangValue, IOC_GROUPS, iocItems, totalIocs } from '@/lib/pe/format'
import type { PeReport } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { CopyButton, EmptyState, Panel, PanelHeader } from './primitives'

export function IocsView({ report }: { report: PeReport }) {
  const [defang, setDefang] = useState(false)

  const iocs = report.iocs
  if (iocs === undefined) {
    return (
      <EmptyState
        title="not included"
        hint="This report does not include IOCs. The generator only adds them with --iocs."
      />
    )
  }

  const total = totalIocs(iocs)
  const groups = IOC_GROUPS.map((group) => ({ ...group, items: iocItems(iocs, group.key) })).filter(
    (group) => group.items.length > 0,
  )

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          aria-pressed={defang}
          onClick={() => setDefang((value) => !value)}
          title="Show and copy indicators in a safe form: hxxp:// and dots as [.]"
          className="inline-flex h-9 items-center gap-2.5 rounded-md border border-border bg-well px-3 text-sm text-foreground transition-colors hover:border-line-strong focus-visible:outline-2 focus-visible:outline-offset-[-1px] focus-visible:outline-primary"
        >
          <span
            className={cn(
              'flex h-4 w-7 shrink-0 items-center rounded-full p-0.5 transition-colors',
              defang ? 'bg-primary' : 'bg-line-strong',
            )}
            aria-hidden="true"
          >
            <span
              className={cn(
                'size-3 rounded-full bg-background transition-transform',
                defang ? 'translate-x-3' : 'translate-x-0',
              )}
            />
          </span>
          Defang
        </button>
        <p className="font-mono text-xs text-faint" aria-live="polite">
          {total} indicators · {groups.length} categories
        </p>
      </div>

      {total === 0 ? (
        <EmptyState title="(none)" hint="iocs is present, but every list is empty." />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {groups.map((group) => {
            const items = group.items.map((item) => (defang ? defangValue(item, group.defang) : item))
            return (
              <Panel
                key={group.key}
                className={cn(
                  (group.key === 'urls' || group.key === 'keywords' || group.key === 'executables') &&
                    'md:col-span-2',
                )}
              >
                <PanelHeader
                  icon={<Radar className="size-4 shrink-0 text-faint" aria-hidden="true" />}
                  title={<span className="font-mono">iocs.{group.key}</span>}
                  meta={`${items.length} ${items.length === 1 ? 'item' : 'items'}`}
                  action={
                    <CopyButton value={items.join('\n')} label={`Copy ${group.label}`} variant="button" />
                  }
                />
                <ul className="divide-y divide-border/70">
                  {items.map((value, index) => (
                    <li key={`${value}-${index}`} className="flex items-start justify-between gap-2 px-4 py-2.5">
                      <span className="min-w-0 font-mono text-sm break-all text-foreground">{value}</span>
                      <CopyButton value={value} label={`Copy ${group.key} ${index + 1}`} />
                    </li>
                  ))}
                </ul>
              </Panel>
            )
          })}
        </div>
      )}
    </div>
  )
}
