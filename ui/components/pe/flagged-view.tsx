'use client'

import { Flag, Search } from 'lucide-react'
import { useMemo, useState } from 'react'
import { SEVERITIES, SEVERITY_RANK, SUSPICIOUS_CLASS_HINTS, hex } from '@/lib/pe/format'
import type { ImportDll, PeReport, Severity } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { EmptyState, FilterGroup, FilterTab, Panel, PanelHeader, SeverityBadge } from './primitives'

const CLASS_ORDER = [
  'injection',
  'execution',
  'memory',
  'dynamic_resolve',
  'network',
  'registry',
  'anti_analysis',
  'discovery',
] as const

export interface FlaggedTarget {
  dll: string
  name: string
  rva?: number
  fileOffset?: number
}

interface FlaggedRow {
  dll: string
  name: string
  ordinal: number | null
  severity: Severity
  class: string
  reason: string
  mitre?: string
  rva?: number
  fileOffset?: number
  kind: 'import' | 'delay-load'
}

function classLabel(value: string): string {
  return SUSPICIOUS_CLASS_HINTS[value] ?? value
}

function rowsFrom(dlls: ImportDll[] | undefined, kind: FlaggedRow['kind']): FlaggedRow[] {
  const rows: FlaggedRow[] = []
  for (const dll of dlls ?? []) {
    for (const fn of dll.functions) {
      if (!fn.suspicious) continue
      rows.push({
        dll: dll.name,
        name: fn.name ?? (fn.ordinal != null ? `ordinal ${fn.ordinal}` : '(ordinal)'),
        ordinal: fn.ordinal,
        severity: fn.suspicious.severity,
        class: fn.suspicious.class,
        reason: fn.suspicious.reason,
        mitre: fn.suspicious.mitre,
        rva: fn.rva,
        fileOffset: fn.file_offset,
        kind,
      })
    }
  }
  return rows
}

function collect(report: PeReport): FlaggedRow[] {
  const rows = [...rowsFrom(report.imports, 'import'), ...rowsFrom(report.delay_imports, 'delay-load')]
  rows.sort((left, right) => {
    const severity = SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity]
    if (severity !== 0) return severity
    const dll = left.dll.localeCompare(right.dll, 'en', { sensitivity: 'base' })
    if (dll !== 0) return dll
    return left.name.localeCompare(right.name, 'en', { sensitivity: 'base' })
  })
  return rows
}

export function flaggedTargets(report: PeReport): FlaggedTarget[] {
  return collect(report)
    .filter((row) => row.rva != null)
    .map((row) => ({
      dll: row.dll,
      name: row.name,
      rva: row.rva,
      fileOffset: row.fileOffset,
    }))
}

export function FlaggedView({
  report,
  onLocate,
  locating = false,
  locateError = null,
}: {
  report: PeReport
  onLocate?: (target: FlaggedTarget) => void
  locating?: boolean
  locateError?: string | null
}) {
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState<Severity | 'all'>('all')
  const [apiClass, setApiClass] = useState<string>('all')
  const rows = useMemo(() => collect(report), [report])

  if (report.imports === undefined && report.delay_imports === undefined) {
    return <EmptyState title="(none)" hint="The report does not include the import table." />
  }
  if (rows.length === 0) {
    return <EmptyState title="(none)" hint="No import matches the watched-API catalog." />
  }

  const presentSeverities = SEVERITIES.filter((item) => rows.some((row) => row.severity === item))
  const presentClasses = [
    ...CLASS_ORDER.filter((item) => rows.some((row) => row.class === item)),
    ...[...new Set(rows.map((row) => row.class))].filter(
      (item) => !CLASS_ORDER.includes(item as (typeof CLASS_ORDER)[number]),
    ),
  ]
  const needle = query.trim().toLowerCase()
  const visible = rows.filter((row) => {
    if (severity !== 'all' && row.severity !== severity) return false
    if (apiClass !== 'all' && row.class !== apiClass) return false
    if (!needle) return true
    return [row.dll, row.name, row.class, classLabel(row.class), row.reason, row.mitre ?? '', row.kind]
      .join(' ')
      .toLowerCase()
      .includes(needle)
  })

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <label className="relative min-w-0 flex-1 sm:max-w-xs">
            <span className="sr-only">Search flagged APIs</span>
            <Search
              className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="DLL, function, or reason…"
              className="h-9 w-full rounded-md border border-border bg-well pr-3 pl-8 font-mono text-sm text-foreground placeholder:text-faint focus-visible:outline-2 focus-visible:outline-offset-[-1px] focus-visible:outline-primary"
            />
          </label>
          <FilterGroup label="Filter by severity">
            <FilterTab active={severity === 'all'} onClick={() => setSeverity('all')}>
              All · {rows.length}
            </FilterTab>
            {presentSeverities.map((item) => (
              <FilterTab key={item} active={severity === item} onClick={() => setSeverity(item)}>
                {item} · {rows.filter((row) => row.severity === item).length}
              </FilterTab>
            ))}
          </FilterGroup>
          <p className="font-mono text-xs text-faint sm:ml-auto" aria-live="polite">
            {visible.length} of {rows.length}
          </p>
        </div>
        <FilterGroup label="Filter by class">
          <FilterTab active={apiClass === 'all'} onClick={() => setApiClass('all')}>
            All classes
          </FilterTab>
          {presentClasses.map((item) => (
            <FilterTab key={item} active={apiClass === item} onClick={() => setApiClass(item)}>
              {classLabel(item)}
            </FilterTab>
          ))}
        </FilterGroup>
      </div>

      <p className="text-sm text-muted-foreground">
        Select a row to open that API in Decode. The Decode list chooses the API. Previous and Next move
        through each place that same API is referenced.
      </p>
      {locating ? (
        <p className="font-mono text-xs text-faint" aria-live="polite">
          Looking for uses…
        </p>
      ) : null}
      {locateError ? (
        <p className="text-sm text-sev-high" role="alert">
          {locateError}
        </p>
      ) : null}

      {visible.length === 0 ? (
        <EmptyState title="no matches" hint="No flagged API matches this filter." />
      ) : (
        <Panel>
          <PanelHeader
            icon={<Flag className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title="Flagged APIs"
            meta="severity, then DLL"
          />
          <div className="overflow-x-auto" tabIndex={0} aria-label="Flagged API table" aria-busy={locating}>
            <table className="w-full min-w-[960px] text-sm">
              <thead>
                <tr className="border-b border-border font-mono text-xs text-faint">
                  <th scope="col" className="px-4 py-2.5 text-left font-normal">
                    DLL
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-left font-normal">
                    function
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-left font-normal">
                    severity
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-left font-normal">
                    class
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-left font-normal">
                    reason
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-normal">
                    IAT RVA
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-normal">
                    file offset
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-left font-normal">
                    kind
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {visible.map((row) => {
                  const clickable = row.rva != null && onLocate != null
                  return (
                  <tr
                    key={`${row.kind}-${row.dll}-${row.name}-${row.rva ?? 'na'}`}
                    tabIndex={clickable ? 0 : undefined}
                    aria-label={clickable ? `Show where ${row.dll} ${row.name} is used` : undefined}
                    onClick={() => {
                      if (clickable) onLocate(row)
                    }}
                    onKeyDown={(event) => {
                      if (!clickable) return
                      if (event.key !== 'Enter' && event.key !== ' ') return
                      event.preventDefault()
                      onLocate(row)
                    }}
                    className={cn('align-top', clickable && 'cursor-pointer hover:bg-accent/40 focus-visible:outline-2 focus-visible:outline-primary')}
                  >
                    <td className="px-4 py-2.5 font-mono text-sm break-all text-foreground">{row.dll}</td>
                    <td className="px-3 py-2.5">
                      <p className="font-mono text-sm break-all text-foreground">{row.name}</p>
                      {row.ordinal != null ? (
                        <p className="mt-0.5 font-mono text-xs text-faint">ordinal {row.ordinal}</p>
                      ) : null}
                      {row.mitre ? <p className="mt-0.5 font-mono text-xs text-faint">{row.mitre}</p> : null}
                    </td>
                    <td className="px-3 py-2.5">
                      <SeverityBadge severity={row.severity} />
                    </td>
                    <td className="px-3 py-2.5 text-sm text-muted-foreground">{classLabel(row.class)}</td>
                    <td className="px-3 py-2.5 text-sm leading-relaxed text-foreground/90">{row.reason || '—'}</td>
                    <td className="px-3 py-2.5 text-right font-mono text-sm tabular-nums text-muted-foreground">
                      {hex(row.rva, 8)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-sm tabular-nums text-muted-foreground">
                      {hex(row.fileOffset, 8)}
                    </td>
                    <td className={cn('px-4 py-2.5 font-mono text-xs', row.kind === 'delay-load' ? 'text-sev-medium' : 'text-faint')}>
                      {row.kind}
                    </td>
                  </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  )
}
