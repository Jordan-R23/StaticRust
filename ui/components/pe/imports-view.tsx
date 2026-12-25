'use client'

import { Network, Search } from 'lucide-react'
import { useState } from 'react'
import { SUSPICIOUS_CLASS_HINTS } from '@/lib/pe/format'
import type { ImportDll, ImportFunction, PeReport } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { EmptyState, FilterGroup, FilterTab, Panel, PanelHeader, SeverityBadge } from './primitives'

function DllList({
  dlls,
  title,
  hint,
}: {
  dlls: Array<{ dll: ImportDll; functions: ImportFunction[] }>
  title: string
  hint?: string
}) {
  return (
    <div className="flex flex-col gap-4">
      <div>
        <h2 className="text-sm font-semibold tracking-tight text-foreground">{title}</h2>
        {hint ? <p className="mt-1 max-w-3xl text-sm leading-relaxed text-muted-foreground">{hint}</p> : null}
      </div>
      {dlls.map(({ dll, functions }) => {
        const flagged = functions.filter((fn) => fn.suspicious).length
        return (
          <Panel key={`${title}-${dll.name}`}>
            <PanelHeader
              icon={<Network className="size-4 shrink-0 text-faint" aria-hidden="true" />}
              title={<span className="font-mono">{dll.name}</span>}
              meta={`${functions.length} functions · ${flagged} suspicious`}
            />
            <ul className="divide-y divide-border/70">
              {functions.map((fn, index) => (
                <li
                  key={`${fn.name ?? 'ord'}-${fn.ordinal ?? '?'}-${index}`}
                  className="grid gap-x-4 gap-y-1.5 px-4 py-3 sm:grid-cols-[minmax(140px,0.8fr)_120px_minmax(0,1.6fr)]"
                >
                  <p className={cn('font-mono text-sm break-all', fn.name ? 'text-foreground' : 'text-muted-foreground')}>
                    {fn.name ?? '(ordinal)'}
                  </p>
                  <p className="font-mono text-xs text-faint sm:pt-0.5 sm:text-right">
                    {fn.ordinal != null ? `ordinal=${fn.ordinal}` : 'ordinal=?'}
                  </p>
                  {fn.suspicious ? (
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={fn.suspicious.severity} />
                        {fn.suspicious.class ? (
                          <span
                            className="rounded-sm border border-border bg-well px-1.5 py-0.5 font-mono text-xs text-muted-foreground"
                            title={SUSPICIOUS_CLASS_HINTS[fn.suspicious.class] ?? fn.suspicious.class}
                          >
                            {fn.suspicious.class}
                          </span>
                        ) : null}
                        {fn.suspicious.mitre ? (
                          <span
                            className="rounded-sm border border-border bg-well px-1.5 py-0.5 font-mono text-xs text-muted-foreground"
                            title="A light MITRE ATT&CK label for this API. It is not a detection."
                          >
                            {fn.suspicious.mitre}
                          </span>
                        ) : null}
                      </div>
                      {fn.suspicious.reason ? (
                        <p className="mt-1.5 text-sm leading-relaxed text-foreground/90">{fn.suspicious.reason}</p>
                      ) : null}
                      {fn.suspicious.dll || fn.suspicious.symbol ? (
                        <p className="mt-1 font-mono text-xs text-faint">
                          catalog: {fn.suspicious.dll ?? '?'}!{fn.suspicious.symbol ?? '?'}
                        </p>
                      ) : null}
                    </div>
                  ) : (
                    <p className="hidden font-mono text-xs text-faint sm:block sm:pt-0.5" aria-hidden="true">
                      —
                    </p>
                  )}
                </li>
              ))}
            </ul>
          </Panel>
        )
      })}
    </div>
  )
}

export function ImportsView({ report }: { report: PeReport }) {
  const [query, setQuery] = useState('')
  const [onlyFlagged, setOnlyFlagged] = useState(false)

  const dlls = report.imports
  const delay = report.delay_imports
  const allFunctions = (dlls ?? []).flatMap((dll) => dll.functions)
  const delayFunctions = (delay ?? []).flatMap((dll) => dll.functions)
  const flaggedTotal = [...allFunctions, ...delayFunctions].filter((fn) => fn.suspicious).length

  if (allFunctions.length === 0 && delayFunctions.length === 0) {
    return (
      <EmptyState
        title="(none)"
        hint={
          dlls === undefined && delay === undefined
            ? 'The report does not include the import table.'
            : 'The binary imports no functions.'
        }
      />
    )
  }

  const needle = query.trim().toLowerCase()
  const matches = (dllName: string, fn: ImportFunction) => {
    if (onlyFlagged && !fn.suspicious) return false
    if (!needle) return true
    const haystack = [
      dllName,
      fn.name ?? '',
      fn.ordinal != null ? `ordinal=${fn.ordinal}` : 'ordinal',
      fn.suspicious?.reason ?? '',
      fn.suspicious?.class ?? '',
      fn.suspicious?.symbol ?? '',
      fn.suspicious?.mitre ?? '',
    ]
      .join(' ')
      .toLowerCase()
    return haystack.includes(needle)
  }

  const filterDlls = (source: ImportDll[] | undefined) =>
    (source ?? [])
      .map((dll) => ({ dll, functions: dll.functions.filter((fn) => matches(dll.name, fn)) }))
      .filter((entry) => entry.functions.length > 0)
  const filtered = filterDlls(dlls)
  const filteredDelay = filterDlls(delay)
  const shown =
    filtered.reduce((sum, entry) => sum + entry.functions.length, 0) +
    filteredDelay.reduce((sum, entry) => sum + entry.functions.length, 0)
  const total = allFunctions.length + delayFunctions.length

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <label className="relative min-w-0 flex-1 sm:max-w-xs">
          <span className="sr-only">Search imports</span>
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Function, class, or reason…"
            className="h-9 w-full rounded-md border border-border bg-well pr-3 pl-8 font-mono text-sm text-foreground placeholder:text-faint focus-visible:outline-2 focus-visible:outline-offset-[-1px] focus-visible:outline-primary"
          />
        </label>
        <FilterGroup label="Filter imports">
          <FilterTab active={!onlyFlagged} onClick={() => setOnlyFlagged(false)}>
            All
          </FilterTab>
          <FilterTab active={onlyFlagged} onClick={() => setOnlyFlagged(true)}>
            Suspicious · {flaggedTotal}
          </FilterTab>
        </FilterGroup>
        <p className="font-mono text-xs text-faint sm:ml-auto" aria-live="polite">
          {(dlls?.length ?? 0) + (delay?.length ?? 0)} DLLs · {total} functions · {flaggedTotal} flagged
          {delayFunctions.length > 0 ? ` · ${delayFunctions.length} delay-load` : ''}
          {shown !== total ? ` · ${shown} shown` : ''}
        </p>
      </div>

      {shown === 0 ? (
        <EmptyState
          title="no matches"
          hint={`No function matches "${query}"${onlyFlagged ? ' among the flagged ones' : ''}.`}
        />
      ) : (
        <>
          {filtered.length > 0 ? <DllList dlls={filtered} title="Imports" /> : null}
          {filteredDelay.length > 0 ? (
            <DllList
              dlls={filteredDelay}
              title="Delay-load imports"
              hint="These load the first time they are called. They are not part of the imphash."
            />
          ) : null}
        </>
      )}
    </div>
  )
}
