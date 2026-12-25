'use client'

import { Search } from 'lucide-react'
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { searchReport, type SearchHit } from '@/lib/pe/search'
import type { PeReport } from '@/lib/pe/types'
import type { ViewId } from './nav'

export function GlobalSearch({
  report,
  onNavigate,
}: {
  report: PeReport
  onNavigate: (view: ViewId) => void
}) {
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement>(null)
  const listId = useId()
  const hits = useMemo(() => searchReport(report, query), [report, query])
  const show = open && query.trim().length >= 2

  useEffect(() => {
    function onPointer(event: MouseEvent) {
      if (!rootRef.current?.contains(event.target as Node)) setOpen(false)
    }
    function onKey(event: KeyboardEvent) {
      if (event.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onPointer)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onPointer)
      document.removeEventListener('keydown', onKey)
    }
  }, [])

  function choose(hit: SearchHit) {
    onNavigate(hit.view)
    setOpen(false)
  }

  return (
    <div ref={rootRef} className="relative min-w-0 flex-1">
      <label className="relative block">
        <span className="sr-only">Search imports, strings, and resources</span>
        <Search
          className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint"
          aria-hidden="true"
        />
        <input
          type="search"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value)
            setOpen(true)
          }}
          onFocus={() => setOpen(true)}
          placeholder="Search imports, strings, resources…"
          aria-expanded={show}
          aria-controls={show ? listId : undefined}
          className="h-9 w-full rounded-md border border-border bg-well pr-3 pl-8 font-mono text-sm text-foreground placeholder:text-faint focus-visible:outline-2 focus-visible:outline-offset-[-1px] focus-visible:outline-primary"
        />
      </label>
      {show ? (
        <div
          id={listId}
          role="listbox"
          aria-label="Search results"
          className="absolute z-30 mt-1 max-h-80 w-full overflow-auto rounded-md border border-border bg-card shadow-lg"
        >
          {hits.length === 0 ? (
            <p className="px-3 py-3 text-sm text-muted-foreground">No matches.</p>
          ) : (
            hits.map((hit) => (
              <button
                key={hit.id}
                type="button"
                role="option"
                onClick={() => choose(hit)}
                className="flex w-full flex-col gap-0.5 border-b border-border/70 px-3 py-2 text-left last:border-b-0 hover:bg-accent/60 focus-visible:outline-2 focus-visible:outline-primary"
              >
                <span className="flex items-baseline gap-2">
                  <span className="font-mono text-xs text-faint">{hit.kind}</span>
                  <span className="min-w-0 truncate font-mono text-sm text-foreground">{hit.label}</span>
                </span>
                {hit.detail ? <span className="truncate text-xs text-muted-foreground">{hit.detail}</span> : null}
              </button>
            ))
          )}
        </div>
      ) : null}
    </div>
  )
}
