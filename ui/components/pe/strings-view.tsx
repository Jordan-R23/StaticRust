'use client'

import { Search, TextSearch } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'
import { hex } from '@/lib/pe/format'
import {
  FILE_INTEREST,
  KEYWORD_INTEREST,
  PAYLOAD_INTEREST,
  REGISTRY_INTEREST,
  URL_INTEREST,
  matchSpans,
  stringMatcher,
  stringMatches,
  type StringMatcher,
} from '@/lib/pe/string-query'
import type { PeReport } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { CopyButton, EmptyState, FilterGroup, FilterTab, Panel, PanelHeader } from './primitives'

function Highlighted({ value, matcher }: { value: string; matcher: StringMatcher }) {
  const spans = matchSpans(value, matcher)
  if (spans.length === 0) return value
  const nodes: ReactNode[] = []
  let cursor = 0
  spans.forEach(([start, end], index) => {
    if (end <= cursor) return
    const from = Math.max(start, cursor)
    if (from > cursor) nodes.push(value.slice(cursor, from))
    nodes.push(
      <mark key={`${start}-${index}`} className="rounded-sm bg-primary/25 text-foreground">
        {value.slice(from, end)}
      </mark>,
    )
    cursor = end
  })
  if (cursor < value.length) nodes.push(value.slice(cursor))
  return nodes
}

type EncodingFilter = 'all' | 'ascii' | 'utf16' | 'xor'
type InterestFilter = 'all' | 'urls' | 'registry' | 'files' | 'keywords' | 'payload'

export function StringsView({ report }: { report: PeReport }) {
  const [query, setQuery] = useState('')
  const [useRegex, setUseRegex] = useState(false)
  const [encoding, setEncoding] = useState<EncodingFilter>('all')
  const [interest, setInterest] = useState<InterestFilter>('all')
  const matcher = useMemo(() => stringMatcher(query, useRegex), [query, useRegex])
  const interestMatcher = useMemo(() => {
    if (interest === 'urls') return stringMatcher(URL_INTEREST, true)
    if (interest === 'registry') return stringMatcher(REGISTRY_INTEREST, true)
    if (interest === 'files') return stringMatcher(FILE_INTEREST, true)
    if (interest === 'keywords') return stringMatcher(KEYWORD_INTEREST, true)
    if (interest === 'payload') return stringMatcher(PAYLOAD_INTEREST, true)
    return { kind: 'all' } as const
  }, [interest])
  const highlight = query.trim() ? matcher : interestMatcher

  const strings = report.strings

  if (strings === undefined) {
    return (
      <EmptyState
        title="not included"
        hint="This report does not include strings. The generator only adds them with --strings."
      />
    )
  }
  if (strings.length === 0) {
    return (
      <EmptyState
        title="(none)"
        hint={
          report.strings_truncated
            ? 'The string list stopped at the cap before any string was kept.'
            : 'No strings were extracted from the binary.'
        }
      />
    )
  }

  const asciiCount = strings.filter((item) => item.encoding.toLowerCase() === 'ascii').length
  const utf16Count = strings.filter((item) => item.encoding.toLowerCase() === 'utf16').length
  const xorCount = strings.filter((item) => item.encoding.toLowerCase() === 'xor').length
  const visible = strings.filter(
    (item) =>
      (encoding === 'all' || item.encoding.toLowerCase() === encoding) &&
      stringMatches(item.value, matcher) &&
      stringMatches(item.value, interestMatcher),
  )

  return (
    <div className="flex flex-col gap-4">
      {report.strings_truncated ? (
        <p className="rounded-md border border-border bg-card px-4 py-3 text-sm text-muted-foreground">
          Showing the first {strings.length.toLocaleString('en-US')} strings. Later text was not kept.
        </p>
      ) : null}
      <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center">
        <label className="relative min-w-0 flex-1 sm:max-w-xs">
          <span className="sr-only">Search strings</span>
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={useRegex ? 'https?://\\S+' : 'Search strings…'}
            spellCheck={false}
            aria-invalid={matcher.kind === 'invalid'}
            className={cn(
              'h-9 w-full rounded-md border bg-well pr-3 pl-8 font-mono text-sm text-foreground placeholder:text-faint focus-visible:outline-2 focus-visible:outline-offset-[-1px] focus-visible:outline-primary',
              matcher.kind === 'invalid' ? 'border-sev-high' : 'border-border',
            )}
          />
        </label>
        <FilterGroup label="Search mode">
          <FilterTab active={useRegex} onClick={() => setUseRegex((on) => !on)}>
            Regex
          </FilterTab>
        </FilterGroup>
        <FilterGroup label="Filter by content">
          <FilterTab active={interest === 'all'} onClick={() => setInterest('all')}>
            All
          </FilterTab>
          <FilterTab active={interest === 'urls'} onClick={() => setInterest('urls')}>
            URLs
          </FilterTab>
          <FilterTab active={interest === 'registry'} onClick={() => setInterest('registry')}>
            Registry
          </FilterTab>
          <FilterTab active={interest === 'files'} onClick={() => setInterest('files')}>
            Files
          </FilterTab>
          <FilterTab active={interest === 'keywords'} onClick={() => setInterest('keywords')}>
            Keywords
          </FilterTab>
          <FilterTab active={interest === 'payload'} onClick={() => setInterest('payload')}>
            Payload
          </FilterTab>
        </FilterGroup>
        <FilterGroup label="Filter by encoding">
          <FilterTab active={encoding === 'all'} onClick={() => setEncoding('all')}>
            All · {strings.length}
          </FilterTab>
          <FilterTab active={encoding === 'ascii'} onClick={() => setEncoding('ascii')}>
            ascii · {asciiCount}
          </FilterTab>
          <FilterTab active={encoding === 'utf16'} onClick={() => setEncoding('utf16')}>
            utf16 · {utf16Count}
          </FilterTab>
          <FilterTab active={encoding === 'xor'} onClick={() => setEncoding('xor')}>
            xor · {xorCount}
          </FilterTab>
        </FilterGroup>
        <p className="font-mono text-xs text-faint sm:ml-auto" aria-live="polite">
          {visible.length} of {strings.length} strings
        </p>
      </div>
      {useRegex ? (
        <p className={cn('text-sm', matcher.kind === 'invalid' ? 'text-sev-high' : 'text-faint')}>
          {matcher.kind === 'invalid'
            ? matcher.message
            : 'JavaScript regular expression. Letter case is ignored.'}
        </p>
      ) : null}

      <Panel>
        <PanelHeader
          icon={<TextSearch className="size-4 shrink-0 text-faint" aria-hidden="true" />}
          title={<span className="font-mono">strings[]</span>}
          meta={`offset · encoding · value`}
        />
        {matcher.kind === 'invalid' ? (
          <p className="px-4 py-8 text-center text-sm text-sev-high">{matcher.message}</p>
        ) : visible.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">No strings match the filter.</p>
        ) : (
          <div className="overflow-x-auto" tabIndex={0} aria-label="String table">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b border-border font-mono text-xs text-faint">
                  <th scope="col" className="w-36 px-4 py-2.5 text-left font-normal">
                    offset
                  </th>
                  <th scope="col" className="w-24 px-3 py-2.5 text-left font-normal">
                    encoding
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-left font-normal">
                    value
                  </th>
                  <th scope="col" className="w-12 px-4 py-2.5 text-right font-normal">
                    <span className="sr-only">Copy</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {visible.map((item, index) => {
                  const enc = item.encoding.toLowerCase()
                  return (
                    <tr key={`${item.offset}-${index}`} className="transition-colors hover:bg-accent/40">
                      <td className="px-4 py-2.5 align-top font-mono text-xs tabular-nums text-muted-foreground">
                        {hex(item.offset, 8)}
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <span
                          className={cn(
                            'inline-flex rounded-sm border px-1.5 py-0.5 font-mono text-xs',
                            enc === 'utf16'
                              ? 'border-primary/30 bg-primary/10 text-primary'
                              : 'border-border bg-well text-muted-foreground',
                          )}
                        >
                          {item.encoding || '—'}
                          {item.key != null ? ` ${item.key.toString(16).padStart(2, '0')}` : ''}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 align-top font-mono text-sm break-all text-foreground">
                        <Highlighted value={item.value} matcher={matcher} />
                      </td>
                      <td className="px-4 py-1.5 align-top text-right">
                        <CopyButton value={item.value} label={`Copy string at ${hex(item.offset, 8)}`} />
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  )
}
