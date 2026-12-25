'use client'

import { ChevronDown } from 'lucide-react'
import { useState } from 'react'
import { countBySeverity, SEVERITIES, SEVERITY_STYLE } from '@/lib/pe/format'
import type { PeReport, Severity } from '@/lib/pe/types'
import { RULE_NOTES, whyFor } from '@/lib/pe/why'
import { cn } from '@/lib/utils'
import { EmptyState, FilterGroup, FilterTab, Panel, PanelHeader } from './primitives'

type Filter = Severity | 'all'

export function FindingsView({ report }: { report: PeReport }) {
  const [filter, setFilter] = useState<Filter>('all')

  const findings = report.findings
  if (findings === undefined) {
    return <EmptyState title="(none)" hint="The report does not include the findings block." />
  }
  if (findings.length === 0) {
    return <EmptyState title="(none)" hint="No rule fired on this binary." />
  }

  const counts = countBySeverity(findings)
  const shown = filter === 'all' ? findings : findings.filter((finding) => finding.severity === filter)
  const visibleSeverities = SEVERITIES.filter((severity) => (filter === 'all' ? counts[severity] > 0 : severity === filter))

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <FilterGroup label="Filter findings by severity">
          <FilterTab active={filter === 'all'} onClick={() => setFilter('all')}>
            All · {findings.length}
          </FilterTab>
          {SEVERITIES.map((severity) => (
            <FilterTab key={severity} active={filter === severity} onClick={() => setFilter(severity)}>
              <span className={cn('size-1.5 rounded-full', SEVERITY_STYLE[severity].dot)} aria-hidden="true" />
              {severity} · {counts[severity]}
            </FilterTab>
          ))}
        </FilterGroup>
        <p className="font-mono text-xs text-faint" aria-live="polite">
          {shown.length} of {findings.length} findings
        </p>
      </div>

      {shown.length === 0 ? (
        <EmptyState title="(none)" hint={`No findings at ${filter} severity.`} />
      ) : (
        <div className="flex flex-col gap-4">
          {visibleSeverities.map((severity) => {
            const group = shown.filter((finding) => finding.severity === severity)
            if (group.length === 0) return null
            return (
              <Panel key={severity}>
                <PanelHeader
                  icon={<span className={cn('size-2 shrink-0 rounded-full', SEVERITY_STYLE[severity].dot)} aria-hidden="true" />}
                  title={
                    <span className={cn('font-mono text-xs tracking-wider uppercase', SEVERITY_STYLE[severity].text)}>
                      {severity}
                    </span>
                  }
                  meta={`${group.length} ${group.length === 1 ? 'finding' : 'findings'}`}
                />
                <ul className="divide-y divide-border/70">
                  {group.map((finding, index) => (
                    <li
                      key={`${finding.rule}-${index}`}
                      className="grid gap-x-4 gap-y-1.5 px-4 py-3 sm:grid-cols-[minmax(150px,200px)_minmax(0,1fr)]"
                    >
                      <span
                        title={whyFor(finding.rule)}
                        className="inline-flex h-fit w-fit items-center rounded-sm border border-border bg-well px-1.5 py-0.5 font-mono text-xs text-muted-foreground"
                      >
                        {finding.rule}
                      </span>
                      <div className="min-w-0">
                        <p className="text-sm leading-relaxed text-foreground/90">{finding.detail}</p>
                        {whyFor(finding.rule) ? (
                          <p className="mt-1 text-xs leading-relaxed text-faint">{whyFor(finding.rule)}</p>
                        ) : null}
                      </div>
                    </li>
                  ))}
                </ul>
              </Panel>
            )
          })}

          <details className="group rounded-lg border border-border bg-card">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-lg px-4 py-3 text-sm font-medium text-foreground focus-visible:outline-2 focus-visible:outline-primary [&::-webkit-details-marker]:hidden">
              Rules that can emit findings
              <ChevronDown className="size-4 shrink-0 text-faint transition-transform group-open:rotate-180" aria-hidden="true" />
            </summary>
            <ul className="flex flex-col divide-y divide-border/70 border-t border-border">
              {RULE_NOTES.map((entry) => (
                <li
                  key={entry.rule}
                  className="grid gap-x-4 gap-y-1 px-4 py-2.5 sm:grid-cols-[minmax(150px,220px)_minmax(0,1fr)]"
                >
                  <span className="font-mono text-xs text-muted-foreground">{entry.rule}</span>
                  <span className="text-sm leading-relaxed text-faint">
                    {entry.when}
                    <span className="mt-0.5 block text-muted-foreground">{entry.why}</span>
                  </span>
                </li>
              ))}
            </ul>
          </details>
        </div>
      )}
    </div>
  )
}
