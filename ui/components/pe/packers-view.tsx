import { PackageCheck } from 'lucide-react'
import type { PeReport } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { EmptyState, Panel, PanelHeader } from './primitives'

const CONFIDENCE_LEVEL: Record<string, number> = { low: 1, medium: 2, high: 3 }

function ConfidenceBadge({ confidence }: { confidence: string }) {
  const level = CONFIDENCE_LEVEL[confidence.toLowerCase()] ?? 0
  return (
    <span className="inline-flex items-center gap-2 rounded-sm border border-border bg-well px-2 py-1 font-mono text-xs text-muted-foreground">
      <span className="flex items-end gap-0.5" aria-hidden="true">
        {[1, 2, 3].map((step) => (
          <span
            key={step}
            className={cn('w-1 rounded-full', step <= level ? 'bg-primary' : 'bg-line-strong')}
            style={{ height: `${4 + step * 3}px` }}
          />
        ))}
      </span>
      confidence {confidence}
    </span>
  )
}

export function PackersView({ report }: { report: PeReport }) {
  const packers = report.packers
  if (!packers || packers.length === 0) {
    return (
      <EmptyState
        title="(none)"
        hint={packers === undefined ? 'The report does not include the packers block.' : 'No known packers detected.'}
      />
    )
  }

  return (
    <div className="grid gap-4 md:grid-cols-2">
      {packers.map((packer, index) => (
        <Panel key={`${packer.family}-${index}`}>
          <PanelHeader
            icon={<PackageCheck className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title={<span className="font-mono uppercase">{packer.family}</span>}
            meta="packers[]"
            action={<ConfidenceBadge confidence={packer.confidence} />}
          />
          <div className="px-4 py-3.5">
            <p className="font-mono text-xs text-faint">indicators</p>
            {packer.indicators.length > 0 ? (
              <ul className="mt-1.5 flex flex-col gap-1">
                {packer.indicators.map((indicator, indicatorIndex) => (
                  <li key={indicatorIndex} className="flex gap-2 font-mono text-sm text-foreground/90">
                    <span className="text-faint" aria-hidden="true">
                      ·
                    </span>
                    <span className="break-all">{indicator}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-1.5 text-sm text-faint">—</p>
            )}
          </div>
        </Panel>
      ))}
    </div>
  )
}
