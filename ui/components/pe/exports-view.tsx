import { Package } from 'lucide-react'
import { hex } from '@/lib/pe/format'
import type { PeReport } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { EmptyState, Panel, PanelHeader } from './primitives'

export function ExportsView({ report }: { report: PeReport }) {
  const exports = report.exports
  if (!exports || exports.length === 0) {
    return (
      <EmptyState
        title="(none)"
        hint={exports === undefined ? 'The report does not include exports.' : 'The binary exports no functions.'}
      />
    )
  }

  return (
    <Panel>
      <PanelHeader
        icon={<Package className="size-4 shrink-0 text-faint" aria-hidden="true" />}
        title={<span className="font-mono">exports[]</span>}
        meta={`${exports.length} exports`}
      />
      <div className="overflow-x-auto" tabIndex={0} aria-label="Export table">
        <table className="w-full min-w-[480px] text-sm">
          <thead>
            <tr className="border-b border-border font-mono text-xs text-faint">
              <th scope="col" className="px-4 py-2.5 text-left font-normal">
                name
              </th>
              <th scope="col" className="px-4 py-2.5 text-right font-normal">
                ordinal
              </th>
              <th scope="col" className="px-4 py-2.5 text-right font-normal">
                rva
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/70">
            {exports.map((entry, index) => (
              <tr key={`${entry.name ?? 'ord'}-${entry.ordinal ?? index}`} className="transition-colors hover:bg-accent/40">
                <td className={cn('px-4 py-2.5 font-mono text-sm', entry.name ? 'text-foreground' : 'text-muted-foreground')}>
                  {entry.name ?? '(ordinal)'}
                </td>
                <td className="px-4 py-2.5 text-right font-mono text-sm tabular-nums text-muted-foreground">
                  {entry.ordinal != null ? entry.ordinal : '—'}
                </td>
                <td className="px-4 py-2.5 text-right font-mono text-sm tabular-nums text-foreground">
                  {hex(entry.rva, 8)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}
