import type { PeReport } from '@/lib/pe/types'
import { formatInt } from '@/lib/pe/format'
import { Panel, PanelHeader, Tag } from './primitives'

export function ChecksRow({ report }: { report: PeReport }) {
  const toolchains = report.toolchains ?? []
  const capabilities = report.capabilities ?? []
  const relocations = report.relocations
  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Panel>
        <PanelHeader title="Toolchain" meta="compiler" />
        {toolchains.length === 0 ? (
          <p className="px-4 py-6 text-sm text-muted-foreground">No compiler or language marker.</p>
        ) : (
          <ul className="divide-y divide-border/70">
            {toolchains.map((hit) => (
              <li key={hit.name} className="px-4 py-3">
                <div className="flex items-center justify-between gap-3">
                  <span className="font-mono text-sm font-semibold text-foreground">{hit.name}</span>
                  <Tag>{hit.confidence}</Tag>
                </div>
                <p className="mt-1 font-mono text-xs leading-relaxed text-muted-foreground">
                  {hit.indicators.join(' · ')}
                </p>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <Panel>
        <PanelHeader title="Capabilities" meta="import checks" />
        {capabilities.length === 0 ? (
          <p className="px-4 py-6 text-sm text-muted-foreground">No catalogued capability in the imports.</p>
        ) : (
          <ul className="divide-y divide-border/70">
            {capabilities.map((item) => (
              <li key={item.name} className="px-4 py-3">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm text-foreground">{item.name}</span>
                  <Tag>{formatInt(item.count)}</Tag>
                </div>
                <p className="mt-1 font-mono text-xs leading-relaxed break-all text-muted-foreground">
                  {item.examples.join(' · ')}
                </p>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <Panel>
        <PanelHeader title="Relocations" meta="base reloc" />
        <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
          <div className="flex items-baseline justify-between gap-4 py-2">
            <dt className="text-sm text-muted-foreground">Present</dt>
            <dd className="font-mono text-sm text-foreground">{relocations?.present ? 'yes' : 'no'}</dd>
          </div>
          <div className="flex items-baseline justify-between gap-4 py-2">
            <dt className="text-sm text-muted-foreground">Blocks</dt>
            <dd className="font-mono text-sm text-foreground tabular-nums">{formatInt(relocations?.blocks ?? 0)}</dd>
          </div>
          <div className="flex items-baseline justify-between gap-4 py-2">
            <dt className="text-sm text-muted-foreground">Entries</dt>
            <dd className="font-mono text-sm text-foreground tabular-nums">{formatInt(relocations?.entries ?? 0)}</dd>
          </div>
        </dl>
        {relocations?.truncated ? (
          <p className="px-4 pb-3 text-xs text-sev-medium">The walk stopped after 4096 blocks.</p>
        ) : null}
      </Panel>
    </div>
  )
}
