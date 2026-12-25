import { Layers } from 'lucide-react'
import {
  ENTROPY_THRESHOLDS,
  entropyHeat,
  formatBytes,
  formatInt,
  hex,
  isRwx,
  permissionsToString,
} from '@/lib/pe/format'
import type { PeReport, ResourceNode, Section } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { EmptyState, Panel, PanelHeader } from './primitives'

interface Segment {
  id: string
  name: string
  size: number
  pct: number
  label: string
  fill: string
  border: string
  text: string
  marker?: string
  title: string
  click?: 'section' | 'resources'
  virtualAddress?: number
}

const ENTROPY_BORDER = {
  low: 'border-primary',
  medium: 'border-sev-medium',
  high: 'border-sev-high',
} as const

const SECTION_FILL: Record<string, string> = {
  '.text': 'bg-[#3a6ea5]/75',
  '.rdata': 'bg-[#6d5bd0]/65',
  '.data': 'bg-[#2f8f78]/70',
  '.pdata': 'bg-[#3f8f9a]/70',
  '.rsrc': 'bg-[#c47a3a]/70',
  '.reloc': 'bg-[#7d8da6]/65',
  '.idata': 'bg-[#4e6ad1]/65',
  '.edata': 'bg-[#6a8f3a]/70',
  '.bss': 'bg-[#5a6a7e]/75',
  '.tls': 'bg-[#b45c86]/70',
  '.gfids': 'bg-[#8a5bb8]/65',
  '.xdata': 'bg-[#3d7a9e]/70',
  '.didat': 'bg-[#9a6b4a]/70',
  '.ndata': 'bg-[#4f7a62]/70',
  '.upx0': 'bg-[#7a4e86]/70',
  '.upx1': 'bg-[#4e5d86]/70',
}

const OVERLAY_FILL = 'bg-[#6b5344]/80'

const RESOURCE_FILL: Record<string, string> = {
  version: 'bg-[#c47a3a]/80',
  manifest: 'bg-[#6d5bd0]/75',
  icon: 'bg-[#d4a017]/80',
  group_icon: 'bg-[#d4a017]/60',
  rcdata: 'bg-[#8f3d3d]/75',
  html: 'bg-[#3f8f9a]/70',
  other: 'bg-[#7d8da6]/75',
}

const FALLBACK_FILL = [
  'bg-[#5c7ea8]/70',
  'bg-[#8a6bb0]/65',
  'bg-[#4f8f6a]/70',
  'bg-[#a67b4a]/70',
  'bg-[#6a7f9a]/70',
  'bg-[#9a5f78]/65',
  'bg-[#3f7f88]/70',
  'bg-[#7a7048]/70',
] as const

function canonicalSection(name: string): string {
  const trimmed = name.replaceAll('\0', '').trim().toLowerCase()
  if (!trimmed) return ''
  return trimmed.startsWith('.') ? trimmed : `.${trimmed}`
}

function sectionFill(name: string): string {
  const key = canonicalSection(name)
  const known = SECTION_FILL[key]
  if (known) return known
  let hash = 0
  for (const char of key) hash = (hash * 33 + char.charCodeAt(0)) >>> 0
  return FALLBACK_FILL[hash % FALLBACK_FILL.length] ?? FALLBACK_FILL[0]
}

function sectionPaint(section: Section): Pick<Segment, 'fill' | 'border' | 'text'> {
  return {
    fill: sectionFill(section.name),
    border: ENTROPY_BORDER[entropyHeat(section.entropy)],
    text: 'text-foreground',
  }
}

function sectionTitle(section: Section): string {
  return [
    section.name,
    `RVA ${hex(section.virtual_address, 8)}`,
    `${formatInt(section.virtual_size)} B virtual`,
    `${formatInt(section.raw_size)} B on disk`,
    `entropy ${section.entropy.toFixed(2)}`,
    `permissions ${permissionsToString(section.permissions)}`,
  ].join(' · ')
}

function proportion(list: Omit<Segment, 'pct' | 'label'>[], total: number): Segment[] {
  return list.map((entry) => {
    const pct = total > 0 ? (entry.size / total) * 100 : 0
    return { ...entry, pct, label: pct >= 5 ? entry.name : '' }
  })
}

function MapRow({
  label,
  total,
  segments,
  selectedVa,
  onSelectSection,
  onSelectResources,
}: {
  label: string
  total: number
  segments: Segment[]
  selectedVa?: number | null
  onSelectSection?: (virtualAddress: number) => void
  onSelectResources?: () => void
}) {
  return (
    <div className="flex items-center gap-3">
      <span className="w-16 shrink-0 font-mono text-xs tracking-wider text-faint uppercase">{label}</span>
      <div className="flex h-9 min-w-0 flex-1 gap-0.5">
        {segments.map((segment) => {
          const style = { flexGrow: Math.max(segment.size, 1), flexBasis: 0 }
          const content = (
            <>
              <span className="truncate font-mono text-xs font-medium">{segment.label}</span>
              {segment.marker && segment.pct >= 10 ? (
                <span className="shrink-0 rounded-sm border border-current px-1 font-mono text-xs leading-4">
                  {segment.marker}
                </span>
              ) : null}
            </>
          )
          const base = 'flex min-w-[3px] items-center gap-1.5 overflow-hidden rounded-[3px] border-2 px-2'

          const select =
            segment.click === 'section' && segment.virtualAddress != null && onSelectSection
              ? () => onSelectSection(segment.virtualAddress as number)
              : segment.click === 'resources'
                ? onSelectResources
                : undefined
          const selected = selectedVa != null && segment.virtualAddress === selectedVa
          if (select) {
            return (
              <button
                key={segment.id}
                type="button"
                onClick={select}
                title={
                  segment.click === 'section'
                    ? `${segment.title} · click to inspect this section`
                    : `${segment.title} · click to open`
                }
                aria-label={segment.title}
                aria-current={selected ? 'true' : undefined}
                style={style}
                className={cn(
                  base,
                  segment.fill,
                  segment.border,
                  segment.text,
                  'text-left transition-[filter] hover:brightness-125 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary',
                  selected && 'ring-2 ring-primary ring-offset-1 ring-offset-card',
                )}
              >
                {content}
              </button>
            )
          }

          return (
            <div
              key={segment.id}
              title={segment.title}
              style={style}
              className={cn(base, segment.fill, segment.border, segment.text)}
            >
              {content}
            </div>
          )
        })}
      </div>
      <span className="w-16 shrink-0 text-right font-mono text-xs text-muted-foreground">{formatBytes(total)}</span>
    </div>
  )
}

function LegendItem({ swatch, label }: { swatch: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span className={cn('size-2.5 shrink-0 rounded-[2px] border-2', swatch)} aria-hidden="true" />
      {label}
    </span>
  )
}

function MapLegend({
  sections,
  showOverlay,
  showResources,
  hint,
}: {
  sections: Section[]
  showOverlay: boolean
  showResources: boolean
  hint?: string
}) {
  const seen = new Set<string>()
  const fills = sections.flatMap((section) => {
    const key = canonicalSection(section.name)
    if (seen.has(key)) return []
    seen.add(key)
    return [{ name: section.name.trim() || '(unnamed)', fill: sectionFill(section.name) }]
  })
  const medium = ENTROPY_THRESHOLDS.medium.toFixed(2)
  const high = ENTROPY_THRESHOLDS.high.toFixed(2)

  return (
    <div className="mt-1 flex flex-col gap-1.5 font-mono text-xs text-faint">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span className="tracking-wider uppercase">Border</span>
        <LegendItem swatch="border-primary bg-well" label={`entropy < ${medium}`} />
        <LegendItem swatch="border-sev-medium bg-well" label={`≥ ${medium}`} />
        <LegendItem swatch="border-sev-high bg-well" label={`≥ ${high}`} />
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span className="tracking-wider uppercase">Fill</span>
        <LegendItem swatch="border-border bg-well" label="Headers" />
        {fills.map((item) => (
          <LegendItem key={item.name} swatch={cn('border-line-strong', item.fill)} label={item.name} />
        ))}
        {showOverlay ? <LegendItem swatch="border-line-strong bg-[#6b5344]/80" label="Overlay" /> : null}
        {showResources ? <LegendItem swatch="border-line-strong bg-[#c47a3a]/80" label="Resources" /> : null}
        {hint ? <span className="sm:ml-auto">{hint}</span> : null}
      </div>
    </div>
  )
}

interface ResourceSpan {
  start: number
  end: number
  name: string
  title: string
  fill: string
  border: string
  count: number
}

function resourceSegments(nodes: ResourceNode[], fileSize: number): Segment[] {
  const leaves: ResourceSpan[] = nodes
    .filter((node) => node.file_offset != null && node.size > 0 && (node.file_offset as number) < fileSize)
    .map((node) => {
      const start = node.file_offset as number
      return {
        start,
        end: Math.min(fileSize, start + node.size),
        name: node.kind || 'resource',
        title: `${node.path || node.kind} · file ${hex(start, 8)} · ${formatInt(node.size)} B · entropy ${node.entropy.toFixed(2)}`,
        fill: RESOURCE_FILL[node.kind] ?? RESOURCE_FILL.other,
        border: ENTROPY_BORDER[entropyHeat(node.entropy)],
        count: 1,
      }
    })
    .filter((span) => span.end > span.start)
    .sort((a, b) => a.start - b.start || a.end - b.end)

  if (leaves.length === 0) return []

  const merged: ResourceSpan[] = []
  for (const span of leaves) {
    const last = merged[merged.length - 1]
    if (last && span.start < last.end) {
      last.end = Math.max(last.end, span.end)
      last.count += span.count
      last.name = `${last.count} resources`
      last.title = `${last.count} overlapping resources`
      last.fill = RESOURCE_FILL.other
    } else {
      merged.push({ ...span })
    }
  }

  while (merged.length > 20) {
    let index = 0
    let smallest = Number.POSITIVE_INFINITY
    for (let i = 0; i < merged.length; i += 1) {
      const size = merged[i].end - merged[i].start
      if (size < smallest) {
        smallest = size
        index = i
      }
    }
    const neighbor =
      index <= 0
        ? 1
        : index >= merged.length - 1
          ? index - 1
          : merged[index].start - merged[index - 1].end <= merged[index + 1].start - merged[index].end
            ? index - 1
            : index + 1
    const leftIndex = Math.min(index, neighbor)
    const rightIndex = Math.max(index, neighbor)
    const left = merged[leftIndex]
    const right = merged[rightIndex]
    const count = left.count + right.count
    merged.splice(leftIndex, 2, {
      start: left.start,
      end: Math.max(left.end, right.end),
      name: `${count} resources`,
      title: `${count} resources merged on the map`,
      fill: RESOURCE_FILL.other,
      border: 'border-sev-medium',
      count,
    })
  }

  const pieces: Omit<Segment, 'pct' | 'label'>[] = []
  let cursor = 0
  merged.forEach((span, index) => {
    if (span.start > cursor) {
      const gap = span.start - cursor
      pieces.push({
        id: `rsrc-gap-${cursor}`,
        name: '',
        size: gap,
        fill: 'bg-well',
        border: 'border-border',
        text: 'text-muted-foreground',
        title: `Gap · ${formatInt(gap)} B`,
      })
    }
    pieces.push({
      id: `rsrc-${index}-${span.start}`,
      name: span.name,
      size: span.end - span.start,
      fill: span.fill,
      border: span.border,
      text: 'text-foreground',
      title: span.title,
      click: 'resources',
    })
    cursor = span.end
  })
  if (cursor < fileSize) {
    const gap = fileSize - cursor
    pieces.push({
      id: `rsrc-tail-${cursor}`,
      name: '',
      size: gap,
      fill: 'bg-well',
      border: 'border-border',
      text: 'text-muted-foreground',
      title: `Rest of file · ${formatInt(gap)} B`,
    })
  }
  return proportion(pieces, fileSize)
}

export function FileMap({
  report,
  selectedVa,
  onSelectSection,
  onSelectResources,
}: {
  report: PeReport
  selectedVa?: number | null
  onSelectSection?: (virtualAddress: number) => void
  onSelectResources?: () => void
}) {
  const sections = report.sections
  if (sections.length === 0) {
    return (
      <Panel>
        <PanelHeader
          icon={<Layers className="size-4 shrink-0 text-faint" aria-hidden="true" />}
          title="Binary map"
          meta="file vs. memory"
        />
        <EmptyState title="(none)" hint="No sections to draw." className="m-4" />
      </Panel>
    )
  }

  const withRaw = sections.filter((section) => section.raw_size > 0)
  const firstRawOffset = withRaw.reduce((min, section) => Math.min(min, section.raw_offset), Number.POSITIVE_INFINITY)
  const headerSize = Number.isFinite(firstRawOffset) && firstRawOffset > 0 ? firstRawOffset : 0
  const rawTotal = headerSize + withRaw.reduce((sum, section) => sum + section.raw_size, 0)
  const overlay = report.overlay?.present && report.overlay.size > 0 ? report.overlay : undefined
  const fileTotal = rawTotal + (overlay?.size ?? 0)
  const memoryTotal = sections.reduce((sum, section) => sum + section.virtual_size, 0)
  const diskless = sections.filter((section) => section.raw_size === 0).length
  const resourceRow = report.size > 0 ? resourceSegments(report.resources?.nodes ?? [], report.size) : []

  const fileSegments = proportion(
    [
      ...(headerSize > 0
        ? [
            {
              id: 'hdr',
              name: 'Headers',
              size: headerSize,
              fill: 'bg-well',
              border: 'border-border',
              text: 'text-muted-foreground',
              title: `Headers · ${formatInt(headerSize)} B before the first section`,
            },
          ]
        : []),
      ...withRaw.map((section) => ({
        id: `sec-file-${section.name}-${section.virtual_address}`,
        name: section.name,
        size: section.raw_size,
        ...sectionPaint(section),
        marker: isRwx(section.permissions) ? 'RWX' : undefined,
        title: sectionTitle(section),
        click: 'section' as const,
        virtualAddress: section.virtual_address,
      })),
      ...(overlay
        ? [
            {
              id: 'overlay',
              name: overlay.authenticode_only ? 'Cert' : 'Overlay',
              size: overlay.size,
              fill: OVERLAY_FILL,
              border: ENTROPY_BORDER[entropyHeat(overlay.entropy)],
              text: 'text-foreground',
              title: [
                overlay.authenticode_only ? 'Certificate table' : 'Overlay',
                `offset ${hex(overlay.offset)}`,
                `${formatInt(overlay.size)} B`,
                `entropy ${overlay.entropy.toFixed(2)}`,
                overlay.note,
              ].join(' · '),
            },
          ]
        : []),
    ],
    fileTotal,
  )

  const memorySegments = proportion(
    sections.map((section) => ({
      id: `sec-mem-${section.name}-${section.virtual_address}`,
      name: section.name,
      size: section.virtual_size,
      ...sectionPaint(section),
      marker: isRwx(section.permissions) ? 'RWX' : undefined,
      title: sectionTitle(section),
      click: 'section' as const,
      virtualAddress: section.virtual_address,
    })),
    memoryTotal,
  )

  return (
    <Panel>
      <PanelHeader
        icon={<Layers className="size-4 shrink-0 text-faint" aria-hidden="true" />}
        title="Binary map"
        meta={`file vs. memory${overlay ? ' · overlay' : ''}${resourceRow.length > 0 ? ' · resources' : ''}${diskless > 0 ? ` · ${diskless} ${diskless === 1 ? 'section' : 'sections'} with no data on disk` : ''}`}
      />
      <div className="flex flex-col gap-2.5 px-4 py-4">
        <MapRow
          label="File"
          total={fileTotal}
          segments={fileSegments}
          selectedVa={selectedVa}
          onSelectSection={onSelectSection}
          onSelectResources={onSelectResources}
        />
        <MapRow
          label="Memory"
          total={memoryTotal}
          segments={memorySegments}
          selectedVa={selectedVa}
          onSelectSection={onSelectSection}
          onSelectResources={onSelectResources}
        />
        {resourceRow.length > 0 ? (
          <MapRow
            label="Rsrc"
            total={report.size}
            segments={resourceRow}
            selectedVa={selectedVa}
            onSelectSection={onSelectSection}
            onSelectResources={onSelectResources}
          />
        ) : null}
        <MapLegend
          sections={sections}
          showOverlay={Boolean(overlay)}
          showResources={resourceRow.length > 0}
          hint={onSelectSection ? 'click a section to open its detail' : undefined}
        />
      </div>
    </Panel>
  )
}
