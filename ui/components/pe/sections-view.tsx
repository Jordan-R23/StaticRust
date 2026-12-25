'use client'

import { Layers } from 'lucide-react'
import { useEffect, useMemo, useRef } from 'react'
import { importSlots, withImportNames } from '@/lib/pe/byte-format'
import { ENTROPY_THRESHOLDS, entropyHeat, formatBytes, formatInt, hex, isRwx } from '@/lib/pe/format'
import type { PeReport, Section, SectionPermissions } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { FileMap } from './file-map'
import { flaggedTargets } from './flagged-view'
import { EmptyState, Panel, PanelHeader } from './primitives'
import { SectionBytes, type DecodeFocus } from './section-bytes'

function Perms({ permissions }: { permissions: SectionPermissions }) {
  const letters = [
    { char: 'r', on: permissions.read, tone: 'text-foreground' },
    { char: 'w', on: permissions.write, tone: 'text-sev-medium' },
    { char: 'x', on: permissions.execute, tone: 'text-sev-high' },
  ]
  const spoken =
    [permissions.read && 'read', permissions.write && 'write', permissions.execute && 'execute']
      .filter(Boolean)
      .join(', ') || 'no permissions'

  return (
    <span className="font-mono text-sm">
      <span className="sr-only">permissions: {spoken}</span>
      <span aria-hidden="true">
        {letters.map((letter) => (
          <span key={letter.char} className={letter.on ? letter.tone : 'text-faint/70'}>
            {letter.on ? letter.char : '-'}
          </span>
        ))}
      </span>
    </span>
  )
}

function sectionNotes(section: Section): string[] {
  const notes: string[] = []
  if (isRwx(section.permissions)) {
    notes.push('Readable, writable, and executable. That pattern is common in unpacking stubs.')
  }
  if (section.permissions.execute && section.entropy >= ENTROPY_THRESHOLDS.high) {
    notes.push('High entropy in an executable section can mean compression or encryption.')
  }
  if (section.raw_size === 0) {
    notes.push('No bytes on disk. The range only exists after the image is mapped.')
  } else if (
    section.permissions.execute &&
    section.virtual_size > section.raw_size * 8 &&
    section.virtual_size - section.raw_size >= 0x10000
  ) {
    notes.push('Virtual size is much larger than the bytes stored on disk.')
  }
  const gap = section.virtual_size - section.raw_size
  if (gap > 0 && section.raw_size > 0 && notes.every((note) => !note.startsWith('Virtual size'))) {
    notes.push(`Virtual size is ${formatInt(gap)} bytes larger than the raw data.`)
  }
  return notes
}

export interface ApiUse {
  section: string
  rva: number
  fileOffset: number
  text: string
  sectionVa: number
}

export interface ApiSlot {
  sectionVa: number
  fileOffset: number
}

export interface ApiFocus {
  label: string
  note?: string
  truncated: boolean
  sites: ApiUse[]
  index: number
  apiIndex: number
  token: number
  slot?: ApiSlot
}

export function SectionsView({
  report,
  focusVa,
  apiFocus = null,
  locating = false,
  onSelectSection,
  onSelectUse,
  onSelectApi,
}: {
  report: PeReport
  focusVa: number | null
  apiFocus?: ApiFocus | null
  locating?: boolean
  onSelectSection: (virtualAddress: number) => void
  onSelectUse?: (index: number) => void
  onSelectApi?: (index: number) => void
}) {
  const detailRef = useRef<HTMLDivElement>(null)
  const sections = report.sections
  const sectionName = (name: string | undefined) => name?.replaceAll('\0', '').trim()
  const fallback =
    sections.find((section) => sectionName(section.name) === sectionName(report.entry_point?.section)) ??
    sections[0]
  const focused = sections.find((section) => section.virtual_address === focusVa) ?? fallback ?? null
  const imageBase = report.headers?.optional?.image_base ?? 0
  const slots = useMemo(
    () => importSlots([...(report.imports ?? []), ...(report.delay_imports ?? [])], imageBase),
    [report.imports, report.delay_imports, imageBase],
  )
  const apiOptions = useMemo(() => {
    const targets = flaggedTargets(report)
    const counts = new Map<string, number>()
    for (const target of targets) {
      const key = `${target.dll}!${target.name}`
      counts.set(key, (counts.get(key) ?? 0) + 1)
    }
    return targets.map((target) => {
      const key = `${target.dll}!${target.name}`
      return (counts.get(key) ?? 0) > 1 && target.rva != null ? `${key} · RVA ${hex(target.rva, 8)}` : key
    })
  }, [report])

  useEffect(() => {
    if (apiFocus || focusVa == null) return
    detailRef.current?.scrollIntoView({ block: 'nearest' })
  }, [apiFocus, focusVa])
  if (sections.length === 0) {
    return <EmptyState title="(none)" hint="The report contains no sections." />
  }

  const maxEntropy = sections.reduce((best, section) => (section.entropy > best.entropy ? section : best), sections[0])
  const maxHeat = entropyHeat(maxEntropy.entropy)
  const rwxCount = sections.filter((section) => isRwx(section.permissions)).length
  const withRaw = sections.filter((section) => section.raw_size > 0)
  const headerSize = withRaw.length > 0 ? Math.min(...withRaw.map((section) => section.raw_offset)) : 0
  const diskTotal = headerSize + withRaw.reduce((sum, section) => sum + section.raw_size, 0)

  const stats = [
    { label: 'sections', value: String(sections.length), tone: 'text-foreground' },
    {
      label: 'max entropy',
      value: `${maxEntropy.entropy.toFixed(2)} · ${maxEntropy.name}`,
      tone:
        maxHeat === 'high' ? 'text-sev-high' : maxHeat === 'medium' ? 'text-sev-medium' : 'text-foreground',
    },
    {
      label: 'rwx sections',
      value: String(rwxCount),
      tone: rwxCount > 0 ? 'text-sev-high' : 'text-foreground',
    },
    { label: 'size on disk', value: formatBytes(diskTotal), tone: 'text-foreground' },
  ]

  const machine = report.headers?.coff?.machine
  const site = apiFocus && apiFocus.sites.length > 0 ? apiFocus.sites[apiFocus.index] : undefined
  const pinCandidate = site?.fileOffset ?? apiFocus?.slot?.fileOffset ?? null
  const pinFileOffset =
    focused &&
    pinCandidate != null &&
    pinCandidate >= focused.raw_offset &&
    pinCandidate < focused.raw_offset + focused.raw_size
      ? pinCandidate
      : null

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <FileMap report={report} selectedVa={focused?.virtual_address ?? focusVa} onSelectSection={onSelectSection} />

      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border lg:grid-cols-4">
        {stats.map((stat) => (
          <div key={stat.label} className="min-w-0 bg-card px-4 py-3">
            <p className="truncate font-mono text-xs text-faint">{stat.label}</p>
            <p className={cn('mt-1 truncate font-mono text-base font-semibold tabular-nums sm:text-lg', stat.tone)}>
              {stat.value}
            </p>
          </div>
        ))}
      </div>

      {focused ? (
        <div ref={detailRef} className="flex min-w-0 flex-col gap-3">
          {apiFocus || focusVa != null ? null : (
            <p className="text-sm text-muted-foreground">
              Showing {focused.name}. Select a section in the map or the table to switch.
            </p>
          )}
          <SectionBytes
            key={`${focused.virtual_address}-${focused.raw_offset}-${pinFileOffset ?? 'open'}-${apiFocus?.token ?? 0}-${apiFocus?.index ?? 0}`}
            section={focused}
            imageBase={imageBase}
            machine={machine}
            notes={sectionNotes(focused)}
            imports={report.imports}
            delayImports={report.delay_imports}
            pinFileOffset={pinFileOffset}
            focus={
              apiFocus
                ? ({
                    label: apiFocus.label,
                    note: apiFocus.note,
                    truncated: apiFocus.truncated,
                    place: site ? `${site.section} · RVA ${hex(site.rva, 8)}` : focused.name,
                    instruction: site ? withImportNames(site.text, slots) : undefined,
                    useIndex: apiFocus.index,
                    useCount: apiFocus.sites.length,
                    apiIndex: apiFocus.apiIndex,
                    token: apiFocus.token,
                  } satisfies DecodeFocus)
                : null
            }
            apis={apiOptions}
            locating={locating}
            onSelectUse={onSelectUse}
            onSelectApi={onSelectApi}
          />
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">Select a section in the map or the table to see its detail.</p>
      )}

      <Panel>
        <PanelHeader
          icon={<Layers className="size-4 shrink-0 text-faint" aria-hidden="true" />}
          title={<span className="font-mono">sections[]</span>}
          meta={`${sections.length} rows`}
        />
        <div className="max-w-full overflow-x-auto" tabIndex={0} aria-label="Section table">
          <table className="w-full min-w-[920px] text-sm">
            <thead>
              <tr className="border-b border-border font-mono text-xs text-faint">
                <th scope="col" className="px-4 py-2.5 text-left font-normal">
                  name
                </th>
                <th scope="col" className="px-3 py-2.5 text-right font-normal">
                  vaddr
                </th>
                <th scope="col" className="px-3 py-2.5 text-right font-normal">
                  vsize
                </th>
                <th scope="col" className="px-3 py-2.5 text-right font-normal">
                  raw_size
                </th>
                <th scope="col" className="px-3 py-2.5 text-right font-normal">
                  raw_ptr
                </th>
                <th scope="col" className="px-3 py-2.5 text-right font-normal">
                  entropy
                </th>
                <th scope="col" className="px-3 py-2.5 text-left font-normal">
                  perms
                </th>
                <th scope="col" className="hidden px-4 py-2.5 text-right font-normal xl:table-cell">
                  characteristics
                </th>
                <th scope="col" className="px-4 py-2.5 text-right font-normal">
                  bytes
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/70">
              {sections.map((section) => {
                const heat = entropyHeat(section.entropy)
                const barTone =
                  heat === 'high' ? 'bg-sev-high' : heat === 'medium' ? 'bg-sev-medium' : 'bg-primary/70'
                return (
                  <tr
                    key={`${section.name}-${section.virtual_address}`}
                    onClick={() => onSelectSection(section.virtual_address)}
                    aria-selected={section.virtual_address === focused?.virtual_address}
                    className={cn(
                      'cursor-pointer transition-colors hover:bg-accent/40',
                      section.virtual_address === focused?.virtual_address && 'bg-accent/70',
                    )}
                  >
                    <td className="px-4 py-2.5 font-mono text-sm whitespace-nowrap text-foreground">{section.name}</td>
                    <td className="px-3 py-2.5 text-right font-mono text-sm whitespace-nowrap tabular-nums text-muted-foreground">
                      {hex(section.virtual_address, 8)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-sm tabular-nums text-foreground">
                      {formatInt(section.virtual_size)}
                    </td>
                    <td
                      className="px-3 py-2.5 text-right font-mono text-sm tabular-nums text-foreground"
                      title={section.raw_size === 0 ? 'No data on disk: it only occupies space in memory' : undefined}
                    >
                      {formatInt(section.raw_size)}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono text-sm whitespace-nowrap tabular-nums text-muted-foreground">
                      {hex(section.raw_offset, 8)}
                    </td>
                    <td className="px-3 py-2.5">
                      <span className="flex items-center justify-end gap-2">
                        <span className="h-1 w-16 overflow-hidden rounded-full bg-well" aria-hidden="true">
                          <span
                            className={cn('block h-full rounded-full', barTone)}
                            style={{ width: `${Math.min(100, Math.max(0, (section.entropy / 8) * 100))}%` }}
                          />
                        </span>
                        <span className="w-10 text-right font-mono text-sm tabular-nums text-foreground">
                          {section.entropy.toFixed(2)}
                        </span>
                      </span>
                    </td>
                    <td className="px-3 py-2.5">
                      <Perms permissions={section.permissions} />
                    </td>
                    <td className="hidden px-4 py-2.5 text-right font-mono text-xs whitespace-nowrap tabular-nums text-faint xl:table-cell">
                      {hex(section.characteristics, 8)}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs whitespace-nowrap text-faint">
                      {section.virtual_address === focused?.virtual_address ? 'open' : 'view'}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}
