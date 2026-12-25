import { FileCode, ShieldCheck } from 'lucide-react'
import { formatInt, formatTimestamp, hex, kindLabel, MITIGATION_ROWS } from '@/lib/pe/format'
import type { PeReport } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { FieldRow, Panel, PanelHeader } from './primitives'

function boolLabel(value: boolean | undefined): string {
  if (value === undefined) return '—'
  return value ? 'Yes' : 'No'
}

function alignmentValue(value: number | undefined): string {
  if (value == null) return '—'
  return `${hex(value)} · ${formatInt(value)}`
}

export function HeadersView({ report }: { report: PeReport }) {
  const { dos, signature, coff, optional } = report.headers
  const mitigations = optional?.mitigations ?? {}
  const dirs = optional?.data_directories
  const lfanew = dos?.e_lfanew

  const mzValue = dos?.e_magic === 0x5a4d ? '0x5A4D · MZ' : hex(dos?.e_magic, 4)
  const linkerValue =
    coff?.major_linker_version != null || coff?.minor_linker_version != null
      ? `${coff?.major_linker_version ?? 0}.${coff?.minor_linker_version ?? 0}`
      : '—'
  const magic = optional?.magic
  const magicValue = `${hex(magic, 3)}${magic === 0x10b ? ' · PE32' : magic === 0x20b ? ' · PE32+' : ''}`
  const subsystemValue = optional?.subsystem_name
    ? `${optional.subsystem_name}${optional.subsystem != null ? ` · ${optional.subsystem}` : ''}`
    : optional?.subsystem != null
      ? String(optional.subsystem)
      : '—'
  const sizeOfImageValue =
    optional?.size_of_image != null
      ? `${hex(optional.size_of_image, 8)} · ${formatInt(optional.size_of_image)}`
      : '—'

  return (
    <div className="flex flex-col gap-4">
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4">
          <Panel>
            <PanelHeader
              icon={<FileCode className="size-4 shrink-0 text-faint" aria-hidden="true" />}
              title="DOS header"
              meta="headers.dos"
            />
            <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
              <FieldRow label="DOS magic (MZ when 0x5A4D)" jsonKey="dos.e_magic" value={mzValue} />
              <FieldRow
                label="e_lfanew"
                jsonKey="dos.e_lfanew"
                value={lfanew != null ? `${hex(lfanew, 8)} · ${formatInt(lfanew)}` : '—'}
              />
            </dl>
          </Panel>

          <Panel>
            <PanelHeader title="COFF · PE signature" meta="headers.coff" />
            <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
              <FieldRow label="PE signature (0x00004550)" jsonKey="signature" value={hex(signature, 8)} />
              <FieldRow
                label="Machine"
                jsonKey="coff.machine + coff.machine_name"
                value={
                  coff?.machine_name
                    ? `${coff.machine_name} · ${hex(coff.machine, 4)}`
                    : hex(coff?.machine, 4)
                }
              />
              <FieldRow
                label="Sections"
                jsonKey="coff.number_of_sections"
                value={coff?.number_of_sections != null ? formatInt(coff.number_of_sections) : '—'}
              />
              <FieldRow
                label="Timestamp (unix seconds)"
                jsonKey="coff.time_date_stamp"
                value={
                  coff?.time_date_stamp != null
                    ? `${formatTimestamp(coff.time_date_stamp)} · ${formatInt(coff.time_date_stamp)}`
                    : '—'
                }
              />
              <FieldRow label="DLL" jsonKey="coff.is_dll" value={boolLabel(coff?.is_dll)} />
              <FieldRow label="Executable" jsonKey="coff.is_executable" value={boolLabel(coff?.is_executable)} />
              <FieldRow
                label="Linker version"
                jsonKey="coff.major_linker_version · coff.minor_linker_version"
                value={linkerValue}
              />
              <FieldRow label="Characteristics" jsonKey="coff.characteristics" value={hex(coff?.characteristics, 4)} />
            </dl>
          </Panel>
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          <Panel>
            <PanelHeader title="Optional header" meta="headers.optional" />
            <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
              <FieldRow label="Kind" jsonKey="optional.kind" value={kindLabel(optional?.kind)} />
              <FieldRow label="Magic" jsonKey="optional.magic" value={magicValue} />
              <FieldRow label="Subsystem" jsonKey="optional.subsystem + subsystem_name" value={subsystemValue} />
              <FieldRow
                label="Entry point (RVA)"
                jsonKey="optional.address_of_entry_point"
                value={hex(optional?.address_of_entry_point, 8)}
              />
              <FieldRow label="Image base" jsonKey="optional.image_base" value={hex(optional?.image_base, 8)} />
              <FieldRow
                label="Section alignment"
                jsonKey="optional.section_alignment"
                value={alignmentValue(optional?.section_alignment)}
              />
              <FieldRow
                label="File alignment"
                jsonKey="optional.file_alignment"
                value={alignmentValue(optional?.file_alignment)}
              />
              <FieldRow label="Size of image" jsonKey="optional.size_of_image" value={sizeOfImageValue} />
              <FieldRow
                label="DLL characteristics"
                jsonKey="optional.dll_characteristics"
                value={hex(optional?.dll_characteristics, 4)}
              />
            </dl>
          </Panel>

          <Panel>
            <PanelHeader
              icon={<ShieldCheck className="size-4 shrink-0 text-faint" aria-hidden="true" />}
              title="Mitigations"
              meta="optional.mitigations"
            />
            <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
              {MITIGATION_ROWS.map((row) => {
                const value = mitigations[row.key]
                const active = value === true
                return (
                  <div
                    key={row.key}
                    className="flex flex-col gap-1 py-2.5 sm:flex-row sm:items-baseline sm:justify-between sm:gap-6"
                  >
                    <dt className="min-w-0">
                      <span className="block text-sm text-foreground">{row.label}</span>
                      <span className="mt-0.5 block font-mono text-xs text-faint">mitigations.{row.key}</span>
                    </dt>
                    <dd
                      className={cn(
                        'inline-flex items-center gap-1.5 font-mono text-sm',
                        active ? 'text-foreground' : 'text-faint',
                      )}
                    >
                      <span
                        className={cn('size-1.5 rounded-full', active ? 'bg-primary' : 'bg-line-strong')}
                        aria-hidden="true"
                      />
                      {value === undefined ? '—' : active ? 'On' : 'Off'}
                    </dd>
                  </div>
                )
              })}
            </dl>
          </Panel>
        </div>
      </div>

      <Panel>
        <PanelHeader
          title={<span className="font-mono">Data directories</span>}
          meta={dirs ? `optional.data_directories · ${dirs.length}` : 'optional.data_directories'}
        />
        {!dirs || dirs.length === 0 ? (
          <p className="px-4 py-6 text-sm text-muted-foreground">
            {dirs === undefined
              ? 'optional.data_directories is not present in the report.'
              : '(none)'}
          </p>
        ) : (
          <div className="overflow-x-auto" tabIndex={0} aria-label="Data directory table">
            <table className="w-full min-w-[560px] text-sm">
              <thead>
                <tr className="border-b border-border font-mono text-xs text-faint">
                  <th scope="col" className="w-14 px-4 py-2.5 text-left font-normal">
                    #
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-left font-normal">
                    name
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right font-normal">
                    virtual_address
                  </th>
                  <th scope="col" className="px-4 py-2.5 text-right font-normal">
                    size
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/70">
                {dirs.map((dir, index) => {
                  const present = dir.size > 0
                  return (
                    <tr key={`${dir.name}-${index}`} className={cn('transition-colors hover:bg-accent/40', !present && 'text-faint')}>
                      <td className="px-4 py-2 font-mono text-xs tabular-nums text-faint">
                        {String(index).padStart(2, '0')}
                      </td>
                      <td className="px-3 py-2 font-mono text-sm">
                        <span className="inline-flex items-center gap-2">
                          {dir.name}
                          {present ? (
                            <span className="size-1.5 rounded-full bg-primary" aria-label="present" />
                          ) : null}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right font-mono text-sm tabular-nums">
                        {hex(dir.virtual_address, 8)}
                      </td>
                      <td className="px-4 py-2 text-right font-mono text-sm tabular-nums">
                        {hex(dir.size, 0)}
                        {present ? <span className="text-faint"> · {formatInt(dir.size)}</span> : null}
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
