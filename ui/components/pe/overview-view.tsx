import { ArrowRight, FileCode, PackageCheck, Radar, ShieldAlert, ShieldCheck } from 'lucide-react'
import {
  countBySeverity,
  formatBytes,
  formatInt,
  formatTimestamp,
  getVerdict,
  hex,
  IOC_GROUPS,
  iocItems,
  kindLabel,
  MITIGATION_ROWS,
  SEVERITIES,
  SEVERITY_STYLE,
  totalIocs,
} from '@/lib/pe/format'
import type { PeReport } from '@/lib/pe/types'
import type { ReputationPayload } from '@/lib/pe/session'
import { whyFor } from '@/lib/pe/why'
import { cn } from '@/lib/utils'
import { FileMap } from './file-map'
import type { ViewId } from './nav'
import { CopyButton, Eyebrow, LinkButton, Panel, PanelHeader, SeverityBadge, Tag } from './primitives'
import { ChecksRow } from './checks-row'
import { TriageCards } from './triage-cards'


const MAX_IOC_ITEMS = 2

function sampleName(fileName: string): string {
  const leaf = fileName.split(/[/\\]/).filter(Boolean).pop()
  return leaf || '—'
}

export function OverviewView({
  report,
  onNavigate,
  onInspectSection,
  reputation,
  reputationBusy,
}: {
  report: PeReport
  onNavigate: (view: ViewId) => void
  onInspectSection: (virtualAddress: number) => void
  reputation?: ReputationPayload | null
  reputationBusy?: boolean
}) {
  const findings = report.findings ?? []
  const counts = countBySeverity(findings)
  const verdict = getVerdict(findings)
  const verdictStyle = SEVERITY_STYLE[verdict.tone]
  const totalFindings = findings.length
  const iocTotal = totalIocs(report.iocs)

  const coff = report.headers.coff
  const optional = report.headers.optional
  const mitigations = optional?.mitigations ?? {}

  const idChips = [
    kindLabel(optional?.kind),
    coff?.machine_name,
    optional?.subsystem_name,
    report.size > 0 ? formatBytes(report.size) : undefined,
  ].filter((chip): chip is string => Boolean(chip) && chip !== '—')

  const machineValue = coff?.machine_name
    ? `${coff.machine_name}${coff.machine != null ? ` · ${hex(coff.machine, 4)}` : ''}`
    : hex(coff?.machine, 4)
  const subsystemValue = optional?.subsystem_name
    ? `${optional.subsystem_name}${optional.subsystem != null ? ` · ${optional.subsystem}` : ''}`
    : optional?.subsystem != null
      ? String(optional.subsystem)
      : '—'

  return (
    <>
      <section className="rounded-lg border border-border bg-card">
        <div className="flex flex-col gap-6 p-5 lg:flex-row lg:items-stretch lg:gap-8">
          <div className="min-w-0 flex-1">
            <Eyebrow>Sample</Eyebrow>
            <p
              className="mt-2 truncate font-mono text-xl font-semibold tracking-tight text-foreground sm:text-2xl"
              title={sampleName(report.file_name)}
            >
              {sampleName(report.file_name)}
            </p>
            {idChips.length > 0 ? (
              <div className="mt-3 flex flex-wrap gap-1.5">
                {idChips.map((chip) => (
                  <Tag key={chip}>{chip}</Tag>
                ))}
              </div>
            ) : null}
            <dl className="mt-5 flex flex-col gap-1.5">
              <div className="flex items-start gap-2">
                <dt className="w-24 shrink-0 pt-0.5 font-mono text-xs text-faint">SHA-256</dt>
                <dd className="min-w-0 flex-1 font-mono text-xs leading-relaxed break-all text-muted-foreground">
                  {report.sha256 || '—'}
                </dd>
                {report.sha256 ? <CopyButton value={report.sha256} label="Copy SHA-256" /> : null}
              </div>
              <div className="flex items-start gap-2">
                <dt className="w-24 shrink-0 pt-0.5 font-mono text-xs text-faint">MD5</dt>
                <dd className="min-w-0 flex-1 font-mono text-xs leading-relaxed break-all text-muted-foreground">
                  {report.md5 || '—'}
                </dd>
                {report.md5 ? <CopyButton value={report.md5} label="Copy MD5" /> : null}
              </div>
              <div className="flex items-start gap-2">
                <dt className="w-24 shrink-0 pt-0.5 font-mono text-xs text-faint">Imphash</dt>
                <dd className="min-w-0 flex-1 font-mono text-xs leading-relaxed break-all text-muted-foreground">
                  {report.imphash || '(none)'}
                </dd>
                {report.imphash ? <CopyButton value={report.imphash} label="Copy imphash" /> : null}
              </div>
              <div className="flex items-start gap-2">
                <dt className="w-24 shrink-0 pt-0.5 font-mono text-xs text-faint">Rich</dt>
                <dd className="min-w-0 flex-1 font-mono text-xs leading-relaxed break-all text-muted-foreground">
                  {report.rich ? `${report.rich.hash} · ${report.rich.entries} entries` : '(none)'}
                </dd>
                {report.rich ? <CopyButton value={report.rich.hash} label="Copy Rich hash" /> : null}
              </div>
              <div className="flex items-start gap-2">
                <dt className="w-24 shrink-0 pt-0.5 font-mono text-xs text-faint">Size (bytes)</dt>
                <dd className="min-w-0 flex-1 font-mono text-xs leading-relaxed text-muted-foreground">
                  {report.size > 0 ? `${formatInt(report.size)} · ${formatBytes(report.size)}` : '—'}
                </dd>
              </div>
            </dl>
          </div>

          <div className="flex flex-col justify-between gap-5 border-t border-border pt-5 lg:w-72 lg:shrink-0 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-8">
            <div>
              <Eyebrow>Verdict</Eyebrow>
              <p className={cn('mt-2 flex items-center gap-2.5 text-2xl font-semibold tracking-tight', verdictStyle.text)}>
                <span className={cn('size-2.5 shrink-0 rounded-full', verdictStyle.dot)} aria-hidden="true" />
                {verdict.label}
              </p>
              <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{verdict.hint}</p>
              <p className="mt-1 font-mono text-xs text-faint">derived from findings[]</p>
              {reputationBusy ? <p className="mt-2 text-xs text-muted-foreground">Checking reputation…</p> : null}
              {reputation?.vt.status === 'found' ? (
                <p className="mt-2 text-sm text-muted-foreground">
                  VirusTotal {reputation.vt.malicious ?? 0} malicious · {reputation.vt.suspicious ?? 0} suspicious
                </p>
              ) : null}
              <LinkButton onClick={() => onNavigate('reputation')} className="mt-2">
                Reputation <ArrowRight className="size-3.5" aria-hidden="true" />
              </LinkButton>
            </div>
            <div>
              <div
                className="flex h-1.5 gap-0.5 overflow-hidden rounded-full"
                role="img"
                aria-label={`Findings by severity: ${SEVERITIES.map((s) => `${counts[s]} ${s}`).join(', ')}`}
              >
                {totalFindings === 0 ? (
                  <span className="flex-1 rounded-full bg-line-strong" />
                ) : (
                  SEVERITIES.filter((severity) => counts[severity] > 0).map((severity) => (
                    <span
                      key={severity}
                      className={cn('rounded-full', SEVERITY_STYLE[severity].bar)}
                      style={{ flexGrow: counts[severity] }}
                    />
                  ))
                )}
              </div>
              <ul className="mt-2.5 grid grid-cols-2 gap-x-4 gap-y-1 font-mono text-xs text-muted-foreground">
                {SEVERITIES.map((severity) => (
                  <li key={severity} className="flex items-center gap-1.5">
                    <span className={cn('size-1.5 rounded-full', SEVERITY_STYLE[severity].dot)} aria-hidden="true" />
                    <span>{severity}</span>
                    <span className="text-foreground tabular-nums">{counts[severity]}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </section>

      <FileMap
        report={report}
        onSelectSection={onInspectSection}
        onSelectResources={() => onNavigate('resources')}
      />

      <TriageCards report={report} onNavigate={onNavigate} />

      <ChecksRow report={report} />

      <div className="grid gap-4 lg:grid-cols-12">
        <Panel className="flex flex-col lg:col-span-7 lg:h-0 lg:min-h-full lg:overflow-hidden">
          <div className="shrink-0">
            <PanelHeader
              icon={<ShieldAlert className="size-4 shrink-0 text-faint" aria-hidden="true" />}
              title="Findings"
              meta={`${totalFindings} findings`}
              action={
                <LinkButton onClick={() => onNavigate('findings')}>
                  View all <ArrowRight className="size-3.5" aria-hidden="true" />
                </LinkButton>
              }
            />
          </div>
          <div className="lg:min-h-0 lg:flex-1 lg:overflow-y-auto">
            {totalFindings === 0 ? (
              <p className="px-4 py-6 text-sm text-muted-foreground">findings[] is empty.</p>
            ) : (
              <ul className="divide-y divide-border/70">
                {findings.map((finding, index) => (
                  <li key={`${finding.rule}-${index}`} className="px-4 py-3">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <SeverityBadge severity={finding.severity} />
                      <span className="font-mono text-xs text-muted-foreground" title={whyFor(finding.rule)}>
                        {finding.rule}
                      </span>
                    </div>
                    <p className="mt-1.5 text-sm leading-relaxed text-foreground/90">{finding.detail}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Panel>

        <Panel className="lg:col-span-5">
          <PanelHeader
            icon={<Radar className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title="IOCs"
            meta={report.iocs ? `${iocTotal} indicators` : 'not included'}
            action={
              <LinkButton onClick={() => onNavigate('iocs')}>
                View all <ArrowRight className="size-3.5" aria-hidden="true" />
              </LinkButton>
            }
          />
          {!report.iocs ? (
            <p className="px-4 py-6 text-sm leading-relaxed text-muted-foreground">
              The report does not include <span className="font-mono text-xs">iocs</span>. The generator adds it with{' '}
              <span className="font-mono text-xs">--iocs</span>.
            </p>
          ) : iocTotal === 0 ? (
            <p className="px-4 py-6 text-sm text-muted-foreground">No indicators.</p>
          ) : (
            <ul className="divide-y divide-border/70">
              {IOC_GROUPS.map((group) => {
                const items = iocItems(report.iocs, group.key)
                if (items.length === 0) return null
                return (
                  <li key={group.key} className="px-4 py-2.5">
                    <p className="font-mono text-xs text-faint">
                      iocs.{group.key} <span className="text-muted-foreground">· {items.length}</span>
                    </p>
                    <ul className="mt-1 flex flex-col gap-0.5">
                      {items.slice(0, MAX_IOC_ITEMS).map((item, index) => (
                        <li
                          key={index}
                          title={item}
                          className="truncate font-mono text-xs leading-relaxed text-foreground/85"
                        >
                          {item}
                        </li>
                      ))}
                      {items.length > MAX_IOC_ITEMS ? (
                        <li className="font-mono text-xs text-faint">+{items.length - MAX_IOC_ITEMS} more</li>
                      ) : null}
                    </ul>
                  </li>
                )
              })}
            </ul>
          )}
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-12">
        <Panel className="lg:col-span-5">
          <PanelHeader
            icon={<FileCode className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title="Header"
            meta="headers"
            action={
              <LinkButton onClick={() => onNavigate('headers')}>
                Headers <ArrowRight className="size-3.5" aria-hidden="true" />
              </LinkButton>
            }
          />
          <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
            {[
              { label: 'Machine', value: machineValue },
              { label: 'Subsystem', value: subsystemValue },
              {
                label: 'Entry point (RVA)',
                value: report.entry_point?.section
                  ? `${hex(optional?.address_of_entry_point, 8)} · ${report.entry_point.section}`
                  : hex(optional?.address_of_entry_point, 8),
              },
              { label: 'Image base', value: hex(optional?.image_base, 8) },
              { label: 'Timestamp (unix seconds)', value: formatTimestamp(coff?.time_date_stamp) },
              { label: 'Sections', value: String(report.sections.length) },
            ].map((row) => (
              <div key={row.label} className="flex items-baseline justify-between gap-4 py-2">
                <dt className="text-sm text-muted-foreground">{row.label}</dt>
                <dd className="font-mono text-sm text-foreground tabular-nums">{row.value}</dd>
              </div>
            ))}
          </dl>
        </Panel>

        <Panel className="lg:col-span-3">
          <PanelHeader
            icon={<ShieldCheck className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title="Mitigations"
            meta="optional"
          />
          <ul className="flex flex-col divide-y divide-border/70 px-4 py-1">
            {MITIGATION_ROWS.map((row) => {
              const value = mitigations[row.key]
              const active = value === true
              return (
                <li key={row.key} className="flex items-center justify-between gap-3 py-2">
                  <span className="font-mono text-xs text-muted-foreground">{row.label}</span>
                  <span
                    className={cn(
                      'inline-flex items-center gap-1.5 text-xs font-medium',
                      value === undefined ? 'text-faint' : active ? 'text-foreground' : 'text-faint',
                    )}
                  >
                    <span
                      className={cn('size-1.5 rounded-full', active ? 'bg-primary' : 'bg-line-strong')}
                      aria-hidden="true"
                    />
                    {value === undefined ? '—' : active ? 'On' : 'Off'}
                  </span>
                </li>
              )
            })}
          </ul>
        </Panel>

        <Panel className="flex flex-col lg:col-span-4 lg:h-0 lg:min-h-full lg:overflow-hidden">
          <div className="shrink-0">
            <PanelHeader
              icon={<PackageCheck className="size-4 shrink-0 text-faint" aria-hidden="true" />}
              title="Packers"
              meta="packers"
              action={
                <LinkButton onClick={() => onNavigate('packers')}>
                  Packers <ArrowRight className="size-3.5" aria-hidden="true" />
                </LinkButton>
              }
            />
          </div>
          <div className="lg:min-h-0 lg:flex-1 lg:overflow-y-auto">
            {report.packers && report.packers.length > 0 ? (
              <ul className="flex flex-col divide-y divide-border/70">
                {report.packers.map((packer, index) => (
                  <li key={`${packer.family}-${index}`} className="px-4 py-3">
                    <div className="flex items-center justify-between gap-3">
                      <span className="font-mono text-base font-semibold text-foreground">{packer.family}</span>
                      <Tag>confidence {packer.confidence}</Tag>
                    </div>
                    {packer.indicators.length > 0 ? (
                      <p className="mt-1.5 font-mono text-xs leading-relaxed text-muted-foreground">
                        {packer.indicators.join(' · ')}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="px-4 py-6 text-sm text-muted-foreground">
                {report.packers === undefined
                  ? 'packers[] is not present in the report.'
                  : 'No packers detected.'}
              </p>
            )}
          </div>
        </Panel>
      </div>
    </>
  )
}
