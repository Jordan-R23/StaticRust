import { ArrowRight, Fingerprint, Layers, ShieldCheck } from 'lucide-react'
import { formatBytes, formatInt, hex } from '@/lib/pe/format'
import type { EntryPoint, Overlay, PeReport, SignatureInfo, TlsInfo } from '@/lib/pe/types'
import { ByteActions, HexText } from './byte-actions'
import type { ViewId } from './nav'
import { CopyButton, LinkButton, Panel, PanelHeader, Tag } from './primitives'

function yesNo(value: boolean): string {
  return value ? 'yes' : 'no'
}

function EntryCard({ entry }: { entry: EntryPoint }) {
  return (
    <Panel>
      <PanelHeader
        icon={<Layers className="size-4 shrink-0 text-faint" aria-hidden="true" />}
        title="Entry point"
        meta={entry.section || 'no section'}
      />
      <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
        {[
          { label: 'RVA', value: hex(entry.rva, 8) },
          { label: 'VA', value: hex(entry.va, 8) },
          { label: 'Section', value: entry.section || '(none)' },
          { label: 'Executable', value: yesNo(entry.executable) },
          { label: 'Past raw bytes', value: yesNo(entry.past_raw) },
          { label: 'File offset', value: entry.file_offset != null ? hex(entry.file_offset, 8) : '—' },
        ].map((row) => (
          <div key={row.label} className="flex items-baseline justify-between gap-4 py-2">
            <dt className="text-sm text-muted-foreground">{row.label}</dt>
            <dd className="font-mono text-sm text-foreground tabular-nums">{row.value}</dd>
          </div>
        ))}
      </dl>
      <div className="flex flex-col gap-2 border-t border-border px-4 py-3">
        {entry.note ? <p className="text-sm leading-relaxed text-muted-foreground">{entry.note}</p> : null}
        {entry.instructions.length > 0 ? (
          <pre className="overflow-x-auto rounded-md border border-border bg-well px-3 py-2 font-mono text-xs leading-relaxed text-foreground/90">
            {entry.instructions.map((line) => `${hex(line.rva, 8)}  ${line.text}`).join('\n')}
          </pre>
        ) : entry.preview_hex ? (
          <HexText hex={entry.preview_hex} />
        ) : null}
        <p className="text-xs leading-relaxed text-faint">
          First instructions only. This is not a full disassembly. A non-executable or out-of-range entry point is a hint, not a verdict.
        </p>
      </div>
    </Panel>
  )
}

function SignatureCard({
  signature,
  onNavigate,
}: {
  signature: SignatureInfo
  onNavigate: (view: ViewId) => void
}) {
  return (
    <Panel>
      <PanelHeader
        icon={<ShieldCheck className="size-4 shrink-0 text-faint" aria-hidden="true" />}
        title="Signature"
        meta={signature.present ? 'certificate table' : 'unsigned'}
        action={
          <LinkButton onClick={() => onNavigate('signature')}>
            Signature <ArrowRight className="size-3.5" aria-hidden="true" />
          </LinkButton>
        }
      />
      <div className="flex flex-col gap-2 px-4 py-3">
        <p className="font-mono text-sm break-all text-foreground">{signature.signer || 'No signer name'}</p>
        <div className="flex flex-wrap gap-1.5">
          <Tag>{signature.present ? 'present' : 'absent'}</Tag>
          <Tag>{signature.parsed ? 'parsed' : 'not parsed'}</Tag>
          {signature.certificate_count > 0 ? <Tag>{signature.certificate_count} certificates</Tag> : null}
        </div>
        <p className="text-sm leading-relaxed text-muted-foreground">{signature.note}</p>
      </div>
    </Panel>
  )
}

function TlsCard({ tls }: { tls: TlsInfo }) {
  return (
    <Panel>
      <PanelHeader
        icon={<Fingerprint className="size-4 shrink-0 text-faint" aria-hidden="true" />}
        title="TLS callbacks"
        meta={tls.present ? `${tls.callbacks.length}` : 'none'}
      />
      <div className="flex flex-col gap-2 px-4 py-3">
        <p className="text-sm leading-relaxed text-muted-foreground">
          {tls.present
            ? 'These run before the entry point. Presence can be a normal runtime, or an unpacker or anti-debug stub.'
            : 'No TLS directory.'}
        </p>
        {tls.present ? (
          <p className="font-mono text-xs text-faint">AddressOfCallBacks {hex(tls.address_of_callbacks, 8)}</p>
        ) : null}
        {tls.callbacks.length > 0 ? (
          <ul className="divide-y divide-border/70 rounded-md border border-border">
            {tls.callbacks.map((callback, index) => (
              <li key={`${callback.va}-${index}`} className="flex flex-wrap items-baseline justify-between gap-2 px-3 py-2">
                <span className="font-mono text-xs text-foreground">{hex(callback.va, 8)}</span>
                <span className="font-mono text-xs text-muted-foreground">
                  {callback.rva != null ? hex(callback.rva, 8) : '—'} · {callback.section || 'no section'}
                </span>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </Panel>
  )
}

function OverlayCard({ overlay }: { overlay: Overlay }) {
  return (
    <Panel>
      <PanelHeader
        icon={<Layers className="size-4 shrink-0 text-faint" aria-hidden="true" />}
        title="Overlay"
        meta={overlay.present ? formatBytes(overlay.size) : 'none'}
      />
      <div className="flex flex-col gap-2 px-4 py-3">
        {overlay.present ? (
          <>
            <div className="flex flex-wrap gap-1.5">
              <Tag>offset {hex(overlay.offset)}</Tag>
              <Tag>entropy {overlay.entropy.toFixed(2)}</Tag>
              <Tag>{overlay.authenticode_only ? 'certificate table' : `${formatInt(overlay.payload_size)} B outside the certificate`}</Tag>
            </div>
            <p className="text-sm leading-relaxed text-muted-foreground">{overlay.note}</p>
            <p className="text-xs leading-relaxed text-faint">
              Bytes after the last section are not mapped with the image. A certificate table often occupies this tail; extra high-entropy bytes are a payload hint.
            </p>
            <ByteActions
              offset={overlay.offset}
              size={overlay.size}
              filename="overlay.bin"
              embedded={overlay.preview_hex}
            />
          </>
        ) : (
          <p className="text-sm text-muted-foreground">No bytes after the last section.</p>
        )}
      </div>
    </Panel>
  )
}

export function TriageCards({
  report,
  onNavigate,
}: {
  report: PeReport
  onNavigate: (view: ViewId) => void
}) {
  const version = report.resources?.version
  const versionRows = version
    ? [
        ['File version', version.file_version],
        ['Product', version.product_name],
        ['Company', version.company_name],
        ['Description', version.file_description],
        ['Original filename', version.original_filename],
      ].filter((row): row is [string, string] => Boolean(row[1]))
    : []
  const showMeta = Boolean(report.checksum || report.debug || report.clr || versionRows.length > 0 || report.resources)
  if (!report.entry_point && !report.signature && !report.tls && !report.overlay && !showMeta) return null

  return (
    <>
      <div className="grid gap-4 lg:grid-cols-2">
        {report.entry_point ? <EntryCard entry={report.entry_point} /> : null}
        {report.signature ? <SignatureCard signature={report.signature} onNavigate={onNavigate} /> : null}
        {report.tls ? <TlsCard tls={report.tls} /> : null}
        {report.overlay ? <OverlayCard overlay={report.overlay} /> : null}
      </div>
      {showMeta ? (
        <Panel>
          <PanelHeader
            icon={<Fingerprint className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title="Version, debug, checksum"
            meta="static metadata"
            action={
              report.resources ? (
                <LinkButton onClick={() => onNavigate('resources')}>
                  Resources <ArrowRight className="size-3.5" aria-hidden="true" />
                </LinkButton>
              ) : undefined
            }
          />
          <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
            {versionRows.map(([label, value]) => (
              <div key={label} className="flex items-baseline justify-between gap-4 py-2">
                <dt className="text-sm text-muted-foreground">{label}</dt>
                <dd className="min-w-0 text-right font-mono text-sm break-all text-foreground">{value}</dd>
              </div>
            ))}
            {report.debug ? (
              <div className="flex items-start justify-between gap-4 py-2">
                <dt className="text-sm text-muted-foreground">PDB path</dt>
                <dd className="flex min-w-0 items-start justify-end gap-2 text-right font-mono text-sm break-all text-foreground">
                  <span>{report.debug.pdb_path || 'No PDB path'}</span>
                  {report.debug.pdb_path ? <CopyButton value={report.debug.pdb_path} label="Copy PDB path" /> : null}
                </dd>
              </div>
            ) : null}
            {report.clr ? (
              <div className="flex items-baseline justify-between gap-4 py-2">
                <dt className="text-sm text-muted-foreground">CLR / .NET</dt>
                <dd className="font-mono text-sm text-foreground">
                  {report.clr.present
                    ? `${report.clr.version || 'present'}${report.clr.il_only ? ' · IL only' : ''}`
                    : 'Not a CLR assembly'}
                </dd>
              </div>
            ) : null}
            {report.checksum ? (
              <div className="flex items-baseline justify-between gap-4 py-2">
                <dt className="text-sm text-muted-foreground">PE checksum</dt>
                <dd className="text-right font-mono text-sm text-foreground">
                  {hex(report.checksum.stored, 8)} stored · {hex(report.checksum.computed, 8)} computed ·{' '}
                  {report.checksum.matches ? 'match' : 'differ'}
                  {report.checksum.stored === 0 && !report.checksum.matches ? ' · zero is common and is not flagged' : ''}
                </dd>
              </div>
            ) : null}
          </dl>
        </Panel>
      ) : null}
    </>
  )
}
