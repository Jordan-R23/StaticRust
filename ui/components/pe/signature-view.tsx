import { BadgeCheck } from 'lucide-react'
import { formatBytes, formatInt } from '@/lib/pe/format'
import type { PeReport } from '@/lib/pe/types'
import { CopyButton, EmptyState, Panel, PanelHeader, Tag } from './primitives'

export function SignatureView({ report }: { report: PeReport }) {
  const signature = report.signature
  if (!signature) {
    return <EmptyState title="(none)" hint="This report has no signature block." />
  }

  return (
    <div className="flex flex-col gap-4">
      <Panel>
        <PanelHeader
          icon={<BadgeCheck className="size-4 shrink-0 text-faint" aria-hidden="true" />}
          title="Authenticode"
          meta={signature.present ? 'security directory' : 'no certificate table'}
        />
        <div className="flex flex-col gap-3 px-4 py-4">
          <div className="flex flex-wrap items-center gap-2">
            <p className="font-mono text-base break-all text-foreground">{signature.signer || 'No signer name'}</p>
            {signature.signer ? <CopyButton value={signature.signer} label="Copy signer" /> : null}
          </div>
          <div className="flex flex-wrap gap-1.5">
            <Tag>{signature.present ? 'present' : 'absent'}</Tag>
            <Tag>{signature.parsed ? `${formatInt(signature.certificate_count)} parsed` : 'not parsed'}</Tag>
            {signature.bytes > 0 ? <Tag>{formatBytes(signature.bytes)}</Tag> : null}
            {signature.self_signed ? <Tag>self-signed</Tag> : null}
          </div>
          <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{signature.note}</p>
          <p className="text-xs leading-relaxed text-faint">
            The signer is a name taken from an embedded certificate. StaticRust does not build the chain, check the digest, or decide that the publisher is trusted.
          </p>
        </div>
      </Panel>

      {signature.certificates.length > 0 ? (
        <Panel>
          <PanelHeader title="Certificates" meta={`${signature.certificates.length} embedded`} />
          <ul className="divide-y divide-border/70">
            {signature.certificates.map((cert, index) => (
              <li key={`${cert.subject}-${index}`} className="flex flex-col gap-1 px-4 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm break-all text-foreground">{cert.subject || '(no subject)'}</span>
                  {cert.is_ca ? <Tag>CA</Tag> : <Tag>end entity</Tag>}
                </div>
                <p className="font-mono text-xs break-all text-faint">issuer {cert.issuer || '—'}</p>
                {cert.not_before || cert.not_after ? (
                  <p className="font-mono text-xs text-faint">
                    {cert.not_before || '—'} → {cert.not_after || '—'}
                    {cert.self_signed ? ' · self-signed' : ''}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        </Panel>
      ) : null}
    </div>
  )
}
