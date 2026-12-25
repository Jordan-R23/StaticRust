import { formatBytes, formatInt, getVerdict, hex, kindLabel } from './format'
import type { ImportDll, PeReport } from './types'
import { whyFor } from './why'

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
}

function yesNo(value: boolean | undefined): string {
  if (value === undefined) return '—'
  return value ? 'yes' : 'no'
}

function suspiciousLines(dlls: ImportDll[] | undefined, prefix: string): string[] {
  const lines: string[] = []
  for (const dll of dlls ?? []) {
    for (const fn of dll.functions) {
      if (!fn.suspicious) continue
      const name = fn.name ?? (fn.ordinal != null ? `ordinal ${fn.ordinal}` : '(ordinal)')
      const mitre = fn.suspicious.mitre ? ` [${fn.suspicious.mitre}]` : ''
      const place = [
        fn.rva != null ? `rva ${hex(fn.rva, 8)}` : '',
        fn.file_offset != null ? `file ${hex(fn.file_offset, 8)}` : '',
      ]
        .filter(Boolean)
        .join(', ')
      const where = place ? `, ${place}` : ''
      lines.push(`- ${prefix}${dll.name}!${name} (${fn.suspicious.severity}${where})${mitre}: ${fn.suspicious.reason}`)
    }
  }
  return lines
}

export function reportBaseName(fileName: string): string {
  const leaf = fileName.split(/[/\\]/).pop() || 'report'
  const clean = leaf.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '').slice(0, 80)
  return clean || 'report'
}

export function reportMarkdown(report: PeReport): string {
  const findings = report.findings ?? []
  const verdict = getVerdict(findings)
  const optional = report.headers.optional
  const lines: string[] = [
    '# StaticRust static report',
    '',
    'Static hints only. The file was not executed. The Authenticode chain was not validated. Reputation, when present in the app, is a hash lookup and is not part of this file.',
    '',
    `- File: ${report.file_name || '—'}`,
    `- Size: ${formatInt(report.size)} bytes (${formatBytes(report.size)})`,
    `- Kind: ${kindLabel(optional?.kind)}`,
    `- MD5: ${report.md5 || '—'}`,
    `- SHA-256: ${report.sha256 || '—'}`,
    `- Imphash: ${report.imphash || '(none)'}`,
    `- Rich: ${report.rich ? `${report.rich.hash} (${report.rich.entries} entries)` : '(none)'}`,
    `- Verdict: ${verdict.label} — ${verdict.hint}`,
    '',
    '## Findings',
    '',
  ]
  if (findings.length === 0) {
    lines.push('No findings.', '')
  } else {
    for (const finding of findings) {
      const why = whyFor(finding.rule)
      lines.push(`- **${finding.severity}** \`${finding.rule}\` — ${finding.detail}`)
      if (why) lines.push(`  - ${why}`)
    }
    lines.push('')
  }

  const ep = report.entry_point
  if (ep) {
    lines.push('## Entry point', '')
    lines.push(`- RVA: ${hex(ep.rva, 8)}`)
    lines.push(`- Section: ${ep.section || '(none)'} · executable: ${yesNo(ep.executable)} · past raw: ${yesNo(ep.past_raw)}`)
    if (ep.note) lines.push(`- Note: ${ep.note}`)
    if (ep.instructions.length > 0) {
      lines.push('', '```')
      for (const line of ep.instructions) lines.push(`${hex(line.rva, 8)}  ${line.bytes}  ${line.text}`)
      lines.push('```', '')
    } else {
      lines.push('')
    }
    lines.push('First instructions only. This is not a full disassembly.', '')
  }

  const signature = report.signature
  if (signature) {
    lines.push('## Signature', '')
    lines.push(`- Present: ${yesNo(signature.present)}`)
    lines.push(`- Signer: ${signature.signer || '(none)'}`)
    lines.push(`- ${signature.note}`, '')
  }

  const tls = report.tls
  if (tls) {
    lines.push('## TLS', '')
    lines.push(tls.present ? `${tls.callbacks.length} callback(s). Callbacks run before the entry point.` : 'No TLS directory.', '')
    for (const callback of tls.callbacks) {
      lines.push(`- VA ${hex(callback.va, 8)} · RVA ${callback.rva != null ? hex(callback.rva, 8) : '—'} · ${callback.section || '(no section)'}`)
    }
    if (tls.callbacks.length > 0) lines.push('')
  }

  const overlay = report.overlay
  if (overlay) {
    lines.push('## Overlay', '')
    lines.push(overlay.present
      ? `- Offset ${hex(overlay.offset)} · ${formatInt(overlay.size)} bytes · entropy ${overlay.entropy.toFixed(2)} · extra payload ${formatInt(overlay.payload_size)} bytes`
      : '- No bytes after the last section.')
    if (overlay.note) lines.push(`- ${overlay.note}`)
    lines.push('')
  }

  const version = report.resources?.version
  if (version) {
    lines.push('## Version info', '')
    for (const [label, value] of Object.entries(version)) {
      if (value) lines.push(`- ${label}: ${value}`)
    }
    lines.push('')
  }

  if (report.debug) {
    lines.push('## Debug', '')
    lines.push(`- PDB: ${report.debug.pdb_path || '(none)'}`)
    if (report.debug.guid) lines.push(`- GUID: ${report.debug.guid}`)
    lines.push('')
  }

  if (report.clr) {
    lines.push('## CLR', '')
    lines.push(report.clr.present ? `- .NET ${report.clr.version || ''} · IL only: ${yesNo(report.clr.il_only)}`.trim() : '- Not a CLR assembly.', '')
  }

  if (report.checksum) {
    lines.push('## Checksum', '')
    lines.push(`- Stored ${hex(report.checksum.stored, 8)} · computed ${hex(report.checksum.computed, 8)} · ${report.checksum.matches ? 'match' : 'differ'}`)
    lines.push('')
  }

  const flagged = [...suspiciousLines(report.imports, ''), ...suspiciousLines(report.delay_imports, 'delay-load ')]
  lines.push('## Suspicious imports', '')
  lines.push(flagged.length > 0 ? flagged.join('\n') : 'None.', '')
  return `${lines.join('\n').trim()}\n`
}

function row(label: string, value: string): string {
  return `<tr><th>${escapeHtml(label)}</th><td>${escapeHtml(value)}</td></tr>`
}

export function reportHtml(report: PeReport): string {
  const findings = report.findings ?? []
  const verdict = getVerdict(findings)
  const optional = report.headers.optional
  const findingRows = findings
    .map((finding) => {
      const why = whyFor(finding.rule)
      return `<li><strong>${escapeHtml(finding.severity)}</strong> <code>${escapeHtml(finding.rule)}</code> — ${escapeHtml(finding.detail)}${why ? `<div class="why">${escapeHtml(why)}</div>` : ''}</li>`
    })
    .join('\n')
  const instructions = (report.entry_point?.instructions ?? [])
    .map((line) => `${hex(line.rva, 8)}  ${line.bytes}  ${line.text}`)
    .join('\n')
  const flagged = [...suspiciousLines(report.imports, ''), ...suspiciousLines(report.delay_imports, 'delay-load ')]
  const ep = report.entry_point
  const signature = report.signature
  const tls = report.tls
  const overlay = report.overlay
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>StaticRust report — ${escapeHtml(report.file_name || 'sample')}</title>
<style>
  body { margin: 2rem auto; max-width: 52rem; padding: 0 1.25rem 3rem; background: #12141a; color: #e7e9ee; font: 15px/1.5 ui-sans-serif, system-ui, sans-serif; }
  h1 { font-size: 1.4rem; }
  h2 { font-size: 1rem; margin: 1.6rem 0 0.5rem; }
  p.note, .why { color: #a7b0be; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; vertical-align: top; padding: 0.28rem 0.6rem 0.28rem 0; border-bottom: 1px solid #2a3140; }
  th { width: 9rem; color: #a7b0be; font-weight: 500; }
  code, pre { font-family: ui-monospace, monospace; font-size: 0.82rem; }
  pre { overflow-x: auto; padding: 0.75rem; background: #1b2030; border-radius: 6px; }
  li { margin: 0.35rem 0; }
</style>
</head>
<body>
<h1>StaticRust static report</h1>
<p class="note">Static hints only. The file was not executed. The Authenticode chain was not validated.</p>
<table>
${row('File', report.file_name || '—')}
${row('Size', `${formatInt(report.size)} bytes (${formatBytes(report.size)})`)}
${row('Kind', kindLabel(optional?.kind))}
${row('MD5', report.md5 || '—')}
${row('SHA-256', report.sha256 || '—')}
${row('Imphash', report.imphash || '(none)')}
${row('Rich', report.rich ? `${report.rich.hash} (${report.rich.entries} entries)` : '(none)')}
${row('Verdict', `${verdict.label} — ${verdict.hint}`)}
</table>
<h2>Findings</h2>
${findingRows ? `<ul>${findingRows}</ul>` : '<p>No findings.</p>'}
${ep ? `<h2>Entry point</h2><table>
${row('RVA', hex(ep.rva, 8))}
${row('Section', ep.section || '(none)')}
${row('Executable', yesNo(ep.executable))}
${row('Past raw', yesNo(ep.past_raw))}
${ep.note ? row('Note', ep.note) : ''}
</table>${instructions ? `<pre>${escapeHtml(instructions)}</pre>` : ''}<p class="note">First instructions only. This is not a full disassembly.</p>` : ''}
${signature ? `<h2>Signature</h2><table>
${row('Present', yesNo(signature.present))}
${row('Signer', signature.signer || '(none)')}
${row('Note', signature.note)}
</table>` : ''}
${tls ? `<h2>TLS</h2><p>${tls.present ? `${tls.callbacks.length} callback(s). Callbacks run before the entry point.` : 'No TLS directory.'}</p>` : ''}
${overlay ? `<h2>Overlay</h2><p>${overlay.present ? `Offset ${hex(overlay.offset)} · ${formatInt(overlay.size)} bytes · entropy ${overlay.entropy.toFixed(2)}.` : 'No bytes after the last section.'} ${escapeHtml(overlay.note)}</p>` : ''}
<h2>Suspicious imports</h2>
${flagged.length > 0 ? `<ul>${flagged.map((line) => `<li>${escapeHtml(line.slice(2))}</li>`).join('')}</ul>` : '<p>None.</p>'}
</body>
</html>
`
}
