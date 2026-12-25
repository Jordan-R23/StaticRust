import type { Finding, Iocs, Mitigations, SectionPermissions, Severity } from './types'

export const SEVERITIES: readonly Severity[] = ['high', 'medium', 'low', 'info']

export const SEVERITY_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 }

export interface SeverityStyle {
  dot: string
  text: string
  chip: string
  bar: string
}

export const SEVERITY_STYLE: Record<Severity, SeverityStyle> = {
  high: {
    dot: 'bg-sev-high',
    text: 'text-sev-high',
    chip: 'border-sev-high/35 bg-sev-high/10 text-sev-high',
    bar: 'bg-sev-high',
  },
  medium: {
    dot: 'bg-sev-medium',
    text: 'text-sev-medium',
    chip: 'border-sev-medium/35 bg-sev-medium/10 text-sev-medium',
    bar: 'bg-sev-medium',
  },
  low: {
    dot: 'bg-sev-low',
    text: 'text-sev-low',
    chip: 'border-sev-low/35 bg-sev-low/10 text-sev-low',
    bar: 'bg-sev-low',
  },
  info: {
    dot: 'bg-sev-info',
    text: 'text-sev-info',
    chip: 'border-sev-info/30 bg-sev-info/10 text-sev-info',
    bar: 'bg-sev-info',
  },
}

export function toSeverity(value: unknown): Severity {
  return value === 'high' || value === 'medium' || value === 'low' || value === 'info' ? value : 'info'
}

export function formatInt(value: number): string {
  return Number.isFinite(value) ? value.toLocaleString('en-US') : '—'
}

export function hex(value: number | null | undefined, pad = 0): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—'
  const digits = Math.max(0, Math.trunc(value)).toString(16).toUpperCase().padStart(pad, '0')
  return `0x${digits}`
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes < 1024) return `${formatInt(bytes)} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toLocaleString('en-US', { maximumFractionDigits: 1 })} KB`
  return `${(bytes / (1024 * 1024)).toLocaleString('en-US', { maximumFractionDigits: 1 })} MB`
}

export function formatTimestamp(unix: number | undefined): string {
  if (typeof unix !== 'number' || !Number.isFinite(unix) || unix <= 0) return '—'
  const date = new Date(unix * 1000)
  if (Number.isNaN(date.getTime())) return '—'
  const iso = date.toISOString()
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`
}

export function kindLabel(kind: string | undefined): string {
  if (!kind) return '—'
  if (kind === 'pe32') return 'PE32'
  if (kind === 'pe32_plus') return 'PE32+'
  return kind
}

export function permissionsToString(permissions: SectionPermissions): string {
  return `${permissions.read ? 'r' : '-'}${permissions.write ? 'w' : '-'}${permissions.execute ? 'x' : '-'}`
}

export function isRwx(permissions: SectionPermissions): boolean {
  return permissions.read && permissions.write && permissions.execute
}

export type EntropyHeat = 'high' | 'medium' | 'low'

export const ENTROPY_THRESHOLDS = { medium: 6.7, high: 7.2 } as const

export function entropyHeat(entropy: number): EntropyHeat {
  if (entropy >= ENTROPY_THRESHOLDS.high) return 'high'
  if (entropy >= ENTROPY_THRESHOLDS.medium) return 'medium'
  return 'low'
}

export function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { high: 0, medium: 0, low: 0, info: 0 }
  for (const finding of findings) counts[finding.severity] += 1
  return counts
}

export function sortFindings(findings: readonly Finding[]): Finding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity] || a.index - b.index)
    .map((entry) => entry.finding)
}

export interface Verdict {
  label: string
  tone: Severity
  hint: string
}

export function getVerdict(findings: readonly Finding[]): Verdict {
  const total = findings.length
  if (total === 0) return { label: 'No findings', tone: 'low', hint: 'findings[] is empty' }
  const counts = countBySeverity(findings)
  if (counts.high > 0) {
    return { label: 'Malicious', tone: 'high', hint: `${counts.high} of ${total} findings at high severity` }
  }
  if (counts.medium > 0) {
    return { label: 'Suspicious', tone: 'medium', hint: `No high severity · ${counts.medium} medium findings` }
  }
  return { label: 'Review', tone: 'low', hint: `${total} findings at low or info severity` }
}

export const MITIGATION_ROWS: ReadonlyArray<{ key: keyof Mitigations; label: string }> = [
  { key: 'aslr', label: 'ASLR' },
  { key: 'dep', label: 'DEP' },
  { key: 'cfg', label: 'CFG' },
  { key: 'high_entropy_va', label: 'HIGH_ENTROPY_VA' },
  { key: 'no_seh', label: 'NO_SEH' },
]

export interface IocGroupDef {
  key: keyof Iocs
  label: string
  defang: 'url' | 'domain' | 'none'
}

export const IOC_GROUPS: readonly IocGroupDef[] = [
  { key: 'urls', label: 'URLs', defang: 'url' },
  { key: 'ips', label: 'IPs', defang: 'domain' },
  { key: 'domains', label: 'Domains', defang: 'domain' },
  { key: 'registry_keys', label: 'Registry keys', defang: 'none' },
  { key: 'mutexes', label: 'Mutex', defang: 'none' },
  { key: 'keywords', label: 'Keywords', defang: 'none' },
  { key: 'executables', label: 'Executables', defang: 'none' },
]

export function iocItems(iocs: Iocs | undefined, key: keyof Iocs): string[] {
  const list = iocs?.[key]
  return Array.isArray(list) ? list : []
}

export function totalIocs(iocs: Iocs | undefined): number {
  if (!iocs) return 0
  return IOC_GROUPS.reduce((sum, group) => sum + iocItems(iocs, group.key).length, 0)
}

export function defangValue(value: string, mode: 'url' | 'domain' | 'none'): string {
  if (mode === 'none') return value
  if (mode === 'url') {
    return value
      .replace(/^http(s?):\/\//i, (_, s: string) => `hxxp${s}://`)
      .replace(/\./g, '[.]')
  }
  return value.replace(/\./g, '[.]')
}

export const SUSPICIOUS_CLASS_HINTS: Record<string, string> = {
  memory: 'Memory management',
  injection: 'Process injection',
  execution: 'Code execution',
  dynamic_resolve: 'Dynamic API resolution',
  network: 'Network communication',
  registry: 'Registry access',
  anti_analysis: 'Evasion / anti-analysis',
  discovery: 'Environment discovery',
}

export function shortHash(hash: string): string {
  if (!hash) return '—'
  return hash.length > 24 ? `${hash.slice(0, 12)}…${hash.slice(-8)}` : hash
}
