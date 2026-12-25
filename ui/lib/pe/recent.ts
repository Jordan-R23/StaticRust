import { getVerdict } from './format'
import type { PeReport } from './types'

export interface RecentFile {
  name: string
  sha256: string
  size: number
  verdict: string
  openedAt: number
  path?: string
}

const KEY = 'staticrust.recent'
const MAX_RECENT = 12

export function isAbsolutePath(path: string): boolean {
  return /^[a-zA-Z]:[\\/]/.test(path) || path.startsWith('\\\\')
}

function isRecent(value: unknown): value is RecentFile {
  if (!value || typeof value !== 'object') return false
  const row = value as Record<string, unknown>
  return typeof row.name === 'string' && typeof row.sha256 === 'string' && typeof row.openedAt === 'number'
}

export function loadRecent(): RecentFile[] {
  try {
    const raw = localStorage.getItem(KEY)
    if (!raw) return []
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return parsed.filter(isRecent).slice(0, MAX_RECENT)
  } catch {
    return []
  }
}

export function rememberReport(report: PeReport): RecentFile[] {
  if (!report.sha256) return loadRecent()
  const path = isAbsolutePath(report.file_name) ? report.file_name : undefined
  const leaf = path ? path.split(/[/\\]/).pop() : report.file_name
  const entry: RecentFile = {
    name: leaf || 'file',
    sha256: report.sha256,
    size: report.size,
    verdict: getVerdict(report.findings ?? []).label,
    openedAt: Date.now(),
    path,
  }
  const list = [entry, ...loadRecent().filter((item) => item.sha256 !== report.sha256)].slice(0, MAX_RECENT)
  try {
    localStorage.setItem(KEY, JSON.stringify(list))
  } catch {}
  return list
}

export function formatOpened(ms: number): string {
  const date = new Date(ms)
  if (Number.isNaN(date.getTime())) return ''
  const iso = date.toISOString()
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`
}
