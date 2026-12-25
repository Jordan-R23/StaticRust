export interface HexSlice {
  offset: number
  length: number
  hex: string
}

export interface DisasmApiLine {
  va: string
  rva: string
  bytes: string
  text: string
}

export interface DisasmSlice {
  offset: number
  length: number
  bitness: number
  truncated: boolean
  note?: string
  lines: DisasmApiLine[]
}

export interface ServiceStatus {
  status: string
  detail?: string
}

export interface VirusTotalStatus extends ServiceStatus {
  malicious?: number
  suspicious?: number
  undetected?: number
  harmless?: number
  type?: string
  name?: string
}

export interface MalwareBazaarStatus extends ServiceStatus {
  signature?: string
  file_type?: string
  tags?: string[]
}

export interface ReputationPayload {
  vt: VirusTotalStatus
  malwarebazaar: MalwareBazaarStatus
}

async function readError(response: Response, fallback: string): Promise<string> {
  const payload: unknown = await response.json().catch(() => null)
  if (payload && typeof payload === 'object' && 'error' in payload && typeof payload.error === 'string') {
    return payload.error
  }
  return fallback
}

export async function fetchHex(offset: number, length: number): Promise<HexSlice> {
  const response = await fetch('/api/hex', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ offset, length }),
  })
  if (!response.ok) throw new Error(await readError(response, 'Could not read those bytes.'))
  const payload: unknown = await response.json()
  if (!payload || typeof payload !== 'object' || !('hex' in payload) || typeof payload.hex !== 'string') {
    throw new Error('The hex response was empty.')
  }
  const row = payload as { offset?: unknown; length?: unknown; hex: string }
  return {
    offset: typeof row.offset === 'number' ? row.offset : offset,
    length: typeof row.length === 'number' ? row.length : length,
    hex: row.hex,
  }
}

export async function fetchDisasm(input: {
  offset: number
  length: number
  va: number
  rva: number
  bitness: number
  hex?: string
}): Promise<DisasmSlice> {
  const response = await fetch('/api/disasm', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
  if (!response.ok) throw new Error(await readError(response, 'Could not disassemble those bytes.'))
  const payload: unknown = await response.json()
  if (!payload || typeof payload !== 'object' || !('lines' in payload) || !Array.isArray(payload.lines)) {
    throw new Error('The disassembly response was empty.')
  }
  const row = payload as {
    offset?: unknown
    length?: unknown
    bitness?: unknown
    truncated?: unknown
    note?: unknown
    lines: unknown[]
  }
  const lines: DisasmApiLine[] = []
  for (const item of row.lines) {
    if (!item || typeof item !== 'object') continue
    const line = item as { va?: unknown; rva?: unknown; bytes?: unknown; text?: unknown }
    if (typeof line.va !== 'string' || typeof line.bytes !== 'string' || typeof line.text !== 'string') continue
    lines.push({
      va: line.va,
      rva: typeof line.rva === 'string' ? line.rva : '',
      bytes: line.bytes,
      text: line.text,
    })
  }
  return {
    offset: typeof row.offset === 'number' ? row.offset : input.offset,
    length: typeof row.length === 'number' ? row.length : input.length,
    bitness: typeof row.bitness === 'number' ? row.bitness : input.bitness,
    truncated: row.truncated === true,
    note: typeof row.note === 'string' ? row.note : undefined,
    lines,
  }
}

export interface XrefSite {
  section: string
  rva: number
  fileOffset: number
  text: string
}

export interface XrefResult {
  rva: number
  va: string
  truncated: boolean
  note?: string
  sites: XrefSite[]
}

export async function fetchXrefs(rva: number): Promise<XrefResult> {
  const response = await fetch('/api/xrefs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rva }),
  })
  if (!response.ok) throw new Error(await readError(response, 'Could not find uses of that API.'))
  const payload: unknown = await response.json()
  if (!payload || typeof payload !== 'object' || !('sites' in payload) || !Array.isArray(payload.sites)) {
    throw new Error('The cross-reference response was empty.')
  }
  const row = payload as {
    rva?: unknown
    va?: unknown
    truncated?: unknown
    note?: unknown
    sites: unknown[]
  }
  const sites: XrefSite[] = []
  for (const item of row.sites) {
    if (!item || typeof item !== 'object') continue
    const site = item as { section?: unknown; rva?: unknown; file_offset?: unknown; text?: unknown }
    if (typeof site.section !== 'string' || typeof site.text !== 'string') continue
    if (typeof site.rva !== 'number' || typeof site.file_offset !== 'number') continue
    sites.push({ section: site.section, rva: site.rva, fileOffset: site.file_offset, text: site.text })
  }
  return {
    rva: typeof row.rva === 'number' ? row.rva : rva,
    va: typeof row.va === 'string' ? row.va : '',
    truncated: row.truncated === true,
    note: typeof row.note === 'string' ? row.note : undefined,
    sites,
  }
}

export async function downloadRange(offset: number, size: number, filename: string): Promise<void> {
  const response = await fetch('/api/extract', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ offset, size, filename }),
  })
  if (!response.ok) throw new Error(await readError(response, 'Could not extract that range.'))
  const blob = await response.blob()
  downloadBlob(filename, blob)
}

export async function reopenPath(path: string): Promise<unknown> {
  const response = await fetch('/api/reopen', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path }),
  })
  const payload: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    const message =
      payload && typeof payload === 'object' && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : 'Could not reopen that file.'
    throw new Error(message)
  }
  return payload
}

export async function checkReputation(sha256: string, vtKey: string, mbKey: string): Promise<ReputationPayload> {
  const response = await fetch('/api/reputation', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sha256, vt_key: vtKey, mb_key: mbKey }),
  })
  const payload: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    const message =
      payload && typeof payload === 'object' && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : 'The reputation lookup failed.'
    throw new Error(message)
  }
  if (!payload || typeof payload !== 'object' || !('vt' in payload) || !('malwarebazaar' in payload)) {
    throw new Error('The reputation response was empty.')
  }
  return payload as ReputationPayload
}

export function downloadText(filename: string, content: string, type: string): void {
  downloadBlob(filename, new Blob([content], { type }))
}

function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  URL.revokeObjectURL(url)
}
