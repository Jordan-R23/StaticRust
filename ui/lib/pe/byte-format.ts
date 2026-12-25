export interface HexByte {
  index: number
  hex: string
  ascii: string
}

export interface HexLine {
  address: string
  bytes: Array<HexByte | null>
}

export interface AsmSpan {
  start: number
  end: number
  address: string
  text: string
}

export interface NamedHex {
  text: string
  name?: string
}

const ROW = 16

function pair(byte: number): string {
  return byte.toString(16).toUpperCase().padStart(2, '0')
}

function asciiUnit(byte: number): string {
  return byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.'
}

export function formatAddr(value: number, digits: number): string {
  if (!Number.isSafeInteger(value) || value < 0) return '-'.repeat(Math.max(digits, 1))
  return value.toString(16).toUpperCase().padStart(digits, '0')
}

export const FORMAT_CAP = 4096

export function cappedBytes(bytes: number[]): { bytes: number[]; truncated: boolean } {
  if (bytes.length <= FORMAT_CAP) return { bytes, truncated: false }
  return { bytes: bytes.slice(0, FORMAT_CAP), truncated: true }
}

/** Bytes from a hex dump, a spaced byte list, or one continuous hex run. */
export function hexFromDump(text: string): number[] {
  const bytes: number[] = []
  for (const rawLine of text.split(/\r?\n/)) {
    let line = rawLine.trim()
    if (!line) continue
    line = line.replace(/^[0-9a-fA-F]{4,16}(?=\s)/, '').trim()
    const splitAt = line.search(/\s{2,}\S/)
    if (splitAt >= 0) {
      const tail = line.slice(splitAt)
      if (/[^0-9a-fA-F\s,;:]/.test(tail)) line = line.slice(0, splitAt).trim()
    }
    const tokens = line.split(/[\s,;]+/).filter(Boolean)
    if (tokens.length === 1) {
      const run = tokens[0]?.replace(/^0x/i, '') ?? ''
      if (/^[0-9a-fA-F]+$/.test(run) && run.length >= 2) {
        const even = run.length % 2 === 0 ? run : run.slice(0, -1)
        for (let index = 0; index < even.length; index += 2) {
          bytes.push(Number.parseInt(even.slice(index, index + 2), 16))
        }
      }
      continue
    }
    for (const token of tokens) {
      const part = token.replace(/^0x/i, '')
      if (!/^[0-9a-fA-F]{1,2}$/.test(part)) continue
      bytes.push(Number.parseInt(part, 16))
    }
  }
  return bytes
}

export function textToBytes(text: string): number[] {
  const bytes: number[] = []
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0
    if (code <= 0xff) bytes.push(code)
    else bytes.push(...new TextEncoder().encode(char))
  }
  return bytes
}

export function selectionPrefersHex(text: string): boolean {
  const bytes = hexFromDump(text)
  if (bytes.length === 0) return false
  const compact = text.replace(/0x/gi, '').replace(/[^0-9a-fA-F]/g, '')
  const other = text.replace(/0x/gi, '').replace(/[\s,;:\n\r]/g, '')
  return compact.length >= 2 && compact.length / Math.max(other.length, 1) >= 0.85
}

export function parseHexBytes(hex: string): number[] {
  const bytes: number[] = []
  for (const part of hex.trim().split(/\s+/)) {
    if (!part) continue
    const value = Number.parseInt(part, 16)
    if (!Number.isInteger(value) || value < 0 || value > 255) continue
    bytes.push(value)
  }
  return bytes
}

export function hexLabels(): string[] {
  return Array.from({ length: ROW }, (_, index) => pair(index))
}

export function hexLines(bytes: number[], base: number, digits: number): HexLine[] {
  const lines: HexLine[] = []
  for (let index = 0; index < bytes.length; index += ROW) {
    const row: Array<HexByte | null> = []
    for (let column = 0; column < ROW; column += 1) {
      const at = index + column
      if (at >= bytes.length) {
        row.push(null)
        continue
      }
      const value = bytes[at] ?? 0
      row.push({ index: at, hex: pair(value), ascii: asciiUnit(value) })
    }
    lines.push({ address: formatAddr(base + index, digits), bytes: row })
  }
  return lines
}

export function asmSpans(
  lines: Array<{ va: string; bytes: string; text: string }>,
  origin: number,
  useVa: boolean,
  digits: number,
): AsmSpan[] {
  let cursor = 0
  return lines.map((line) => {
    const parts = line.bytes.trim() ? line.bytes.trim().split(/\s+/) : []
    const size = Math.max(1, parts.length)
    const start = cursor
    cursor += size
    const address = useVa ? line.va.trim().toUpperCase().padStart(16, '0') : formatAddr(origin + start, digits)
    return { start, end: start + size, address, text: line.text }
  })
}

export function importSlots(
  dlls: ReadonlyArray<{ name: string; functions: ReadonlyArray<{ name: string | null; ordinal: number | null; rva?: number }> }>,
  imageBase: number,
): Map<number, string> {
  const slots = new Map<number, string>()
  if (!Number.isSafeInteger(imageBase) || imageBase < 0) return slots
  for (const dll of dlls) {
    for (const fn of dll.functions) {
      if (fn.rva == null || !Number.isSafeInteger(fn.rva)) continue
      const va = imageBase + fn.rva
      if (!Number.isSafeInteger(va)) continue
      const symbol = fn.name ?? (fn.ordinal != null ? `ordinal ${fn.ordinal}` : '')
      if (!symbol) continue
      slots.set(va, `${dll.name}!${symbol}`)
    }
  }
  return slots
}

export function nameHexPieces(text: string, slots: ReadonlyMap<number, string>): NamedHex[] {
  const pieces: NamedHex[] = []
  let cursor = 0
  for (const match of text.matchAll(/[0-9a-fA-F]+h/gi)) {
    const index = match.index ?? 0
    const token = match[0]
    const value = Number.parseInt(token.slice(0, -1), 16)
    const name = Number.isSafeInteger(value) ? slots.get(value) : undefined
    if (index > cursor) pieces.push({ text: text.slice(cursor, index) })
    pieces.push({ text: token, name })
    cursor = index + token.length
  }
  if (cursor < text.length || pieces.length === 0) pieces.push({ text: text.slice(cursor) })
  return pieces
}

export function withImportNames(text: string, slots: ReadonlyMap<number, string>): string {
  return nameHexPieces(text, slots)
    .map((piece) => (piece.name ? `${piece.text} ; ${piece.name}` : piece.text))
    .join('')
}

export function spanAt(spans: readonly AsmSpan[], index: number): number {
  for (let at = 0; at < spans.length; at += 1) {
    const span = spans[at]
    if (span && index >= span.start && index < span.end) return at
  }
  return -1
}

export interface FormattedBytes {
  text: string
  note?: string
}

export function formatText(bytes: number[], base: number, digits: number): string {
  const width = 64
  const lines: string[] = []
  for (let index = 0; index < bytes.length; index += width) {
    const chunk = bytes.slice(index, index + width)
    lines.push(`${formatAddr(base + index, digits)}  ${chunk.map((byte) => asciiUnit(byte)).join('')}`)
  }
  return lines.join('\n')
}

export function formatUtf16(bytes: number[], base: number, digits: number): FormattedBytes {
  const usable = bytes.length - (bytes.length % 2)
  const units: string[] = []
  for (let index = 0; index < usable; index += 2) {
    const code = (bytes[index] ?? 0) | ((bytes[index + 1] ?? 0) << 8)
    units.push(code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : '.')
  }
  const lines: string[] = []
  const perLine = 32
  for (let index = 0; index < units.length; index += perLine) {
    lines.push(`${formatAddr(base + index * 2, digits)}  ${units.slice(index, index + perLine).join('')}`)
  }
  const notes = ['Units outside printable ASCII are shown as a dot.']
  if (bytes.length % 2 === 1) notes.unshift('The last byte has no UTF-16 pair.')
  return { text: lines.join('\n'), note: notes.join(' ') }
}

function leHex(bytes: number[]): string {
  let out = ''
  for (let index = bytes.length - 1; index >= 0; index -= 1) out += pair(bytes[index] ?? 0)
  return out
}

export function formatWords(bytes: number[], base: number, digits: number, width: 4 | 8): FormattedBytes {
  const perLine = width === 4 ? 4 : 2
  const cell = width * 2
  const usable = bytes.length - (bytes.length % width)
  const lines: string[] = []
  for (let index = 0; index < usable; index += width * perLine) {
    const cells: string[] = []
    for (let slot = 0; slot < perLine; slot += 1) {
      const at = index + slot * width
      cells.push(at < usable ? leHex(bytes.slice(at, at + width)) : ' '.repeat(cell))
    }
    lines.push(`${formatAddr(base + index, digits)}  ${cells.join(' ')}`)
  }
  const trailing = bytes.length - usable
  const name = width === 4 ? 'dword' : 'qword'
  const note =
    trailing > 0 ? `${trailing} trailing ${trailing === 1 ? 'byte is' : 'bytes are'} not a full ${name}.` : undefined
  return { text: lines.join('\n'), note }
}
