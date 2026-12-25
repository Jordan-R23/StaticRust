'use client'

import { Download, FileCode, Layers, Loader2 } from 'lucide-react'
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type RefObject } from 'react'
import {
  asmSpans,
  formatText,
  formatUtf16,
  formatWords,
  hexLabels,
  hexLines,
  importSlots,
  nameHexPieces,
  parseHexBytes,
  spanAt,
  withImportNames,
  type FormattedBytes,
  type HexByte,
} from '@/lib/pe/byte-format'
import { formatInt, hex, permissionsToString } from '@/lib/pe/format'
import { downloadRange, fetchDisasm, fetchHex, type DisasmSlice } from '@/lib/pe/session'
import type { ImportDll, Section } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { CopyButton, FilterGroup, FilterTab, Panel, PanelHeader } from './primitives'

type AddressMode = 'file' | 'rva' | 'va'
type DecodeFormat = 'text' | 'utf16' | 'dwords' | 'qwords' | 'asm'

const FORMATS = [
  ['text', 'Text'],
  ['utf16', 'UTF-16'],
  ['dwords', 'Dwords'],
  ['qwords', 'Qwords'],
  ['asm', 'ASM'],
] as const

const WINDOW = 4096

function needleFromQuery(query: string): number[] {
  const trimmed = query.trim()
  if (!trimmed) return []
  if (/^(?:[0-9a-fA-F]{2}\s*)+$/.test(trimmed)) {
    return trimmed
      .split(/\s+/)
      .filter(Boolean)
      .map((byte) => Number.parseInt(byte, 16))
  }
  return [...trimmed].map((char) => char.charCodeAt(0)).filter((code) => code < 128)
}

function indexOfBytes(haystack: number[], needle: number[], from: number): number | null {
  if (needle.length === 0 || from > haystack.length - needle.length) return null
  const start = Math.max(0, from)
  for (let index = start; index <= haystack.length - needle.length; index += 1) {
    let same = true
    for (let offset = 0; offset < needle.length; offset += 1) {
      if (haystack[index + offset] !== needle[offset]) {
        same = false
        break
      }
    }
    if (same) return index
  }
  return null
}
const TOOL =
  'inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-well px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:border-line-strong hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary disabled:opacity-50'

function bitnessOf(machine: number | undefined): 0 | 32 | 64 {
  if (machine === 0x8664) return 64
  if (machine === 0x14c) return 32
  return 0
}

function reveal(container: HTMLElement, row: HTMLElement) {
  const pane = container.getBoundingClientRect()
  const item = row.getBoundingClientRect()
  if (item.top < pane.top) container.scrollTop -= pane.top - item.top
  else if (item.bottom > pane.bottom) container.scrollTop += item.bottom - pane.bottom
}

function decodeView(format: Exclude<DecodeFormat, 'asm'>, bytes: number[], base: number, digits: number): FormattedBytes {
  if (format === 'text') return { text: formatText(bytes, base, digits) }
  if (format === 'utf16') return formatUtf16(bytes, base, digits)
  if (format === 'dwords') return formatWords(bytes, base, digits, 4)
  return formatWords(bytes, base, digits, 8)
}

function columnSplit(total: number, gap: number, leftNeed: number, rightNeed: number): string {
  const available = Math.max(0, total - gap)
  if (available <= 0) return 'minmax(0,1fr) minmax(0,1fr)'
  const min = Math.min(220, available / 2)
  const half = available / 2
  const leftOver = leftNeed > half + 1
  const rightOver = rightNeed > half + 1
  let left = half
  if (leftOver && !rightOver) left = Math.min(Math.max(leftNeed, half), available - min)
  else if (rightOver && !leftOver) left = available - Math.min(Math.max(rightNeed, half), available - min)
  else if (leftOver && rightOver) {
    const share = leftNeed / Math.max(1, leftNeed + rightNeed)
    left = Math.min(Math.max(available * share, min), available - min)
  }
  return `${Math.round(left)}px ${Math.round(available - left)}px`
}

export interface DecodeFocus {
  label: string
  note?: string
  truncated: boolean
  place?: string
  instruction?: string
  useIndex: number
  useCount: number
  apiIndex: number
  token: number
}

function windowAtPin(section: Section, pinFileOffset: number | null): number {
  if (pinFileOffset == null || section.raw_size <= 0) return 0
  const delta = pinFileOffset - section.raw_offset
  if (!Number.isInteger(delta) || delta < 0 || delta >= section.raw_size) return 0
  return delta
}

export function SectionBytes({
  section,
  imageBase,
  machine,
  notes,
  imports,
  delayImports,
  pinFileOffset = null,
  focus = null,
  apis = [],
  locating = false,
  onSelectUse,
  onSelectApi,
}: {
  section: Section
  imageBase: number
  machine: number | undefined
  notes: string[]
  imports?: ImportDll[]
  delayImports?: ImportDll[]
  pinFileOffset?: number | null
  focus?: DecodeFocus | null
  apis?: string[]
  locating?: boolean
  onSelectUse?: (index: number) => void
  onSelectApi?: (index: number) => void
}) {
  const [windowStart, setWindowStart] = useState(() => windowAtPin(section, pinFileOffset))
  const [addressMode, setAddressMode] = useState<AddressMode>(pinFileOffset == null ? 'file' : 'rva')
  const [format, setFormat] = useState<DecodeFormat>('asm')
  const [bytes, setBytes] = useState<number[] | null>(null)
  const [asm, setAsm] = useState<DisasmSlice | null>(null)
  const [hexError, setHexError] = useState<string | null>(null)
  const [asmError, setAsmError] = useState<string | null>(null)
  const [busy, setBusy] = useState(section.raw_size > 0)
  const [saving, setSaving] = useState(false)
  const [hoverByte, setHoverByte] = useState<number | null>(null)
  const [findQuery, setFindQuery] = useState('')
  const [findNote, setFindNote] = useState<string | null>(null)
  const asmPane = useRef<HTMLDivElement>(null)
  const asmRows = useRef<Array<HTMLDivElement | null>>([])
  const hexPane = useRef<HTMLDivElement>(null)
  const leftCard = useRef<HTMLDivElement>(null)
  const gridRef = useRef<HTMLDivElement>(null)
  const hexContent = useRef<HTMLDivElement>(null)
  const decodeContent = useRef<HTMLDivElement>(null)
  const decodeCard = useRef<HTMLDivElement>(null)
  const [pairHeight, setPairHeight] = useState<number | null>(null)
  const [split, setSplit] = useState<string | null>(null)

  const bitness = bitnessOf(machine)
  const fileAt = section.raw_offset + windowStart
  const rvaAt = section.virtual_address + windowStart
  const vaAt = imageBase + rvaAt
  const vaSafe = Number.isSafeInteger(vaAt)
  const mode: AddressMode = addressMode === 'va' && !vaSafe ? 'file' : addressMode
  const base = mode === 'file' ? fileAt : mode === 'rva' ? rvaAt : vaAt
  const digits = mode === 'va' && vaAt > 0xffffffff ? 16 : 8
  const request = Math.min(WINDOW, Math.max(0, section.raw_size - windowStart))

  useEffect(() => {
    if (request <= 0) return
    let cancelled = false
    setBusy(true)
    setHoverByte(null)
    setHexError(null)
    setAsmError(null)
    const hexPromise = fetchHex(fileAt, request)
    const asmPromise =
      bitness === 0
        ? Promise.resolve(null)
        : fetchDisasm({ offset: fileAt, length: request, va: vaAt, rva: rvaAt, bitness })
    void Promise.allSettled([hexPromise, asmPromise]).then(([hexResult, asmResult]) => {
      if (cancelled) return
      if (hexResult.status === 'fulfilled') setBytes(parseHexBytes(hexResult.value.hex))
      else {
        setBytes(null)
        setHexError(hexResult.reason instanceof Error ? hexResult.reason.message : 'Could not read those bytes.')
      }
      if (bitness === 0) setAsm(null)
      else if (asmResult.status === 'fulfilled') setAsm(asmResult.value)
      else {
        setAsm(null)
        setAsmError(
          asmResult.reason instanceof Error ? asmResult.reason.message : 'Could not disassemble those bytes.',
        )
      }
      setBusy(false)
    })
    return () => {
      cancelled = true
    }
  }, [bitness, fileAt, request, rvaAt, vaAt])

  const slots = useMemo(
    () => importSlots([...(imports ?? []), ...(delayImports ?? [])], imageBase),
    [imports, delayImports, imageBase],
  )
  const lines = useMemo(() => (bytes && bytes.length > 0 ? hexLines(bytes, base, digits) : []), [bytes, base, digits])
  const spans = useMemo(
    () => asmSpans(asm?.lines ?? [], mode === 'rva' ? rvaAt : fileAt, mode === 'va', digits),
    [asm, mode, rvaAt, fileAt, digits],
  )
  const pinnedIndex = (() => {
    if (pinFileOffset == null || bytes == null) return null
    const index = pinFileOffset - fileAt
    return index >= 0 && index < bytes.length ? index : null
  })()
  const focusByte = hoverByte ?? pinnedIndex
  const active = focusByte == null ? -1 : spanAt(spans, focusByte)
  const activeSpan = active >= 0 ? spans[active] : undefined

  useEffect(() => {
    if (format !== 'asm') return
    const pane = asmPane.current
    const row = active >= 0 ? asmRows.current[active] : null
    if (!pane || !row) return
    reveal(pane, row)
  }, [active, format, spans])

  useEffect(() => {
    if (hoverByte != null || pinnedIndex == null) return
    const pane = hexPane.current
    const row = pane?.querySelector(`[data-hex-row="${Math.floor(pinnedIndex / 16)}"]`)
    if (!pane || !(row instanceof HTMLElement)) return
    reveal(pane, row)
  }, [hoverByte, pinnedIndex, lines])

  useEffect(() => {
    const node = leftCard.current
    if (!node) return
    const query = window.matchMedia('(min-width: 1024px)')
    const measure = () => {
      const next = query.matches ? Math.round(node.getBoundingClientRect().height) : null
      setPairHeight((current) => (current === next ? current : next))
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(node)
    query.addEventListener('change', measure)
    return () => {
      observer.disconnect()
      query.removeEventListener('change', measure)
    }
  }, [])

  async function save() {
    setSaving(true)
    setHexError(null)
    try {
      const filename = `${section.name.replace(/[^A-Za-z0-9._-]+/g, '_') || 'section'}.bin`
      await downloadRange(section.raw_offset, section.raw_size, filename)
    } catch (err) {
      setHexError(err instanceof Error ? err.message : 'Could not extract that range.')
    } finally {
      setSaving(false)
    }
  }

  const decoded = useMemo(() => {
    if (!bytes || bytes.length === 0 || format === 'asm') return null
    return decodeView(format, bytes, base, digits)
  }, [bytes, format, base, digits])

  useLayoutEffect(() => {
    const grid = gridRef.current
    if (!grid) return
    const query = window.matchMedia('(min-width: 1024px)')
    const measure = () => {
      if (!query.matches) {
        setSplit((current) => (current == null ? current : null))
        return
      }
      const gap = Number.parseFloat(getComputedStyle(grid).columnGap) || 0
      const next = columnSplit(
        grid.clientWidth,
        gap,
        hexContent.current?.offsetWidth ?? 0,
        decodeContent.current?.offsetWidth ?? 0,
      )
      setSplit((current) => (current === next ? current : next))
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(grid)
    if (hexContent.current) observer.observe(hexContent.current)
    if (decodeContent.current) observer.observe(decodeContent.current)
    query.addEventListener('change', measure)
    return () => {
      observer.disconnect()
      query.removeEventListener('change', measure)
    }
  }, [lines, spans, format, digits, decoded?.text])

  const focusToken = focus?.token
  const focusApi = focus?.apiIndex
  const focusUse = focus?.useIndex
  useEffect(() => {
    if (focusToken == null) return
    decodeCard.current?.scrollIntoView({ block: 'nearest' })
  }, [focusToken, focusApi, focusUse])

  const copyValue =
    format === 'asm'
      ? spans.map((span) => `${span.address}  ${withImportNames(span.text, slots)}`).join('\n')
      : (decoded?.text ?? '')
  const rangeLabel =
    section.raw_size <= 0
      ? 'no bytes on disk'
      : request < section.raw_size || windowStart > 0
        ? `${formatInt(request)} bytes from offset ${formatInt(windowStart)} of ${formatInt(section.raw_size)}`
        : `${formatInt(section.raw_size)} B`

  return (
    <div
      ref={gridRef}
      className="grid min-w-0 items-start gap-4 lg:grid-cols-2"
      style={split ? { gridTemplateColumns: split } : undefined}
    >
      <div ref={leftCard} className="min-w-0">
      <Panel className="flex min-w-0 flex-col">
        <PanelHeader
          icon={<Layers className="size-4 shrink-0 text-faint" aria-hidden="true" />}
          title={section.name}
          meta={`RVA ${hex(section.virtual_address, 8)}`}
          action={
            <button
              type="button"
              className={TOOL}
              disabled={saving || section.raw_size <= 0}
              onClick={() => void save()}
            >
              {saving ? (
                <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Download className="size-3.5" aria-hidden="true" />
              )}
              Save
            </button>
          }
        />
        <div className="flex flex-col gap-3 px-4 py-3">
          <dl className="grid gap-2 sm:grid-cols-2">
            {[
              ['Virtual size', formatInt(section.virtual_size)],
              ['Raw size', formatInt(section.raw_size)],
              ['Raw offset', hex(section.raw_offset, 8)],
              ['Entropy', section.entropy.toFixed(2)],
              ['Permissions', permissionsToString(section.permissions)],
            ].map(([label, value]) => (
              <div key={label} className="flex items-baseline justify-between gap-3">
                <dt className="text-sm text-muted-foreground">{label}</dt>
                <dd className="font-mono text-sm text-foreground tabular-nums">{value}</dd>
              </div>
            ))}
          </dl>
          {notes.length > 0 ? (
            <ul className="flex flex-col gap-1 text-sm leading-relaxed text-muted-foreground">
              {notes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          ) : null}
          <div className="flex flex-wrap items-center gap-2">
            <FilterGroup label="Address">
              <FilterTab active={addressMode === 'file'} onClick={() => setAddressMode('file')}>
                File
              </FilterTab>
              <FilterTab active={addressMode === 'rva'} onClick={() => setAddressMode('rva')}>
                RVA
              </FilterTab>
              <FilterTab active={addressMode === 'va'} onClick={() => setAddressMode('va')}>
                VA
              </FilterTab>
            </FilterGroup>
            {section.raw_size > WINDOW ? (
              <>
                <button
                  type="button"
                  className={TOOL}
                  disabled={busy || windowStart <= 0}
                  onClick={() => setWindowStart((start) => Math.max(0, start - WINDOW))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className={TOOL}
                  disabled={busy || windowStart + WINDOW >= section.raw_size}
                  onClick={() => setWindowStart((start) => start + WINDOW)}
                >
                  Next
                </button>
              </>
            ) : null}
            <form
              className="flex min-w-0 flex-1 items-center gap-2"
              onSubmit={(event) => {
                event.preventDefault()
                if (!bytes) return
                const needle = needleFromQuery(findQuery)
                if (needle.length === 0) {
                  setFindNote('Type text or hex, such as 4d 5a.')
                  return
                }
                const from = (hoverByte ?? -1) + 1
                const at = indexOfBytes(bytes, needle, from) ?? indexOfBytes(bytes, needle, 0)
                if (at == null) {
                  setFindNote('Not in this 4096-byte page. Use Previous or Next, then find again.')
                  return
                }
                setHoverByte(at)
                setFindNote(`Match at file ${hex(fileAt + at, 8)}`)
              }}
            >
              <input
                value={findQuery}
                onChange={(event) => setFindQuery(event.target.value)}
                placeholder="Find text or hex in this page"
                className="h-8 min-w-0 flex-1 rounded-md border border-border bg-well px-2 font-mono text-xs text-foreground focus-visible:outline-2 focus-visible:outline-primary"
              />
              <button type="submit" className={TOOL} disabled={busy || !bytes}>
                Find
              </button>
            </form>
            <p className="font-mono text-xs text-faint">{busy ? 'Reading bytes…' : rangeLabel}</p>
          </div>
          {addressMode === 'va' && !vaSafe ? (
            <p className="text-sm text-sev-medium">
              This virtual address does not fit in a precise integer. Showing file offsets.
            </p>
          ) : null}
          {findNote ? <p className="font-mono text-xs text-muted-foreground">{findNote}</p> : null}
          {hexError ? <p className="text-sm text-sev-high">{hexError}</p> : null}
        </div>
        {section.raw_size <= 0 ? (
          <p className="border-t border-border px-4 py-8 text-center text-sm text-muted-foreground">
            No bytes on disk. The range only exists after the image is mapped.
          </p>
        ) : lines.length > 0 ? (
          <HexPane
            paneRef={hexPane}
            contentRef={hexContent}
            digits={digits}
            lines={lines}
            activeStart={activeSpan?.start ?? -1}
            activeEnd={activeSpan?.end ?? -1}
            focusByte={focusByte}
            onHover={setHoverByte}
          />
        ) : (
          <p className="border-t border-border px-4 py-8 text-center text-sm text-muted-foreground">
            {busy ? 'Reading bytes…' : 'No bytes in this window.'}
          </p>
        )}
      </Panel>
      </div>

      <div ref={decodeCard} className="min-w-0" style={pairHeight != null ? { height: pairHeight } : undefined}>
      <Panel className={cn('flex min-w-0 flex-col', pairHeight != null && 'h-full min-h-0')}>
        <PanelHeader
          icon={<FileCode className="size-4 shrink-0 text-faint" aria-hidden="true" />}
          title="Decode"
          meta={rangeLabel}
          action={<CopyButton value={copyValue} label="Copy the decoded view" variant="button" />}
        />
        <div className="flex shrink-0 flex-col gap-2 px-4 py-3">
          {apis.length > 0 || focus ? (
            <div className="flex flex-col gap-2 rounded-md border border-border bg-well px-3 py-2">
              {apis.length > 0 ? (
                <div className="flex flex-wrap items-center gap-2">
                  <label className="sr-only" htmlFor="decode-api">
                    Flagged API
                  </label>
                  <select
                    id="decode-api"
                    className="h-8 min-w-0 flex-1 truncate rounded-md border border-border bg-card px-2 font-mono text-xs text-foreground focus-visible:outline-2 focus-visible:outline-primary disabled:opacity-50"
                    value={focus && focus.apiIndex >= 0 ? String(focus.apiIndex) : ''}
                    disabled={locating}
                    onChange={(event) => {
                      if (event.target.value === '') return
                      const index = Number(event.target.value)
                      if (Number.isInteger(index)) onSelectApi?.(index)
                    }}
                  >
                    <option value="" disabled>
                      Choose an API
                    </option>
                    {apis.map((label, index) => (
                      <option key={`${label}-${index}`} value={index}>
                        {label}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className={TOOL}
                    disabled={locating || !focus || focus.useCount < 2 || focus.useIndex <= 0}
                    onClick={() => focus && onSelectUse?.(focus.useIndex - 1)}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className={TOOL}
                    disabled={
                      locating || !focus || focus.useCount < 2 || focus.useIndex >= focus.useCount - 1
                    }
                    onClick={() => focus && onSelectUse?.(focus.useIndex + 1)}
                  >
                    Next
                  </button>
                </div>
              ) : focus ? (
                <p className="font-mono text-sm text-foreground">{focus.label}</p>
              ) : null}
              {focus && focus.useCount > 0 ? (
                <p className="font-mono text-xs text-faint">
                  {focus.place ? `${focus.place} · ` : ''}reference {focus.useIndex + 1} of {focus.useCount}
                </p>
              ) : focus?.place ? (
                <p className="font-mono text-xs text-faint">{focus.place}</p>
              ) : null}
              {focus?.instruction ? (
                <p className="font-mono text-xs break-all text-foreground">{focus.instruction}</p>
              ) : null}
              {focus?.note ? <p className="text-xs leading-relaxed text-muted-foreground">{focus.note}</p> : null}
              {focus?.truncated ? (
                <p className="text-xs text-sev-medium">The search stopped early. Later uses may be missing.</p>
              ) : null}
            </div>
          ) : null}
          <FilterGroup label="Format">
            {FORMATS.map(([id, label]) => (
              <FilterTab key={id} active={format === id} onClick={() => setFormat(id)}>
                {label}
              </FilterTab>
            ))}
          </FilterGroup>
          {format === 'asm' ? (
            <p className="text-xs leading-relaxed text-faint">
              {pinFileOffset != null
                ? 'The selected use stays marked. Hover a hex byte to move the mark.'
                : 'Hover a hex byte to mark that instruction.'}{' '}
              An import address keeps its hex and gains the function name.
              {bitness === 0 ? ' Disassembly is shown only for x86 and x64.' : ' Jumps are not followed.'}
              {asm?.truncated ? ' The listing stopped before the end of this window.' : ''}
            </p>
          ) : decoded?.note ? (
            <p className="text-xs leading-relaxed text-faint">{decoded.note}</p>
          ) : null}
          {format === 'asm' && asm?.note ? <p className="text-sm text-sev-medium">{asm.note}</p> : null}
          {format === 'asm' && asmError ? <p className="text-sm text-sev-high">{asmError}</p> : null}
        </div>
        <div
          ref={asmPane}
          className={cn(
            'overflow-auto border-t border-border bg-well',
            pairHeight == null ? 'max-h-[28rem]' : 'min-h-0 flex-1',
          )}
          tabIndex={0}
          aria-label={format === 'asm' ? 'Assembly' : 'Decoded bytes'}
        >
          <div ref={decodeContent} className="w-max">
          <DecodeBody
            format={format}
            empty={section.raw_size <= 0}
            busy={busy}
            spans={spans}
            active={active}
            text={decoded?.text ?? ''}
            slots={slots}
            rowRef={asmRows}
          />
          </div>
        </div>
      </Panel>
      </div>
    </div>
  )
}

function DecodeBody({
  format,
  empty,
  busy,
  spans,
  active,
  text,
  slots,
  rowRef,
}: {
  format: DecodeFormat
  empty: boolean
  busy: boolean
  spans: ReturnType<typeof asmSpans>
  active: number
  text: string
  slots: ReadonlyMap<number, string>
  rowRef: RefObject<Array<HTMLDivElement | null>>
}) {
  if (empty) {
    return <p className="px-4 py-8 text-center text-sm text-muted-foreground">No bytes on disk to decode.</p>
  }
  if (format === 'asm') {
    if (spans.length === 0) {
      return (
        <p className="px-4 py-8 text-center text-sm text-muted-foreground">
          {busy ? 'Disassembling…' : 'No instructions in this window.'}
        </p>
      )
    }
    return (
      <>
        {spans.map((span, index) => (
          <div
            key={span.start}
            ref={(node) => {
              rowRef.current[index] = node
            }}
            className={cn(
              'flex min-w-max gap-4 px-4 font-mono text-xs leading-5 whitespace-pre',
              index === active && 'bg-primary/25',
            )}
          >
            <span className="shrink-0 text-faint">{span.address}</span>
            <span className="text-foreground">
              {nameHexPieces(span.text, slots).map((piece, pieceIndex) => (
                <span key={pieceIndex}>
                  {piece.text}
                  {piece.name ? <span className="text-primary"> ; {piece.name}</span> : null}
                </span>
              ))}
            </span>
          </div>
        ))}
      </>
    )
  }
  if (!text) {
    return (
      <p className="px-4 py-8 text-center text-sm text-muted-foreground">
        {busy ? 'Reading bytes…' : 'Nothing to show in this format.'}
      </p>
    )
  }
  return <pre className="px-4 py-3 font-mono text-xs leading-5 whitespace-pre text-foreground">{text}</pre>
}

function HexPane({
  paneRef,
  contentRef,
  digits,
  lines,
  activeStart,
  activeEnd,
  focusByte,
  onHover,
}: {
  paneRef: RefObject<HTMLDivElement | null>
  contentRef: RefObject<HTMLDivElement | null>
  digits: number
  lines: ReturnType<typeof hexLines>
  activeStart: number
  activeEnd: number
  focusByte: number | null
  onHover: (index: number | null) => void
}) {
  const labels = hexLabels()
  return (
    <div
      ref={paneRef}
      className="max-h-[28rem] overflow-auto border-t border-border bg-well"
      tabIndex={0}
      aria-label="Hex dump"
      onMouseLeave={() => onHover(null)}
    >
      <div ref={contentRef} className="w-max px-4 py-3">
      <div className="sticky top-0 z-10 flex bg-well font-mono text-xs leading-5 whitespace-pre text-faint">
        <span className="inline-block shrink-0" style={{ width: `${digits}ch` }} />
        <span className="inline-block w-[2ch] shrink-0" />
        {labels.map((label, column) => (
          <span key={label} className="contents">
            {column === 8 ? <span className="inline-block w-[1ch] shrink-0" /> : null}
            <span className="inline-block w-[2ch] shrink-0 text-center">{label}</span>
            {column < 15 ? <span className="inline-block w-[1ch] shrink-0" /> : null}
          </span>
        ))}
        <span className="inline-block w-[2ch] shrink-0" />
        <span>ASCII</span>
      </div>
      {lines.map((line, row) => (
        <div key={line.address} data-hex-row={row} className="flex font-mono text-xs leading-5 whitespace-pre">
          <span className="inline-block shrink-0 text-faint" style={{ width: `${digits}ch` }}>
            {line.address}
          </span>
          <span className="inline-block w-[2ch] shrink-0" />
          {line.bytes.map((cell, column) => (
            <HexCell
              key={column}
              column={column}
              cell={cell}
              activeStart={activeStart}
              activeEnd={activeEnd}
              focusByte={focusByte}
              onHover={onHover}
            />
          ))}
          <span className="inline-block w-[2ch] shrink-0" />
          {line.bytes.map((cell, column) => (
            <AsciiCell
              key={column}
              cell={cell}
              activeStart={activeStart}
              activeEnd={activeEnd}
              focusByte={focusByte}
              onHover={onHover}
            />
          ))}
        </div>
      ))}
      </div>
    </div>
  )
}

function mark(index: number, activeStart: number, activeEnd: number, focusByte: number | null): string {
  if (focusByte === index) return 'bg-primary/45 text-foreground'
  if (index >= activeStart && index < activeEnd) return 'bg-primary/20 text-foreground'
  return ''
}

function HexCell({
  column,
  cell,
  activeStart,
  activeEnd,
  focusByte,
  onHover,
}: {
  column: number
  cell: HexByte | null
  activeStart: number
  activeEnd: number
  focusByte: number | null
  onHover: (index: number | null) => void
}) {
  return (
    <span className="contents">
      {column === 8 ? <span className="inline-block w-[1ch] shrink-0" /> : null}
      {cell ? (
        <span
          className={cn(
            'inline-block w-[2ch] shrink-0 text-center text-foreground',
            mark(cell.index, activeStart, activeEnd, focusByte),
          )}
          onMouseEnter={() => onHover(cell.index)}
        >
          {cell.hex}
        </span>
      ) : (
        <span className="inline-block w-[2ch] shrink-0" />
      )}
      {column < 15 ? <span className="inline-block w-[1ch] shrink-0" /> : null}
    </span>
  )
}

function AsciiCell({
  cell,
  activeStart,
  activeEnd,
  focusByte,
  onHover,
}: {
  cell: HexByte | null
  activeStart: number
  activeEnd: number
  focusByte: number | null
  onHover: (index: number | null) => void
}) {
  if (!cell) return <span className="inline-block w-[1ch] shrink-0" />
  return (
    <span
      className={cn(
        'inline-block w-[1ch] shrink-0 text-center text-muted-foreground',
        mark(cell.index, activeStart, activeEnd, focusByte),
      )}
      onMouseEnter={() => onHover(cell.index)}
    >
      {cell.ascii}
    </span>
  )
}
