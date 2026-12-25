'use client'

import { X } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
import {
  cappedBytes,
  formatText,
  formatUtf16,
  formatWords,
  hexFromDump,
  selectionPrefersHex,
  textToBytes,
} from '@/lib/pe/byte-format'
import { formatInt } from '@/lib/pe/format'
import { fetchDisasm, type DisasmSlice } from '@/lib/pe/session'
import { CopyButton, FilterGroup, FilterTab } from './primitives'

type DecodeFormat = 'text' | 'utf16' | 'dwords' | 'qwords' | 'asm'
type ByteSource = 'hex' | 'text'

const FORMATS = [
  ['text', 'Text'],
  ['utf16', 'UTF-16'],
  ['dwords', 'Dwords'],
  ['qwords', 'Qwords'],
  ['asm', 'ASM'],
] as const

function clamp(x: number, y: number) {
  const maxX = Math.max(8, window.innerWidth - 280)
  const maxY = Math.max(8, window.innerHeight - 48)
  return { x: Math.min(Math.max(8, x), maxX), y: Math.min(Math.max(8, y), maxY) }
}

export function FormatMenu({
  x,
  y,
  onFormat,
  onClose,
}: {
  x: number
  y: number
  onFormat: () => void
  onClose: () => void
}) {
  const menuRef = useRef<HTMLDivElement>(null)
  const spot = clamp(x, y)

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    const onPointer = (event: MouseEvent) => {
      if (menuRef.current?.contains(event.target as Node)) return
      onClose()
    }
    window.addEventListener('keydown', onKey)
    window.addEventListener('mousedown', onPointer)
    window.addEventListener('scroll', onClose, true)
    return () => {
      window.removeEventListener('keydown', onKey)
      window.removeEventListener('mousedown', onPointer)
      window.removeEventListener('scroll', onClose, true)
    }
  }, [onClose])

  return (
    <div
      ref={menuRef}
      role="menu"
      style={{ left: spot.x, top: spot.y }}
      className="fixed z-[70] min-w-44 rounded-md border border-border bg-popover p-1 shadow-lg"
    >
      <button
        type="button"
        role="menuitem"
        onClick={onFormat}
        className="flex w-full rounded-sm px-3 py-2 text-left text-sm text-foreground hover:bg-accent focus-visible:outline-2 focus-visible:outline-primary"
      >
        Format selection
      </button>
    </div>
  )
}

export function FormatPad({
  text,
  machine,
  origin,
  onClose,
}: {
  text: string
  machine: number | undefined
  origin: { x: number; y: number }
  onClose: () => void
}) {
  const hexBytes = useMemo(() => cappedBytes(hexFromDump(text)), [text])
  const literalBytes = useMemo(() => cappedBytes(textToBytes(text)), [text])
  const [source, setSource] = useState<ByteSource>(selectionPrefersHex(text) && hexBytes.bytes.length > 0 ? 'hex' : 'text')
  const [format, setFormat] = useState<DecodeFormat>('asm')
  const [bitness, setBitness] = useState<32 | 64>(machine === 0x14c ? 32 : 64)
  const [position, setPosition] = useState(() => clamp(origin.x, origin.y))
  const [asm, setAsm] = useState<DisasmSlice | null>(null)
  const [asmError, setAsmError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const drag = useRef<{ x: number; y: number; left: number; top: number } | null>(null)
  const seen = useRef(text)

  if (seen.current !== text) {
    seen.current = text
    const next = selectionPrefersHex(text) && hexFromDump(text).length > 0 ? 'hex' : 'text'
    if (next !== source) setSource(next)
  }

  const picked = source === 'hex' && hexBytes.bytes.length > 0 ? hexBytes : literalBytes
  const bytes = picked.bytes
  const truncated = picked.truncated

  useEffect(() => {
    if (format !== 'asm' || bytes.length === 0) return
    let cancelled = false
    setBusy(true)
    setAsmError(null)
    const hex = bytes.map((byte) => byte.toString(16).padStart(2, '0')).join('')
    void fetchDisasm({ offset: 0, length: bytes.length, va: 0, rva: 0, bitness, hex })
      .then((slice) => {
        if (!cancelled) setAsm(slice)
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setAsm(null)
        setAsmError(err instanceof Error ? err.message : 'Could not disassemble those bytes.')
      })
      .finally(() => {
        if (!cancelled) setBusy(false)
      })
    return () => {
      cancelled = true
    }
  }, [bitness, bytes, format])

  function onPointerDown(event: ReactPointerEvent<HTMLDivElement>) {
    if (event.button !== 0) return
    const target = event.target
    if (target instanceof Element && target.closest('button')) return
    drag.current = { x: event.clientX, y: event.clientY, left: position.x, top: position.y }
    event.currentTarget.setPointerCapture(event.pointerId)
  }

  function onPointerMove(event: ReactPointerEvent<HTMLDivElement>) {
    const active = drag.current
    if (!active) return
    setPosition(clamp(active.left + event.clientX - active.x, active.top + event.clientY - active.y))
  }

  const rendered = useMemo(() => {
    if (bytes.length === 0 || format === 'asm') return null
    if (format === 'text') return { text: formatText(bytes, 0, 4), note: undefined as string | undefined }
    if (format === 'utf16') return formatUtf16(bytes, 0, 4)
    if (format === 'dwords') return formatWords(bytes, 0, 4, 4)
    return formatWords(bytes, 0, 4, 8)
  }, [bytes, format])

  const copyValue =
    format === 'asm'
      ? (asm?.lines.map((line) => `${line.rva}  ${line.text}`).join('\n') ?? '')
      : (rendered?.text ?? '')

  return (
    <section
      role="dialog"
      aria-label="Format selection"
      style={{ left: position.x, top: position.y }}
      className="fixed z-[60] flex h-[min(24rem,calc(100dvh-5rem))] w-[min(36rem,calc(100vw-1.5rem))] min-w-72 resize flex-col overflow-hidden rounded-lg border border-border bg-card shadow-lg"
    >
      <div
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={() => {
          drag.current = null
        }}
        className="flex cursor-grab items-center gap-2 border-b border-border px-3 py-2 active:cursor-grabbing"
      >
        <h2 className="text-sm font-semibold text-foreground">Format</h2>
        <p className="truncate font-mono text-xs text-faint">
          {formatInt(bytes.length)} B · {source === 'hex' ? 'hex' : 'text'}
          {machine === 0x14c ? ' · file is x86' : machine === 0x8664 ? ' · file is x64' : ''}
        </p>
        <div className="ml-auto flex items-center gap-1">
          <CopyButton value={copyValue} label="Copy the formatted view" />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close format window"
            className="inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary"
          >
            <X className="size-4" aria-hidden="true" />
          </button>
        </div>
      </div>
      <div className="flex shrink-0 flex-col gap-2 px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          <FilterGroup label="Read selection as">
            <FilterTab
              active={source === 'hex'}
              onClick={() => {
                if (hexBytes.bytes.length > 0) setSource('hex')
              }}
            >
              Hex
            </FilterTab>
            <FilterTab active={source === 'text'} onClick={() => setSource('text')}>
              Text
            </FilterTab>
          </FilterGroup>
          <FilterGroup label="Format">
            {FORMATS.map(([id, label]) => (
              <FilterTab key={id} active={format === id} onClick={() => setFormat(id)}>
                {label}
              </FilterTab>
            ))}
          </FilterGroup>
          {format === 'asm' ? (
            <FilterGroup label="Bitness">
              <FilterTab active={bitness === 64} onClick={() => setBitness(64)}>
                x64
              </FilterTab>
              <FilterTab active={bitness === 32} onClick={() => setBitness(32)}>
                x86
              </FilterTab>
            </FilterGroup>
          ) : null}
        </div>
        <p className="text-xs leading-relaxed text-faint">
          {truncated ? 'The first 4096 bytes are kept. ' : ''}
          {format === 'asm'
            ? 'Linear sweep from the first byte. Addresses are offsets in this selection. A readable listing is not proof these bytes are code.'
            : 'Offsets start at 0 inside the selection.'}
          {hexBytes.bytes.length === 0 ? ' This selection has no hex bytes, so Text is the byte source.' : ''}
        </p>
        {rendered?.note ? <p className="text-xs text-muted-foreground">{rendered.note}</p> : null}
        {format === 'asm' && asm?.note ? <p className="text-xs text-sev-medium">{asm.note}</p> : null}
        {format === 'asm' && asmError ? <p className="text-xs text-sev-high">{asmError}</p> : null}
      </div>
      <div className="min-h-0 flex-1 overflow-auto border-t border-border bg-well" tabIndex={0} aria-label="Formatted selection">
        {bytes.length === 0 ? (
          <p className="px-3 py-6 text-center text-sm text-muted-foreground">Nothing to format in this selection.</p>
        ) : format === 'asm' ? (
          busy && !asm ? (
            <p className="px-3 py-6 text-center text-sm text-muted-foreground">Disassembling…</p>
          ) : (
            <div className="w-max px-3 py-2">
              {(asm?.lines ?? []).map((line, index) => (
                <div key={`${line.rva}-${index}`} className="flex gap-4 font-mono text-xs leading-5 whitespace-pre">
                  <span className="shrink-0 text-faint">{line.rva}</span>
                  <span className="text-foreground">{line.text}</span>
                </div>
              ))}
            </div>
          )
        ) : (
          <pre className="px-3 py-2 font-mono text-xs leading-5 whitespace-pre text-foreground">{rendered?.text}</pre>
        )}
      </div>
    </section>
  )
}
