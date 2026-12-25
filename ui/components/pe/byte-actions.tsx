'use client'

import { Download, Loader2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { formatInt } from '@/lib/pe/format'
import { downloadRange, fetchHex } from '@/lib/pe/session'

export function HexText({ hex }: { hex: string }) {
  if (!hex) return null
  return (
    <pre className="overflow-x-auto rounded-md border border-border bg-well px-3 py-2 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap text-muted-foreground">
      {hex}
    </pre>
  )
}

export function ByteActions({
  offset,
  size,
  filename,
  embedded,
  autoload = false,
}: {
  offset: number
  size: number
  filename: string
  embedded?: string
  autoload?: boolean
}) {
  const [hex, setHex] = useState<string | null>(null)
  const [shown, setShown] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const request = Math.min(size, 4096)

  useEffect(() => {
    if (!autoload || size <= 0) return
    let cancelled = false
    setBusy(true)
    setError(null)
    void fetchHex(offset, request)
      .then((slice) => {
        if (cancelled) return
        setHex(slice.hex)
        setShown(slice.length)
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Could not read those bytes.')
      })
      .finally(() => {
        if (!cancelled) setBusy(false)
      })
    return () => {
      cancelled = true
    }
  }, [autoload, offset, request, size])

  async function load() {
    setBusy(true)
    setError(null)
    try {
      const slice = await fetchHex(offset, request)
      setHex(slice.hex)
      setShown(slice.length)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not read those bytes.')
    } finally {
      setBusy(false)
    }
  }

  async function save() {
    setError(null)
    try {
      await downloadRange(offset, size, filename)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not extract that range.')
    }
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => void load()}
          disabled={busy || size <= 0}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-well px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:border-line-strong hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary disabled:opacity-50"
        >
          {busy ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : null}
          Hex
        </button>
        <button
          type="button"
          onClick={() => void save()}
          disabled={size <= 0}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-well px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:border-line-strong hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary disabled:opacity-50"
        >
          <Download className="size-3.5" aria-hidden="true" />
          Save
        </button>
        <span className="font-mono text-xs text-faint">
          {size > 0 ? `${formatInt(size)} B at this range` : 'no bytes on disk'}
        </span>
      </div>
      {error ? <p className="text-sm text-sev-high">{error}</p> : null}
      {hex ? (
        <div className="flex flex-col gap-1.5">
          {shown < size ? (
            <p className="font-mono text-xs text-faint">
              First {formatInt(shown)} of {formatInt(size)} bytes
            </p>
          ) : null}
          <HexText hex={hex} />
        </div>
      ) : embedded ? (
        <HexText hex={embedded} />
      ) : null}
    </div>
  )
}
