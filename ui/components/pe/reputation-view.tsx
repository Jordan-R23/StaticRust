'use client'

import { Loader2, Search } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { checkReputation, type ReputationPayload } from '@/lib/pe/session'
import { EmptyState, Panel, PanelHeader, Tag } from './primitives'

const VT_KEY = 'staticrust.vtKey'
const MB_KEY = 'staticrust.mbKey'
const AUTO_KEY = 'staticrust.autoCheck'

export interface ReputationState {
  result: ReputationPayload | null
  busy: boolean
  error: string | null
  run: (vtKey: string, mbKey: string) => Promise<void>
}

function readFlag(key: string): string {
  try {
    return localStorage.getItem(key) ?? ''
  } catch {
    return ''
  }
}

function writeFlag(key: string, value: string) {
  try {
    localStorage.setItem(key, value)
  } catch {}
}

export function useReputation(sha256: string): ReputationState {
  const [result, setResult] = useState<ReputationPayload | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const run = useCallback(
    async (vtKey: string, mbKey: string) => {
      if (!sha256) return
      setBusy(true)
      setError(null)
      try {
        setResult(await checkReputation(sha256, vtKey.trim(), mbKey.trim()))
      } catch (err) {
        setResult(null)
        setError(err instanceof Error ? err.message : 'The reputation lookup failed.')
      } finally {
        setBusy(false)
      }
    },
    [sha256],
  )

  useEffect(() => {
    setResult(null)
    setError(null)
    if (!sha256) return
    if (readFlag(AUTO_KEY) !== '1') return
    const vtKey = readFlag(VT_KEY).trim()
    const mbKey = readFlag(MB_KEY).trim()
    if (!vtKey && !mbKey) return
    let cancelled = false
    setBusy(true)
    void checkReputation(sha256, vtKey, mbKey)
      .then((payload) => {
        if (!cancelled) setResult(payload)
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'The reputation lookup failed.')
      })
      .finally(() => {
        if (!cancelled) setBusy(false)
      })
    return () => {
      cancelled = true
    }
  }, [sha256])

  return { result, busy, error, run }
}

function StatusLine({ status, detail }: { status: string; detail?: string }) {
  return (
    <p className="text-sm leading-relaxed text-muted-foreground">
      <span className="font-mono text-xs text-foreground">{status}</span>
      {detail ? ` — ${detail}` : ''}
    </p>
  )
}

export function ReputationView({ sha256, rep }: { sha256: string; rep: ReputationState }) {
  const [vtKey, setVtKey] = useState('')
  const [mbKey, setMbKey] = useState('')
  const [auto, setAuto] = useState(false)

  useEffect(() => {
    setVtKey(readFlag(VT_KEY))
    setMbKey(readFlag(MB_KEY))
    setAuto(readFlag(AUTO_KEY) === '1')
  }, [])

  if (!sha256) {
    return <EmptyState title="(none)" hint="This report has no SHA-256 to look up." />
  }

  const vt = rep.result?.vt
  const mb = rep.result?.malwarebazaar

  return (
    <div className="flex flex-col gap-4">
      <Panel>
        <PanelHeader
          icon={<Search className="size-4 shrink-0 text-faint" aria-hidden="true" />}
          title="Hash lookup"
          meta="not an upload"
        />
        <div className="flex flex-col gap-4 px-4 py-4">
          <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">
            StaticRust sends the SHA-256 and your API key. It does not upload the file and it does not execute it. Keys stay in this browser.
          </p>
          <label className="flex max-w-xl flex-col gap-1.5">
            <span className="font-mono text-xs text-faint">VirusTotal API key</span>
            <input
              type="password"
              autoComplete="off"
              value={vtKey}
              onChange={(event) => {
                setVtKey(event.target.value)
                writeFlag(VT_KEY, event.target.value)
              }}
              className="h-9 rounded-md border border-border bg-well px-3 font-mono text-sm text-foreground focus-visible:outline-2 focus-visible:outline-primary"
            />
          </label>
          <label className="flex max-w-xl flex-col gap-1.5">
            <span className="font-mono text-xs text-faint">MalwareBazaar Auth-Key (optional)</span>
            <input
              type="password"
              autoComplete="off"
              value={mbKey}
              onChange={(event) => {
                setMbKey(event.target.value)
                writeFlag(MB_KEY, event.target.value)
              }}
              className="h-9 rounded-md border border-border bg-well px-3 font-mono text-sm text-foreground focus-visible:outline-2 focus-visible:outline-primary"
            />
          </label>
          <label className="flex items-center gap-2 text-sm text-muted-foreground">
            <input
              type="checkbox"
              checked={auto}
              onChange={(event) => {
                const checked = event.target.checked
                setAuto(checked)
                writeFlag(AUTO_KEY, checked ? '1' : '0')
              }}
              className="size-4 accent-primary"
            />
            Check automatically when a file opens
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={rep.busy}
              onClick={() => void rep.run(vtKey, mbKey)}
              className="inline-flex h-9 items-center gap-2 rounded-md bg-primary px-3.5 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary disabled:opacity-60"
            >
              {rep.busy ? <Loader2 className="size-4 animate-spin" aria-hidden="true" /> : <Search className="size-4" aria-hidden="true" />}
              {rep.busy ? 'Checking…' : 'Check'}
            </button>
            <p className="font-mono text-xs break-all text-faint">{sha256}</p>
          </div>
          {rep.error ? <p className="text-sm text-sev-high">{rep.error}</p> : null}
        </div>
      </Panel>

      {vt ? (
        <Panel>
          <PanelHeader title="VirusTotal" meta={vt.status} />
          <div className="flex flex-col gap-3 px-4 py-4">
            {vt.status === 'found' ? (
              <>
                <div className="flex flex-wrap gap-1.5">
                  <Tag>{vt.malicious ?? 0} malicious</Tag>
                  <Tag>{vt.suspicious ?? 0} suspicious</Tag>
                  <Tag>{vt.undetected ?? 0} undetected</Tag>
                  <Tag>{vt.harmless ?? 0} harmless</Tag>
                </div>
                {vt.name ? <p className="font-mono text-sm break-all text-foreground">{vt.name}</p> : null}
                {vt.type ? <p className="text-sm text-muted-foreground">{vt.type}</p> : null}
              </>
            ) : (
              <StatusLine status={vt.status} detail={vt.detail} />
            )}
          </div>
        </Panel>
      ) : null}

      {mb ? (
        <Panel>
          <PanelHeader title="MalwareBazaar" meta={mb.status} />
          <div className="flex flex-col gap-3 px-4 py-4">
            {mb.status === 'found' ? (
              <>
                <p className="font-mono text-sm text-foreground">{mb.signature || 'No signature name'}</p>
                {mb.file_type ? <p className="text-sm text-muted-foreground">{mb.file_type}</p> : null}
                {mb.tags && mb.tags.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {mb.tags.map((tag) => (
                      <Tag key={tag}>{tag}</Tag>
                    ))}
                  </div>
                ) : null}
              </>
            ) : (
              <StatusLine status={mb.status} detail={mb.detail} />
            )}
          </div>
        </Panel>
      ) : null}
    </div>
  )
}
