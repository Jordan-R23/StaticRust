'use client'

import { CircleAlert, FolderOpen, ListTree, Loader2, Upload, X } from 'lucide-react'
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type MouseEvent,
  type ReactNode,
} from 'react'
import { reportBaseName, reportHtml, reportMarkdown } from '@/lib/pe/export-report'
import { formatInt, SEVERITY_STYLE, shortHash, totalIocs } from '@/lib/pe/format'
import { normalizeReport } from '@/lib/pe/normalize'
import { formatOpened, isAbsolutePath, loadRecent, rememberReport, type RecentFile } from '@/lib/pe/recent'
import { downloadText, fetchXrefs, reopenPath } from '@/lib/pe/session'
import type { PeReport, Section, Severity } from '@/lib/pe/types'
import { cn } from '@/lib/utils'
import { ExportsView } from './exports-view'
import { FormatMenu, FormatPad } from './format-pad'
import { FlaggedView, flaggedTargets, type FlaggedTarget } from './flagged-view'
import { FindingsView } from './findings-view'
import { GlobalSearch } from './global-search'
import { HeadersView } from './headers-view'
import { ImportsView } from './imports-view'
import { IocsView } from './iocs-view'
import { NAV_ITEMS, type ViewId } from './nav'
import { OverviewView } from './overview-view'
import { PackersView } from './packers-view'
import { ViewHeader } from './primitives'
import { RawView } from './raw-view'
import { ReputationView, useReputation } from './reputation-view'
import { ResourcesView } from './resources-view'
import { SectionsView, type ApiFocus } from './sections-view'
import { SignatureView } from './signature-view'
import { StringsView } from './strings-view'
import { WindowFrame } from './window-frame'

interface LoadedReport {
  raw: unknown
  report: PeReport
  source: string
}

interface NavCount {
  text: string
  tone?: Severity
}

const SEVERITY_ORDER: readonly Severity[] = ['high', 'medium', 'low', 'info']
const MAX_FILE_BYTES = 256 * 1024 * 1024
const X86_ONLY = 'Disassembly is shown only for x86 and x64.'

function sectionAt(sections: Section[], rva: number): Section | undefined {
  return sections.find(
    (section) =>
      section.raw_size > 0 && rva >= section.virtual_address && rva < section.virtual_address + section.raw_size,
  )
}

function offsetIn(section: Section, fileOffset: number | undefined, rva: number): number {
  if (
    fileOffset != null &&
    fileOffset >= section.raw_offset &&
    fileOffset < section.raw_offset + section.raw_size
  ) {
    return fileOffset
  }
  return section.raw_offset + (rva - section.virtual_address)
}

export function PeInspector() {
  const [loaded, setLoaded] = useState<LoadedReport | null>(null)
  const [sessionReady, setSessionReady] = useState(false)
  const [view, setView] = useState<ViewId>('overview')
  const [sectionVa, setSectionVa] = useState<number | null>(null)
  const [apiFocus, setApiFocus] = useState<ApiFocus | null>(null)
  const [locating, setLocating] = useState(false)
  const [locateError, setLocateError] = useState<string | null>(null)
  const [formatMenu, setFormatMenu] = useState<{ x: number; y: number; text: string } | null>(null)
  const [formatPad, setFormatPad] = useState<{ text: string; x: number; y: number } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [dragging, setDragging] = useState(false)
  const [busy, setBusy] = useState(false)
  const [recent, setRecent] = useState<RecentFile[]>([])

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const response = await fetch('/api/session')
        if (!response.ok) return
        const payload: unknown = await response.json()
        if (!payload || typeof payload !== 'object' || !('report' in payload)) return
        const report = (payload as { report?: unknown }).report
        if (report == null || cancelled) return
        const next = normalizeReport(report)
        setRecent(rememberReport(next))
        setSectionVa(null)
        setApiFocus(null)
        setLocateError(null)
        setLoaded({ raw: report, report: next, source: next.file_name || 'file' })
        setError(null)
      } catch {
      } finally {
        if (!cancelled) setSessionReady(true)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [])

  const fileInputRef = useRef<HTMLInputElement>(null)
  const mainRef = useRef<HTMLDivElement>(null)
  const dragDepth = useRef(0)
  const locatingRef = useRef(false)
  const focusToken = useRef(0)

  const report = loaded?.report
  const reputation = useReputation(report?.sha256 ?? '')

  useEffect(() => {
    setRecent(loadRecent())
  }, [loaded])

  const counts = useMemo<Partial<Record<ViewId, NavCount>>>(() => {
    if (!report) return {}
    const map: Partial<Record<ViewId, NavCount>> = {}
    map.sections = { text: String(report.sections.length) }
    const importTotal = report.imports?.reduce((sum, dll) => sum + dll.functions.length, 0)
    const delayTotal = report.delay_imports?.reduce((sum, dll) => sum + dll.functions.length, 0) ?? 0
    if (importTotal !== undefined || delayTotal > 0) {
      const base = importTotal ?? 0
      map.imports = { text: delayTotal > 0 ? `${base}+${delayTotal}` : String(base) }
      const flagged = [...(report.imports ?? []), ...(report.delay_imports ?? [])].flatMap((dll) =>
        dll.functions.filter((fn) => fn.suspicious),
      )
      const tone = SEVERITY_ORDER.find((item) => flagged.some((fn) => fn.suspicious?.severity === item))
      map.flagged = { text: String(flagged.length), tone }
    }
    if (report.resources) map.resources = { text: String(report.resources.count) }
    if (report.signature?.present) map.signature = { text: 'yes' }
    if (report.exports) map.exports = { text: String(report.exports.length) }
    if (report.strings) {
      map.strings = {
        text: report.strings_truncated ? `${report.strings.length}+` : String(report.strings.length),
      }
    }
    if (report.iocs) map.iocs = { text: String(totalIocs(report.iocs)) }
    if (report.findings) {
      const tone = SEVERITY_ORDER.find((severity) =>
        report.findings?.some((finding) => finding.severity === severity),
      )
      map.findings = { text: String(report.findings.length), tone }
    }
    if (report.packers) map.packers = { text: String(report.packers.length) }
    return map
  }, [report])

  const go = useCallback((next: ViewId) => {
    setView(next)
    mainRef.current?.scrollTo({ top: 0 })
    mainRef.current?.focus({ preventScroll: true })
  }, [])

  const inspectSection = useCallback((virtualAddress: number) => {
    setApiFocus(null)
    setLocateError(null)
    setSectionVa(virtualAddress)
    setView('sections')
  }, [])

  const locateApi = useCallback(
    async (target: FlaggedTarget) => {
      if (target.rva == null || !report || locatingRef.current) return
      locatingRef.current = true
      setLocating(true)
      setLocateError(null)
      try {
        const catalog = flaggedTargets(report)
        const apiIndex = catalog.findIndex(
          (item) => item.dll === target.dll && item.name === target.name && item.rva === target.rva,
        )
        const result = await fetchXrefs(target.rva)
        const sites = result.sites.flatMap((site) => {
          const section = sectionAt(report.sections, site.rva)
          if (!section) return []
          return [
            {
              section: section.name,
              rva: site.rva,
              fileOffset: offsetIn(section, site.fileOffset, site.rva),
              text: site.text,
              sectionVa: section.virtual_address,
            },
          ]
        })
        focusToken.current += 1
        if (sites.length > 0) {
          const first = sites[0]
          if (!first) return
          setApiFocus({
            label: `${target.dll}!${target.name}`,
            truncated: result.truncated,
            sites,
            index: 0,
            apiIndex,
            token: focusToken.current,
          })
          setSectionVa(first.sectionVa)
          setView('sections')
          return
        }
        const slot = sectionAt(report.sections, target.rva)
        if (!slot) {
          setLocateError(result.note ?? 'No executable instruction refers to this import slot.')
          return
        }
        const note =
          result.note === X86_ONLY
            ? result.note
            : result.truncated
              ? 'No use was found before the scan stopped. Showing the import slot.'
              : 'No executable instruction refers to this import slot. Showing the import slot.'
        setApiFocus({
          label: `${target.dll}!${target.name}`,
          note,
          truncated: result.truncated,
          sites: [],
          index: 0,
          apiIndex,
          token: focusToken.current,
          slot: { sectionVa: slot.virtual_address, fileOffset: offsetIn(slot, target.fileOffset, target.rva) },
        })
        setSectionVa(slot.virtual_address)
        setView('sections')
      } catch (err) {
        setLocateError(err instanceof Error ? err.message : 'Could not find uses of that API.')
      } finally {
        locatingRef.current = false
        setLocating(false)
      }
    },
    [report],
  )

  const selectUse = useCallback(
    (index: number) => {
      if (!apiFocus || apiFocus.sites.length === 0) return
      const next = Math.min(Math.max(index, 0), apiFocus.sites.length - 1)
      const site = apiFocus.sites[next]
      if (!site) return
      setApiFocus({ ...apiFocus, index: next })
      setSectionVa(site.sectionVa)
    },
    [apiFocus],
  )

  const selectApi = useCallback(
    (index: number) => {
      if (!report) return
      const target = flaggedTargets(report)[index]
      if (!target) return
      void locateApi(target)
    },
    [locateApi, report],
  )

  const handleFile = useCallback(
    async (file: File | null | undefined) => {
      if (!file || busy) return
      setBusy(true)
      setError(null)
      try {
        if (file.size > MAX_FILE_BYTES) {
          throw new Error('The file is larger than 256 MB.')
        }
        const parsed = isJsonReport(file) ? await readJson(file) : await inspectPe(file)
        const next = normalizeReport(parsed)
        setRecent(rememberReport(next))
        setSectionVa(null)
        setApiFocus(null)
        setLocateError(null)
        setFormatMenu(null)
        setFormatPad(null)
        setLoaded({ raw: parsed, report: next, source: file.name })
        go('overview')
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Could not read the file.')
      } finally {
        setBusy(false)
      }
    },
    [busy, go],
  )

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0]
    event.currentTarget.value = ''
    void handleFile(file)
  }

  async function openRecent(item: RecentFile) {
    if (!item.path || !isAbsolutePath(item.path)) {
      setError('Open this file again. Only a full path can be reopened.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      const parsed = await reopenPath(item.path)
      const next = normalizeReport(parsed)
      setRecent(rememberReport(next))
      setSectionVa(null)
      setApiFocus(null)
      setLocateError(null)
      setFormatMenu(null)
      setFormatPad(null)
      setLoaded({ raw: parsed, report: next, source: next.file_name || item.name })
      go('overview')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not reopen that file.')
    } finally {
      setBusy(false)
    }
  }

  function clearReport() {
    setLoaded(null)
    setSectionVa(null)
    setApiFocus(null)
    setLocateError(null)
    setFormatMenu(null)
    setFormatPad(null)
    setError(null)
    go('overview')
  }

  function onReportContextMenu(event: MouseEvent<HTMLDivElement>) {
    const target = event.target
    if (target instanceof Element && target.closest('input, textarea, select')) return
    const selected = window.getSelection()?.toString() ?? ''
    if (!selected.trim() || selected.length > 80_000) return
    event.preventDefault()
    setFormatMenu({ x: event.clientX, y: event.clientY, text: selected })
  }

  function isFileDrag(event: DragEvent<HTMLDivElement>) {
    return Array.from(event.dataTransfer?.types ?? []).includes('Files')
  }

  function onDragEnter(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return
    event.preventDefault()
    dragDepth.current += 1
    setDragging(true)
  }

  function onDragOver(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return
    event.preventDefault()
    event.dataTransfer.dropEffect = 'copy'
  }

  function onDragLeave(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return
    dragDepth.current = Math.max(0, dragDepth.current - 1)
    if (dragDepth.current === 0) setDragging(false)
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return
    event.preventDefault()
    dragDepth.current = 0
    setDragging(false)
    void handleFile(event.dataTransfer.files?.[0])
  }

  if (!sessionReady) {
    return (
      <WindowFrame>
        <div className="flex h-full items-center justify-center">
          <p className="font-mono text-sm text-muted-foreground">Loading the report…</p>
        </div>
      </WindowFrame>
    )
  }

  if (!loaded || !report) {
    return (
      <WindowFrame
        className="flex flex-col"
        onDragEnter={onDragEnter}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
      >
        <div className="flex flex-1 flex-col items-center justify-center px-6 text-center">
          <h1 className="text-xl font-semibold tracking-tight">Open a file</h1>
          <p className="mt-2 max-w-md text-sm leading-relaxed text-muted-foreground">
            Choose an .exe, .dll, .sys, or .ocx. The file is read on this machine and is never executed.
          </p>
          {error ? (
            <div
              role="alert"
              className="mt-5 flex w-full max-w-md items-start gap-3 rounded-md border border-sev-high/35 bg-sev-high/10 px-4 py-3 text-left text-sm"
            >
              <CircleAlert className="mt-0.5 size-4 shrink-0 text-sev-high" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="font-medium text-foreground">Could not open the report</p>
                <p className="mt-0.5 leading-relaxed text-muted-foreground">{error}</p>
              </div>
              <button
                type="button"
                onClick={() => setError(null)}
                aria-label="Dismiss"
                className="inline-flex size-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary"
              >
                <X className="size-4" aria-hidden="true" />
              </button>
            </div>
          ) : null}
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={busy}
            className="mt-6 inline-flex h-9 items-center gap-2 rounded-md bg-primary px-3.5 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary disabled:opacity-60"
          >
            {busy ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <FolderOpen className="size-4" aria-hidden="true" />
            )}
            {busy ? 'Analyzing…' : 'Open file'}
          </button>
          <p className="mt-3 font-mono text-xs text-faint">or drop the file on this window</p>
          {recent.length > 0 ? (
            <div className="mt-8 w-full max-w-md text-left">
              <p className="font-mono text-xs tracking-wider text-faint uppercase">Recent files</p>
              <ul className="mt-2 divide-y divide-border overflow-hidden rounded-md border border-border">
                {recent.map((item) => (
                  <li key={`${item.sha256}-${item.openedAt}`}>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void openRecent(item)}
                      className="flex w-full flex-col gap-0.5 px-3 py-2 text-left transition-colors hover:bg-accent/60 focus-visible:outline-2 focus-visible:outline-primary disabled:opacity-60"
                    >
                      <span className="truncate font-mono text-sm text-foreground">{item.name}</span>
                      <span className="truncate font-mono text-xs text-faint">
                        {item.verdict} · {shortHash(item.sha256)} · {formatOpened(item.openedAt)}
                        {item.path ? '' : ' · open again to reload'}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.exe,.dll,.sys,.ocx,application/json"
            className="sr-only"
            tabIndex={-1}
            aria-hidden="true"
            onChange={onFileChange}
          />
        </div>
        {dragging ? (
          <div
            className="pointer-events-none absolute inset-0 z-50 flex items-center justify-center bg-background/85 p-6 backdrop-blur-sm"
            aria-hidden="true"
          >
            <div className="flex flex-col items-center gap-3 rounded-lg border-2 border-dashed border-primary/60 bg-card px-10 py-8 text-center">
              <Upload className="size-6 text-primary" />
              <p className="text-sm font-medium text-foreground">Drop a PE or a JSON report</p>
              <p className="font-mono text-xs text-faint">the PE is analyzed locally and is never executed</p>
            </div>
          </div>
        ) : null}
      </WindowFrame>
    )
  }

  const plural = (count: number, singular: string, pluralForm: string) =>
    `${count} ${count === 1 ? singular : pluralForm}`
  const importCount = report.imports?.reduce((sum, dll) => sum + dll.functions.length, 0)
  const delayCount = report.delay_imports?.reduce((sum, dll) => sum + dll.functions.length, 0) ?? 0
  const statusCounts = [
    plural(report.sections.length, 'section', 'sections'),
    importCount !== undefined || delayCount > 0
      ? plural((importCount ?? 0) + delayCount, 'import', 'imports')
      : null,
    report.strings
      ? plural(report.strings.length, 'string', 'strings') + (report.strings_truncated ? '+' : '')
      : null,
    report.iocs ? plural(totalIocs(report.iocs), 'IOC', 'IOCs') : null,
    report.findings ? plural(report.findings.length, 'finding', 'findings') : null,
  ].filter((item): item is string => Boolean(item))

  let body: ReactNode
  switch (view) {
    case 'headers':
      body = <HeadersView report={report} />
      break
    case 'sections':
      body = (
        <SectionsView
          report={report}
          focusVa={sectionVa}
          apiFocus={apiFocus}
          locating={locating}
          onSelectSection={inspectSection}
          onSelectUse={selectUse}
          onSelectApi={selectApi}
        />
      )
      break
    case 'resources':
      body = <ResourcesView report={report} />
      break
    case 'imports':
      body = <ImportsView report={report} />
      break
    case 'flagged':
      body = (
        <FlaggedView report={report} onLocate={(target) => void locateApi(target)} locating={locating} locateError={locateError} />
      )
      break
    case 'exports':
      body = <ExportsView report={report} />
      break
    case 'strings':
      body = <StringsView report={report} />
      break
    case 'iocs':
      body = <IocsView report={report} />
      break
    case 'findings':
      body = <FindingsView report={report} />
      break
    case 'packers':
      body = <PackersView report={report} />
      break
    case 'signature':
      body = <SignatureView report={report} />
      break
    case 'reputation':
      body = <ReputationView sha256={report.sha256} rep={reputation} />
      break
    case 'raw':
      body = <RawView raw={loaded.raw} />
      break
    default:
      body = (
        <OverviewView
          report={report}
          onNavigate={go}
          onInspectSection={inspectSection}
          reputation={reputation.result}
          reputationBusy={reputation.busy}
        />
      )
  }

  const exportBase = reportBaseName(report.file_name)

  return (
    <WindowFrame
      className="flex overflow-hidden"
      onDragEnter={onDragEnter}
      onDragOver={onDragOver}
      onDragLeave={onDragLeave}
      onDrop={onDrop}
    >
      <aside className="hidden shrink-0 flex-col border-r border-border bg-card md:flex md:w-[60px] xl:w-60">
        <div className="flex h-14 shrink-0 items-center gap-2.5 border-b border-border px-4">
          <ListTree className="size-4 shrink-0 text-faint md:mx-auto xl:mx-0" aria-hidden="true" />
          <span className="hidden text-xs font-medium tracking-wide text-faint uppercase xl:inline">
            Sections
          </span>
        </div>

        <nav aria-label="Report sections" className="min-h-0 flex-1 overflow-y-auto px-2 py-3 xl:px-3">
          <ul className="flex flex-col gap-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon
              const active = item.id === view
              const count = counts[item.id]
              const countTone =
                count?.tone === 'high'
                  ? 'text-sev-high'
                  : count?.tone === 'medium'
                    ? 'text-sev-medium'
                    : undefined
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => go(item.id)}
                    aria-current={active ? 'page' : undefined}
                    aria-label={item.label}
                    title={item.label}
                    className={cn(
                      'group flex w-full items-center gap-3 rounded-md px-2.5 py-2 text-left text-sm transition-colors focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-primary xl:px-3',
                      active
                        ? 'bg-accent text-foreground'
                        : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
                    )}
                  >
                    <Icon
                      className={cn(
                        'size-4 shrink-0',
                        active ? 'text-primary' : 'text-faint group-hover:text-muted-foreground',
                      )}
                      aria-hidden="true"
                    />
                    <span className="hidden min-w-0 flex-1 truncate xl:inline">{item.label}</span>
                    {count ? (
                      <span
                        className={cn(
                          'hidden font-mono text-xs tabular-nums xl:inline',
                          active ? 'text-foreground/80' : 'text-faint',
                          countTone,
                        )}
                      >
                        {count.text}
                      </span>
                    ) : null}
                  </button>
                </li>
              )
            })}
          </ul>
        </nav>

      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex h-14 shrink-0 items-center gap-3 border-b border-border bg-background px-4 lg:px-6">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <span className="hidden font-mono text-xs text-faint md:inline">report /</span>
            <span className="truncate font-mono text-sm text-foreground">{report.file_name || '—'}</span>
            <span className="hidden shrink-0 items-center gap-1.5 rounded-sm border border-border bg-well px-1.5 py-0.5 font-mono text-xs text-muted-foreground sm:inline-flex">
              <span className="size-1.5 rounded-full bg-primary" aria-hidden="true" />
              local file
            </span>
          </div>

          <button
            type="button"
            onClick={() => downloadText(`${exportBase}.md`, reportMarkdown(report), 'text/markdown')}
            className="hidden h-9 items-center rounded-md border border-border bg-well px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary sm:inline-flex"
          >
            Markdown
          </button>
          <button
            type="button"
            onClick={() => downloadText(`${exportBase}.html`, reportHtml(report), 'text/html')}
            className="hidden h-9 items-center rounded-md border border-border bg-well px-2.5 font-mono text-xs text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary sm:inline-flex"
          >
            HTML
          </button>
          <button
            type="button"
            onClick={clearReport}
            className="inline-flex h-9 items-center gap-2 rounded-md border border-border bg-well px-3 text-sm text-muted-foreground transition-colors hover:border-line-strong hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            <X className="size-4" aria-hidden="true" />
            <span className="hidden sm:inline">Close report</span>
            <span className="sr-only sm:hidden">Close report</span>
          </button>

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={busy}
            className="inline-flex h-9 shrink-0 items-center gap-2 rounded-md bg-primary px-3.5 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary disabled:opacity-60"
          >
            {busy ? (
              <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            ) : (
              <FolderOpen className="size-4" aria-hidden="true" />
            )}
            {busy ? 'Analyzing…' : 'Open file'}
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.exe,.dll,.sys,.ocx,application/json"
            className="sr-only"
            tabIndex={-1}
            aria-hidden="true"
            onChange={onFileChange}
          />
        </div>

        <div className="border-b border-border bg-background px-4 py-2 lg:px-6">
          <GlobalSearch report={report} onNavigate={go} />
        </div>

        <nav
          aria-label="Report sections"
          className="flex shrink-0 gap-1 overflow-x-auto border-b border-border bg-card px-3 py-2 md:hidden"
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = item.id === view
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => go(item.id)}
                aria-current={active ? 'page' : undefined}
                className={cn(
                  'inline-flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-primary',
                  active ? 'bg-accent text-foreground' : 'text-muted-foreground hover:text-foreground',
                )}
              >
                <Icon className={cn('size-4', active ? 'text-primary' : 'text-faint')} aria-hidden="true" />
                {item.label}
              </button>
            )
          })}
        </nav>

        <div
          ref={mainRef}
          tabIndex={-1}
          onContextMenu={onReportContextMenu}
          className="min-h-0 flex-1 overflow-y-auto focus:outline-none"
        >
          <main className="mx-auto flex w-full max-w-[1400px] flex-col gap-5 px-4 py-6 lg:px-8 lg:py-7">
            {error ? (
              <div
                role="alert"
                className="flex items-start gap-3 rounded-md border border-sev-high/35 bg-sev-high/10 px-4 py-3 text-sm"
              >
                <CircleAlert className="mt-0.5 size-4 shrink-0 text-sev-high" aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <p className="font-medium text-foreground">Could not open the report</p>
                  <p className="mt-0.5 leading-relaxed text-muted-foreground">{error}</p>
                </div>
                <button
                  type="button"
                  onClick={() => setError(null)}
                  aria-label="Dismiss"
                  className="inline-flex size-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary"
                >
                  <X className="size-4" aria-hidden="true" />
                </button>
              </div>
            ) : null}

            <div key={`${loaded.source}-${view}`} className="flex flex-col gap-5">
              <ViewHeader id={view} />
              {body}
            </div>
          </main>
        </div>

        <footer className="flex h-8 shrink-0 items-center gap-4 overflow-hidden border-t border-border bg-card px-4 font-mono text-xs text-faint lg:px-6">
          <span className="truncate text-muted-foreground">{report.file_name || '—'}</span>
          <span className="hidden truncate sm:inline">sha256 {shortHash(report.sha256)}</span>
          <span className="ml-auto hidden truncate md:inline">{statusCounts.join(' · ')}</span>
          <span className="ml-auto shrink-0 text-muted-foreground md:ml-0">{formatInt(report.size)} B</span>
        </footer>
      </div>

      {formatMenu ? (
        <FormatMenu
          x={formatMenu.x}
          y={formatMenu.y}
          onClose={() => setFormatMenu(null)}
          onFormat={() => {
            setFormatPad({ text: formatMenu.text, x: formatMenu.x, y: formatMenu.y + 8 })
            setFormatMenu(null)
          }}
        />
      ) : null}
      {formatPad ? (
        <FormatPad
          text={formatPad.text}
          machine={report.headers?.coff?.machine}
          origin={{ x: formatPad.x, y: formatPad.y }}
          onClose={() => setFormatPad(null)}
        />
      ) : null}
      {dragging ? (
        <div
          className="pointer-events-none absolute inset-0 z-50 flex items-center justify-center bg-background/85 p-6 backdrop-blur-sm"
          aria-hidden="true"
        >
          <div className="flex flex-col items-center gap-3 rounded-lg border-2 border-dashed border-primary/60 bg-card px-10 py-8 text-center">
            <Upload className="size-6 text-primary" />
            <p className="text-sm font-medium text-foreground">Drop a PE or a JSON report</p>
            <p className="font-mono text-xs text-faint">the PE is analyzed locally and is never executed</p>
          </div>
        </div>
      ) : null}
    </WindowFrame>
  )
}

function isJsonReport(file: File): boolean {
  return file.name.toLowerCase().endsWith('.json') || file.type === 'application/json'
}

async function readJson(file: File): Promise<unknown> {
  try {
    return JSON.parse(await file.text()) as unknown
  } catch {
    throw new Error(`"${file.name}" is not valid JSON.`)
  }
}

async function inspectPe(file: File): Promise<unknown> {
  const response = await fetch('/api/inspect', {
    method: 'POST',
    headers: { 'X-File-Name': encodeURIComponent(file.name) },
    body: await file.arrayBuffer(),
  })
  const payload: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    const message =
      payload && typeof payload === 'object' && 'error' in payload && typeof payload.error === 'string'
        ? payload.error
        : 'Could not analyze the PE.'
    throw new Error(message)
  }
  return payload
}
