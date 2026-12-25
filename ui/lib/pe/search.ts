import type { ImportDll, PeReport } from './types'

export type SearchView = 'imports' | 'flagged' | 'exports' | 'strings' | 'resources'

export interface SearchHit {
  id: string
  view: SearchView
  kind: string
  label: string
  detail: string
}

const PER_KIND = 12
const MAX_HITS = 40

function clip(value: string, max = 96): string {
  const clean = value.replace(/\s+/g, ' ').trim()
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean
}

function pushImport(hits: SearchHit[], dlls: ImportDll[] | undefined, kind: string, needle: string) {
  let kept = 0
  for (const dll of dlls ?? []) {
    for (const fn of dll.functions) {
      if (kept >= PER_KIND) return
      const name = fn.name ?? (fn.ordinal != null ? `ordinal ${fn.ordinal}` : '(ordinal)')
      const haystack = [dll.name, name, fn.suspicious?.class ?? '', fn.suspicious?.mitre ?? '', fn.suspicious?.reason ?? '']
        .join(' ')
        .toLowerCase()
      if (!haystack.includes(needle)) continue
      const flagged = fn.suspicious != null
      hits.push({
        id: `${kind}-${dll.name}-${name}-${kept}`,
        view: flagged ? 'flagged' : 'imports',
        kind: flagged ? 'flagged' : kind,
        label: `${dll.name}!${name}`,
        detail: fn.suspicious?.mitre || fn.suspicious?.class || '',
      })
      kept += 1
    }
  }
}

export function searchReport(report: PeReport, query: string): SearchHit[] {
  const needle = query.trim().toLowerCase()
  if (needle.length < 2) return []
  const hits: SearchHit[] = []

  pushImport(hits, report.imports, 'import', needle)
  pushImport(hits, report.delay_imports, 'delay-load', needle)

  let exportsKept = 0
  for (const entry of report.exports ?? []) {
    if (exportsKept >= PER_KIND) break
    const name = entry.name ?? (entry.ordinal != null ? `ordinal ${entry.ordinal}` : '')
    if (!name.toLowerCase().includes(needle)) continue
    hits.push({
      id: `export-${name}-${exportsKept}`,
      view: 'exports',
      kind: 'export',
      label: name,
      detail: `ordinal ${entry.ordinal ?? '—'}`,
    })
    exportsKept += 1
  }

  let resourcesKept = 0
  const resources = report.resources
  if (resources) {
    const versionText = resources.version ? Object.values(resources.version).filter(Boolean).join(' ') : ''
    if (versionText.toLowerCase().includes(needle) && resourcesKept < PER_KIND) {
      hits.push({
        id: 'resource-version',
        view: 'resources',
        kind: 'version',
        label: 'Version info',
        detail: clip(versionText),
      })
      resourcesKept += 1
    }
    if (resources.manifest?.toLowerCase().includes(needle) && resourcesKept < PER_KIND) {
      hits.push({
        id: 'resource-manifest',
        view: 'resources',
        kind: 'manifest',
        label: 'Manifest',
        detail: clip(resources.manifest),
      })
      resourcesKept += 1
    }
    for (const node of resources.nodes) {
      if (resourcesKept >= PER_KIND) break
      const haystack = [node.path, node.kind, node.name, node.type_name, node.text ?? ''].join(' ').toLowerCase()
      if (!haystack.includes(needle)) continue
      hits.push({
        id: `resource-${node.path}-${resourcesKept}`,
        view: 'resources',
        kind: node.kind || 'resource',
        label: node.path || node.name || node.kind,
        detail: clip(node.text || `${node.size} B`),
      })
      resourcesKept += 1
    }
  }

  let stringsKept = 0
  for (const item of report.strings ?? []) {
    if (stringsKept >= PER_KIND) break
    if (!item.value.toLowerCase().includes(needle)) continue
    hits.push({
      id: `string-${item.offset}-${stringsKept}`,
      view: 'strings',
      kind: item.encoding || 'string',
      label: clip(item.value),
      detail: `offset ${item.offset}`,
    })
    stringsKept += 1
  }

  return hits.slice(0, MAX_HITS)
}
