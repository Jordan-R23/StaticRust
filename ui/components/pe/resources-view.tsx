'use client'

import { FolderTree } from 'lucide-react'
import { useMemo, useState } from 'react'
import { formatInt, hex } from '@/lib/pe/format'
import type { PeReport, ResourceNode } from '@/lib/pe/types'
import { ByteActions, HexText } from './byte-actions'
import { EmptyState, Panel, PanelHeader, Tag } from './primitives'

function safeResourceName(node: ResourceNode): string {
  const raw = `${node.kind || 'resource'}-${node.name || 'item'}.bin`
  const clean = raw.replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 80)
  return clean || 'resource.bin'
}

function ResourceLeaf({ node }: { node: ResourceNode }) {
  return (
    <li className="flex flex-col gap-2 px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-sm break-all text-foreground">{node.path || node.name || node.kind}</span>
        <Tag>{node.kind}</Tag>
        {node.language != null ? <Tag>lang {hex(node.language, 4)}</Tag> : null}
      </div>
      <p className="font-mono text-xs text-faint">
        RVA {hex(node.rva, 8)} · {formatInt(node.size)} B · entropy {node.entropy.toFixed(2)}
        {node.file_offset != null ? ` · file ${hex(node.file_offset, 8)}` : ''}
      </p>
      {node.image ? (
        <img
          src={node.image}
          alt={node.path || node.kind}
          className="h-10 w-10 rounded-sm border border-border bg-well object-contain"
        />
      ) : null}
      {node.text ? (
        <pre className="max-h-40 overflow-auto rounded-md border border-border bg-well px-3 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap text-muted-foreground">
          {node.text}
        </pre>
      ) : node.preview_hex ? (
        <HexText hex={node.preview_hex} />
      ) : null}
      {node.file_offset != null && node.size > 0 ? (
        <ByteActions offset={node.file_offset} size={node.size} filename={safeResourceName(node)} />
      ) : (
        <p className="text-xs text-faint">These bytes are not present as a file range, so they cannot be saved from here.</p>
      )}
    </li>
  )
}

export function ResourcesView({ report }: { report: PeReport }) {
  const resources = report.resources
  const [query, setQuery] = useState('')
  const leaves = useMemo(() => {
    const nodes = resources?.nodes ?? []
    const needle = query.trim().toLowerCase()
    if (!needle) return nodes
    return nodes.filter((node) =>
      `${node.path} ${node.name} ${node.kind} ${node.text ?? ''}`.toLowerCase().includes(needle),
    )
  }, [resources, query])
  if (!resources) {
    return <EmptyState title="(none)" hint="This report has no resource block." />
  }

  const version = resources.version
  const versionRows = version
    ? [
        ['File version', version.file_version],
        ['Product version', version.product_version],
        ['Company', version.company_name],
        ['Description', version.file_description],
        ['Product', version.product_name],
        ['Original filename', version.original_filename],
        ['Internal name', version.internal_name],
        ['Copyright', version.legal_copyright],
      ].filter((row): row is [string, string] => Boolean(row[1]))
    : []

  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted-foreground">
        Select text or hex, then right-click and choose Format selection. The window can be moved and closed.
      </p>
      {resources.truncated ? (
        <p className="text-sm text-muted-foreground">
          The resource walk stopped early. The tree below is capped.
        </p>
      ) : null}

      {versionRows.length > 0 ? (
        <Panel>
          <PanelHeader
            icon={<FolderTree className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title="Version info"
            meta="VS_VERSION_INFO"
          />
          <dl className="flex flex-col divide-y divide-border/70 px-4 py-1">
            {versionRows.map(([label, value]) => (
              <div key={label} className="flex items-baseline justify-between gap-4 py-2">
                <dt className="text-sm text-muted-foreground">{label}</dt>
                <dd className="min-w-0 text-right font-mono text-sm break-all text-foreground">{value}</dd>
              </div>
            ))}
          </dl>
        </Panel>
      ) : null}

      {resources.manifest ? (
        <Panel>
          <PanelHeader title="Manifest" meta="RT_MANIFEST" />
          <pre className="max-h-80 overflow-auto px-4 py-3 font-mono text-xs leading-relaxed whitespace-pre-wrap text-muted-foreground">
            {resources.manifest}
          </pre>
        </Panel>
      ) : null}

      {resources.nodes.length === 0 ? (
        <EmptyState title="(none)" hint="No resource leaves were mapped." />
      ) : (
        <Panel>
          <PanelHeader
            icon={<FolderTree className="size-4 shrink-0 text-faint" aria-hidden="true" />}
            title="Resource tree"
            meta={`${leaves.length} of ${resources.nodes.length}`}
          />
          <div className="border-b border-border px-4 py-3">
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Filter by name, kind, or text"
              className="h-8 w-full rounded-md border border-border bg-well px-2 font-mono text-xs text-foreground focus-visible:outline-2 focus-visible:outline-primary"
            />
          </div>
          {leaves.length === 0 ? (
            <p className="px-4 py-8 text-center text-sm text-muted-foreground">No resource matches that filter.</p>
          ) : (
            <ul className="max-h-[32rem] divide-y divide-border/70 overflow-y-auto">
              {leaves.map((node, index) => (
                <ResourceLeaf key={`${node.path}-${index}`} node={node} />
              ))}
            </ul>
          )}
        </Panel>
      )}
    </div>
  )
}
