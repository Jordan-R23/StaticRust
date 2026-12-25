'use client'

import { useMemo, type ReactNode } from 'react'
import { formatBytes } from '@/lib/pe/format'
import { CopyButton } from './primitives'

const TOKEN_PATTERN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g

function highlightLine(line: string): ReactNode[] {
  const parts: ReactNode[] = []
  let cursor = 0
  let key = 0
  let match: RegExpExecArray | null
  TOKEN_PATTERN.lastIndex = 0

  while ((match = TOKEN_PATTERN.exec(line)) !== null) {
    if (match.index > cursor) parts.push(line.slice(cursor, match.index))

    if (match[1] !== undefined) {
      if (match[2]) {
        parts.push(
          <span key={key++} className="text-primary">
            {match[1]}
          </span>,
        )
        parts.push(
          <span key={key++} className="text-faint">
            {match[2]}
          </span>,
        )
      } else {
        parts.push(
          <span key={key++} className="text-sev-low">
            {match[1]}
          </span>,
        )
      }
    } else if (match[3] !== undefined) {
      parts.push(
        <span key={key++} className="text-sev-high">
          {match[3]}
        </span>,
      )
    } else {
      parts.push(
        <span key={key++} className="text-sev-medium">
          {match[0]}
        </span>,
      )
    }

    cursor = TOKEN_PATTERN.lastIndex
  }

  if (cursor < line.length) parts.push(line.slice(cursor))
  return parts
}

export function RawView({ raw }: { raw: unknown }) {
  const text = useMemo(() => JSON.stringify(raw, null, 2) ?? '', [raw])
  const lines = useMemo(() => text.split('\n'), [text])

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="font-mono text-xs text-faint">
          {lines.length} lines · {formatBytes(text.length)}
        </p>
        <CopyButton value={text} label="Copy JSON" variant="button" />
      </div>
      <div className="overflow-hidden rounded-lg border border-border bg-well">
        <div
          className="max-h-[calc(100dvh-14rem)] overflow-auto focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-primary"
          tabIndex={0}
          aria-label="Report JSON"
        >
          <pre className="min-w-max py-2 font-mono text-xs leading-6 text-muted-foreground">
            {lines.map((line, index) => (
              <div key={index} className="flex hover:bg-accent/40">
                <span
                  className="sticky left-0 w-12 shrink-0 border-r border-border bg-well pr-3 text-right text-faint select-none"
                  aria-hidden="true"
                >
                  {index + 1}
                </span>
                <code className="pr-6 pl-4">{highlightLine(line)}</code>
              </div>
            ))}
          </pre>
        </div>
      </div>
    </div>
  )
}
