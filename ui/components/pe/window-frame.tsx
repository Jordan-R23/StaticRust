'use client'

import { Copy, Minus, Square, X } from 'lucide-react'
import { useEffect, useState, type DragEvent, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

declare global {
  interface Window {
    ipc?: { postMessage: (message: string) => void }
  }
}

function post(message: string) {
  window.ipc?.postMessage(message)
}

export function WindowFrame({
  children,
  className,
  onDragEnter,
  onDragOver,
  onDragLeave,
  onDrop,
}: {
  children: ReactNode
  className?: string
  onDragEnter?: (event: DragEvent<HTMLDivElement>) => void
  onDragOver?: (event: DragEvent<HTMLDivElement>) => void
  onDragLeave?: (event: DragEvent<HTMLDivElement>) => void
  onDrop?: (event: DragEvent<HTMLDivElement>) => void
}) {
  const [maximized, setMaximized] = useState(false)

  useEffect(() => {
    const onMove = (event: MouseEvent) => {
      post(`mousemove:${event.clientX},${event.clientY}`)
    }
    const onDown = (event: MouseEvent) => {
      const target = event.target
      if (!(target instanceof Element)) return
      if (target.closest('[data-wry-drag-region]') && event.button === 0) {
        if (event.detail === 2) {
          setMaximized((value) => !value)
          post('maximize')
        } else {
          post('drag_window')
        }
        return
      }
      post(`mousedown:${event.clientX},${event.clientY}`)
    }
    document.addEventListener('mousemove', onMove)
    document.addEventListener('mousedown', onDown)
    return () => {
      document.removeEventListener('mousemove', onMove)
      document.removeEventListener('mousedown', onDown)
    }
  }, [])

  return (
    <div className="flex h-dvh flex-col overflow-hidden border border-border bg-background text-foreground">
      <header className="flex h-9 shrink-0 items-stretch border-b border-border bg-well">
        <div
          data-wry-drag-region
          className="flex min-w-0 flex-1 items-center gap-2.5 pl-3 select-none"
        >
          <img
            src="/logo.png"
            alt=""
            className="size-5 shrink-0 rounded-[4px] border border-border object-cover"
          />
          <span className="shrink-0 text-xs font-semibold tracking-tight text-muted-foreground">
            StaticRust
          </span>
          <span className="hidden h-3.5 w-px shrink-0 bg-border sm:block" aria-hidden="true" />
          <span className="hidden truncate font-mono text-xs text-faint sm:block">static analysis</span>
        </div>
        <div className="flex shrink-0" role="group" aria-label="Window controls">
          <button
            type="button"
            aria-label="Minimize"
            title="Minimize"
            onClick={() => post('minimize')}
            className="inline-flex h-full w-10 items-center justify-center text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-primary"
          >
            <Minus className="size-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            aria-label={maximized ? 'Restore' : 'Maximize'}
            title={maximized ? 'Restore' : 'Maximize'}
            onClick={() => {
              setMaximized((value) => !value)
              post('maximize')
            }}
            className="inline-flex h-full w-10 items-center justify-center text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-primary"
          >
            {maximized ? (
              <Copy className="size-3" aria-hidden="true" />
            ) : (
              <Square className="size-3.5" aria-hidden="true" />
            )}
          </button>
          <button
            type="button"
            aria-label="Close"
            title="Close"
            onClick={() => post('close')}
            className="inline-flex h-full w-10 items-center justify-center text-muted-foreground transition-colors hover:bg-destructive hover:text-background focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-primary"
          >
            <X className="size-4" aria-hidden="true" />
          </button>
        </div>
      </header>
      <div
        className={cn('relative min-h-0 flex-1', className)}
        onDragEnter={onDragEnter}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
      >
        {children}
      </div>
    </div>
  )
}
