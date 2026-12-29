import { memo, useEffect, useMemo, useRef, useState } from "react"
import { toast } from "sonner"
import { CopyIcon, PauseIcon, PlayIcon, SearchIcon, Trash2Icon } from "lucide-react"

import { ApiError, copyText, request } from "@/lib/api"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Field, FieldLabel } from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Switch } from "@/components/ui/switch"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"

type StreamStatus = "disconnected" | "connecting" | "connected" | "reconnecting"
type LevelFilter = "all" | "error" | "warn" | "info" | "debug"

const MAX_LINES = 2000
const FLUSH_MS = 80

type LogEntry = { id: number; text: string; level: Exclude<LevelFilter, "all"> }

const levelColors = {
  error: "text-destructive",
  warn: "text-warning",
  info: "text-foreground/90",
  debug: "text-muted-foreground",
}

const LogLine = memo(function LogLine({ entry }: { entry: LogEntry }) {
  return <div className={`break-all whitespace-pre-wrap ${levelColors[entry.level]}`}>{entry.text}</div>
})

function classifyLine(line: string): LogEntry["level"] {
  const lower = line.toLowerCase()
  if (lower.includes("level=error") || lower.includes(" error ")) return "error"
  if (lower.includes("level=warn") || lower.includes(" warn ")) return "warn"
  if (lower.includes("level=debug") || lower.includes(" debug ")) return "debug"
  return "info"
}

export function LogsPage() {
  const [lines, setLines] = useState<LogEntry[]>([])
  const pending = useRef<string[]>([])
  const nextId = useRef(0)
  const [streamStatus, setStreamStatus] = useState<StreamStatus>("disconnected")
  const [connected, setConnected] = useState(true)
  const [autoScroll, setAutoScroll] = useState(true)
  const [level, setLevel] = useState<LevelFilter>("all")
  const [filterText, setFilterText] = useState("")

  const outputRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!connected) {
      setStreamStatus("disconnected")
      return
    }

    const controller = new AbortController()
    const { signal } = controller
    let reconnect: ReturnType<typeof setTimeout>
    let flushTimer: ReturnType<typeof setTimeout> | undefined

    function flush() {
      flushTimer = undefined
      if (!pending.current.length || signal.aborted) return
      const batch = pending.current.slice(-MAX_LINES).map((text) => ({
        id: nextId.current++,
        text,
        level: classifyLine(text),
      }))
      pending.current = []
      setLines((prev) => prev.slice(Math.max(0, prev.length + batch.length - MAX_LINES)).concat(batch))
    }

    async function stream() {
      try {
        const res = await request("/api/logs", { signal })
        if (signal.aborted) return
        if (!res.ok || !res.body) throw new Error("Log stream unavailable")
        setStreamStatus("connected")
        // The server replays the current buffer on every new subscription.
        pending.current = []
        setLines([])
        const reader = res.body.pipeThrough(new TextDecoderStream()).getReader()
        let partial = ""
        while (!signal.aborted) {
          const { value, done } = await reader.read()
          if (done || signal.aborted) break
          const batch = (partial + value).split("\n")
          partial = batch.pop() ?? ""
          for (const line of batch) {
            if (line.startsWith("data: ")) pending.current.push(line.slice(6))
          }
          // Bound queued data even if this tab's timers are throttled.
          if (pending.current.length > 2 * MAX_LINES) pending.current = pending.current.slice(-MAX_LINES)
          if (pending.current.length && flushTimer === undefined) flushTimer = setTimeout(flush, FLUSH_MS)
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) return
      }
      if (!signal.aborted) {
        setStreamStatus("reconnecting")
        reconnect = setTimeout(stream, 3000)
      }
    }

    setStreamStatus("connecting")
    void stream()
    return () => {
      clearTimeout(reconnect)
      clearTimeout(flushTimer)
      flush() // Keep the last batch when the user disconnects.
      controller.abort()
    }
  }, [connected])

  const visibleLines = useMemo(() => {
    const q = filterText.trim().toLowerCase()
    if (!q && level === "all") return lines
    return lines.filter((line) => {
      if (level !== "all" && line.level !== level) return false
      if (q && !line.text.toLowerCase().includes(q)) return false
      return true
    })
  }, [lines, level, filterText])

  useEffect(() => {
    if (autoScroll && outputRef.current) {
      outputRef.current.scrollTop = outputRef.current.scrollHeight
    }
  }, [visibleLines, autoScroll])

  function clearLines() {
    pending.current = []
    setLines([])
  }

  async function copyVisible() {
    if (visibleLines.length === 0) return
    try {
      await copyText(visibleLines.map((line) => line.text).join("\n"))
      toast.success(`Copied ${visibleLines.length} log line(s)`)
    } catch {
      toast.error("Failed to copy logs")
    }
  }

  const badgeVariant =
    streamStatus === "connected"
      ? "success"
      : streamStatus === "connecting" || streamStatus === "reconnecting"
        ? "warning"
        : "secondary"

  return (
    <Card className="flex h-[calc(100svh-7.5rem)] min-h-[26rem] flex-col">
      <CardHeader className="shrink-0 gap-3 border-b">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2">
            <CardTitle>Live Engine Logs</CardTitle>
            <Badge variant={badgeVariant} className="capitalize">
              {streamStatus}
            </Badge>
          </div>
          <CardDescription className="tabular-nums">
            Showing {visibleLines.length} of {lines.length} buffered lines via Server-Sent Events.
          </CardDescription>
        </div>

        <CardAction className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant={connected ? "outline" : "default"}
            onClick={() => setConnected((v) => !v)}
          >
            {connected ? <PauseIcon data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
            {connected ? "Disconnect" : "Connect"}
          </Button>
          <Button variant="outline" size="sm" onClick={() => void copyVisible()} disabled={visibleLines.length === 0}>
            <CopyIcon data-icon="inline-start" />
            Copy
          </Button>
          <Button variant="ghost" size="sm" onClick={clearLines} disabled={lines.length === 0}>
            <Trash2Icon data-icon="inline-start" />
            Clear
          </Button>
        </CardAction>
      </CardHeader>

      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b bg-muted/20 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            value={[level]}
            onValueChange={(vals) => {
              const next = vals[0] as LevelFilter | undefined
              if (next) setLevel(next)
            }}
            aria-label="Filter log level"
          >
            <ToggleGroupItem value="all">All</ToggleGroupItem>
            <ToggleGroupItem value="error">Error</ToggleGroupItem>
            <ToggleGroupItem value="warn">Warn</ToggleGroupItem>
            <ToggleGroupItem value="info">Info</ToggleGroupItem>
            <ToggleGroupItem value="debug">Debug</ToggleGroupItem>
          </ToggleGroup>

          <InputGroup className="w-56">
            <InputGroupAddon>
              <SearchIcon />
            </InputGroupAddon>
            <InputGroupInput
              placeholder="Search output…"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
            />
          </InputGroup>
        </div>

        <Field orientation="horizontal" className="w-auto">
          <Switch
            id="logAutoScroll"
            checked={autoScroll}
            onCheckedChange={(v) => setAutoScroll(v === true)}
          />
          <FieldLabel htmlFor="logAutoScroll" className="font-normal">
            Auto-scroll
          </FieldLabel>
        </Field>
      </div>

      <CardContent className="min-h-0 flex-1 p-0">
        <div
          ref={outputRef}
          role="log"
          aria-live="polite"
          className="h-full overflow-y-auto bg-background/60 p-4 font-mono text-xs leading-relaxed"
        >
          {visibleLines.length === 0 ? (
            <div className="text-muted-foreground">
              {connected ? "Waiting for log output…" : "Log stream disconnected. Click Connect to resume."}
            </div>
          ) : (
            <div className="flex flex-col gap-0.5">
              {visibleLines.map((line) => <LogLine key={line.id} entry={line} />)}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  )
}
