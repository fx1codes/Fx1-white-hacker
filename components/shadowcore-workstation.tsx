"use client"

import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react"
import useSWR from "swr"
import {
  Bot,
  Copy,
  Download,
  MessageSquareText,
  PencilLine,
  Plus,
  RefreshCw,
  Send,
  Sparkles,
  Square,
  Trash2,
} from "lucide-react"
import { listModelsForProvider, type ProviderName } from "@/lib/ai/model-registry"
import { apiFetch, swrFetcher } from "@/lib/client-api"
import { shadowcoreStatusCopy, type ShadowcoreDashboardStatus } from "@/lib/shadowcore-dashboard"
import {
  EmptyState,
  ErrorNote,
  Notice,
  StatusBadge,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
  type Tone,
} from "@/components/ui/primitives"

type ConversationSummary = { id: string; title: string; createdAt: string; updatedAt: string; messageCount: number }
type StoredMessage = {
  id: string
  role: "user" | "assistant"
  content: string
  backend?: string | null
  provider?: string | null
  model?: string | null
  requestId?: string | null
  createdAt: string
}
type ConversationDetail = ConversationSummary & { messages: StoredMessage[] }

type UiMessage = StoredMessage & { pending?: boolean; error?: boolean }

type ChatResponse = {
  content?: string
  provider?: string
  model?: string
  backend?: string
  requestId?: string
  interactionId?: string
  shadowcoreState?: string
}

type Engine = "shadowcore" | ProviderName

type SpeechRecognitionResultLike = { 0: { transcript: string }; isFinal: boolean }
type SpeechRecognitionLike = {
  lang: string
  interimResults: boolean
  maxAlternatives: number
  onresult: ((event: { results: ArrayLike<SpeechRecognitionResultLike> }) => void) | null
  onerror: ((event?: { error?: string }) => void) | null
  onend: (() => void) | null
  start(): void
  stop(): void
}
type SpeechWindow = Window & {
  SpeechRecognition?: new () => SpeechRecognitionLike
  webkitSpeechRecognition?: new () => SpeechRecognitionLike
}

const statusTone: Record<ShadowcoreDashboardStatus["state"], Tone> = {
  loading: "neutral",
  verified: "ok",
  stale: "warn",
  not_configured: "neutral",
  authentication_failed: "danger",
  service_unavailable: "warn",
  error: "danger",
}

let localSequence = 0
function localId(prefix: string) {
  localSequence += 1
  return `${prefix}-${localSequence}`
}

function renderText(content: string) {
  const parts = content.split(/```/)
  return parts.map((part, index) => {
    if (index % 2 === 1) {
      const [firstLine, ...rest] = part.split("\n")
      const hasLanguage = /^[a-zA-Z0-9_+-]{1,20}$/.test(firstLine.trim())
      const code = hasLanguage ? rest.join("\n") : part
      return (
        <pre key={index} className="fx-scroll mt-2 overflow-x-auto rounded-lg border border-line bg-background p-3 font-mono text-xs leading-5 text-accent-strong">
          {code}
        </pre>
      )
    }
    return part ? (
      <p key={index} className="whitespace-pre-wrap text-sm leading-6 text-foreground">
        {part}
      </p>
    ) : null
  })
}

export function ShadowcoreWorkstation({ status }: { status: ShadowcoreDashboardStatus }) {
  const { data: listData, mutate: mutateList } = useSWR<{ conversations: ConversationSummary[] }>("/api/conversations", swrFetcher)
  const { data: providerData } = useSWR<{ shadowcoreState: string }>("/api/providers", swrFetcher)

  // null = follow the newest conversation, "" = an explicit unsaved conversation.
  const [selectedId, setSelectedId] = useState<string | null>(null)
  // Local view over the active conversation, used for optimistic updates and live runs.
  const [live, setLive] = useState<{ messages: UiMessage[] } | null>(null)
  const conversations = useMemo(() => listData?.conversations ?? [], [listData])
  const effectiveId = selectedId === null ? (conversations[0]?.id ?? null) : selectedId === "" ? null : selectedId
  const activeConversation = conversations.find((item) => item.id === effectiveId) ?? null

  const { data: detailData, mutate: mutateDetail } = useSWR<{ conversation: ConversationDetail }>(
    effectiveId ? `/api/conversations/${effectiveId}` : null,
    swrFetcher,
  )

  const messages: UiMessage[] = live
    ? live.messages
    : (detailData?.conversation.messages ?? []).map((message) => ({ ...message }))

  const [input, setInput] = useState("")
  const [engine, setEngine] = useState<Engine>("shadowcore")
  const [model, setModel] = useState<string>("gpt-4o-mini")
  const [pending, setPending] = useState(false)
  const [notice, setNotice] = useState("")
  const [error, setError] = useState("")
  const [lastRequest, setLastRequest] = useState<string | null>(null)
  const [recording, setRecording] = useState(false)
  const [speaking, setSpeaking] = useState(false)
  const abortRef = useRef<AbortController | null>(null)
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null)
  const scrollRef = useRef<HTMLDivElement>(null)

  const models = useMemo(() => (engine === "shadowcore" ? [] : listModelsForProvider(engine)), [engine])
  const verified = status.state === "verified"
  const statusCopy = shadowcoreStatusCopy[status.state]

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" })
  }, [messages, pending])

  useEffect(() => () => {
    abortRef.current?.abort()
    recognitionRef.current?.stop()
    if (typeof window !== "undefined" && "speechSynthesis" in window) window.speechSynthesis.cancel()
  }, [])

  const selectConversation = (id: string) => {
    setSelectedId(id)
    setLive(null)
    setError("")
    setNotice("")
  }

  const newConversation = () => {
    setSelectedId("")
    setLive({ messages: [] })
    setError("")
    setNotice("Send the first message to start a saved conversation.")
  }

  const changeEngine = (next: Engine) => {
    setEngine(next)
    if (next !== "shadowcore") {
      const first = listModelsForProvider(next)[0]?.id
      if (first) setModel(first)
    }
  }

  async function execute(
    history: Array<{ role: "user" | "assistant"; content: string }>,
    options: { persistUser: boolean; base: UiMessage[]; userText: string },
  ) {
    setError("")
    setNotice("")
    setPending(true)
    const controller = new AbortController()
    abortRef.current = controller
    const pendingId = localId("pending")
    setLive({
      messages: [
        ...options.base,
        { id: pendingId, role: "assistant", content: "Waiting for the intelligence engine…", createdAt: new Date().toISOString(), pending: true },
      ],
    })

    try {
      const body = engine === "shadowcore"
        ? { messages: history, provider: "auto", allowFallback: true }
        : { messages: history, provider: engine, model, localOnly: engine === "ollama", allowFallback: false }
      const response = await apiFetch<ChatResponse>("/api/ai/chat", {
        method: "POST",
        body: JSON.stringify(body),
        signal: controller.signal,
      })
      if (!response.content) throw new Error("The intelligence engine returned an empty response.")

      const assistant: UiMessage = {
        id: localId("assistant"),
        role: "assistant",
        content: response.content,
        backend: response.backend ?? null,
        provider: response.provider ?? null,
        model: response.model ?? null,
        requestId: response.requestId ?? null,
        createdAt: new Date().toISOString(),
      }
      setLive({ messages: [...options.base, assistant] })
      setNotice(
        response.backend === "shadowcore"
          ? "Answered by SHADOWCORE BRAIN through the signed service connection."
          : `SHADOWCORE BRAIN state: ${response.shadowcoreState ?? "unavailable"}. Answered by the WHITE HACKER fallback provider ${response.provider ?? "unknown"}/${response.model ?? "unknown"}.`,
      )

      const toSave = [
        ...(options.persistUser ? [{ role: "user", content: options.userText }] : []),
        {
          role: "assistant",
          content: assistant.content,
          backend: response.backend ?? null,
          provider: response.provider ?? null,
          model: response.model ?? null,
          requestId: response.requestId ?? null,
        },
      ]
      try {
        let conversationId = effectiveId
        if (!conversationId) {
          const created = await apiFetch<{ conversation: ConversationSummary }>("/api/conversations", {
            method: "POST",
            body: JSON.stringify({ title: options.userText.slice(0, 60) }),
          })
          conversationId = created.conversation.id
          setSelectedId(conversationId)
        }
        await apiFetch(`/api/conversations/${conversationId}/messages`, {
          method: "POST",
          body: JSON.stringify({ messages: toSave }),
        })
        await mutateDetail()
        await mutateList()
      } catch {
        setNotice("The reply was returned but could not be saved to conversation history.")
      }
    } catch (caught) {
      const aborted = controller.signal.aborted || (caught instanceof Error && caught.name === "AbortError")
      const message = aborted
        ? "Request cancelled by the operator before the engine replied."
        : caught instanceof Error ? caught.message : "Request failed."
      setLive({
        messages: [
          ...options.base,
          { id: localId(aborted ? "cancelled" : "error"), role: "assistant", content: message, createdAt: new Date().toISOString(), error: true },
        ],
      })
      if (!aborted) setError(message)
    } finally {
      abortRef.current = null
      setPending(false)
    }
  }

  async function send(text: string) {
    const trimmed = text.trim()
    if (!trimmed || pending) return
    const userMessage: UiMessage = { id: localId("user"), role: "user", content: trimmed, createdAt: new Date().toISOString() }
    const base: UiMessage[] = [...messages.filter((message) => !message.error && !message.pending), userMessage]
    setLive({ messages: base })
    setInput("")
    setLastRequest(trimmed)
    const history = base.map(({ role, content }) => ({ role, content })).slice(-20)
    await execute(history, { persistUser: true, base, userText: trimmed })
  }

  async function retry() {
    if (!lastRequest || pending) return
    const base = messages.filter((message) => !message.error && !message.pending)
    if (base.at(-1)?.content !== lastRequest) {
      base.push({ id: localId("user"), role: "user", content: lastRequest, createdAt: new Date().toISOString() })
    }
    setLive({ messages: base })
    const history = base.map(({ role, content }) => ({ role, content })).slice(-20)
    await execute(history, { persistUser: false, base, userText: lastRequest })
  }

  const cancel = () => {
    abortRef.current?.abort()
  }

  const handleComposerKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key !== "Enter" || event.shiftKey) return
    if (event.nativeEvent.isComposing || event.keyCode === 229) return
    event.preventDefault()
    void send(input)
  }

  const startVoiceInput = () => {
    const speechWindow = window as SpeechWindow
    const Recognition = speechWindow.SpeechRecognition ?? speechWindow.webkitSpeechRecognition
    if (!Recognition) {
      setNotice("Voice input is not supported by this browser. Use text input.")
      return
    }
    const recognition = new Recognition()
    recognition.lang = navigator.language || "en-US"
    recognition.interimResults = false
    recognition.maxAlternatives = 1
    recognition.onresult = (event) => {
      const transcript = Array.from(event.results).filter((item) => item.isFinal).map((item) => item[0].transcript).join(" ").slice(0, 4000)
      if (transcript) setInput(transcript)
      setNotice(transcript ? "Transcript ready. Review it and send when you are satisfied." : "No speech was recognised.")
    }
    recognition.onerror = (event) => {
      const denied = event?.error === "not-allowed" || event?.error === "service-not-allowed"
      setNotice(denied ? "Microphone permission denied. Allow it in the browser or use text input." : "Browser speech recognition failed; use text input.")
    }
    recognition.onend = () => { setRecording(false); recognitionRef.current = null }
    recognitionRef.current = recognition
    setRecording(true)
    setNotice("Listening in this browser tab.")
    try {
      recognition.start()
    } catch {
      recognitionRef.current = null
      setRecording(false)
      setNotice("The browser could not start speech recognition.")
    }
  }

  const speak = (text: string) => {
    if (!("speechSynthesis" in window)) {
      setNotice("Speech output is not supported by this browser.")
      return
    }
    window.speechSynthesis.cancel()
    const utterance = new SpeechSynthesisUtterance(text)
    utterance.onstart = () => setSpeaking(true)
    utterance.onend = () => setSpeaking(false)
    utterance.onerror = () => setSpeaking(false)
    window.speechSynthesis.speak(utterance)
  }

  const stopAudio = () => {
    recognitionRef.current?.stop()
    recognitionRef.current = null
    setRecording(false)
    if ("speechSynthesis" in window) window.speechSynthesis.cancel()
    setSpeaking(false)
  }

  async function renameActive() {
    if (!activeConversation) return
    const title = window.prompt("Rename conversation", activeConversation.title)
    if (!title?.trim()) return
    try {
      await apiFetch(`/api/conversations/${activeConversation.id}`, { method: "PATCH", body: JSON.stringify({ title: title.trim() }) })
      await mutateList()
      await mutateDetail()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Rename failed.")
    }
  }

  async function deleteActive() {
    if (!activeConversation) return
    if (!window.confirm("Delete this conversation and its saved messages?")) return
    try {
      await apiFetch(`/api/conversations/${activeConversation.id}`, { method: "DELETE" })
      setSelectedId(null)
      setLive(null)
      await mutateList()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Delete failed.")
    }
  }

  const downloadTranscript = () => {
    if (messages.length === 0) return
    const transcript = messages.map((message) => `${message.role.toUpperCase()} ${new Date(message.createdAt).toLocaleString()}\n${message.content}`).join("\n\n---\n\n")
    const blob = new Blob([transcript], { type: "text/plain;charset=utf-8" })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement("a")
    anchor.href = url
    anchor.download = `${(activeConversation?.title ?? "shadowcore-conversation").toLowerCase().replace(/[^a-z0-9]+/g, "-")}.txt`
    anchor.click()
    URL.revokeObjectURL(url)
  }

  const lastAssistant = [...messages].reverse().find((message) => message.role === "assistant" && !message.error && !message.pending)

  return (
    <div className="grid gap-5 xl:grid-cols-[290px_minmax(0,1fr)]">
      <aside className="flex flex-col gap-4">
        <section className="rounded-2xl border border-line bg-surface p-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-accent">Conversations</p>
              <p className="mt-1 text-xs text-muted">{conversations.length} saved with owner metadata</p>
            </div>
            <button type="button" onClick={newConversation} className="rounded-lg border border-line p-2 text-muted transition hover:border-accent/40 hover:text-foreground" aria-label="Start a new conversation">
              <Plus className="size-4" />
            </button>
          </div>
          <div className="fx-scroll mt-4 flex max-h-[26rem] flex-col gap-1.5 overflow-y-auto pr-1">
            {conversations.length === 0 ? (
              <p className="text-xs leading-5 text-muted">No saved conversations yet. Your first message creates one automatically.</p>
            ) : conversations.map((conversation) => (
              <button
                key={conversation.id}
                type="button"
                onClick={() => selectConversation(conversation.id)}
                aria-current={conversation.id === effectiveId ? "true" : undefined}
                className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5 text-left text-xs transition ${
                  conversation.id === effectiveId ? "border-accent/40 bg-accent/10 text-foreground" : "border-transparent text-muted hover:border-line hover:bg-surface-raised"
                }`}
              >
                <span className="min-w-0 truncate font-medium">{conversation.title}</span>
                <span className="shrink-0 font-mono text-[10px] text-muted">{conversation.messageCount}</span>
              </button>
            ))}
          </div>
        </section>

        <section className="rounded-2xl border border-line bg-surface p-4">
          <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-muted">Connection</p>
          <div className="mt-3 flex items-center justify-between gap-2">
            <span className="text-sm font-medium text-foreground">SHADOWCORE BRAIN</span>
            <StatusBadge tone={statusTone[status.state]}>{statusCopy.label}</StatusBadge>
          </div>
          <p className="mt-2 text-xs leading-5 text-muted">{statusCopy.detail}</p>
          {providerData ? <p className="mt-2 text-[10px] leading-4 text-muted">Provider check state: {providerData.shadowcoreState}</p> : null}
        </section>
      </aside>

      <section className="flex min-w-0 flex-col rounded-2xl border border-line bg-surface">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-accent">SHADOWCORE AI workstation</p>
            <h2 className="mt-1 truncate text-lg font-semibold tracking-tight text-foreground">{activeConversation?.title ?? "New conversation"}</h2>
          </div>
          <div className="flex items-center gap-1.5">
            <button type="button" onClick={() => void renameActive()} disabled={!activeConversation} className="rounded-lg border border-line p-2 text-muted transition hover:text-foreground disabled:opacity-40" aria-label="Rename conversation" title="Rename conversation">
              <PencilLine className="size-4" />
            </button>
            <button type="button" onClick={() => void deleteActive()} disabled={!activeConversation} className="rounded-lg border border-line p-2 text-muted transition hover:text-danger disabled:opacity-40" aria-label="Delete conversation" title="Delete conversation">
              <Trash2 className="size-4" />
            </button>
            <button type="button" onClick={downloadTranscript} disabled={messages.length === 0} className="rounded-lg border border-line p-2 text-muted transition hover:text-foreground disabled:opacity-40" aria-label="Download transcript" title="Download transcript">
              <Download className="size-4" />
            </button>
          </div>
        </header>

        <div className="grid gap-3 border-b border-line px-5 py-4 sm:grid-cols-2">
          <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">
            Intelligence engine
            <select value={engine} onChange={(event) => changeEngine(event.target.value as Engine)} className={inputClass}>
              <option value="shadowcore">SHADOWCORE BRAIN (signed, preferred)</option>
              <option value="openai">OpenAI (direct fallback)</option>
              <option value="anthropic">Anthropic (direct fallback)</option>
              <option value="gemini">Gemini (direct fallback)</option>
              <option value="ollama">Local model via Ollama</option>
            </select>
          </label>
          {engine === "shadowcore" ? (
            <div className="flex flex-col gap-1.5">
              <span className="text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">Model</span>
              <div className="flex min-h-[42px] items-center rounded-xl border border-line bg-background px-3 text-xs text-muted">Selected by SHADOWCORE BRAIN using its provider policy.</div>
            </div>
          ) : (
            <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">
              Model
              <select value={model} onChange={(event) => setModel(event.target.value)} className={inputClass}>
                {models.map((option) => (
                  <option key={option.id} value={option.id}>{option.label}</option>
                ))}
              </select>
            </label>
          )}
        </div>

        {!verified ? (
          <div className="border-b border-line px-5 py-3">
            <Notice tone="warn">
              SHADOWCORE Brain is not verified on this deployment ({statusCopy.label.toLowerCase()}). Requests are answered by the WHITE HACKER fallback provider and every reply is labelled with the backend that produced it.
            </Notice>
          </div>
        ) : null}

        <div ref={scrollRef} className="fx-scroll flex min-h-[20rem] flex-1 flex-col gap-4 overflow-y-auto px-5 py-5 xl:max-h-[52vh]">
          {messages.length === 0 ? (
            <EmptyState title="No messages in this conversation">
              Ask for defensive analysis, a code review, or help interpreting your own authorised evidence. SHADOWCORE BRAIN answers over the signed FX1-SERVICE-REQUEST-V1 channel when the connection is verified.
            </EmptyState>
          ) : messages.map((message) => (
            <article
              key={message.id}
              className={`rounded-2xl border p-4 ${
                message.role === "user"
                  ? "border-accent/25 bg-accent/[0.07]"
                  : message.error
                    ? "border-danger/30 bg-danger/[0.06]"
                    : "border-line bg-surface-raised"
              }`}
            >
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <span className="inline-flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.18em] text-muted">
                  {message.role === "user" ? <MessageSquareText className="size-3.5" /> : message.backend === "shadowcore" ? <Bot className="size-3.5 text-accent" /> : <Sparkles className="size-3.5 text-accent" />}
                  {message.role === "user" ? "Operator" : message.backend === "shadowcore" ? "SHADOWCORE BRAIN" : message.backend === "white-hacker-provider" ? `Fallback provider · ${message.provider ?? "unknown"}` : "System"}
                </span>
                <span className="font-mono text-[10px] text-muted">{message.pending ? "in flight" : new Date(message.createdAt).toLocaleTimeString()}</span>
              </div>
              {message.pending ? (
                <p className="text-sm text-muted" role="status" aria-live="polite">{message.content}</p>
              ) : renderText(message.content)}
              {message.role === "assistant" && !message.pending && !message.error ? (
                <footer className="mt-3 flex flex-wrap items-center gap-2 border-t border-line pt-3 text-[10px] text-muted">
                  {message.model ? <span className="font-mono">{message.provider ?? "unknown"}/{message.model}</span> : null}
                  {message.requestId ? <span className="font-mono">req {message.requestId.slice(0, 8)}</span> : null}
                  <button type="button" onClick={() => void navigator.clipboard?.writeText(message.content)} className="ml-auto inline-flex items-center gap-1 rounded-lg border border-line px-2 py-1 transition hover:text-foreground">
                    <Copy className="size-3" /> Copy
                  </button>
                  <button type="button" onClick={() => speak(message.content)} className="rounded-lg border border-line px-2 py-1 transition hover:text-foreground">Speak</button>
                </footer>
              ) : null}
            </article>
          ))}
        </div>

        <div className="border-t border-line px-5 py-4">
          {error ? <div className="mb-3"><ErrorNote>{error}</ErrorNote></div> : null}
          {notice ? <p role="status" aria-live="polite" className="mb-3 rounded-xl border border-line bg-surface-raised px-3 py-2 text-xs leading-5 text-muted">{notice}</p> : null}
          <label htmlFor="shadowcore-composer" className="sr-only">Message SHADOWCORE</label>
          <textarea
            id="shadowcore-composer"
            value={input}
            onChange={(event) => setInput(event.target.value)}
            onKeyDown={handleComposerKeyDown}
            rows={3}
            maxLength={8000}
            placeholder="Describe the authorised scope, evidence and the outcome you need…"
            className={`${inputClass} resize-y font-normal`}
          />
          <div className="mt-3 flex flex-wrap items-center gap-2">
            {pending ? (
              <button type="button" onClick={cancel} className={secondaryButtonClass}>
                <Square className="size-4" /> Cancel request
              </button>
            ) : (
              <button type="button" onClick={() => void send(input)} disabled={!input.trim()} className={primaryButtonClass}>
                <Send className="size-4" /> Send
              </button>
            )}
            {lastRequest && !pending ? (
              <button type="button" onClick={() => void retry()} className={secondaryButtonClass}>
                <RefreshCw className="size-4" /> Retry last
              </button>
            ) : null}
            <button type="button" onClick={recording ? stopAudio : startVoiceInput} className={secondaryButtonClass} aria-pressed={recording}>
              {recording ? "Stop microphone" : "Voice input"}
            </button>
            {lastAssistant ? (
              <button type="button" onClick={() => speak(lastAssistant.content)} className={secondaryButtonClass}>Play last reply</button>
            ) : null}
            {speaking || recording ? (
              <button type="button" onClick={stopAudio} className={secondaryButtonClass}>Stop audio</button>
            ) : null}
          </div>
          <p className="mt-3 text-[10px] leading-4 text-muted">
            Enter sends, Shift+Enter adds a line. Requests are signed server-side with the FX1 service key and never leave this host with credentials attached.
            {" "}Image perception is unavailable: the signed BRAIN contract accepts text only.
          </p>
        </div>
      </section>
    </div>
  )
}
