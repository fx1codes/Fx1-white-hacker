"use client"

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react"
import {
  Camera,
  CheckCircle2,
  LogOut,
  Mic,
  MicOff,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  XCircle,
} from "lucide-react"
import {
  clearCompanionCredential,
  loadCompanionCredential,
  saveCompanionCredential,
  type CompanionCredential,
} from "@/lib/companion-vault"
import {
  ErrorNote,
  KeyValue,
  Notice,
  Panel,
  StatusBadge,
  formatDate,
  formatRelative,
  inputClass,
  primaryButtonClass,
  secondaryButtonClass,
} from "@/components/ui/primitives"

type ActionType = "ping" | "notify" | "permission_report"

type PendingAction = {
  id: string
  type: ActionType
  message: string | null
  expiresAt: string
}

type Heartbeat = {
  deviceId: string
  name: string
  status: "paired" | "authorized"
  authorized: boolean
  permissionProfile: "none" | "monitor" | "standard"
  connection: "online"
  lastSeenAt: string | null
  tokenExpiresAt: string
  pendingActions: PendingAction[]
}

type PermissionState = "unknown" | "granted" | "denied" | "unsupported"

type SpeechRecognitionResultLike = { 0: { transcript: string }; isFinal: boolean }
type SpeechRecognitionEventLike = { results: ArrayLike<SpeechRecognitionResultLike> }
type SpeechRecognitionLike = {
  lang: string
  continuous: boolean
  interimResults: boolean
  onresult: ((event: SpeechRecognitionEventLike) => void) | null
  onerror: ((event: { error?: string }) => void) | null
  onend: (() => void) | null
  start: () => void
  stop: () => void
  abort: () => void
}

const APP_VERSION = "1.0.0"

function androidVersionFromUserAgent(): string {
  const match = /Android\s+([\d.]+)/i.exec(navigator.userAgent)
  return match ? `Android ${match[1]}` : ""
}

function networkType(): "wifi" | "cellular" | "ethernet" | "unknown" {
  const connection = (navigator as Navigator & { connection?: { type?: string } }).connection
  if (connection?.type === "wifi") return "wifi"
  if (connection?.type === "cellular") return "cellular"
  if (connection?.type === "ethernet") return "ethernet"
  return "unknown"
}

function capabilityReport(voice: boolean, camera: boolean) {
  return {
    voiceInput: voice,
    cameraInput: camera,
    notifications: typeof Notification !== "undefined",
    pushRegistration: false,
  }
}

function deviceHeaders(credential: CompanionCredential): Record<string, string> {
  return {
    Accept: "application/json",
    Authorization: `Bearer ${credential.deviceToken}`,
    "X-Device-Key": credential.deviceKey,
  }
}

export function AndroidCompanion() {
  const [loading, setLoading] = useState(true)
  const [credential, setCredential] = useState<CompanionCredential | null>(null)
  const [code, setCode] = useState("")
  const [deviceKey, setDeviceKey] = useState("")
  const [enrolling, setEnrolling] = useState(false)
  const [enrollError, setEnrollError] = useState("")
  const [heartbeat, setHeartbeat] = useState<Heartbeat | null>(null)
  const [heartbeatError, setHeartbeatError] = useState("")
  const [sessionEnded, setSessionEnded] = useState("")
  const [checking, setChecking] = useState(false)
  const [actionError, setActionError] = useState("")
  const [actionBusyId, setActionBusyId] = useState<string | null>(null)
  const [actionNotice, setActionNotice] = useState("")

  const [micPermission, setMicPermission] = useState<PermissionState>("unknown")
  const [voiceSupported, setVoiceSupported] = useState(false)
  const [listening, setListening] = useState(false)
  const [transcript, setTranscript] = useState("")
  const [voiceMessage, setVoiceMessage] = useState("")
  const [voiceSending, setVoiceSending] = useState(false)

  const [cameraPermission, setCameraPermission] = useState<PermissionState>("unknown")
  const [cameraSupported, setCameraSupported] = useState(false)
  const [cameraStream, setCameraStream] = useState<MediaStream | null>(null)
  const [cameraError, setCameraError] = useState("")
  const [capturedFrame, setCapturedFrame] = useState<string | null>(null)
  const [notificationPermission, setNotificationPermission] = useState<NotificationPermission | "unsupported">("default")

  const videoRef = useRef<HTMLVideoElement>(null)
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null)
  const streamRef = useRef<MediaStream | null>(null)
  const credentialRef = useRef<CompanionCredential | null>(null)

  useEffect(() => {
    credentialRef.current = credential
  }, [credential])

  useEffect(() => {
    let cancelled = false
    const initialize = async () => {
      await Promise.resolve()
      if (cancelled) return
      const params = new URLSearchParams(window.location.search)
      const prefillCode = params.get("code")
      const prefillDevice = params.get("device")
      if (prefillCode) setCode(prefillCode.toUpperCase().slice(0, 9))
      if (prefillDevice) setDeviceKey(prefillDevice)
      const speechHolder = window as unknown as { SpeechRecognition?: unknown; webkitSpeechRecognition?: unknown }
      setVoiceSupported(Boolean(speechHolder.SpeechRecognition || speechHolder.webkitSpeechRecognition))
      setCameraSupported(Boolean(navigator.mediaDevices?.getUserMedia))
      setNotificationPermission(typeof Notification === "undefined" ? "unsupported" : Notification.permission)
      const stored = await loadCompanionCredential().catch(() => null)
      if (cancelled) return
      setCredential(stored)
      setLoading(false)
    }
    void initialize()
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (videoRef.current && cameraStream) videoRef.current.srcObject = cameraStream
  }, [cameraStream])

  useEffect(() => () => {
    recognitionRef.current?.abort()
    streamRef.current?.getTracks().forEach((track) => track.stop())
  }, [])

  const endSession = useCallback(async (message: string) => {
    streamRef.current?.getTracks().forEach((track) => track.stop())
    streamRef.current = null
    setCameraStream(null)
    recognitionRef.current?.abort()
    setListening(false)
    setCredential(null)
    setHeartbeat(null)
    setTranscript("")
    setSessionEnded(message)
    await clearCompanionCredential().catch(() => undefined)
  }, [])

  const sendHeartbeat = useCallback(async (target: CompanionCredential, quiet = false) => {
    if (!quiet) setChecking(true)
    try {
      const response = await fetch("/api/devices/heartbeat", {
        method: "POST",
        cache: "no-store",
        headers: { ...deviceHeaders(target), "Content-Type": "application/json" },
        body: JSON.stringify({
          appVersion: APP_VERSION,
          osVersion: androidVersionFromUserAgent(),
          network: networkType(),
          capabilities: capabilityReport(voiceSupported, cameraSupported),
        }),
      })
      const payload: unknown = await response.json().catch(() => null)
      if (response.status === 401 || response.status === 409) {
        await endSession("This device session ended (expired, revoked or logged out). Ask the owner for a new pairing code.")
        return
      }
      if (!response.ok || !payload || typeof payload !== "object") {
        setHeartbeatError(payload && typeof payload === "object" && "error" in payload ? String((payload as { error: unknown }).error) : "Heartbeat failed.")
        return
      }
      setHeartbeat(payload as Heartbeat)
      setHeartbeatError("")
      setSessionEnded("")
    } catch {
      if (!quiet) setHeartbeatError("WHITE HACKER could not be reached. Check your connection.")
    } finally {
      setChecking(false)
    }
  }, [endSession, voiceSupported, cameraSupported])

  useEffect(() => {
    if (!credential) return
    const firstBeat = window.setTimeout(() => void sendHeartbeat(credential), 0)
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void sendHeartbeat(credential, true)
    }, 60_000)
    const onVisible = () => {
      if (document.visibilityState === "visible") void sendHeartbeat(credential, true)
    }
    document.addEventListener("visibilitychange", onVisible)
    return () => {
      window.clearTimeout(firstBeat)
      window.clearInterval(timer)
      document.removeEventListener("visibilitychange", onVisible)
    }
  }, [credential, sendHeartbeat])

  async function enroll(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setEnrollError("")
    setSessionEnded("")
    setEnrolling(true)
    try {
      const response = await fetch("/api/devices/enroll", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          deviceKey: deviceKey.trim(),
          pairingCode: code.trim(),
          osVersion: androidVersionFromUserAgent(),
        }),
      })
      const payload: unknown = await response.json().catch(() => null)
      if (!response.ok || !payload || typeof payload !== "object") {
        const message = payload && typeof payload === "object" && "error" in payload && typeof payload.error === "string"
          ? payload.error
          : "Enrollment failed. Check the code and try again."
        setEnrollError(message)
        return
      }
      const result = payload as { deviceId: string; deviceToken: string; tokenExpiresAt: string }
      const next: CompanionCredential = {
        deviceKey: deviceKey.trim(),
        deviceToken: result.deviceToken,
        deviceId: result.deviceId,
        name: "Android device",
        tokenExpiresAt: result.tokenExpiresAt,
      }
      await saveCompanionCredential(next)
      window.history.replaceState(null, "", "/companion")
      setCode("")
      setDeviceKey("")
      setCredential(next)
    } catch {
      setEnrollError("Enrollment could not be completed. Check your connection and try again.")
    } finally {
      setEnrolling(false)
    }
  }

  async function logout() {
    const current = credentialRef.current
    setActionError("")
    let failed = false
    if (current) {
      try {
        await fetch("/api/devices/session/logout", {
          method: "POST",
          cache: "no-store",
          headers: deviceHeaders(current),
        })
      } catch {
        failed = true
      }
    }
    await endSession(failed
      ? "Logged out on this device. The server could not be told, so the old session expires on its own or can be revoked by the owner."
      : "Logged out. A new owner-issued pairing code is required to reconnect.")
  }

  async function enableMicrophone() {
    setVoiceMessage("")
    if (!navigator.mediaDevices?.getUserMedia) {
      setMicPermission("unsupported")
      setVoiceMessage("This browser does not expose microphone capture.")
      return
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true })
      stream.getTracks().forEach((track) => track.stop())
      setMicPermission("granted")
      setVoiceMessage("Microphone permission granted. Nothing is recorded until you start voice input.")
    } catch {
      setMicPermission("denied")
      setVoiceMessage("Microphone permission was not granted.")
    }
  }

  function startListening() {
    setVoiceMessage("")
    const holder = window as unknown as { SpeechRecognition?: new () => SpeechRecognitionLike; webkitSpeechRecognition?: new () => SpeechRecognitionLike }
    const Recognition = holder.SpeechRecognition ?? holder.webkitSpeechRecognition
    if (!Recognition) {
      setVoiceSupported(false)
      setVoiceMessage("Speech recognition is not available in this browser. Use Chrome on Android.")
      return
    }
    const recognition = new Recognition()
    recognition.lang = navigator.language || "en-US"
    recognition.continuous = false
    recognition.interimResults = false
    recognition.onresult = (event) => {
      const result = event.results[event.results.length - 1]
      if (result?.[0]?.transcript) {
        setTranscript(result[0].transcript.trim())
        setMicPermission("granted")
      }
    }
    recognition.onerror = (event) => {
      setVoiceMessage(event.error === "not-allowed" ? "Microphone permission was denied." : "Voice input could not be captured.")
      if (event.error === "not-allowed") setMicPermission("denied")
    }
    recognition.onend = () => setListening(false)
    recognitionRef.current = recognition
    try {
      recognition.start()
      setListening(true)
    } catch {
      setVoiceMessage("Voice input is already active.")
    }
  }

  function stopListening() {
    recognitionRef.current?.stop()
    setListening(false)
  }

  async function sendTranscript() {
    const current = credentialRef.current
    if (!current || !transcript.trim()) return
    setVoiceSending(true)
    setVoiceMessage("")
    try {
      const response = await fetch("/api/devices/voice", {
        method: "POST",
        cache: "no-store",
        headers: { ...deviceHeaders(current), "Content-Type": "application/json" },
        body: JSON.stringify({ transcript: transcript.trim() }),
      })
      const payload: unknown = await response.json().catch(() => null)
      if (!response.ok) {
        setVoiceMessage(payload && typeof payload === "object" && "error" in payload ? String((payload as { error: unknown }).error) : "Transcript could not be delivered.")
        return
      }
      setVoiceMessage("Transcript delivered to the owner's device audit history. Audio stayed on this phone.")
    } finally {
      setVoiceSending(false)
    }
  }

  async function startCamera() {
    setCameraError("")
    setCapturedFrame(null)
    if (!navigator.mediaDevices?.getUserMedia) {
      setCameraPermission("unsupported")
      return
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false })
      streamRef.current = stream
      setCameraStream(stream)
      setCameraPermission("granted")
    } catch {
      setCameraPermission("denied")
      setCameraError("Camera permission was not granted. The camera stays off.")
    }
  }

  function stopCamera() {
    streamRef.current?.getTracks().forEach((track) => track.stop())
    streamRef.current = null
    setCameraStream(null)
  }

  function captureFrame() {
    const video = videoRef.current
    if (!video || video.videoWidth === 0) return
    const canvas = document.createElement("canvas")
    canvas.width = video.videoWidth
    canvas.height = video.videoHeight
    canvas.getContext("2d")?.drawImage(video, 0, 0)
    setCapturedFrame(canvas.toDataURL("image/png"))
  }

  async function requestNotifications() {
    if (typeof Notification === "undefined") return
    const result = await Notification.requestPermission()
    setNotificationPermission(result)
  }

  function testNotification() {
    if (typeof Notification === "undefined" || Notification.permission !== "granted") return
    new Notification("WHITE HACKER", { body: "Notifications are working on this device." })
  }

  async function respondToAction(action: PendingAction, decision: "accept" | "decline") {
    const current = credentialRef.current
    if (!current) return
    setActionError("")
    setActionBusyId(action.id)
    try {
      let result: Record<string, unknown> | undefined
      if (decision === "accept") {
        if (action.type === "ping") {
          result = { acknowledged: true, clientTime: new Date().toISOString() }
        } else if (action.type === "notify") {
          if (typeof Notification === "undefined") throw new Error("Notifications are not supported on this device.")
          if (Notification.permission !== "granted") {
            const permission = await Notification.requestPermission()
            setNotificationPermission(permission)
            if (permission !== "granted") throw new Error("Notification permission is required to show this alert.")
          }
          new Notification("WHITE HACKER", { body: action.message ?? "Owner notification" })
          result = { shown: true }
        } else {
          result = {
            microphone: micPermission,
            camera: cameraPermission,
            notifications: typeof Notification === "undefined" ? "unsupported" : Notification.permission,
          }
        }
      }
      const response = await fetch("/api/devices/actions", {
        method: "POST",
        cache: "no-store",
        headers: { ...deviceHeaders(current), "Content-Type": "application/json" },
        body: JSON.stringify({ actionId: action.id, decision, ...(result ? { result } : {}) }),
      })
      const payload: unknown = await response.json().catch(() => null)
      if (!response.ok) {
        throw new Error(payload && typeof payload === "object" && "error" in payload ? String((payload as { error: unknown }).error) : "Action could not be answered.")
      }
      setActionNotice(decision === "accept" ? "Action confirmed on this device and reported to WHITE HACKER." : "Action declined on this device.")
      setHeartbeat((current) => current ? { ...current, pendingActions: current.pendingActions.filter((entry) => entry.id !== action.id) } : current)
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : "Action could not be answered.")
    } finally {
      setActionBusyId(null)
    }
  }

  if (loading) {
    return (
      <main className="mx-auto flex min-h-dvh w-full max-w-3xl items-center justify-center p-6">
        <p className="text-sm text-muted">Opening secure companion storage…</p>
      </main>
    )
  }

  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-3xl flex-col gap-5 px-4 py-6 sm:px-6 sm:py-10">
      <header className="flex items-start justify-between gap-4">
        <div>
          <p className="text-[10px] font-semibold uppercase tracking-[0.22em] text-accent">WHITE HACKER V1 · Android companion</p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-foreground">Device enrollment &amp; connectivity</h1>
          <p className="mt-1 text-xs leading-5 text-muted">A separately enrolled device for your itel Android phone. Enrollment never grants owner privileges.</p>
        </div>
        <span className="flex size-11 shrink-0 items-center justify-center rounded-2xl border border-accent/30 bg-accent/10 text-accent-strong">
          <Smartphone className="size-5" aria-hidden="true" />
        </span>
      </header>

      {sessionEnded ? <Notice tone="warn">{sessionEnded}</Notice> : null}

      {!credential ? (
        <>
          <Panel title="Enroll this Android device" description="The owner must sign in to WHITE HACKER and register the phone first. Scan the owner's QR code with the phone camera to open this page pre-filled, or type the pairing code and device key.">
            <form onSubmit={enroll} className="flex flex-col gap-3">
              <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
                Pairing code
                <input value={code} onChange={(event) => setCode(event.target.value.toUpperCase())} required autoCapitalize="characters" autoComplete="off" spellCheck={false} placeholder="ABCD-2345" className={`${inputClass} font-mono text-base tracking-[0.18em]`} />
              </label>
              <label className="flex flex-col gap-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">
                Device key
                <input value={deviceKey} onChange={(event) => setDeviceKey(event.target.value)} required autoComplete="off" spellCheck={false} placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" className={`${inputClass} font-mono text-xs`} />
              </label>
              {enrollError ? <ErrorNote>{enrollError}</ErrorNote> : null}
              <button type="submit" disabled={enrolling} className={primaryButtonClass}>
                <ShieldCheck className="size-4" /> {enrolling ? "Enrolling…" : "Enroll device"}
              </button>
              <p className="text-[11px] leading-5 text-muted">
                The pairing code expires after 10 minutes or 5 attempts and is single use. If it expires, ask the owner to issue a new code in Device management. The long-lived device credential is issued only after the code is verified and is stored encrypted on this phone — it never appears in a QR code or URL.
              </p>
            </form>
          </Panel>
          <Notice tone="neutral">
            Microphone, camera and notifications are requested only when you press their buttons. Nothing is captured in the background.
          </Notice>
        </>
      ) : (
        <>
          <Panel
            title="Connection"
            description="Heartbeats are authenticated with this device's own credential. A heartbeat runs while this page is visible, and when you return to it."
            actions={
              <button type="button" disabled={checking} onClick={() => credential && void sendHeartbeat(credential)} className={secondaryButtonClass}>
                <RefreshCw className={`size-4 ${checking ? "animate-spin" : ""}`} /> Check now
              </button>
            }
          >
            <div className="flex flex-wrap items-center gap-2">
              {heartbeat ? (
                heartbeat.authorized ? (
                  <StatusBadge tone="ok">Authorized · {heartbeat.permissionProfile}</StatusBadge>
                ) : (
                  <StatusBadge tone="warn">Connected · awaiting owner approval</StatusBadge>
                )
              ) : (
                <StatusBadge tone="neutral">Not contacted yet</StatusBadge>
              )}
              {heartbeat ? <StatusBadge tone="accent">Online</StatusBadge> : null}
            </div>
            {!heartbeat?.authorized && heartbeat ? (
              <Notice tone="warn">
                This device is paired but not authorized. Ask the owner to grant a permission profile in Device management. Until then no remote actions are delivered and voice transcripts are not accepted.
              </Notice>
            ) : null}
            {heartbeatError ? <div className="mt-3"><ErrorNote>{heartbeatError}</ErrorNote></div> : null}
            <dl className="mt-4 grid gap-3 sm:grid-cols-2">
              <KeyValue label="Device">{[credential.name !== "Android device" ? credential.name : null, androidVersionFromUserAgent() || "Android"].filter(Boolean).join(" · ")}</KeyValue>
              <KeyValue label="Device key"><span className="font-mono text-xs">{credential.deviceKey}</span></KeyValue>
              <KeyValue label="Last seen">{heartbeat?.lastSeenAt ? `${formatDate(heartbeat.lastSeenAt)} (${formatRelative(heartbeat.lastSeenAt)})` : "—"}</KeyValue>
              <KeyValue label="Session expires">{heartbeat?.tokenExpiresAt ? formatDate(heartbeat.tokenExpiresAt) : formatDate(credential.tokenExpiresAt)}</KeyValue>
            </dl>
            <div className="mt-4 flex flex-wrap gap-2">
              <button type="button" onClick={() => void logout()} className={`${secondaryButtonClass} text-danger`}>
                <LogOut className="size-4" /> Log out &amp; disconnect
              </button>
            </div>
          </Panel>

          {actionNotice ? <Notice tone="ok">{actionNotice}</Notice> : null}
          {actionError ? <ErrorNote>{actionError}</ErrorNote> : null}

          {heartbeat && heartbeat.pendingActions.length > 0 ? (
            <Panel title="Owner-approved actions" description="Each action was explicitly confirmed in WHITE HACKER by the owner. Review it here and confirm on this device before anything runs.">
              <ul className="flex flex-col gap-3">
                {heartbeat.pendingActions.map((action) => {
                  const busy = actionBusyId === action.id
                  return (
                    <li key={action.id} className="rounded-2xl border border-accent/30 bg-accent/[0.06] p-4">
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-semibold text-foreground">
                            {action.type === "ping" ? "Connectivity check (ping)" : action.type === "notify" ? "Show notification" : "Permission report"}
                          </p>
                          {action.message ? <p className="mt-1 break-words rounded-lg border border-line bg-background px-3 py-2 text-xs leading-5 text-foreground">{action.message}</p> : null}
                          <p className="mt-1 text-[11px] text-muted">Expires {formatDate(action.expiresAt)} · from the WHITE HACKER owner</p>
                        </div>
                        <ShieldAlert className="size-4 shrink-0 text-accent-strong" aria-hidden="true" />
                      </div>
                      <div className="mt-3 flex flex-wrap gap-2">
                        <button type="button" disabled={busy} onClick={() => void respondToAction(action, "accept")} className={primaryButtonClass}>
                          <CheckCircle2 className="size-4" /> {busy ? "Working…" : "Confirm on this device"}
                        </button>
                        <button type="button" disabled={busy} onClick={() => void respondToAction(action, "decline")} className={secondaryButtonClass}>
                          <XCircle className="size-4" /> Decline
                        </button>
                      </div>
                    </li>
                  )
                })}
              </ul>
            </Panel>
          ) : null}

          <Panel title="Voice input (EAR)" description="Voice is captured on this phone with the Android microphone permission. Audio never leaves the device: only a transcript you choose to send is delivered to the owner's audit history.">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={micPermission === "granted" ? "ok" : micPermission === "denied" || micPermission === "unsupported" ? "danger" : "neutral"}>
                Microphone: {micPermission}
              </StatusBadge>
              <StatusBadge tone={voiceSupported ? "accent" : "neutral"}>{voiceSupported ? "Speech recognition available" : "Speech recognition unavailable in this browser"}</StatusBadge>
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              <button type="button" onClick={() => void enableMicrophone()} className={secondaryButtonClass}>
                <Mic className="size-4" /> {micPermission === "granted" ? "Re-check microphone permission" : "Enable microphone"}
              </button>
              {!listening ? (
                <button type="button" onClick={startListening} disabled={!voiceSupported} className={primaryButtonClass}>
                  <Mic className="size-4" /> Start voice input
                </button>
              ) : (
                <button type="button" onClick={stopListening} className={secondaryButtonClass}>
                  <MicOff className="size-4" /> Stop listening
                </button>
              )}
            </div>
            {listening ? <p className="mt-3 flex items-center gap-2 text-xs font-medium text-danger" role="status"><span className="size-2 animate-pulse rounded-full bg-danger" aria-hidden="true" /> Listening… speak now. Tap Stop when finished.</p> : null}
            {voiceMessage ? <div className="mt-3"><Notice tone="neutral">{voiceMessage}</Notice></div> : null}
            {transcript ? (
              <div className="mt-4 flex flex-col gap-2">
                <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted">Transcript · kept on this device until you send it</p>
                <p className="rounded-xl border border-line bg-background px-3 py-2 text-sm leading-6 text-foreground">{transcript}</p>
                <div className="flex flex-wrap gap-2">
                  <button type="button" disabled={voiceSending} onClick={() => void sendTranscript()} className={secondaryButtonClass}>
                    {voiceSending ? "Sending…" : "Send transcript to WHITE HACKER"}
                  </button>
                  <button type="button" onClick={() => setTranscript("")} className={secondaryButtonClass}>Discard transcript</button>
                </div>
              </div>
            ) : null}
          </Panel>

          <Panel title="Camera input (EYES)" description="The camera turns on only when you press the button below, and turns off when you leave this page. Frames stay on this device and are never uploaded or logged.">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={cameraPermission === "granted" ? "ok" : cameraPermission === "denied" || cameraPermission === "unsupported" ? "danger" : "neutral"}>Camera: {cameraPermission}</StatusBadge>
              <StatusBadge tone={cameraSupported ? "accent" : "neutral"}>{cameraSupported ? "Camera capture available" : "Camera API unavailable"}</StatusBadge>
            </div>
            {cameraStream ? (
              <div className="mt-4 flex flex-col gap-3">
                <video ref={videoRef} autoPlay playsInline muted className="w-full rounded-xl border border-line bg-background" aria-label="Live camera preview" />
                <div className="flex flex-wrap gap-2">
                  <button type="button" onClick={captureFrame} className={primaryButtonClass}><Camera className="size-4" /> Capture frame</button>
                  <button type="button" onClick={stopCamera} className={secondaryButtonClass}>Turn camera off</button>
                </div>
              </div>
            ) : (
              <div className="mt-4">
                <button type="button" onClick={() => void startCamera()} className={secondaryButtonClass}><Camera className="size-4" /> Enable camera</button>
              </div>
            )}
            {cameraError ? <div className="mt-3"><ErrorNote>{cameraError}</ErrorNote></div> : null}
            {capturedFrame ? (
              <div className="mt-4 flex flex-col gap-2">
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img src={capturedFrame} alt="Captured camera frame kept on this device" className="w-full rounded-xl border border-line" />
                <div className="flex flex-wrap gap-2">
                  <button type="button" onClick={() => setCapturedFrame(null)} className={secondaryButtonClass}>Discard frame</button>
                </div>
                <p className="text-[11px] text-muted">This frame exists only in this page&apos;s memory and disappears when discarded or the page closes.</p>
              </div>
            ) : null}
          </Panel>

          <Panel title="Notifications (MOUTH)" description="Android notification permission is requested only when you press Enable. Foreground notifications work wherever the Notification API is supported; background push delivery needs FCM configuration and is not claimed as available.">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={notificationPermission === "granted" ? "ok" : notificationPermission === "denied" || notificationPermission === "unsupported" ? "danger" : "neutral"}>Notifications: {notificationPermission}</StatusBadge>
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              <button type="button" onClick={() => void requestNotifications()} disabled={notificationPermission === "unsupported"} className={secondaryButtonClass}>Enable notifications</button>
              <button type="button" onClick={testNotification} disabled={notificationPermission !== "granted"} className={secondaryButtonClass}>Send test notification</button>
            </div>
          </Panel>

          <Notice tone="neutral">
            Storage: this credential is encrypted with a non-extractable AES-GCM key in this browser&apos;s IndexedDB. A web companion cannot use Android Keystore; a native app wrapper would be required for hardware-backed key storage.
          </Notice>
        </>
      )}
    </main>
  )
}
