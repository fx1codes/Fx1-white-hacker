"use client"

import { ArrowUpRight, Ear, Eye, Mic, Volume2 } from "lucide-react"
import { Panel, StatusBadge, secondaryButtonClass } from "@/components/ui/primitives"

export function VoiceVision({ onNavigate }: { onNavigate: (section: string) => void }) {
  return (
    <div className="flex flex-col gap-5">
      <div className="rounded-2xl border border-line bg-surface p-5">
        <p className="text-[10px] font-semibold uppercase tracking-[0.2em] text-accent">Interaction organs</p>
        <h2 className="mt-2 text-xl font-semibold tracking-tight text-foreground">Voice now, vision when SHADOWCORE exposes it</h2>
        <p className="mt-2 max-w-3xl text-xs leading-5 text-muted">
          WHITE HACKER only offers interaction paths that work end to end. Browser speech input and output run inside your own browser tab in the SHADOWCORE AI workstation. Remote EYES and EARS services are not connected, and the signed BRAIN contract accepts text only.
        </p>
      </div>

      <div className="grid gap-5 lg:grid-cols-3">
        <Panel title="EARS · dictation">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-2 text-sm text-foreground"><Ear className="size-4 text-accent" aria-hidden="true" /><Mic className="size-4 text-accent" aria-hidden="true" /> Browser speech input</span>
            <StatusBadge tone="accent">Available in browser</StatusBadge>
          </div>
          <p className="mt-3 text-xs leading-5 text-muted">
            Uses the Web Speech API where your browser provides it (Chromium-based browsers do; some others do not). The microphone is only requested when you press Voice input, and audio is handled by the browser&apos;s speech service rather than uploaded to this server.
          </p>
        </Panel>

        <Panel title="MOUTH · speech output">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-2 text-sm text-foreground"><Volume2 className="size-4 text-accent" aria-hidden="true" /> Browser speech synthesis</span>
            <StatusBadge tone="accent">Available in browser</StatusBadge>
          </div>
          <p className="mt-3 text-xs leading-5 text-muted">
            Any assistant reply in the AI workstation can be spoken aloud with the local speech synthesiser and stopped at any time. A dedicated SHADOWCORE voice synthesis endpoint is not part of the signed integration.
          </p>
        </Panel>

        <Panel title="EYES · visual perception">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-2 text-sm text-foreground"><Eye className="size-4 text-muted" aria-hidden="true" /> Perception</span>
            <StatusBadge tone="neutral">Not integrated</StatusBadge>
          </div>
          <p className="mt-3 text-xs leading-5 text-muted">
            No camera authorisation flow exists and the signed BRAIN contract accepts text only, so image input is not offered. Nothing in this workspace opens a camera or captures frames.
          </p>
        </Panel>
      </div>

      <div>
        <button type="button" onClick={() => onNavigate("shadowcore")} className={secondaryButtonClass}>
          Open the SHADOWCORE AI workstation <ArrowUpRight className="size-4" />
        </button>
      </div>
    </div>
  )
}
