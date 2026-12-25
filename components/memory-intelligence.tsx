"use client"

import useSWR from "swr"
import { LearningCentre } from "@/components/learning-centre"
import { swrFetcher } from "@/lib/client-api"
import { Notice, StatusBadge } from "@/components/ui/primitives"

type Overview = { deviceCredential: { configured: boolean }; shadowcore: { state: string } }

export function MemoryIntelligence() {
  const { data } = useSWR<Overview>("/api/overview", swrFetcher, { refreshInterval: 60_000 })

  return (
    <div className="flex flex-col gap-5">
      <Notice tone="accent">
        Governed memory lives in SHADOWCORE MIND, not in WHITE HACKER. Lessons, observations and corrections are proposed here and must be explicitly approved before BRAIN can retrieve them. Fine-tuning is not implemented; approved knowledge stays separate from model training.
      </Notice>
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="flex items-center justify-between gap-2 rounded-xl border border-line bg-surface px-4 py-3 text-xs">
          <span className="text-muted">SHADOWCORE connection</span>
          <StatusBadge tone={data?.shadowcore.state === "verified" ? "ok" : "warn"}>{(data?.shadowcore.state ?? "loading").replace(/_/g, " ")}</StatusBadge>
        </div>
        <div className="flex items-center justify-between gap-2 rounded-xl border border-line bg-surface px-4 py-3 text-xs">
          <span className="text-muted">FX1 device credential</span>
          <StatusBadge tone={data?.deviceCredential.configured ? "ok" : "neutral"}>{data?.deviceCredential.configured ? "Configured" : "Not configured"}</StatusBadge>
        </div>
        <div className="flex items-center justify-between gap-2 rounded-xl border border-line bg-surface px-4 py-3 text-xs">
          <span className="text-muted">Learning storage</span>
          <StatusBadge tone="neutral">Reported in Settings → Connection portal</StatusBadge>
        </div>
      </div>
      <LearningCentre />
    </div>
  )
}
