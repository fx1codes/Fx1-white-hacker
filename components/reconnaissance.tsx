"use client"

import { OsintIntelligence } from "@/components/osint-intelligence"
import { Notice } from "@/components/ui/primitives"

export function ReconnaissanceInvestigations() {
  return (
    <div className="flex flex-col gap-5">
      <Notice tone="accent">
        Reconnaissance is restricted to approved, authorised sources: only investigate domains, addresses and identities you own or are engaged to assess. Email and domain intelligence calls run server-side against the configured source APIs; when a source key is missing the lookup reports it is unavailable rather than inventing results.
      </Notice>
      <OsintIntelligence />
    </div>
  )
}
