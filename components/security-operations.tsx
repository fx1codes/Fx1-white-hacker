"use client"

import { useState } from "react"
import { AssessmentWorkspace } from "@/components/assessment-workspace"
import { CryptographyLab } from "@/components/cryptography-lab"
import { EmailSecurity } from "@/components/email-security"
import { EmptyState, Notice, Panel } from "@/components/ui/primitives"

const tabs = [
  { id: "assessment", label: "Assessment workspace" },
  { id: "email", label: "Email security" },
  { id: "crypto", label: "Cryptography lab" },
  { id: "findings", label: "Findings & evidence" },
] as const

type TabId = (typeof tabs)[number]["id"]

export function SecurityOperations() {
  const [tab, setTab] = useState<TabId>("assessment")

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Security operations modules">
        {tabs.map((entry) => (
          <button
            key={entry.id}
            type="button"
            role="tab"
            id={`security-tab-${entry.id}`}
            aria-selected={tab === entry.id}
            aria-controls={`security-panel-${entry.id}`}
            onClick={() => setTab(entry.id)}
            className={`min-h-10 rounded-xl border px-3.5 py-2 text-xs font-medium transition ${
              tab === entry.id ? "border-accent/50 bg-accent/10 text-accent-strong" : "border-line text-muted hover:border-accent/30 hover:text-foreground"
            }`}
          >
            {entry.label}
          </button>
        ))}
      </div>

      <div role="tabpanel" id={`security-panel-${tab}`} aria-labelledby={`security-tab-${tab}`}>
        {tab === "assessment" ? <AssessmentWorkspace /> : null}
        {tab === "email" ? <EmailSecurity /> : null}
        {tab === "crypto" ? <CryptographyLab /> : null}
        {tab === "findings" ? (
          <Panel title="Findings and evidence" description="Central evidence management is not provisioned in this deployment.">
            <div className="flex flex-col gap-4">
              <Notice tone="warn">
                Findings created in the assessment workspace are browser-local only. Nothing from those modules is uploaded to SHADOWCORE or to this workstation&apos;s database, and they are not tamper-resistant audit evidence. Central evidence persistence requires a reviewed, scope-enforcing assessment runner.
              </Notice>
              <EmptyState title="No server-side findings recorded">
                When a scope-enforcing assessment runner is connected, findings with evidence links will appear here and in the audit trail. Until then, this page intentionally shows no fabricated findings.
              </EmptyState>
            </div>
          </Panel>
        ) : null}
      </div>
    </div>
  )
}
