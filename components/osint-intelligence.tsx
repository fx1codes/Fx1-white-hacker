"use client"

import { useMemo, useState } from "react"
import {
  ArrowLeft,
  ArrowUpRight,
  Check,
  ChevronRight,
  ExternalLink,
  Filter,
  RotateCcw,
  Search,
  ShieldCheck,
  X,
} from "lucide-react"
import {
  filterOsintTools,
  osintTools,
  workflowTasks,
  type OsintCategory,
  type OsintLevel,
  type OsintTool,
} from "@/lib/osint-catalog"

const levelNames: Record<OsintLevel, { title: string; note: string }> = {
  1: { title: "Quick Discovery", note: "Identity and source orientation" },
  2: { title: "Web Intelligence", note: "Domain, records, and infrastructure" },
  3: { title: "Collection & Analysis", note: "Authorized evidence gathering" },
  4: { title: "Relationship Analysis", note: "Correlation and reporting" },
}

const categories: (OsintCategory | "All")[] = [
  "All",
  "Identity",
  "Discovery",
  "Domain",
  "Records",
  "Infrastructure",
  "Collection",
  "Analysis",
  "Reporting",
]

export function OsintIntelligence() {
  const [selectedTask, setSelectedTask] = useState<string | null>(null)
  const [search, setSearch] = useState("")
  const [category, setCategory] = useState<OsintCategory | "All">("All")
  const [level, setLevel] = useState<OsintLevel | "All">("All")
  const [selectedTool, setSelectedTool] = useState<OsintTool | null>(null)
  const [scopeConfirmed, setScopeConfirmed] = useState(false)

  const shortlist = useMemo(
    () => filterOsintTools(osintTools, search, category, level, selectedTask ?? undefined),
    [search, category, level, selectedTask],
  )

  const catalog = useMemo(
    () => filterOsintTools(osintTools, search, category, level),
    [search, category, level],
  )

  function reset() {
    setSelectedTask(null)
    setSearch("")
    setCategory("All")
    setLevel("All")
    setSelectedTool(null)
    setScopeConfirmed(false)
  }

  function selectTask(taskId: string) {
    setSelectedTask(taskId)
    setSelectedTool(null)
  }

  const selectedTaskName = workflowTasks.find((task) => task.id === selectedTask)?.name

  return (
    <div className="space-y-5 text-slate-100">
      <section className="overflow-hidden rounded-[24px] border border-[#2a3b35] bg-[#0b1411]">
        <div className="grid lg:grid-cols-[1.25fr_0.75fr]">
          <div className="border-b border-[#26352f] p-6 lg:border-b-0 lg:border-r lg:p-8">
            <p className="text-[10px] font-semibold uppercase tracking-[0.24em] text-[#96b9a9]">OSINT / Field guide</p>
            <h2 className="mt-4 max-w-2xl font-serif text-4xl leading-[1.08] text-[#f2efe6] sm:text-5xl">
              Tell us the job.
              <span className="block text-[#9cbbaa]">Get the right OSINT tools.</span>
            </h2>
            <p className="mt-5 max-w-xl text-sm leading-6 text-[#adb7b0]">
              Choose a defensive research objective, then review a curated public-source shortlist and its limitations.
            </p>
          </div>
          <div className="flex flex-col justify-between p-6 lg:p-8">
            <div className="flex items-center gap-2 text-xs text-[#b9c3bc]">
              <ShieldCheck className="size-4 text-[#91b5a2]" />
              Authorized public research only
            </div>
            <div className="mt-8 grid grid-cols-3 gap-px overflow-hidden rounded-xl border border-[#26352f] bg-[#26352f]">
              {[["1", "Orient"], ["2", "Scope"], ["3", "Corroborate"]].map(([number, label]) => (
                <div key={number} className="bg-[#0d1713] px-3 py-4">
                  <span className="font-serif text-xl text-[#a7c1b3]">{number}</span>
                  <p className="mt-2 text-[10px] uppercase tracking-[0.16em] text-[#7f8d85]">{label}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className="rounded-[20px] border border-[#26352f] bg-[#09110e] p-4 sm:p-5">
        <div className="flex items-center justify-between gap-3">
          <div>
            <p className="text-[10px] font-semibold uppercase tracking-[0.22em] text-[#91a99c]">Workflow selector</p>
            <p className="mt-1 text-sm text-[#d6ddd8]">What are you trying to investigate?</p>
          </div>
          {(selectedTask || search !== "" || category !== "All" || level !== "All") && (
            <button type="button" onClick={reset} className="inline-flex items-center gap-2 rounded-full border border-[#304139] px-3 py-2 text-xs text-[#bac7c0] hover:bg-[#122019]">
              <RotateCcw className="size-3.5" /> Reset
            </button>
          )}
        </div>
        <div className="mt-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
          {workflowTasks.map((task) => {
            const active = task.id === selectedTask
            return (
              <button
                key={task.id}
                type="button"
                onClick={() => selectTask(task.id)}
                className={`group flex min-h-20 items-start gap-3 rounded-xl border px-4 py-3 text-left transition ${
                  active
                    ? "border-[#86a997] bg-[#17251f]"
                    : "border-[#26352f] bg-[#0d1713] hover:border-[#465b50] hover:bg-[#101d17]"
                }`}
              >
                <span className={`mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full border ${active ? "border-[#b1cabb] bg-[#a1bbac] text-[#0b1411]" : "border-[#42534a] text-transparent"}`}>
                  <Check className="size-3" />
                </span>
                <span className="min-w-0">
                  <span className="block text-sm font-medium text-[#edf0ec]">{task.name}</span>
                  <span className="mt-1 block text-xs leading-5 text-[#89968f]">{task.description}</span>
                </span>
              </button>
            )
          })}
        </div>
      </section>

      {selectedTask && (
        <section className="rounded-[20px] border border-[#86a997]/50 bg-[#101b16] p-5">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.22em] text-[#91a99c]">Recommended shortlist</p>
              <h3 className="mt-2 font-serif text-2xl text-[#f2efe6]">{selectedTaskName}</h3>
            </div>
            <button type="button" onClick={() => setSelectedTask(null)} className="inline-flex items-center gap-2 self-start rounded-full border border-[#304139] px-3 py-2 text-xs text-[#bac7c0]">
              <ArrowLeft className="size-3.5" /> Change workflow
            </button>
          </div>
          {shortlist.length ? (
            <div className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {shortlist.slice(0, 6).map((tool) => (
                <button key={tool.id} type="button" onClick={() => setSelectedTool(tool)} className="rounded-xl border border-[#26352f] bg-[#0b1411] p-4 text-left hover:border-[#607a6c]">
                  <div className="flex items-center justify-between gap-3">
                    <p className="text-sm font-semibold text-[#edf0ec]">{tool.name}</p>
                    <ChevronRight className="size-4 text-[#75877e]" />
                  </div>
                  <p className="mt-2 text-xs leading-5 text-[#96a39c]">{tool.purpose}</p>
                  <p className="mt-3 text-[10px] uppercase tracking-[0.16em] text-[#83a18f]">Level {tool.level} / {tool.category}</p>
                </button>
              ))}
            </div>
          ) : (
            <p className="mt-4 text-sm text-[#96a39c]">No tools match the current workflow and filters.</p>
          )}
          <div className="mt-4 flex items-start gap-2 rounded-xl border border-[#4b593e] bg-[#171d13] px-4 py-3 text-xs leading-5 text-[#c5cab8]">
            <ShieldCheck className="mt-0.5 size-4 shrink-0 text-[#b2bc83]" />
            Authorization reminder: only use sources and targets you are lawfully authorized to research. Do not investigate private individuals or assets without a lawful basis.
          </div>
        </section>
      )}

      <section>
        <div className="flex flex-col gap-3 rounded-t-[20px] border border-b-0 border-[#26352f] bg-[#0a1310] p-4 lg:flex-row lg:items-center">
          <label className="relative min-w-0 flex-1">
            <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-[#718078]" />
            <span className="sr-only">Search OSINT tools</span>
            <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search tools and descriptions" className="w-full rounded-full border border-[#304139] bg-[#09110e] py-2.5 pl-10 pr-4 text-sm text-[#edf0ec] outline-none placeholder:text-[#66736d] focus:border-[#91a99c]" />
          </label>
          <div className="flex flex-wrap gap-2">
            <label className="relative">
              <Filter className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-[#718078]" />
              <span className="sr-only">Filter by category</span>
              <select value={category} onChange={(event) => setCategory(event.target.value as OsintCategory | "All")} className="appearance-none rounded-full border border-[#304139] bg-[#09110e] py-2.5 pl-9 pr-8 text-xs text-[#ccd5cf] outline-none">
                {categories.map((item) => <option key={item}>{item}</option>)}
              </select>
            </label>
            <label>
              <span className="sr-only">Filter by level</span>
              <select value={level} onChange={(event) => setLevel(event.target.value === "All" ? "All" : Number(event.target.value) as OsintLevel)} className="rounded-full border border-[#304139] bg-[#09110e] px-4 py-2.5 text-xs text-[#ccd5cf] outline-none">
                <option value="All">All levels</option>
                {[1, 2, 3, 4].map((item) => <option key={item} value={item}>Level {item}</option>)}
              </select>
            </label>
          </div>
        </div>

        <div className="overflow-hidden rounded-b-[20px] border border-[#26352f] bg-[#09110e]">
          {[1, 2, 3, 4].map((levelNumber) => {
            const levelTools = catalog.filter((tool) => tool.level === levelNumber)
            if (!levelTools.length) return null
            return (
              <div key={levelNumber} className="grid border-b border-[#26352f] last:border-b-0 lg:grid-cols-[220px_minmax(0,1fr)]">
                <div className="border-b border-[#26352f] p-5 lg:border-b-0 lg:border-r">
                  <p className="text-[10px] uppercase tracking-[0.18em] text-[#718078]">LEVEL {levelNumber}</p>
                  <h3 className="mt-2 font-serif text-xl text-[#edf0ec]">{levelNames[levelNumber as OsintLevel].title}</h3>
                  <p className="mt-2 text-xs leading-5 text-[#89968f]">{levelNames[levelNumber as OsintLevel].note}</p>
                </div>
                <div className="divide-y divide-[#26352f]">
                  {levelTools.map((tool) => (
                    <button key={tool.id} type="button" onClick={() => setSelectedTool(tool)} className="flex w-full items-start gap-4 px-5 py-4 text-left transition hover:bg-[#0e1914]">
                      <span className="mt-1 size-1.5 shrink-0 rounded-full bg-[#91b5a2]" />
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium text-[#edf0ec]">{tool.name}</span>
                          <span className="rounded-full border border-[#34483e] px-2 py-0.5 text-[9px] uppercase tracking-[0.12em] text-[#91a99c]">{tool.category}</span>
                        </span>
                        <span className="mt-1 block text-xs leading-5 text-[#8d9993]">{tool.purpose}</span>
                      </span>
                      <ArrowUpRight className="mt-1 size-4 shrink-0 text-[#718078]" />
                    </button>
                  ))}
                </div>
              </div>
            )
          })}
          {!catalog.length && (
            <p className="p-6 text-sm text-[#96a39c]">No catalog entries match your search and filters.</p>
          )}
        </div>
      </section>

      {selectedTool && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60" role="dialog" aria-modal="true" aria-label={`${selectedTool.name} details`}>
          <div className="h-full w-full max-w-xl overflow-y-auto border-l border-[#304139] bg-[#0b1411] p-5 sm:p-7">
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="text-[10px] uppercase tracking-[0.18em] text-[#91a99c]">Level {selectedTool.level} / {selectedTool.category}</p>
                <h3 className="mt-2 font-serif text-3xl text-[#f2efe6]">{selectedTool.name}</h3>
              </div>
              <button type="button" onClick={() => setSelectedTool(null)} className="rounded-full border border-[#304139] p-2 text-[#abb8b1] hover:bg-[#17251f]" aria-label="Close tool details">
                <X className="size-4" />
              </button>
            </div>
            <div className="mt-6 space-y-5">
              <Detail label="Purpose" value={selectedTool.purpose} />
              <Detail label="Appropriate use" value={selectedTool.appropriateUse} />
              <Detail label="Limitations & caution" value={selectedTool.limitations} />
              <a href={selectedTool.sourceUrl} target="_blank" rel="noreferrer" className="flex items-center justify-between rounded-xl border border-[#304139] px-4 py-3 text-sm text-[#dce4df] hover:bg-[#122019]">
                {selectedTool.sourceLabel}
                <ExternalLink className="size-4 text-[#91a99c]" />
              </a>
              {selectedTool.collectionOriented ? (
                <ScopeCheckpoint confirmed={scopeConfirmed} onConfirm={setScopeConfirmed} example={selectedTool.example} />
              ) : (
                <Detail label="Safe authorized example" value={selectedTool.example} />
              )}
              <div>
                <p className="text-[10px] uppercase tracking-[0.18em] text-[#718078]">Relevant workflows</p>
                <div className="mt-2 flex flex-wrap gap-2">
                  {selectedTool.tasks.map((taskId) => {
                    const task = workflowTasks.find((item) => item.id === taskId)
                    return task ? <span key={taskId} className="rounded-full border border-[#34483e] px-3 py-1.5 text-xs text-[#b3bfb8]">{task.name}</span> : null
                  })}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-[10px] uppercase tracking-[0.18em] text-[#718078]">{label}</p>
      <p className="mt-2 text-sm leading-6 text-[#bcc7c0]">{value}</p>
    </div>
  )
}

function ScopeCheckpoint({ confirmed, onConfirm, example }: { confirmed: boolean; onConfirm: (value: boolean) => void; example: string }) {
  return (
    <div className="rounded-xl border border-[#6d754f] bg-[#171d13] p-4">
      <div className="flex items-start gap-3">
        <ShieldCheck className="mt-0.5 size-5 shrink-0 text-[#b2bc83]" />
        <div>
          <p className="text-sm font-semibold text-[#e1e4d5]">Collection scope checkpoint</p>
          <p className="mt-2 text-xs leading-5 text-[#bfc5ad]">
            Authorization and scope must be documented before collection. Safe sample scope: a locally owned lab domain such as lab.example.test.
            Do not collect from private individuals or assets without lawful authority.
          </p>
        </div>
      </div>
      <label className="mt-4 flex items-start gap-3 border-t border-[#3d442d] pt-4 text-xs leading-5 text-[#d2d6c4]">
        <input type="checkbox" checked={confirmed} onChange={(event) => onConfirm(event.target.checked)} className="mt-0.5 size-4 accent-[#9aaa75]" />
        I confirm this workflow is limited to an expressly authorized scope.
      </label>
      {confirmed ? (
        <div className="mt-4 rounded-lg border border-[#4b593e] bg-[#10150c] p-3">
          <p className="text-[10px] uppercase tracking-[0.16em] text-[#98a27c]">Safe example</p>
          <p className="mt-2 text-xs leading-5 text-[#c7ccb6]">{example}</p>
        </div>
      ) : (
        <p className="mt-4 text-xs text-[#9fa58f]">Confirm scope to reveal the safe example.</p>
      )}
    </div>
  )
}
