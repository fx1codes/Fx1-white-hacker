"use client"

import { useMemo, useState } from "react";
import {
  Bot,
  Copy,
  Download,
  MessageSquareText,
  PencilLine,
  Plus,
  Send,
  ShieldCheck,
  Sparkles,
  StopCircle,
  Trash2,
} from "lucide-react";

import { listModelsForProvider, type ProviderName } from "@/lib/ai/model-registry";

type Message = {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: string;
};

type Conversation = {
  id: string;
  name: string;
  messages: Message[];
};

const initialConversations: Conversation[] = [
  {
    id: "conv-1",
    name: "AI Analyst",
    messages: [
      {
        id: "m-1",
        role: "assistant",
        content:
          "Command center ready. Share an authorized scope, a defensive objective, or a code/security review task, and I will work from the local-first gateway with explicit provider selection and bounded safety checks.",
        timestamp: new Date().toISOString(),
      },
    ],
  },
];

function formatTimestamp(value: string) {
  return new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function renderContent(content: string) {
  const codePattern = /```([a-zA-Z0-9_-]+)?\n([\s\S]*?)```/g;
  const nodes: Array<React.ReactNode> = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = codePattern.exec(content)) !== null) {
    const [full, language, code] = match;
    const before = content.slice(lastIndex, match.index);
    if (before) {
      nodes.push(
        <p key={`text-${match.index}`} className="whitespace-pre-wrap text-sm leading-6 text-slate-200">
          {before.trim() ? before : ""}
        </p>,
      );
    }
    if (code) {
      nodes.push(
        <div key={`code-${match.index}`} className="mt-3 overflow-hidden rounded-xl border border-white/10 bg-[#050b1c]">
          <div className="flex items-center justify-between border-b border-white/10 bg-[#081631] px-3 py-2 text-[10px] uppercase tracking-[0.14em] text-slate-400">
            <span>{language ?? "text"}</span>
            <button
              type="button"
              onClick={() => void navigator.clipboard.writeText(code)}
              className="inline-flex items-center gap-1 text-slate-300 hover:text-white"
            >
              <Copy className="size-3.5" /> Copy
            </button>
          </div>
          <pre className="overflow-x-auto p-3 text-xs leading-6 text-emerald-200">{code}</pre>
        </div>,
      );
    }
    lastIndex = match.index + full.length;
  }

  const remainder = content.slice(lastIndex);
  if (remainder) {
    nodes.push(
      <p key="remainder" className="whitespace-pre-wrap text-sm leading-6 text-slate-200">
        {remainder}
      </p>,
    );
  }

  return nodes.length ? nodes : <p className="text-sm leading-6 text-slate-200">{content}</p>;
}

export function AICommandCenter() {
  const [conversations, setConversations] = useState<Conversation[]>(initialConversations);
  const [selectedId, setSelectedId] = useState<string>(initialConversations[0].id);
  const [provider, setProvider] = useState<ProviderName>("openai");
  const [model, setModel] = useState<string>("gpt-4.1-mini");
  const [mode, setMode] = useState<"cloud" | "local" | "auto">("auto");
  const [input, setInput] = useState("");
  const [status, setStatus] = useState("Ready");
  const [isStreaming, setIsStreaming] = useState(false);

  const selectedConversation = useMemo(
    () => conversations.find((conversation) => conversation.id === selectedId) ?? conversations[0],
    [conversations, selectedId],
  );

  const availableModels = useMemo(() => listModelsForProvider(provider), [provider]);

  const updateConversation = (nextConversation: Conversation) => {
    setConversations((current) =>
      current.map((conversation) =>
        conversation.id === nextConversation.id ? nextConversation : conversation,
      ),
    );
  };

  const addMessage = (role: "user" | "assistant", content: string) => {
    const nextMessage: Message = {
      id: `${Date.now()}-${Math.random()}`,
      role,
      content,
      timestamp: new Date().toISOString(),
    };

    setConversations((current) =>
      current.map((conversation) =>
        conversation.id === selectedId
          ? {
              ...conversation,
              name:
                conversation.messages.length === 0 && role === "user"
                  ? content.slice(0, 24).trim() || "New conversation"
                  : conversation.name,
              messages: [...conversation.messages, nextMessage],
            }
          : conversation,
      ),
    );
  };

  const handleSend = async () => {
    const trimmed = input.trim();
    if (!trimmed || isStreaming) {
      return;
    }

    setStatus("Routing request");
    setIsStreaming(true);
    addMessage("user", trimmed);
    setInput("");

    try {
      const response = await fetch("/api/ai/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          messages: selectedConversation.messages.concat({ id: `${Date.now()}-pending`, role: "user", content: trimmed, timestamp: new Date().toISOString() }),
          provider: mode === "local" ? "ollama" : mode === "cloud" ? provider : "auto",
          model,
          localOnly: mode === "local",
          allowFallback: mode !== "local",
        }),
      });

      const payload = (await response.json()) as {
        content?: string;
        error?: string;
        provider?: string;
        model?: string;
      };

      if (!response.ok || !payload.content) {
        throw new Error(payload.error ?? "The AI gateway rejected the request.");
      }

      addMessage("assistant", `${payload.content}\n\nProvider: ${payload.provider ?? provider}\nModel: ${payload.model ?? model}`);
      setStatus(`Response generated via ${payload.provider ?? provider}/${payload.model ?? model}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Request failed";
      addMessage("assistant", `The gateway could not complete the request.\n\n${message}`);
      setStatus("Error");
    } finally {
      setIsStreaming(false);
    }
  };

  const createConversation = () => {
    const nextConversation: Conversation = {
      id: `conv-${Date.now()}`,
      name: `Conversation ${conversations.length + 1}`,
      messages: [],
    };
    setConversations((current) => [nextConversation, ...current]);
    setSelectedId(nextConversation.id);
  };

  const renameConversation = () => {
    const name = window.prompt("Rename conversation", selectedConversation.name);
    if (!name) return;
    updateConversation({ ...selectedConversation, name: name.trim() || selectedConversation.name });
  };

  const deleteConversation = () => {
    if (conversations.length === 1) {
      setConversations([
        {
          id: `conv-${Date.now()}`,
          name: "AI Analyst",
          messages: [
            {
              id: `${Date.now()}-reset`,
              role: "assistant",
              content: "This workspace has been reset. Ask for a defensive review, code audit, or incident response triage.",
              timestamp: new Date().toISOString(),
            },
          ],
        },
      ]);
      setSelectedId(`conv-${Date.now()}`);
      return;
    }
    const filtered = conversations.filter((conversation) => conversation.id !== selectedId);
    setConversations(filtered);
    setSelectedId(filtered[0].id);
  };

  const downloadConversation = () => {
    const blob = new Blob(
      [
        selectedConversation.messages
          .map(
            (message) =>
              `${message.role.toUpperCase()} ${formatTimestamp(message.timestamp)}\n${message.content}\n`,
          )
          .join("\n---\n\n"),
      ],
      { type: "text/plain;charset=utf-8" },
    );
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${selectedConversation.name.toLowerCase().replace(/\s+/g, "-")}.txt`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="grid gap-6 xl:grid-cols-[320px_minmax(0,1fr)]">
      <aside className="rounded-3xl border border-white/10 bg-[#0a1630] p-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-[#0504AA] p-2 text-white">
              <Bot className="size-5" />
            </div>
            <div>
              <p className="text-xs uppercase tracking-[0.2em] text-[#9eb7ff]">Command center</p>
              <h3 className="mt-1 text-lg font-semibold text-white">AI Analyst</h3>
            </div>
          </div>
          <button
            type="button"
            onClick={createConversation}
            className="rounded-xl border border-white/10 p-2 text-slate-300 hover:bg-white/5"
            aria-label="Create conversation"
          >
            <Plus className="size-4" />
          </button>
        </div>

        <div className="mt-5 space-y-2">
          {conversations.map((conversation) => (
            <button
              key={conversation.id}
              type="button"
              onClick={() => setSelectedId(conversation.id)}
              className={`flex w-full items-center justify-between gap-3 rounded-xl border px-3 py-3 text-left transition ${
                conversation.id === selectedId
                  ? "border-[#4a65d8] bg-[#0f2552] text-white"
                  : "border-white/10 bg-white/[0.02] text-slate-300 hover:bg-white/5"
              }`}
            >
              <span className="truncate text-sm font-medium">{conversation.name}</span>
              <span className="text-[10px] uppercase tracking-[0.18em] text-slate-500">
                {conversation.messages.length}
              </span>
            </button>
          ))}
        </div>
      </aside>

      <section className="rounded-3xl border border-white/10 bg-[#0a1630] p-4 md:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-4">
          <div>
            <p className="text-xs uppercase tracking-[0.2em] text-[#8caefc]">Active workspace</p>
            <h3 className="mt-1 text-xl font-semibold text-white">{selectedConversation.name}</h3>
          </div>
          <div className="flex items-center gap-2">
            <button type="button" onClick={renameConversation} className="rounded-xl border border-white/10 p-2 text-slate-300 hover:bg-white/5">
              <PencilLine className="size-4" />
            </button>
            <button type="button" onClick={deleteConversation} className="rounded-xl border border-white/10 p-2 text-slate-300 hover:bg-white/5">
              <Trash2 className="size-4" />
            </button>
            <button type="button" onClick={downloadConversation} className="rounded-xl border border-white/10 p-2 text-slate-300 hover:bg-white/5">
              <Download className="size-4" />
            </button>
          </div>
        </div>

        <div className="mt-4 grid gap-3 rounded-2xl border border-white/10 bg-[#08172c] p-3 md:grid-cols-[1.2fr_1fr_1fr]">
          <label className="text-xs uppercase tracking-[0.18em] text-slate-400">
            Provider
            <select
              value={provider}
              onChange={(event) => setProvider(event.target.value as ProviderName)}
              className="mt-2 w-full rounded-xl border border-white/10 bg-[#0b1d43] px-3 py-2.5 text-sm text-white outline-none"
            >
              <option value="openai">OpenAI</option>
              <option value="anthropic">Anthropic</option>
              <option value="gemini">Gemini</option>
              <option value="ollama">Ollama</option>
            </select>
          </label>

          <label className="text-xs uppercase tracking-[0.18em] text-slate-400">
            Model
            <select
              value={model}
              onChange={(event) => setModel(event.target.value)}
              className="mt-2 w-full rounded-xl border border-white/10 bg-[#0b1d43] px-3 py-2.5 text-sm text-white outline-none"
            >
              {availableModels.map((option) => (
                <option key={option.id} value={option.id}>
                  {option.label}
                </option>
              ))}
            </select>
          </label>

          <label className="text-xs uppercase tracking-[0.18em] text-slate-400">
            Execution mode
            <select
              value={mode}
              onChange={(event) => setMode(event.target.value as "cloud" | "local" | "auto")}
              className="mt-2 w-full rounded-xl border border-white/10 bg-[#0b1d43] px-3 py-2.5 text-sm text-white outline-none"
            >
              <option value="auto">Auto</option>
              <option value="cloud">Cloud</option>
              <option value="local">Local-only</option>
            </select>
          </label>
        </div>

        <div className="mt-5 space-y-4">
          {selectedConversation.messages.map((message) => (
            <div
              key={message.id}
              className={`rounded-2xl border p-4 ${
                message.role === "user"
                  ? "border-[#243b76] bg-[#0d1b36]"
                  : "border-white/10 bg-[#07132e]"
              }`}
            >
              <div className="mb-2 flex items-center justify-between">
                <div className="inline-flex items-center gap-2 text-xs uppercase tracking-[0.18em] text-slate-400">
                  {message.role === "user" ? <MessageSquareText className="size-3.5" /> : <Sparkles className="size-3.5" />}
                  {message.role === "user" ? "User" : "Assistant"}
                </div>
                <span className="text-[10px] text-slate-500">{formatTimestamp(message.timestamp)}</span>
              </div>
              {renderContent(message.content)}
            </div>
          ))}
        </div>

        <div className="mt-6 rounded-2xl border border-white/10 bg-[#071326] p-3">
          <div className="mb-3 flex items-center justify-between text-xs uppercase tracking-[0.2em] text-slate-400">
            <span>{status}</span>
            <span className="inline-flex items-center gap-1 text-emerald-300">
              <ShieldCheck className="size-3.5" /> Safe workflow
            </span>
          </div>
          <div className="flex gap-3">
            <textarea
              value={input}
              onChange={(event) => setInput(event.target.value)}
              rows={4}
              placeholder="Describe the system, scope, evidence, and intended outcome..."
              className="w-full resize-none rounded-xl border border-white/10 bg-[#0b1d43] px-3 py-3 text-sm text-slate-100 outline-none focus:border-[#7da5ff]"
            />
          </div>
          <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-400">Provider-aware routing • local-first fallback • explicit model checks</div>
            <div className="flex gap-2">
              <button type="button" onClick={() => setInput("")} className="rounded-xl border border-white/10 px-3 py-2 text-sm text-slate-300 hover:bg-white/5">
                Clear
              </button>
              <button
                type="button"
                onClick={() => void handleSend()}
                disabled={!input.trim() || isStreaming}
                className="inline-flex items-center gap-2 rounded-xl bg-[#0504AA] px-4 py-2.5 text-sm font-semibold text-white disabled:cursor-not-allowed disabled:opacity-60"
              >
                {isStreaming ? <StopCircle className="size-4" /> : <Send className="size-4" />}
                {isStreaming ? "Generating" : "Send"}
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
