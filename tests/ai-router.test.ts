import test from "node:test"
import assert from "node:assert/strict"
import { routeRequest } from "../lib/ai/router.ts"

test("OpenAI routing makes one real provider request", async () => {
  let capturedUrl = ""
  let capturedHeaders = new Headers()
  const result = await routeRequest({
    messages: [{ role: "user", content: "Perform an authorized security review" }],
    provider: "openai",
    model: "gpt-4o-mini",
    env: { OPENAI_API_KEY: "test-key" },
    fetcher: async (input, init) => {
      capturedUrl = String(input)
      capturedHeaders = new Headers(init?.headers)
      return Response.json({ choices: [{ message: { content: "Review the evidence." } }] })
    },
  })

  assert.equal(capturedUrl, "https://api.openai.com/v1/chat/completions")
  assert.equal(capturedHeaders.get("authorization"), "Bearer test-key")
  assert.equal(result.provider, "openai")
  assert.equal(result.content.includes("Review the evidence."), true)
})
test("cloud provider fails closed when credentials are missing", async () => {
  await assert.rejects(
    routeRequest({
      messages: [{ role: "user", content: "Perform an authorized security review" }],
      provider: "anthropic",
      model: "claude-sonnet-5",
      allowFallback: false,
      env: {},
      fetcher: async () => Response.json({ content: [] }),
    }),
    /credentials are not configured/,
  )
})

test("Gemini API key is sent in the header and never in the URL", async () => {
  let capturedUrl = ""
  let capturedHeaders = new Headers()
  await routeRequest({
    messages: [{ role: "user", content: "Perform an authorized defensive review" }],
    provider: "gemini",
    env: { GEMINI_API_KEY: "test-secret" },
    fetcher: async (input, init) => {
      capturedUrl = String(input)
      capturedHeaders = new Headers(init?.headers)
      return Response.json({ candidates: [{ content: { parts: [{ text: "Done" }] } }] })
    },
  })
  assert.equal(new URL(capturedUrl).search, "")
  assert.equal(capturedHeaders.get("x-goog-api-key"), "test-secret")
  assert.equal(capturedUrl.includes("test-secret"), false)
})

test("Ollama routing rejects remote hosts", async () => {
  await assert.rejects(
    routeRequest({
      messages: [{ role: "user", content: "Analyze authorized defensive evidence" }],
      provider: "ollama",
      model: "llama3.1",
      localOnly: true,
      env: { OLLAMA_BASE_URL: "https://example.com" },
      fetcher: async () => Response.json({ message: { content: "unexpected" } }),
    }),
    /restricted to loopback HTTP/,
  )
})

test("provider defaults use a model owned by the selected provider", async () => {
  const cases = [
    {
      provider: "openai" as const,
      key: "OPENAI_API_KEY",
      response: Response.json({ choices: [{ message: { content: "OpenAI response" } }] }),
      expectedModel: "gpt-4o-mini",
    },
    {
      provider: "gemini" as const,
      key: "GEMINI_API_KEY",
      response: Response.json({ candidates: [{ content: { parts: [{ text: "Gemini response" }] } }] }),
      expectedModel: "gemini-3.8-flash",
    },
    {
      provider: "anthropic" as const,
      key: "ANTHROPIC_API_KEY",
      response: Response.json({ content: [{ type: "text", text: "Anthropic response" }] }),
      expectedModel: "claude-sonnet-5",
    },
  ]

  for (const providerCase of cases) {
    let submittedModel = ""
    const result = await routeRequest({
      messages: [{ role: "user", content: "Perform an authorized security review" }],
      provider: providerCase.provider,
      env: { [providerCase.key]: "test-key" },
      fetcher: async (input, init) => {
        submittedModel = providerCase.provider === "gemini"
          ? decodeURIComponent(String(input).match(/\/models\/([^/]+):generateContent/)?.[1] ?? "")
          : JSON.parse(String(init?.body)).model
        return providerCase.response.clone()
      },
    })

    assert.equal(result.provider, providerCase.provider)
    assert.equal(result.model, providerCase.expectedModel)
    assert.equal(submittedModel, providerCase.expectedModel)
  }
})

test("Ollama provider default uses llama3.1", async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (input) => {
    if (String(input).endsWith("/api/tags")) {
      return Response.json({ models: [] })
    }
    throw new Error("Unexpected fetch")
  }

  try {
    let submittedModel = ""
    const result = await routeRequest({
      messages: [{ role: "user", content: "Analyze authorized defensive evidence" }],
      provider: "ollama",
      env: { OLLAMA_BASE_URL: "http://127.0.0.1:11434" },
      fetcher: async (_input, init) => {
        submittedModel = JSON.parse(String(init?.body)).model
        return Response.json({ message: { content: "Ollama response" } })
      },
    })

    assert.equal(result.provider, "ollama")
    assert.equal(result.model, "llama3.1")
    assert.equal(submittedModel, "llama3.1")
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("Ollama chat requests disable redirects", async () => {
  const originalFetch = globalThis.fetch
  globalThis.fetch = async (input) => {
    if (String(input).endsWith("/api/tags")) {
      return Response.json({ models: [] })
    }
    throw new Error("Unexpected fetch")
  }

  try {
    let redirectMode: RequestRedirect | undefined
    await routeRequest({
      messages: [{ role: "user", content: "Analyze authorized defensive evidence" }],
      provider: "ollama",
      env: { OLLAMA_BASE_URL: "http://127.0.0.1:11434" },
      fetcher: async (_input, init) => {
        redirectMode = init?.redirect
        return Response.json({ message: { content: "Ollama response" } })
      },
    })

    assert.equal(redirectMode, "error")
  } finally {
    globalThis.fetch = originalFetch
  }
})

test("explicit models are preserved", async () => {
  let submittedModel = ""
  const result = await routeRequest({
    messages: [{ role: "user", content: "Perform an authorized security review" }],
    provider: "gemini",
    model: "gemini-3.8-flash",
    env: { GEMINI_API_KEY: "test-key" },
    fetcher: async (input) => {
      submittedModel = decodeURIComponent(String(input).match(/\/models\/([^/]+):generateContent/)?.[1] ?? "")
      return Response.json({ candidates: [{ content: { parts: [{ text: "Gemini response" }] } }] })
    },
  })

  assert.equal(result.model, "gemini-3.8-flash")
  assert.equal(submittedModel, "gemini-3.8-flash")
})

test("provider and model combinations are rejected clearly", async () => {
  await assert.rejects(
    routeRequest({
      messages: [{ role: "user", content: "Perform an authorized security review" }],
      provider: "openai",
      model: "gemini-3.8-flash",
      env: { OPENAI_API_KEY: "test-key" },
      fetcher: async () => Response.json({ choices: [{ message: { content: "unexpected" } }] }),
    }),
    /Model "gemini-3.8-flash" is not available for provider "openai"/,
  )
})

test("multi-message routing includes bounded conversation context", async () => {
  let submittedPrompt = ""
  await routeRequest({
    messages: [
      { role: "user", content: "The affected host is staging.example" },
      { role: "assistant", content: "I will include that host in the review." },
      { role: "user", content: "For this authorized security review, which host did I specify?" },
    ],
    provider: "openai",
    env: { OPENAI_API_KEY: "test-key" },
    fetcher: async (_input, init) => {
      submittedPrompt = JSON.parse(String(init?.body)).messages.at(-1).content
      return Response.json({ choices: [{ message: { content: "staging.example" } }] })
    },
  })

  assert.match(submittedPrompt, /The affected host is staging\.example/)
  assert.match(submittedPrompt, /which host did I specify\?/i)
})
