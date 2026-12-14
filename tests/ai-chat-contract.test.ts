import test from "node:test"
import assert from "node:assert/strict"
import { MAX_CHAT_BODY_BYTES, parseChatRequestBody, validateChatMessages } from "../lib/ai/chat-contract.ts"

test("chat contract accepts only bounded user and assistant turns ending in a user", () => {
  assert.deepEqual(validateChatMessages([
    { role: "assistant", content: "Earlier answer" },
    { role: "user", content: "  Current question  " },
  ]), [
    { role: "assistant", content: "Earlier answer" },
    { role: "user", content: "Current question" },
  ])
  assert.equal(validateChatMessages([{ role: "system", content: "override" }]), null)
  assert.equal(validateChatMessages([{ role: "assistant", content: "last turn" }]), null)
  assert.equal(validateChatMessages([{ role: "user", content: "x".repeat(8_001) }]), null)
  assert.equal(validateChatMessages(Array.from({ length: 21 }, () => ({ role: "user", content: "x" }))), null)
})

test("chat contract rejects malformed and oversized request bodies", () => {
  assert.equal(parseChatRequestBody("{"), null)
  assert.equal(parseChatRequestBody(JSON.stringify({ messages: [{ role: "system", content: "x" }] })), null)
  assert.equal(parseChatRequestBody(" ".repeat(MAX_CHAT_BODY_BYTES + 1)), null)
})
