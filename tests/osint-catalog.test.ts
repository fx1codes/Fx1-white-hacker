import assert from "node:assert/strict"
import test from "node:test"
import { filterOsintTools, osintTools, workflowTasks } from "../lib/osint-catalog.ts"

test("workflow tasks are complete and uniquely identified", () => {
  assert.equal(workflowTasks.length, 11)
  assert.equal(new Set(workflowTasks.map((task) => task.id)).size, workflowTasks.length)
})

test("task filtering returns only matching tools", () => {
  const matches = filterOsintTools(osintTools, "", "All", "All", "certificates")
  assert.ok(matches.length > 0)
  assert.ok(matches.every((tool) => tool.tasks.includes("certificates")))
  assert.ok(matches.some((tool) => tool.name === "crt.sh"))
})

test("category and level filters are combined", () => {
  const matches = filterOsintTools(osintTools, "", "Identity", 1)
  assert.ok(matches.length > 0)
  assert.ok(matches.every((tool) => tool.category === "Identity" && tool.level === 1))
})

test("search matches names and descriptions without case sensitivity", () => {
  const matches = filterOsintTools(osintTools, "CERTIFICATE", "All", "All")
  assert.ok(matches.some((tool) => tool.name === "crt.sh"))
  assert.ok(matches.some((tool) => tool.name === "Censys"))
})

test("all catalog entries provide official source metadata and required fields", () => {
  for (const tool of osintTools) {
    assert.ok(tool.name)
    assert.ok(tool.purpose)
    assert.ok(tool.appropriateUse)
    assert.ok(tool.sourceUrl.startsWith("https://"))
    assert.ok(tool.sourceLabel)
    assert.ok(tool.example)
    assert.ok(tool.limitations)
    assert.ok(tool.tasks.length > 0)
  }
})
