import { after } from "node:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { closeAdminAuthStore } from "../../lib/admin-auth-store.ts"

const originalDatabasePath = process.env.FX1_AUTH_DATABASE_PATH
const directory = fs.mkdtempSync(path.join(os.tmpdir(), `fx1-auth-tests-${process.pid}-`))
process.env.FX1_AUTH_DATABASE_PATH = path.join(directory, "admin-auth.sqlite")

after(() => {
  closeAdminAuthStore()
  if (originalDatabasePath === undefined) delete process.env.FX1_AUTH_DATABASE_PATH
  else process.env.FX1_AUTH_DATABASE_PATH = originalDatabasePath
  fs.rmSync(directory, { recursive: true, force: true })
})
