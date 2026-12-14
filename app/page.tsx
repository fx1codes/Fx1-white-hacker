import { connection } from "next/server"
import { redirect } from "next/navigation"
import { Workstation } from "@/components/workstation"
import { isAdminAuthenticated } from "@/lib/admin-auth"

export const instant = false

export default async function Home() {
  await connection()
  if (!(await isAdminAuthenticated())) {
    redirect("/admin-login")
  }
  return <Workstation />
}
