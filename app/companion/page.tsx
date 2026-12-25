import type { Metadata } from "next"
import { AndroidCompanion } from "@/components/android-companion"

export const metadata: Metadata = {
  title: "WHITE HACKER | Android companion",
  description: "Secure enrollment and connectivity for an owner-registered Android device.",
  robots: { index: false, follow: false },
}

export default function CompanionPage() {
  return <AndroidCompanion />
}
