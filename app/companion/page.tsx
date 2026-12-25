import type { Metadata, Viewport } from "next"
import { DeviceCompanion } from "@/components/device-companion"

export const metadata: Metadata = {
  title: "WHITE HACKER | Android & iPhone companion",
  description: "Secure enrollment, runtime inspection, signed heartbeats and permission-controlled input for an owner-registered Android or iPhone device.",
  robots: { index: false, follow: false },
  applicationName: "WHITE HACKER Companion",
  manifest: "/manifest.webmanifest",
  appleWebApp: { capable: true, title: "WHITE HACKER", statusBarStyle: "black-translucent" },
  icons: { icon: "/icon.png", apple: "/icon.png" },
}

export const viewport: Viewport = {
  themeColor: "#050a1c",
  colorScheme: "dark",
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
}

export default function CompanionPage() {
  return <DeviceCompanion />
}
