import type { Metadata, Viewport } from "next"
import { connection } from "next/server"
import { Geist, Geist_Mono } from "next/font/google"
import { Analytics } from "@vercel/analytics/next"
import "./globals.css"

const geistSans = Geist({ subsets: ["latin"], variable: "--font-geist-sans", display: "swap" })
const geistMono = Geist_Mono({ subsets: ["latin"], variable: "--font-geist-mono", display: "swap" })

export const metadata: Metadata = {
  title: "FX1 WHITE HACKER | SHADOWCORE Security Workstation",
  description: "Owner-operated cybersecurity workstation powered by the SHADOWCORE intelligence engine: AI operations, device enrollment, provider readiness and audit history.",
  applicationName: "FX1 WHITE HACKER",
  robots: { index: false, follow: false },
}

export const instant = false

export const viewport: Viewport = {
  themeColor: "#050a1c",
  colorScheme: "dark",
  width: "device-width",
  initialScale: 1,
}

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Per-request CSP nonces are applied during dynamic rendering; static pages cannot carry them.
  await connection()
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} bg-background font-sans`} suppressHydrationWarning>
      <body className="bg-background text-foreground antialiased">
        {children}
        <Analytics />
      </body>
    </html>
  )
}
