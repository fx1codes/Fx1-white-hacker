import type { MetadataRoute } from "next"

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "WHITE HACKER Companion",
    short_name: "WHITE HACKER",
    description: "Secure enrollment and connectivity for owner-registered Android and iPhone devices.",
    start_url: "/companion",
    scope: "/companion",
    display: "standalone",
    background_color: "#050a1c",
    theme_color: "#050a1c",
    icons: [
      { src: "/icon.png", sizes: "192x192", type: "image/png", purpose: "any" },
      { src: "/icon.png", sizes: "512x512", type: "image/png", purpose: "any" },
    ],
  }
}
