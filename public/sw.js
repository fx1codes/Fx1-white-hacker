/* WHITE HACKER companion service worker: no offline caching, no background
 * data access. It exists so the companion can be installed to the Home Screen
 * (required for iPhone notifications) and can display owner-approved push
 * notifications once a push service is configured. */

self.addEventListener("install", () => {
  self.skipWaiting()
})

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim())
})

self.addEventListener("push", (event) => {
  let payload = { title: "WHITE HACKER", body: "Owner notification", actionId: null }
  try {
    if (event.data) {
      const parsed = event.data.json()
      if (parsed && typeof parsed === "object") {
        payload = {
          title: typeof parsed.title === "string" ? parsed.title.slice(0, 80) : payload.title,
          body: typeof parsed.body === "string" ? parsed.body.slice(0, 200) : payload.body,
          actionId: typeof parsed.actionId === "string" ? parsed.actionId : null,
        }
      }
    }
  } catch {
    // Keep the bounded fallback payload when the push body is not JSON.
  }
  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      icon: "/icon.png",
      tag: payload.actionId ? `whd-${payload.actionId}` : undefined,
    }),
  )
})

self.addEventListener("notificationclick", (event) => {
  event.notification.close()
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const client of list) {
        if (client.url.includes("/companion")) return client.focus()
      }
      return self.clients.openWindow("/companion")
    }),
  )
})
