/* MailForge privacy-safe Web Push Service Worker.
 * - Never fetches external URLs.
 * - Never logs email content or OTP values.
 * - Always opens/focuses the dashboard origin ONLY on notification click.
 */

const DEFAULT_TITLE = 'New MailForge message'
const DEFAULT_BODY = 'Open MailForge to view your message.'

self.addEventListener('push', (event) => {
  let title = DEFAULT_TITLE
  let body = DEFAULT_BODY
  let tag = 'mailforge-inbound'

  if (event.data) {
    try {
      const payload = event.data.json()
      if (payload && typeof payload === 'object') {
        if (typeof payload.title === 'string' && payload.title.trim()) {
          title = payload.title.trim().slice(0, 80)
        }
        if (typeof payload.body === 'string' && payload.body.trim()) {
          body = payload.body.trim().slice(0, 160)
        }
        if (typeof payload.tag === 'string' && payload.tag.trim()) {
          tag = payload.tag.trim().slice(0, 64)
        }
      }
    } catch {
      // Malformed push payload falls back to privacy-safe defaults.
    }
  }

  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      tag,
      renotify: false,
      data: {
        // Strictly restrict navigation target to the dashboard origin.
        origin: self.location.origin,
      },
    }),
  )
})

self.addEventListener('notificationclick', (event) => {
  event.notification.close()
  const targetOrigin = self.location.origin
  const targetUrl = `${targetOrigin}/`

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
      for (const client of windowClients) {
        if (client.url.startsWith(targetOrigin) && 'focus' in client) {
          return client.focus()
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl)
      }
      return undefined
    }),
  )
})
