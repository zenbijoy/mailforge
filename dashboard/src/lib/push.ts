export interface PushSubscriptionPayload {
  endpoint: string
  keys: {
    p256dh: string
    auth: string
  }
}

export function isPushSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    'serviceWorker' in navigator &&
    'PushManager' in window &&
    'Notification' in window
  )
}

/**
 * Converts a URL-safe base64 VAPID public key string into a Uint8Array
 * compatible with PushManager.subscribe({ applicationServerKey }).
 */
export function urlBase64ToUint8Array(base64String: string): Uint8Array<ArrayBuffer> {
  const trimmed = base64String.trim()
  if (!trimmed) {
    throw new Error('VAPID public key is required.')
  }
  const padding = '='.repeat((4 - (trimmed.length % 4)) % 4)
  const base64 = (trimmed + padding).replace(/-/g, '+').replace(/_/g, '/')
  const rawData = atob(base64)
  const buffer = new ArrayBuffer(rawData.length)
  const output = new Uint8Array(buffer)
  for (let i = 0; i < rawData.length; i += 1) {
    output[i] = rawData.charCodeAt(i)
  }
  return output
}

export function serializePushSubscription(sub: PushSubscription): PushSubscriptionPayload {
  const json = sub.toJSON()
  if (!json.endpoint || !json.keys?.p256dh || !json.keys?.auth) {
    throw new Error('Incomplete push subscription returned by browser.')
  }
  return {
    endpoint: json.endpoint,
    keys: {
      p256dh: json.keys.p256dh,
      auth: json.keys.auth,
    },
  }
}

/**
 * Opt-in only: registers `/sw.js`, requests notification permission when needed,
 * and subscribes via PushManager using the provided VAPID public key.
 */
export async function subscribeToWebPush(
  vapidPublicKey: string,
  swPath = '/sw.js',
): Promise<PushSubscriptionPayload> {
  if (!isPushSupported()) {
    throw new Error('Web Push is not supported in this browser.')
  }
  const permission =
    Notification.permission === 'granted'
      ? 'granted'
      : await Notification.requestPermission()
  if (permission !== 'granted') {
    throw new Error('Notification permission was not granted.')
  }
  const registration = await navigator.serviceWorker.register(swPath, { scope: '/' })
  const existing = await registration.pushManager.getSubscription()
  const subscription =
    existing ??
    (await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: urlBase64ToUint8Array(vapidPublicKey),
    }))
  return serializePushSubscription(subscription)
}

export async function unsubscribeFromWebPush(swPath = '/sw.js'): Promise<boolean> {
  if (!isPushSupported()) return false
  const registration = await navigator.serviceWorker.getRegistration(swPath)
  const subscription = await registration?.pushManager.getSubscription()
  if (!subscription) return false
  return subscription.unsubscribe()
}
