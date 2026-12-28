import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  isPushSupported,
  serializePushSubscription,
  subscribeToWebPush,
  unsubscribeFromWebPush,
  urlBase64ToUint8Array,
} from '../push'

describe('web push helper', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('converts base64url VAPID public keys to Uint8Array and rejects empty input', () => {
    // "hello?" encoded as base64url is "aGVsbG8_"
    const bytes = urlBase64ToUint8Array('aGVsbG8_')
    expect(Array.from(bytes)).toEqual([104, 101, 108, 108, 111, 63])
    expect(() => urlBase64ToUint8Array('   ')).toThrow(/required/i)
  })

  it('serializes complete push subscriptions and rejects incomplete ones', () => {
    const valid = {
      toJSON: () => ({
        endpoint: 'https://fcm.googleapis.com/fcm/send/abc',
        keys: { p256dh: 'p256-key', auth: 'auth-key' },
      }),
    } as unknown as PushSubscription

    expect(serializePushSubscription(valid)).toEqual({
      endpoint: 'https://fcm.googleapis.com/fcm/send/abc',
      keys: { p256dh: 'p256-key', auth: 'auth-key' },
    })

    const incomplete = {
      toJSON: () => ({ endpoint: 'https://fcm.googleapis.com/fcm/send/abc', keys: {} }),
    } as unknown as PushSubscription
    expect(() => serializePushSubscription(incomplete)).toThrow(/incomplete/i)
  })

  it('returns false safely when Push APIs are unavailable', async () => {
    expect(isPushSupported()).toBe(false)
    expect(await unsubscribeFromWebPush()).toBe(false)
    await expect(subscribeToWebPush('aGVsbG8_')).rejects.toThrow(/not supported/i)
  })

  it('subscribes and unsubscribes cleanly when browser APIs exist and permission is granted', async () => {
    const unsubscribeMock = vi.fn().mockResolvedValue(true)
    const fakeSub = {
      toJSON: () => ({
        endpoint: 'https://updates.push.services.mozilla.com/wpush/v2/xyz',
        keys: { p256dh: 'p256', auth: 'auth' },
      }),
      unsubscribe: unsubscribeMock,
    } as unknown as PushSubscription

    const subscribeMock = vi.fn().mockResolvedValue(fakeSub)
    const getSubscriptionMock = vi
      .fn()
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(fakeSub)

    const fakeReg = {
      pushManager: {
        getSubscription: getSubscriptionMock,
        subscribe: subscribeMock,
      },
    }

    vi.stubGlobal('PushManager', function PushManager() {})
    vi.stubGlobal('Notification', {
      permission: 'granted',
      requestPermission: vi.fn().mockResolvedValue('granted'),
    })
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: {
        register: vi.fn().mockResolvedValue(fakeReg),
        getRegistration: vi.fn().mockResolvedValue(fakeReg),
      },
    })

    expect(isPushSupported()).toBe(true)
    const payload = await subscribeToWebPush('aGVsbG8_')
    expect(subscribeMock).toHaveBeenCalledTimes(1)
    expect(subscribeMock.mock.calls[0][0].userVisibleOnly).toBe(true)
    expect(payload.endpoint).toContain('updates.push.services.mozilla.com')

    expect(await unsubscribeFromWebPush()).toBe(true)
    expect(unsubscribeMock).toHaveBeenCalledTimes(1)
  })
})
