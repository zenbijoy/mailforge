// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  DEFAULT_POLLING_STEPS_MS,
  computeBackoffInterval,
  createPollingController,
} from '../polling-policy'

describe('polling-policy', () => {
  let visibilityState: DocumentVisibilityState = 'visible'

  const setVisibility = (state: DocumentVisibilityState) => {
    visibilityState = state
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => visibilityState,
    })
    document.dispatchEvent(new Event('visibilitychange'))
  }

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-27T10:00:00.000Z'))
    visibilityState = 'visible'
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => visibilityState,
    })
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('progresses exponential backoff 30s -> 60s -> 120s -> 240s and caps at 240s', async () => {
    expect(DEFAULT_POLLING_STEPS_MS).toEqual([30_000, 60_000, 120_000, 240_000])
    const onPoll = vi.fn().mockResolvedValue(false)
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 0,
    })

    controller.start()
    expect(controller.getSnapshot().currentIntervalMs).toBe(30_000)

    await vi.advanceTimersByTimeAsync(29_999)
    expect(onPoll).toHaveBeenCalledTimes(0)

    await vi.advanceTimersByTimeAsync(1)
    expect(onPoll).toHaveBeenCalledTimes(1)
    expect(controller.getSnapshot().currentIntervalMs).toBe(60_000)

    await vi.advanceTimersByTimeAsync(59_999)
    expect(onPoll).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(onPoll).toHaveBeenCalledTimes(2)
    expect(controller.getSnapshot().currentIntervalMs).toBe(120_000)

    await vi.advanceTimersByTimeAsync(119_999)
    expect(onPoll).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(1)
    expect(onPoll).toHaveBeenCalledTimes(3)
    expect(controller.getSnapshot().currentIntervalMs).toBe(240_000)

    await vi.advanceTimersByTimeAsync(240_000)
    expect(onPoll).toHaveBeenCalledTimes(4)
    expect(controller.getSnapshot().currentIntervalMs).toBe(240_000)

    controller.stop()
  })

  it('resets backoff to 30s when new mail arrives', async () => {
    let returnNewMail = false
    const onPoll = vi.fn(async () => returnNewMail)
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 0,
    })

    controller.start()
    await vi.advanceTimersByTimeAsync(30_000) // -> 60s
    await vi.advanceTimersByTimeAsync(60_000) // -> 120s
    expect(controller.getSnapshot().currentIntervalMs).toBe(120_000)

    returnNewMail = true
    await vi.advanceTimersByTimeAsync(120_000) // new mail! -> reset to 30s
    expect(onPoll).toHaveBeenCalledTimes(3)
    expect(controller.getSnapshot().currentIntervalMs).toBe(30_000)

    returnNewMail = false
    await vi.advanceTimersByTimeAsync(30_000)
    expect(onPoll).toHaveBeenCalledTimes(4)
    expect(controller.getSnapshot().currentIntervalMs).toBe(60_000)

    controller.stop()
  })

  it('resets backoff to 30s on manual refresh', async () => {
    const onPoll = vi.fn().mockResolvedValue(false)
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 0,
    })

    controller.start()
    await vi.advanceTimersByTimeAsync(30_000) // -> 60s
    await vi.advanceTimersByTimeAsync(60_000) // -> 120s
    expect(controller.getSnapshot().currentIntervalMs).toBe(120_000)

    controller.recordManualRefresh()
    expect(controller.getSnapshot().currentIntervalMs).toBe(30_000)

    await vi.advanceTimersByTimeAsync(29_999)
    expect(onPoll).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(1)
    expect(onPoll).toHaveBeenCalledTimes(3)

    controller.stop()
  })

  it('pauses polling while tab is hidden and polls immediately when visible if overdue', async () => {
    const onPoll = vi.fn().mockResolvedValue(false)
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 0,
    })

    controller.start()
    await vi.advanceTimersByTimeAsync(10_000)
    setVisibility('hidden')
    expect(controller.getSnapshot().pausedByVisibility).toBe(true)

    // Stay hidden for 10 minutes — zero background requests!
    await vi.advanceTimersByTimeAsync(10 * 60_000)
    expect(onPoll).toHaveBeenCalledTimes(0)

    // Return to visible after overdue deadline -> immediate poll.
    setVisibility('visible')
    await Promise.resolve()
    expect(controller.getSnapshot().pausedByVisibility).toBe(false)
    expect(onPoll).toHaveBeenCalledTimes(1)
    expect(controller.getSnapshot().currentIntervalMs).toBe(60_000)

    controller.stop()
  })

  it('does not poll immediately on return to visible when not yet overdue', async () => {
    const onPoll = vi.fn().mockResolvedValue(false)
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 0,
    })

    controller.start()
    await vi.advanceTimersByTimeAsync(10_000)
    setVisibility('hidden')
    await vi.advanceTimersByTimeAsync(5_000) // 15s elapsed, still 15s left
    setVisibility('visible')
    await Promise.resolve()
    expect(onPoll).toHaveBeenCalledTimes(0)

    await vi.advanceTimersByTimeAsync(14_999)
    expect(onPoll).toHaveBeenCalledTimes(0)
    await vi.advanceTimersByTimeAsync(1)
    expect(onPoll).toHaveBeenCalledTimes(1)

    controller.stop()
  })

  it('backs off to max interval when onPoll throws', async () => {
    const onPoll = vi.fn().mockRejectedValueOnce(new Error('network error')).mockResolvedValue(false)
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 0,
    })

    controller.start()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(onPoll).toHaveBeenCalledTimes(1)
    expect(controller.getSnapshot().currentIntervalMs).toBe(240_000)

    await vi.advanceTimersByTimeAsync(239_999)
    expect(onPoll).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1)
    expect(onPoll).toHaveBeenCalledTimes(2)

    controller.stop()
  })

  it('pauses after idle timeout and resumes on manual refresh', async () => {
    const onPoll = vi.fn().mockResolvedValue(false)
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 30 * 60_000,
    })

    controller.start()
    await vi.advanceTimersByTimeAsync(31 * 60_000)
    expect(controller.getSnapshot().pausedByIdle).toBe(true)
    const callsAtPause = onPoll.mock.calls.length

    await vi.advanceTimersByTimeAsync(10 * 60_000)
    expect(onPoll).toHaveBeenCalledTimes(callsAtPause)

    controller.recordManualRefresh()
    expect(controller.getSnapshot().pausedByIdle).toBe(false)
    expect(controller.getSnapshot().currentIntervalMs).toBe(30_000)

    controller.stop()
  })

  it('applies bounded ±10% jitter to backoff intervals', () => {
    expect(computeBackoffInterval(0, DEFAULT_POLLING_STEPS_MS, 0.1, () => 0)).toBe(27_000)
    expect(computeBackoffInterval(0, DEFAULT_POLLING_STEPS_MS, 0.1, () => 0.5)).toBe(30_000)
    expect(computeBackoffInterval(0, DEFAULT_POLLING_STEPS_MS, 0.1, () => 1)).toBe(33_000)
    expect(computeBackoffInterval(99, DEFAULT_POLLING_STEPS_MS, 0.1, () => 1)).toBe(264_000)
  })

  it('sanitizes invalid steps/jitter instead of scheduling a tight loop', () => {
    expect(computeBackoffInterval(0, [Number.NaN], 0, () => 0.5)).toBe(30_000)
    expect(computeBackoffInterval(0, [0], 0, () => 0.5)).toBe(30_000)
    expect(computeBackoffInterval(0, [-5], 0, () => 0.5)).toBe(30_000)
    expect(computeBackoffInterval(Number.NaN, DEFAULT_POLLING_STEPS_MS, Number.NaN, () => Number.NaN))
      .toBe(30_000)
  })

  it('manual refresh during an in-flight poll is not overwritten when it resolves', async () => {
    let resolvePoll: (value: boolean) => void = () => {}
    const onPoll = vi.fn(() => new Promise<boolean>((resolve) => { resolvePoll = resolve }))
    const controller = createPollingController({
      onPoll,
      jitterRatio: 0,
      idlePauseMs: 0,
    })

    controller.start()
    await vi.advanceTimersByTimeAsync(30_000)
    expect(onPoll).toHaveBeenCalledTimes(1)

    controller.recordManualRefresh(false)
    expect(controller.getSnapshot().stepIndex).toBe(0)
    resolvePoll(false)
    await vi.advanceTimersByTimeAsync(0)
    expect(controller.getSnapshot().stepIndex).toBe(0)

    controller.stop()
  })
})
