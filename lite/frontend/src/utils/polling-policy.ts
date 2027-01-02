export const DEFAULT_POLLING_STEPS_MS = [30_000, 60_000, 120_000, 240_000] as const
export const DEFAULT_IDLE_PAUSE_MS = 30 * 60 * 1000
export const DEFAULT_JITTER_RATIO = 0.1
export const DEFAULT_MIN_RESUME_GAP_MS = 5_000

export interface PollingSnapshot {
  stepIndex: number
  currentIntervalMs: number
  nextDueAt: number | null
  pausedByVisibility: boolean
  pausedByIdle: boolean
  lastPollAt: number | null
  active: boolean
}

export interface PollingControllerOptions {
  /**
   * Executes one poll. Return `true` when new mail arrived to reset backoff,
   * or `false`/`void` when no new mail arrived to advance backoff.
   * Throwing backs off to the max interval instead of retrying tightly.
   */
  onPoll: () => Promise<boolean | void> | boolean | void
  /** Backoff steps in milliseconds. Defaults to [30_000, 60_000, 120_000, 240_000]. */
  stepsMs?: readonly number[]
  /** Random ±jitter ratio applied to scheduled intervals. Defaults to 0.1 (±10%). */
  jitterRatio?: number
  /** Pause automatic polling after this many ms with no new mail or manual refresh. */
  idlePauseMs?: number
  /** Minimum delay in ms between polls when resuming a visible tab. */
  minResumeGapMs?: number
  /** Additional gate (e.g. autoRefresh switch, first page, not auth-paused). */
  isEnabled?: () => boolean
  /** Visibility predicate. Defaults to `document.visibilityState === 'visible'`. */
  isVisible?: () => boolean
  /** Clock override for testing. */
  now?: () => number
  /** RNG override [0, 1) for testing jitter. */
  random?: () => number
  /** Optional listener called whenever polling state changes. */
  onStateChange?: (snapshot: PollingSnapshot) => void
}

export interface PollingController {
  start: () => void
  stop: () => void
  sync: () => void
  handleVisibilityChange: () => void
  recordManualRefresh: (hasNewMail?: boolean) => void
  recordPollResult: (hasNewMail: boolean) => void
  getSnapshot: () => PollingSnapshot
}

function defaultIsVisible(): boolean {
  if (typeof document === 'undefined') return true
  return document.visibilityState === 'visible'
}

const sanitizeSteps = (stepsMs: readonly number[] | undefined): readonly number[] => {
  const valid = (stepsMs ?? []).filter((step) => Number.isFinite(step) && step > 0)
  return valid.length > 0 ? valid : DEFAULT_POLLING_STEPS_MS
}

export function computeBackoffInterval(
  stepIndex: number,
  stepsMs: readonly number[] = DEFAULT_POLLING_STEPS_MS,
  jitterRatio = DEFAULT_JITTER_RATIO,
  random: () => number = Math.random,
): number {
  // A 0/negative/NaN step would schedule a tight retry loop against the
  // Worker API; fall back to the safe default steps instead.
  const safeSteps = sanitizeSteps(stepsMs)
  const safeIndex = Number.isFinite(stepIndex) ? Math.trunc(stepIndex) : 0
  const clampedIndex = Math.max(0, Math.min(safeIndex, safeSteps.length - 1))
  const base = safeSteps[clampedIndex]
  const safeJitter = Number.isFinite(jitterRatio)
    ? Math.max(0, Math.min(jitterRatio, 0.9))
    : DEFAULT_JITTER_RATIO
  if (safeJitter <= 0) return base
  const roll = random()
  const safeRoll = Number.isFinite(roll) ? Math.max(0, Math.min(roll, 1)) : 0.5
  const offset = (safeRoll * 2 - 1) * safeJitter
  return Math.max(1_000, Math.round(base * (1 + offset)))
}

export function createPollingController(options: PollingControllerOptions): PollingController {
  const stepsMs = sanitizeSteps(options.stepsMs)
  const jitterRatio = options.jitterRatio ?? DEFAULT_JITTER_RATIO
  const idlePauseMs = Number.isFinite(options.idlePauseMs) && (options.idlePauseMs as number) >= 0
    ? (options.idlePauseMs as number)
    : DEFAULT_IDLE_PAUSE_MS
  const minResumeGapMs = Number.isFinite(options.minResumeGapMs) && (options.minResumeGapMs as number) >= 0
    ? (options.minResumeGapMs as number)
    : DEFAULT_MIN_RESUME_GAP_MS
  const isEnabled = options.isEnabled ?? (() => true)
  const isVisible = options.isVisible ?? defaultIsVisible
  const now = options.now ?? (() => Date.now())
  const random = options.random ?? Math.random

  let started = false
  let listenerAttached = false
  let timer: ReturnType<typeof setTimeout> | null = null
  let inFlight = false
  let stepIndex = 0
  let nextDueAt: number | null = null
  let lastPollAt: number | null = null
  let lastActivityAt = now()
  let pausedByVisibility = false
  let pausedByIdle = false
  // Bumped by manual refresh / stop so a poll already in flight cannot
  // overwrite the reset (or reschedule after stop) when it resolves.
  let generation = 0

  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer)
      timer = null
    }
  }

  const getSnapshot = (): PollingSnapshot => ({
    stepIndex,
    currentIntervalMs: stepsMs[Math.max(0, Math.min(stepIndex, stepsMs.length - 1))],
    nextDueAt,
    pausedByVisibility,
    pausedByIdle,
    lastPollAt,
    active: started && isEnabled() && !pausedByVisibility && !pausedByIdle,
  })

  const emit = () => {
    options.onStateChange?.(getSnapshot())
  }

  const checkIdle = (currentTime: number): boolean => {
    if (idlePauseMs <= 0) return false
    if (currentTime - lastActivityAt >= idlePauseMs) {
      pausedByIdle = true
      nextDueAt = null
      clearTimer()
      emit()
      return true
    }
    return false
  }

  const scheduleFromStep = (preserveExistingDueAt = false) => {
    clearTimer()
    if (!started || !isEnabled()) {
      pausedByVisibility = false
      emit()
      return
    }
    if (pausedByIdle) {
      emit()
      return
    }
    const currentTime = now()
    if (checkIdle(currentTime)) return

    if (!isVisible()) {
      pausedByVisibility = true
      if (nextDueAt === null) {
        nextDueAt = currentTime + computeBackoffInterval(stepIndex, stepsMs, jitterRatio, random)
      }
      emit()
      return
    }

    pausedByVisibility = false
    let delayMs: number
    if (preserveExistingDueAt && nextDueAt !== null) {
      delayMs = Math.max(0, nextDueAt - currentTime)
    } else {
      delayMs = computeBackoffInterval(stepIndex, stepsMs, jitterRatio, random)
      nextDueAt = currentTime + delayMs
    }

    if (idlePauseMs > 0) {
      const idleRemainingMs = Math.max(0, idlePauseMs - (currentTime - lastActivityAt))
      if (idleRemainingMs < delayMs) {
        delayMs = idleRemainingMs
      }
    }

    timer = setTimeout(() => {
      timer = null
      void executePoll()
    }, delayMs)
    emit()
  }

  const executePoll = async () => {
    if (!started || inFlight) return
    if (!isEnabled()) {
      clearTimer()
      emit()
      return
    }
    if (!isVisible()) {
      pausedByVisibility = true
      clearTimer()
      emit()
      return
    }
    const currentTime = now()
    if (checkIdle(currentTime)) return

    inFlight = true
    lastPollAt = currentTime
    const pollGeneration = generation
    try {
      const hasNewMail = await options.onPoll()
      if (!started || pollGeneration !== generation) return
      recordPollResultInternal(Boolean(hasNewMail))
    } catch {
      if (!started || pollGeneration !== generation) return
      // Back off to max interval on errors instead of hammering the Worker API.
      stepIndex = stepsMs.length - 1
      nextDueAt = null
      scheduleFromStep(false)
    } finally {
      inFlight = false
    }
  }

  const recordPollResultInternal = (hasNewMail: boolean) => {
    const currentTime = now()
    if (hasNewMail) {
      stepIndex = 0
      lastActivityAt = currentTime
      pausedByIdle = false
    } else {
      stepIndex = Math.min(stepIndex + 1, stepsMs.length - 1)
    }
    nextDueAt = null
    scheduleFromStep(false)
  }

  const handleVisibilityChange = () => {
    if (!started) return
    if (!isVisible()) {
      pausedByVisibility = true
      clearTimer()
      emit()
      return
    }

    pausedByVisibility = false
    if (!isEnabled() || pausedByIdle) {
      emit()
      return
    }

    const currentTime = now()
    if (checkIdle(currentTime)) return

    const overdue = nextDueAt !== null && currentTime >= nextDueAt
    if (overdue) {
      const sinceLast = lastPollAt === null ? Number.POSITIVE_INFINITY : currentTime - lastPollAt
      if (sinceLast >= minResumeGapMs) {
        void executePoll()
      } else {
        const waitMs = Math.max(0, minResumeGapMs - sinceLast)
        nextDueAt = currentTime + waitMs
        clearTimer()
        timer = setTimeout(() => {
          timer = null
          void executePoll()
        }, waitMs)
        emit()
      }
      return
    }

    scheduleFromStep(true)
  }

  const start = () => {
    if (started) {
      scheduleFromStep(true)
      return
    }
    started = true
    lastActivityAt = now()
    pausedByIdle = false
    if (typeof document !== 'undefined' && !listenerAttached) {
      document.addEventListener('visibilitychange', handleVisibilityChange)
      listenerAttached = true
    }
    scheduleFromStep(false)
  }

  const stop = () => {
    generation += 1
    started = false
    clearTimer()
    if (typeof document !== 'undefined' && listenerAttached) {
      document.removeEventListener('visibilitychange', handleVisibilityChange)
      listenerAttached = false
    }
    emit()
  }

  const sync = () => {
    if (!started) return
    if (!isEnabled()) {
      clearTimer()
      emit()
      return
    }
    if (pausedByIdle) {
      emit()
      return
    }
    if (!isVisible()) {
      pausedByVisibility = true
      clearTimer()
      emit()
      return
    }
    if (timer === null && !inFlight) {
      scheduleFromStep(nextDueAt !== null && nextDueAt > now())
    }
  }

  const recordManualRefresh = (hasNewMail = false) => {
    generation += 1
    const currentTime = now()
    lastActivityAt = currentTime
    lastPollAt = currentTime
    pausedByIdle = false
    stepIndex = 0
    nextDueAt = null
    if (hasNewMail) {
      // Already reset to base step above.
    }
    if (started) {
      scheduleFromStep(false)
    } else {
      emit()
    }
  }

  const recordPollResult = (hasNewMail: boolean) => {
    recordPollResultInternal(hasNewMail)
  }

  return {
    start,
    stop,
    sync,
    handleVisibilityChange,
    recordManualRefresh,
    recordPollResult,
    getSnapshot,
  }
}
