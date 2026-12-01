export const DEFAULT_RESUME_RELOAD_DELAY_MS = 5000
export const DEFAULT_RESUME_RETRY_DELAYS_MS = [10_000, 25_000] as const

export interface ResumeReloadDeps {
  reasonLabel?: string
  initialDelayMs?: number
  retryDelaysMs?: readonly number[]
  /** When true, a schedule() arriving while an attempt is in-flight queues one trailing run. */
  rescheduleIfInFlight?: boolean
  hasCoreProcess: () => boolean
  isTunEnabled: () => Promise<boolean>
  isNetworkProtectionEnabled: () => Promise<boolean>
  reloadConfig: () => Promise<void>
  inspectGuard: () => Promise<boolean>
  restartCoreProtected: () => Promise<void>
  notifyStateChanged: () => void
  onLog: (level: 'info' | 'warn' | 'error', message: string, detail?: unknown) => void
}

/**
 * Coordinates post-resume config reloads with single-flight locking,
 * fail-closed guard checks, and bounded backoff retries.
 */
export class ResumeReloadCoordinator {
  private timer: ReturnType<typeof setTimeout> | null = null
  private inFlight: Promise<void> | null = null
  private pendingReschedule = false
  private generation = 0
  private readonly initialDelayMs: number
  private readonly retryDelaysMs: readonly number[]
  private readonly reasonLabel: string
  private readonly rescheduleIfInFlight: boolean

  constructor(private readonly deps: ResumeReloadDeps) {
    this.initialDelayMs = deps.initialDelayMs ?? DEFAULT_RESUME_RELOAD_DELAY_MS
    this.retryDelaysMs = deps.retryDelaysMs ?? DEFAULT_RESUME_RETRY_DELAYS_MS
    this.reasonLabel = deps.reasonLabel ?? 'system resume'
    this.rescheduleIfInFlight = deps.rescheduleIfInFlight ?? false
  }

  schedule(): void {
    // Avoid overlapping reloads if another event fires while one is already executing.
    if (this.inFlight) {
      if (this.rescheduleIfInFlight) this.pendingReschedule = true
      return
    }
    this.pendingReschedule = false
    if (this.timer) clearTimeout(this.timer)
    const targetGeneration = ++this.generation
    this.timer = setTimeout(() => {
      this.timer = null
      void this.runReloadAttempt(targetGeneration, 0)
    }, this.initialDelayMs)
  }

  cancel(): void {
    this.generation++
    this.pendingReschedule = false
    if (!this.timer) return
    clearTimeout(this.timer)
    this.timer = null
  }

  private scheduleRetry(
    targetGeneration: number,
    nextAttempt: number,
    guardConfirmed: boolean
  ): void {
    if (targetGeneration !== this.generation || nextAttempt > this.retryDelaysMs.length) return
    const delayMs = this.retryDelaysMs[nextAttempt - 1]
    const useRestartFallback = nextAttempt === this.retryDelaysMs.length && !guardConfirmed
    this.timer = setTimeout(() => {
      this.timer = null
      if (useRestartFallback) {
        void this.runRestartFallback(targetGeneration)
      } else {
        void this.runReloadAttempt(targetGeneration, nextAttempt)
      }
    }, delayMs)
  }

  private async isProtectionConfirmed(): Promise<boolean> {
    let protectionEnabled = true
    try {
      protectionEnabled = await this.deps.isNetworkProtectionEnabled()
    } catch {
      protectionEnabled = true
    }
    if (!protectionEnabled) return true
    try {
      return await this.deps.inspectGuard()
    } catch {
      return false
    }
  }

  private async runReloadAttempt(targetGeneration: number, attemptIndex: number): Promise<void> {
    if (targetGeneration !== this.generation || this.inFlight) return
    const task = (async () => {
      if (!this.deps.hasCoreProcess()) return
      if (!(await this.deps.isTunEnabled())) return
      if (targetGeneration !== this.generation) return

      try {
        await this.deps.reloadConfig()
        if (targetGeneration !== this.generation) return
        this.deps.onLog('info', `Reloaded core config after ${this.reasonLabel}`)
        this.deps.notifyStateChanged()
      } catch (error) {
        if (targetGeneration !== this.generation) return
        const guardConfirmed = await this.isProtectionConfirmed()
        if (targetGeneration !== this.generation) return

        if (!guardConfirmed) {
          this.deps.onLog(
            'error',
            `Failed to reload core config after ${this.reasonLabel} and network protection is unconfirmed; keeping fail-closed DNS`,
            error
          )
          this.deps.notifyStateChanged()
        } else {
          this.deps.onLog(
            'warn',
            `Failed to reload core config after ${this.reasonLabel} (protection remains active)`,
            error
          )
        }

        if (attemptIndex >= this.retryDelaysMs.length) {
          this.deps.onLog(
            'error',
            `Exhausted ${this.reasonLabel} reload retries; keeping current fail-closed state`
          )
          this.deps.notifyStateChanged()
          return
        }

        this.scheduleRetry(targetGeneration, attemptIndex + 1, guardConfirmed)
      }
    })().finally(() => {
      if (this.inFlight === task) this.inFlight = null
      if (this.pendingReschedule) {
        this.pendingReschedule = false
        if (targetGeneration === this.generation) this.schedule()
      }
    })
    this.inFlight = task
    await task
  }

  private async runRestartFallback(targetGeneration: number): Promise<void> {
    if (targetGeneration !== this.generation || this.inFlight) return
    const task = (async () => {
      if (!this.deps.hasCoreProcess()) return
      if (!(await this.deps.isTunEnabled())) return
      if (targetGeneration !== this.generation) return

      try {
        this.deps.onLog(
          'warn',
          `Retrying protected core restart after unconfirmed ${this.reasonLabel} guard`
        )
        await this.deps.restartCoreProtected()
        if (targetGeneration !== this.generation) return
        this.deps.onLog('info', `Recovered core after ${this.reasonLabel} restart fallback`)
        this.deps.notifyStateChanged()
      } catch (error) {
        this.deps.onLog(
          'error',
          `Protected core restart fallback failed after ${this.reasonLabel}; keeping fail-closed DNS`,
          error
        )
        this.deps.notifyStateChanged()
      }
    })().finally(() => {
      if (this.inFlight === task) this.inFlight = null
      if (this.pendingReschedule) {
        this.pendingReschedule = false
        if (targetGeneration === this.generation) this.schedule()
      }
    })
    this.inFlight = task
    await task
  }
}
