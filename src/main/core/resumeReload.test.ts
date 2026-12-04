import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ResumeReloadCoordinator, type ResumeReloadDeps } from './resumeReload'

function createDeps(overrides: Partial<ResumeReloadDeps> = {}): ResumeReloadDeps {
  return {
    initialDelayMs: 5000,
    retryDelaysMs: [10_000, 25_000],
    hasCoreProcess: vi.fn(() => true),
    isTunEnabled: vi.fn().mockResolvedValue(true),
    isNetworkProtectionEnabled: vi.fn().mockResolvedValue(true),
    reloadConfig: vi.fn().mockResolvedValue(undefined),
    inspectGuard: vi.fn().mockResolvedValue(true),
    restartCoreProtected: vi.fn().mockResolvedValue(undefined),
    notifyStateChanged: vi.fn(),
    onLog: vi.fn(),
    ...overrides
  }
}

describe('ResumeReloadCoordinator', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('runs reload once after initial delay and does not overlap concurrent resume events', async () => {
    let resolveReload!: () => void
    const reloadConfig = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveReload = resolve
        })
    )
    const deps = createDeps({ reloadConfig })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(5000)
    expect(reloadConfig).toHaveBeenCalledTimes(1)

    // Another resume while in-flight must not schedule an overlapping reload.
    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(reloadConfig).toHaveBeenCalledTimes(1)

    resolveReload()
    await vi.runAllTimersAsync()
    expect(deps.notifyStateChanged).toHaveBeenCalledTimes(1)
  })

  it('cancels pending reload and retries when suspended again', async () => {
    const deps = createDeps()
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(3000)
    coordinator.cancel()
    await vi.advanceTimersByTimeAsync(60_000)

    expect(deps.reloadConfig).not.toHaveBeenCalled()
  })

  it('backs off without restarting core when network guard remains active after reload failure', async () => {
    const reloadConfig = vi
      .fn()
      .mockRejectedValueOnce(new Error('transient timeout'))
      .mockResolvedValueOnce(undefined)
    const deps = createDeps({
      reloadConfig,
      inspectGuard: vi.fn().mockResolvedValue(true)
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(5000)
    expect(reloadConfig).toHaveBeenCalledTimes(1)
    expect(deps.restartCoreProtected).not.toHaveBeenCalled()

    await vi.advanceTimersByTimeAsync(10_000)
    expect(reloadConfig).toHaveBeenCalledTimes(2)
    expect(deps.restartCoreProtected).not.toHaveBeenCalled()
    expect(deps.notifyStateChanged).toHaveBeenCalledTimes(1)
  })

  it('alerts immediately when guard is unconfirmed and performs one protected restart on final retry', async () => {
    const reloadConfig = vi.fn().mockRejectedValue(new Error('traffic-arm failed'))
    const deps = createDeps({
      reloadConfig,
      inspectGuard: vi.fn().mockResolvedValue(false)
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(5000)
    expect(reloadConfig).toHaveBeenCalledTimes(1)
    expect(deps.notifyStateChanged).toHaveBeenCalledTimes(1)
    expect(deps.onLog).toHaveBeenCalledWith(
      'error',
      expect.stringContaining('unconfirmed'),
      expect.any(Error)
    )

    // Retry 1 (+10s): attempts hot reload again without restarting core yet.
    await vi.advanceTimersByTimeAsync(10_000)
    expect(reloadConfig).toHaveBeenCalledTimes(2)
    expect(deps.restartCoreProtected).not.toHaveBeenCalled()

    // Retry 2 (+25s): guard is still unconfirmed, so trigger one protected restart and stop.
    await vi.advanceTimersByTimeAsync(25_000)
    expect(deps.restartCoreProtected).toHaveBeenCalledTimes(1)

    await vi.advanceTimersByTimeAsync(60_000)
    expect(reloadConfig).toHaveBeenCalledTimes(2)
    expect(deps.restartCoreProtected).toHaveBeenCalledTimes(1)
  })

  it('stops retrying after exhausting backoff when guard stays active', async () => {
    const reloadConfig = vi.fn().mockRejectedValue(new Error('still busy'))
    const deps = createDeps({
      reloadConfig,
      inspectGuard: vi.fn().mockResolvedValue(true)
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(5000)
    await vi.advanceTimersByTimeAsync(10_000)
    await vi.advanceTimersByTimeAsync(25_000)
    await vi.advanceTimersByTimeAsync(120_000)

    expect(reloadConfig).toHaveBeenCalledTimes(3)
    expect(deps.restartCoreProtected).not.toHaveBeenCalled()
    expect(deps.onLog).toHaveBeenCalledWith(
      'error',
      expect.stringContaining('Exhausted system resume reload retries')
    )
  })

  it('queues one trailing run when rescheduleIfInFlight is enabled and an interface flips mid-restart', async () => {
    let resolveFirst!: () => void
    const reloadConfig = vi
      .fn()
      .mockImplementationOnce(
        () =>
          new Promise<void>((resolve) => {
            resolveFirst = resolve
          })
      )
      .mockResolvedValueOnce(undefined)
    const deps = createDeps({
      reasonLabel: 'primary interface change',
      initialDelayMs: 1500,
      rescheduleIfInFlight: true,
      reloadConfig
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(1500)
    expect(reloadConfig).toHaveBeenCalledTimes(1)

    // Interface switches again while the first protected restart is still in flight.
    coordinator.schedule()
    coordinator.schedule()
    expect(reloadConfig).toHaveBeenCalledTimes(1)

    resolveFirst()
    await vi.advanceTimersByTimeAsync(1500)
    expect(reloadConfig).toHaveBeenCalledTimes(2)
    expect(deps.notifyStateChanged).toHaveBeenCalledTimes(2)
  })

  it('recovers a missing core after resume when canRecoverMissingCore is true', async () => {
    const deps = createDeps({
      hasCoreProcess: vi.fn(() => false),
      canRecoverMissingCore: vi.fn(() => true)
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(5000)

    expect(deps.reloadConfig).not.toHaveBeenCalled()
    expect(deps.restartCoreProtected).toHaveBeenCalledTimes(1)
    expect(deps.notifyStateChanged).toHaveBeenCalledTimes(1)
  })

  it('skips recovery when core is missing and canRecoverMissingCore is false', async () => {
    const deps = createDeps({
      hasCoreProcess: vi.fn(() => false),
      canRecoverMissingCore: vi.fn(() => false)
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(5000)

    expect(deps.reloadConfig).not.toHaveBeenCalled()
    expect(deps.restartCoreProtected).not.toHaveBeenCalled()
  })

  it('keeps retrying protected restart when an initial attempt kills the core during sleep/DarkWake', async () => {
    let running = true
    const reloadConfig = vi.fn().mockImplementationOnce(async () => {
      running = false
      throw new Error('Timed out waiting for core API readiness: 30000ms')
    })
    const restartCoreProtected = vi.fn().mockImplementation(async () => {
      running = true
    })
    const deps = createDeps({
      reasonLabel: 'primary interface change',
      initialDelayMs: 1500,
      retryDelaysMs: [4000, 10_000],
      hasCoreProcess: () => running,
      canRecoverMissingCore: () => true,
      reloadConfig,
      inspectGuard: vi.fn().mockResolvedValue(false),
      restartCoreProtected
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(1500)
    expect(reloadConfig).toHaveBeenCalledTimes(1)
    expect(running).toBe(false)

    // Retry 1 (+4s) must still run even though running is false, recovering via restartCoreProtected.
    await vi.advanceTimersByTimeAsync(4000)
    expect(restartCoreProtected).toHaveBeenCalledTimes(1)
    expect(running).toBe(true)
  })

  it('upgrades post-resume hot-reload to protected restart when primary interface changed across sleep', async () => {
    const shouldRestartInsteadOfReload = vi
      .fn()
      .mockResolvedValueOnce(true)
      .mockResolvedValueOnce(false)
    const restartCoreProtected = vi
      .fn()
      .mockRejectedValueOnce(new Error('transient wifi bringup'))
      .mockResolvedValueOnce(undefined)
    const deps = createDeps({
      shouldRestartInsteadOfReload,
      restartCoreProtected,
      inspectGuard: vi.fn().mockResolvedValue(true)
    })
    const coordinator = new ResumeReloadCoordinator(deps)

    coordinator.schedule()
    await vi.advanceTimersByTimeAsync(5000)
    expect(restartCoreProtected).toHaveBeenCalledTimes(1)
    expect(deps.reloadConfig).not.toHaveBeenCalled()

    // Retry within the same generation preserves the forced restart decision instead of falling back to hot-reload.
    await vi.advanceTimersByTimeAsync(10_000)
    expect(restartCoreProtected).toHaveBeenCalledTimes(2)
    expect(deps.reloadConfig).not.toHaveBeenCalled()
    expect(deps.notifyStateChanged).toHaveBeenCalledTimes(1)
  })
})
