import { beforeEach, describe, expect, it, vi } from 'vitest'
import { initResumeRecovery, recoverAfterResume } from './resume'

const handlers: Record<string, () => void> = {}
const mocks = vi.hoisted(() => ({
  restartCore: vi.fn(),
  patchMihomoConfig: vi.fn(),
  recoverDNS: vi.fn(),
  mihomoHotReloadConfig: vi.fn(),
  handleSystemSuspend: vi.fn(),
  handleSystemResume: vi.fn(),
  cancelSystemResumeReload: vi.fn(),
  suspendNetworkInterfaceWatcher: vi.fn(),
  resumeNetworkInterfaceWatcher: vi.fn()
}))

vi.mock('electron', () => ({
  powerMonitor: {
    on: (event: string, handler: () => void) => {
      handlers[event] = handler
    }
  },
  net: { isOnline: () => true }
}))

vi.mock('../core/manager', () => ({
  hasCoreProcess: () => true,
  restartCore: mocks.restartCore,
  handleSystemSuspend: mocks.handleSystemSuspend,
  handleSystemResume: mocks.handleSystemResume,
  cancelSystemResumeReload: mocks.cancelSystemResumeReload
}))

vi.mock('./networkInterfaceWatcher', () => ({
  suspendNetworkInterfaceWatcher: mocks.suspendNetworkInterfaceWatcher,
  resumeNetworkInterfaceWatcher: mocks.resumeNetworkInterfaceWatcher
}))

vi.mock('../core/mihomoApi', () => ({
  mihomoVersion: vi.fn(),
  mihomoHotReloadConfig: mocks.mihomoHotReloadConfig,
  patchMihomoConfig: mocks.patchMihomoConfig
}))

vi.mock('../core/dns', () => ({
  recoverDNS: mocks.recoverDNS
}))

vi.mock('../utils/logger', () => ({
  createLogger: () => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn() })
}))

describe('lid sleep', () => {
  beforeEach(() => {
    for (const key of Object.keys(handlers)) delete handlers[key]
    mocks.restartCore.mockReset()
    mocks.patchMihomoConfig.mockReset()
    mocks.recoverDNS.mockReset()
    mocks.mihomoHotReloadConfig.mockReset()
    mocks.handleSystemSuspend.mockReset()
    mocks.handleSystemResume.mockReset()
    mocks.cancelSystemResumeReload.mockReset()
    mocks.suspendNetworkInterfaceWatcher.mockReset()
    mocks.resumeNetworkInterfaceWatcher.mockReset()
  })

  it('does not drop TUN or restore DNS when the lid sleeps', () => {
    expect(recoverAfterResume()).toEqual({
      keepRunning: true,
      dropTun: false,
      restoreSystemDNS: false,
      restartCore: false
    })
    expect(mocks.restartCore).not.toHaveBeenCalled()
    expect(mocks.patchMihomoConfig).not.toHaveBeenCalled()
    expect(mocks.mihomoHotReloadConfig).not.toHaveBeenCalled()
    expect(mocks.recoverDNS).not.toHaveBeenCalled()
  })

  it('keeps TUN up and pauses interface watcher across suspend and resume', async () => {
    initResumeRecovery()
    handlers.suspend()
    expect(mocks.suspendNetworkInterfaceWatcher).toHaveBeenCalledTimes(1)
    await vi.waitFor(() => expect(mocks.handleSystemSuspend).toHaveBeenCalledTimes(1))
    expect(mocks.handleSystemResume).not.toHaveBeenCalled()
    handlers.resume()
    expect(mocks.resumeNetworkInterfaceWatcher).toHaveBeenCalledTimes(1)
    await vi.waitFor(() => expect(mocks.handleSystemResume).toHaveBeenCalledTimes(1))
    expect(mocks.restartCore).not.toHaveBeenCalled()
    expect(mocks.patchMihomoConfig).not.toHaveBeenCalled()
    expect(mocks.mihomoHotReloadConfig).not.toHaveBeenCalled()
    expect(mocks.recoverDNS).not.toHaveBeenCalled()
  })
})
