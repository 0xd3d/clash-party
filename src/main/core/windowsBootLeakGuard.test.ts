import { describe, expect, it, vi } from 'vitest'
import {
  parseWindowsBootLeakGuardStatus,
  shouldAutoInstallWindowsBootLeakGuard
} from './windowsBootLeakGuard'

vi.mock('electron', () => ({
  app: {
    isPackaged: false,
    getAppPath: () => '/mock-app'
  }
}))

vi.mock('./admin', () => ({
  checkAdminPrivileges: vi.fn().mockResolvedValue(true)
}))

describe('Windows boot-leak guard parser', () => {
  it('parses valid boot-status JSON responses', () => {
    const status = parseWindowsBootLeakGuardStatus(
      JSON.stringify({
        protocolVersion: 1,
        serviceInstalled: true,
        serviceRunning: true,
        bootFiltersInstalled: true,
        bootFilterCount: 44,
        disabled: false
      })
    )
    expect(status).toEqual({
      protocolVersion: 1,
      serviceInstalled: true,
      serviceRunning: true,
      bootFiltersInstalled: true,
      bootFilterCount: 44,
      disabled: false
    })
  })

  it('surfaces native error JSON cleanly', () => {
    expect(() =>
      parseWindowsBootLeakGuardStatus(
        JSON.stringify({ protocolVersion: 1, error: 'Access denied' })
      )
    ).toThrow('Windows boot-leak guard: Access denied')
  })

  it('rejects malformed payloads', () => {
    expect(() =>
      parseWindowsBootLeakGuardStatus(
        JSON.stringify({ protocolVersion: 2, serviceInstalled: true })
      )
    ).toThrow('Malformed')
    expect(() =>
      parseWindowsBootLeakGuardStatus(
        JSON.stringify({
          protocolVersion: 1,
          serviceInstalled: true,
          serviceRunning: false,
          bootFiltersInstalled: false,
          bootFilterCount: -1,
          disabled: false
        })
      )
    ).toThrow('Malformed')
  })

  it('auto-installs only on elevated Windows with network protection + TUN enabled and guard not armed', () => {
    const unarmed = {
      protocolVersion: 1,
      serviceInstalled: false,
      serviceRunning: false,
      bootFiltersInstalled: false,
      bootFilterCount: 0,
      disabled: false
    }
    const armed = {
      protocolVersion: 1,
      serviceInstalled: true,
      serviceRunning: true,
      bootFiltersInstalled: true,
      bootFilterCount: 44,
      disabled: false
    }

    expect(
      shouldAutoInstallWindowsBootLeakGuard({
        platform: 'win32',
        isAdmin: true,
        networkProtection: true,
        tunEnabled: true,
        windowsBootLeakGuard: true,
        status: unarmed
      })
    ).toBe(true)

    expect(
      shouldAutoInstallWindowsBootLeakGuard({
        platform: 'win32',
        isAdmin: true,
        networkProtection: true,
        tunEnabled: true,
        windowsBootLeakGuard: true,
        status: armed
      })
    ).toBe(false)

    expect(
      shouldAutoInstallWindowsBootLeakGuard({
        platform: 'win32',
        isAdmin: false,
        networkProtection: true,
        tunEnabled: true,
        windowsBootLeakGuard: true,
        status: unarmed
      })
    ).toBe(false)

    expect(
      shouldAutoInstallWindowsBootLeakGuard({
        platform: 'win32',
        isAdmin: true,
        networkProtection: true,
        tunEnabled: true,
        windowsBootLeakGuard: false,
        status: unarmed
      })
    ).toBe(false)

    expect(
      shouldAutoInstallWindowsBootLeakGuard({
        platform: 'darwin',
        isAdmin: true,
        networkProtection: true,
        tunEnabled: true,
        windowsBootLeakGuard: true,
        status: unarmed
      })
    ).toBe(false)
  })
})
