import { describe, expect, it, vi } from 'vitest'
import { parseWindowsBootLeakGuardStatus } from './windowsBootLeakGuard'

vi.mock('electron', () => ({
  app: {
    isPackaged: false,
    getAppPath: () => '/mock-app'
  }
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
})
