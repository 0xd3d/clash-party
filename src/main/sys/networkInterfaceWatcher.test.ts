import { describe, expect, it, vi } from 'vitest'
import {
  isPhysicalMacInterface,
  parsePrimaryInterfaceFromScutil,
  PrimaryInterfaceTracker
} from './networkInterfaceTracker'

describe('macOS primary interface watcher', () => {
  it('filters out virtual tunnel/helper interfaces and accepts physical interfaces', () => {
    expect(isPhysicalMacInterface('en0')).toBe(true)
    expect(isPhysicalMacInterface('en10')).toBe(true)
    expect(isPhysicalMacInterface('utun6')).toBe(false)
    expect(isPhysicalMacInterface('utun1500')).toBe(false)
    expect(isPhysicalMacInterface('lo0')).toBe(false)
    expect(isPhysicalMacInterface('awdl0')).toBe(false)
    expect(isPhysicalMacInterface('bridge0')).toBe(false)
    expect(isPhysicalMacInterface('')).toBe(false)
    expect(isPhysicalMacInterface(null)).toBe(false)
  })

  it('parses PrimaryInterface from scutil output and rejects virtual interfaces', () => {
    const scutilOut = `
<dictionary> {
  PrimaryInterface : en10
  PrimaryService : 9A4B3C2D-1111-2222-3333-444455556666
  Router : 192.168.1.1
}
`
    expect(parsePrimaryInterfaceFromScutil(scutilOut)).toBe('en10')
    expect(
      parsePrimaryInterfaceFromScutil('<dictionary> {\n  PrimaryInterface : utun1500\n}')
    ).toBeNull()
  })

  it('triggers onInterfaceSwitch when switching en10 -> null -> en0 without firing on baseline or same interface', async () => {
    vi.useFakeTimers()
    try {
      const sequence: Array<string | null> = ['en10', 'en10', null, 'en0', 'en0', 'en10']
      let idx = 0
      const switches: Array<[string, string]> = []
      const tracker = new PrimaryInterfaceTracker({
        debounceMs: 500,
        readInterface: async () => sequence[Math.min(idx++, sequence.length - 1)],
        onInterfaceSwitch: (prev, next) => switches.push([prev, next])
      })

      await tracker.initialize()
      expect(switches).toEqual([])

      // Same interface (en10 -> en10): no switch
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(500)
      expect(switches).toEqual([])

      // Transient link down (en10 -> null): no switch yet
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(500)
      expect(switches).toEqual([])

      // Wi-Fi comes up (en10 -> en0): switch detected!
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(500)
      expect(switches).toEqual([['en10', 'en0']])

      // Duplicate en0 event: ignored
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(500)
      expect(switches).toEqual([['en10', 'en0']])

      // Ethernet plugged back in (en0 -> en10): switch detected!
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(500)
      expect(switches).toEqual([
        ['en10', 'en0'],
        ['en0', 'en10']
      ])

      tracker.dispose()
    } finally {
      vi.useRealTimers()
    }
  })

  it('debounces rapid network change bursts into a single check', async () => {
    vi.useFakeTimers()
    try {
      let current: string | null = 'en10'
      const readInterface = vi.fn(async () => current)
      const switches: Array<[string, string]> = []
      const tracker = new PrimaryInterfaceTracker({
        debounceMs: 800,
        readInterface,
        onInterfaceSwitch: (prev, next) => switches.push([prev, next])
      })

      await tracker.initialize()
      readInterface.mockClear()

      current = 'en0'
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(300)
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(300)
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(800)

      expect(readInterface).toHaveBeenCalledTimes(1)
      expect(switches).toEqual([['en10', 'en0']])
      tracker.dispose()
    } finally {
      vi.useRealTimers()
    }
  })

  it('suppresses interface switches while suspended and reports the switch via consumeInterfaceChange after resume', async () => {
    vi.useFakeTimers()
    try {
      let current: string | null = 'en10'
      const switches: Array<[string, string]> = []
      const tracker = new PrimaryInterfaceTracker({
        debounceMs: 500,
        readInterface: async () => current,
        onInterfaceSwitch: (prev, next) => switches.push([prev, next])
      })

      await tracker.initialize()

      // Lid closes / system suspends; dock en10 disappears and macOS falls back to en0.
      tracker.suspend()
      current = 'en0'
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(2000)
      await tracker.checkNow()
      expect(switches).toEqual([])
      expect(await tracker.consumeInterfaceChange()).toBeNull()

      // System resumes: consumeInterfaceChange observes en10 -> en0 once and updates baseline.
      tracker.resume()
      expect(await tracker.consumeInterfaceChange()).toEqual({ previous: 'en10', next: 'en0' })
      expect(switches).toEqual([])
      expect(await tracker.consumeInterfaceChange()).toBeNull()

      // Subsequent normal switch after resume still triggers onInterfaceSwitch.
      current = 'en10'
      tracker.notifyNetworkEvent()
      await vi.advanceTimersByTimeAsync(500)
      expect(switches).toEqual([['en0', 'en10']])

      tracker.dispose()
    } finally {
      vi.useRealTimers()
    }
  })
})
