const VIRTUAL_INTERFACE_PREFIXES = [
  'utun',
  'lo',
  'awdl',
  'llw',
  'ap',
  'bridge',
  'anpi',
  'gif',
  'stf',
  'ipsec',
  'ppp',
  'vmnet',
  'vmenet'
] as const

export function isPhysicalMacInterface(iface: string | null | undefined): iface is string {
  if (!iface) return false
  const trimmed = iface.trim()
  if (!trimmed || !/^[a-zA-Z0-9._-]+$/.test(trimmed)) return false
  const lower = trimmed.toLowerCase()
  return !VIRTUAL_INTERFACE_PREFIXES.some((prefix) => lower.startsWith(prefix))
}

export function parsePrimaryInterfaceFromScutil(output: string): string | null {
  const match = output.match(/^\s*PrimaryInterface\s*:\s*(\S+)/m)
  const candidate = match?.[1]?.trim() ?? null
  return isPhysicalMacInterface(candidate) ? candidate : null
}

export interface PrimaryInterfaceTrackerDeps {
  debounceMs?: number
  readInterface: () => Promise<string | null>
  onInterfaceSwitch: (previousInterface: string, nextInterface: string) => void
  onLog?: (level: 'info' | 'warn', message: string) => void
}

/**
 * Tracks the active macOS physical primary interface (e.g. en10 <-> en0) and
 * fires a debounced callback only when the underlying physical interface actually changes.
 * Virtual interfaces (utun*, awdl*, llw*, etc.) and transient link-down states are ignored
 * so CoreDevice/TUN churn never triggers spurious core reloads.
 */
export class PrimaryInterfaceTracker {
  private lastPhysicalInterface: string | null = null
  private initialized = false
  private suspended = false
  private debounceTimer: ReturnType<typeof setTimeout> | null = null
  private checking = false
  private checkQueued = false
  private disposed = false
  private readonly debounceMs: number

  constructor(private readonly deps: PrimaryInterfaceTrackerDeps) {
    this.debounceMs = deps.debounceMs ?? 800
  }

  async initialize(): Promise<void> {
    if (this.disposed) return
    const current = await this.deps.readInterface()
    if (this.disposed) return
    this.lastPhysicalInterface = current
    this.initialized = true
    if (current) {
      this.deps.onLog?.('info', `Baseline macOS primary physical interface: ${current}`)
    }
  }

  suspend(): void {
    if (this.disposed) return
    this.suspended = true
    this.checkQueued = false
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer)
      this.debounceTimer = null
    }
  }

  resume(): void {
    if (this.disposed) return
    this.suspended = false
  }

  notifyNetworkEvent(): void {
    if (this.disposed || this.suspended) return
    if (this.debounceTimer) clearTimeout(this.debounceTimer)
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null
      void this.checkNow()
    }, this.debounceMs)
  }

  async checkNow(): Promise<void> {
    if (this.disposed || this.suspended) return
    if (this.checking) {
      this.checkQueued = true
      return
    }
    this.checking = true
    try {
      const current = await this.deps.readInterface()
      if (this.disposed || this.suspended) return

      if (!this.initialized) {
        this.lastPhysicalInterface = current
        this.initialized = true
        return
      }

      if (!current) {
        // Keep lastPhysicalInterface across transient link-down so switching
        // en10 -> null -> en0 is detected as en10 -> en0 once en0 is ready.
        return
      }

      const previous = this.lastPhysicalInterface
      if (!previous) {
        this.lastPhysicalInterface = current
        return
      }

      if (previous !== current) {
        this.lastPhysicalInterface = current
        this.deps.onLog?.(
          'info',
          `Detected macOS primary interface switch: ${previous} -> ${current}`
        )
        this.deps.onInterfaceSwitch(previous, current)
      }
    } catch (error) {
      this.deps.onLog?.(
        'warn',
        `Failed to inspect macOS primary interface: ${error instanceof Error ? error.message : String(error)}`
      )
    } finally {
      this.checking = false
      if (this.checkQueued && !this.disposed && !this.suspended) {
        this.checkQueued = false
        void this.checkNow()
      }
    }
  }

  /**
   * Compares the current physical primary interface against the pre-sleep baseline
   * without invoking onInterfaceSwitch, so the resume coordinator can upgrade a
   * post-wake hot-reload into a full protected core restart when the interface changed
   * while the system was asleep.
   */
  async consumeInterfaceChange(): Promise<{ previous: string; next: string } | null> {
    if (this.disposed || this.suspended || !this.initialized) return null
    try {
      const current = await this.deps.readInterface()
      if (this.disposed || this.suspended || !current) return null
      const previous = this.lastPhysicalInterface
      if (!previous) {
        this.lastPhysicalInterface = current
        return null
      }
      if (previous !== current) {
        this.lastPhysicalInterface = current
        this.deps.onLog?.(
          'info',
          `Detected macOS primary interface switch across sleep: ${previous} -> ${current}`
        )
        return { previous, next: current }
      }
      return null
    } catch (error) {
      this.deps.onLog?.(
        'warn',
        `Failed to recheck macOS primary interface after resume: ${error instanceof Error ? error.message : String(error)}`
      )
      return null
    }
  }

  dispose(): void {
    this.disposed = true
    this.suspended = false
    this.checkQueued = false
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer)
      this.debounceTimer = null
    }
  }
}
