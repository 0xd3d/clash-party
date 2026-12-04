import { spawn, type ChildProcess } from 'node:child_process'
import { getDefaultDevice } from '../core/dns'
import { cancelPrimaryInterfaceReload, handlePrimaryInterfaceChange } from '../core/manager'
import { createLogger } from '../utils/logger'
import {
  isPhysicalMacInterface,
  parsePrimaryInterfaceFromScutil,
  PrimaryInterfaceTracker
} from './networkInterfaceTracker'

export { isPhysicalMacInterface, parsePrimaryInterfaceFromScutil, PrimaryInterfaceTracker }

const logger = createLogger('NetworkInterfaceWatcher')

async function queryScutilPrimaryInterface(): Promise<string | null> {
  return await new Promise<string | null>((resolve) => {
    let settled = false
    const finish = (value: string | null): void => {
      if (settled) return
      settled = true
      resolve(value)
    }

    try {
      const proc = spawn('/usr/sbin/scutil', [], { stdio: ['pipe', 'pipe', 'ignore'] })
      let stdout = ''
      const timer = setTimeout(() => {
        try {
          proc.kill()
        } catch {
          // ignore
        }
        finish(null)
      }, 3000)

      proc.stdout.on('data', (chunk: Buffer) => {
        stdout += chunk.toString('utf8')
      })
      proc.on('error', () => {
        clearTimeout(timer)
        finish(null)
      })
      proc.on('close', () => {
        clearTimeout(timer)
        finish(parsePrimaryInterfaceFromScutil(stdout))
      })
      proc.stdin.end('show State:/Network/Global/IPv4\n')
    } catch {
      finish(null)
    }
  })
}

export async function readCurrentPrimaryPhysicalInterface(): Promise<string | null> {
  const fromScutil = await queryScutilPrimaryInterface()
  if (fromScutil) return fromScutil
  try {
    const fallback = await getDefaultDevice()
    return isPhysicalMacInterface(fallback) ? fallback : null
  } catch {
    return null
  }
}

let activeTracker: PrimaryInterfaceTracker | null = null
let scutilWatcher: ChildProcess | null = null
let restartTimer: ReturnType<typeof setTimeout> | null = null
let fallbackPollTimer: ReturnType<typeof setInterval> | null = null
let watcherRunning = false

function startFallbackPolling(): void {
  if (fallbackPollTimer || !watcherRunning) return
  fallbackPollTimer = setInterval(() => {
    activeTracker?.notifyNetworkEvent()
  }, 10_000)
}

function spawnScutilWatcher(): void {
  if (!watcherRunning) return
  const startedAt = Date.now()
  try {
    scutilWatcher = spawn('/usr/sbin/scutil', ['-w', 'State:/Network/Global/IPv4'], {
      stdio: 'ignore'
    })
  } catch (error) {
    logger.warn('Failed to spawn scutil primary-interface watcher; using polling fallback', error)
    startFallbackPolling()
    return
  }

  const proc = scutilWatcher
  proc.on('exit', () => {
    if (scutilWatcher === proc) scutilWatcher = null
    if (!watcherRunning) return
    activeTracker?.notifyNetworkEvent()
    const elapsed = Date.now() - startedAt
    const restartDelay = elapsed < 1000 ? 1500 : 250
    if (restartTimer) clearTimeout(restartTimer)
    restartTimer = setTimeout(() => {
      restartTimer = null
      spawnScutilWatcher()
    }, restartDelay)
  })

  proc.on('error', (error) => {
    if (scutilWatcher === proc) scutilWatcher = null
    logger.warn('scutil primary-interface watcher error; switching to polling fallback', error)
    startFallbackPolling()
  })
}

export async function initNetworkInterfaceWatcher(): Promise<void> {
  if (process.platform !== 'darwin') return
  if (watcherRunning) return

  watcherRunning = true
  activeTracker = new PrimaryInterfaceTracker({
    debounceMs: 800,
    readInterface: readCurrentPrimaryPhysicalInterface,
    onInterfaceSwitch: (prev, next) => {
      handlePrimaryInterfaceChange(prev, next)
    },
    onLog: (level, message) => {
      logger[level](message)
    }
  })

  await activeTracker.initialize()
  if (watcherRunning) {
    spawnScutilWatcher()
  }
}

export function suspendNetworkInterfaceWatcher(): void {
  activeTracker?.suspend()
}

export function resumeNetworkInterfaceWatcher(): void {
  activeTracker?.resume()
}

export async function recheckPrimaryInterfaceAfterResume(): Promise<boolean> {
  if (process.platform !== 'darwin' || !activeTracker) return false
  return (await activeTracker.consumeInterfaceChange()) !== null
}

export function cleanupNetworkInterfaceWatcher(): void {
  watcherRunning = false
  cancelPrimaryInterfaceReload()
  if (restartTimer) {
    clearTimeout(restartTimer)
    restartTimer = null
  }
  if (fallbackPollTimer) {
    clearInterval(fallbackPollTimer)
    fallbackPollTimer = null
  }
  if (scutilWatcher) {
    try {
      scutilWatcher.kill()
    } catch {
      // ignore
    }
    scutilWatcher = null
  }
  if (activeTracker) {
    activeTracker.dispose()
    activeTracker = null
  }
}
