import { execFile } from 'node:child_process'
import path from 'node:path'
import { promisify } from 'node:util'
import { app } from 'electron'
import { checkAdminPrivileges } from './admin'

const execute = promisify(execFile)

export interface WindowsBootLeakGuardStatus {
  protocolVersion: number
  serviceInstalled: boolean
  serviceRunning: boolean
  bootFiltersInstalled: boolean
  bootFilterCount: number
  disabled: boolean
}

export function shouldAutoInstallWindowsBootLeakGuard(params: {
  platform: NodeJS.Platform
  isAdmin: boolean
  networkProtection: boolean
  tunEnabled: boolean
  windowsBootLeakGuard?: boolean
  status: WindowsBootLeakGuardStatus
}): boolean {
  if (params.platform !== 'win32') return false
  if (!params.isAdmin) return false
  if (!params.networkProtection || !params.tunEnabled) return false
  if (params.windowsBootLeakGuard === false) return false
  return (
    !params.status.serviceInstalled || params.status.disabled || !params.status.bootFiltersInstalled
  )
}

export function parseWindowsBootLeakGuardStatus(raw: string): WindowsBootLeakGuardStatus {
  const parsed: unknown = JSON.parse(raw)
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Invalid Windows boot-leak guard status response')
  }
  const obj = parsed as Record<string, unknown>
  if (typeof obj.error === 'string') {
    throw new Error(`Windows boot-leak guard: ${obj.error.slice(0, 160)}`)
  }
  if (
    obj.protocolVersion !== 1 ||
    typeof obj.serviceInstalled !== 'boolean' ||
    typeof obj.serviceRunning !== 'boolean' ||
    typeof obj.bootFiltersInstalled !== 'boolean' ||
    !Number.isSafeInteger(obj.bootFilterCount) ||
    Number(obj.bootFilterCount) < 0 ||
    typeof obj.disabled !== 'boolean'
  ) {
    throw new Error('Malformed Windows boot-leak guard status payload')
  }
  return {
    protocolVersion: 1,
    serviceInstalled: obj.serviceInstalled,
    serviceRunning: obj.serviceRunning,
    bootFiltersInstalled: obj.bootFiltersInstalled,
    bootFilterCount: Number(obj.bootFilterCount),
    disabled: obj.disabled
  }
}

function windowsBootGuardHelperPath(): string {
  return app.isPackaged
    ? path.join(process.resourcesPath, 'files', 'party.mihomo.network-guard.exe')
    : path.join(
        app.getAppPath(),
        'build',
        'native',
        'windows',
        process.arch,
        'party.mihomo.network-guard.exe'
      )
}

type BootGuardCommand =
  'boot-status' | 'install-boot-guard' | 'boot-disable' | 'uninstall-boot-guard'

async function runElevatedBootGuardCommand(
  helper: string,
  command: Exclude<BootGuardCommand, 'boot-status'>
): Promise<WindowsBootLeakGuardStatus> {
  const escapedHelper = helper.replace(/'/g, "''")
  const psScript = `$p = Start-Process -FilePath '${escapedHelper}' -ArgumentList '${command}' -Verb RunAs -WindowStyle Hidden -PassThru -Wait; exit $p.ExitCode`
  await execute('powershell.exe', ['-NoProfile', '-Command', psScript], {
    timeout: 30000,
    maxBuffer: 32 * 1024,
    encoding: 'utf8',
    windowsHide: true
  })
  if (command === 'install-boot-guard') {
    return {
      protocolVersion: 1,
      serviceInstalled: true,
      serviceRunning: true,
      bootFiltersInstalled: true,
      bootFilterCount: 1,
      disabled: false
    }
  }
  if (command === 'boot-disable') {
    return {
      protocolVersion: 1,
      serviceInstalled: true,
      serviceRunning: false,
      bootFiltersInstalled: false,
      bootFilterCount: 0,
      disabled: true
    }
  }
  return {
    protocolVersion: 1,
    serviceInstalled: false,
    serviceRunning: false,
    bootFiltersInstalled: false,
    bootFilterCount: 0,
    disabled: true
  }
}

async function runBootGuardCommand(
  command: BootGuardCommand,
  options?: { allowElevate?: boolean }
): Promise<WindowsBootLeakGuardStatus> {
  if (process.platform !== 'win32') {
    return {
      protocolVersion: 1,
      serviceInstalled: false,
      serviceRunning: false,
      bootFiltersInstalled: false,
      bootFilterCount: 0,
      disabled: true
    }
  }
  const helper = windowsBootGuardHelperPath()
  const isAdmin = await checkAdminPrivileges()
  if (!isAdmin) {
    if (command === 'boot-status' || !options?.allowElevate) {
      throw new Error('Administrator privileges are required for Windows Boot-Guard')
    }
    return runElevatedBootGuardCommand(helper, command)
  }
  try {
    const { stdout } = await execute(helper, [command], {
      timeout: 15000,
      maxBuffer: 32 * 1024,
      encoding: 'utf8',
      windowsHide: true
    })
    return parseWindowsBootLeakGuardStatus(stdout)
  } catch (error) {
    if (
      error &&
      typeof error === 'object' &&
      'stdout' in error &&
      typeof error.stdout === 'string' &&
      error.stdout.trim().length > 0
    ) {
      try {
        parseWindowsBootLeakGuardStatus(error.stdout)
      } catch (parsed) {
        if (parsed instanceof Error && parsed.message.startsWith('Windows boot-leak guard: ')) {
          throw parsed
        }
      }
    }
    throw error
  }
}

export async function inspectWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('boot-status')
}

export async function installWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('install-boot-guard', { allowElevate: true })
}

export async function disableWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('boot-disable', { allowElevate: true })
}

export async function uninstallWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('uninstall-boot-guard', { allowElevate: true })
}

export async function syncWindowsBootLeakGuardAfterCoreStart(
  appConfig: Pick<IAppConfig, 'networkProtection' | 'windowsBootLeakGuard'>,
  runtimeConfig: Partial<IMihomoConfig>
): Promise<boolean> {
  if (process.platform !== 'win32') return false
  if (appConfig.networkProtection !== true || runtimeConfig.tun?.enable !== true) return false
  if (appConfig.windowsBootLeakGuard === false) return false
  const isAdmin = await checkAdminPrivileges()
  if (!isAdmin) return false
  const status = await inspectWindowsBootLeakGuard()
  if (
    !shouldAutoInstallWindowsBootLeakGuard({
      platform: process.platform,
      isAdmin,
      networkProtection: appConfig.networkProtection === true,
      tunEnabled: runtimeConfig.tun?.enable === true,
      windowsBootLeakGuard: appConfig.windowsBootLeakGuard,
      status
    })
  ) {
    return false
  }
  await runBootGuardCommand('install-boot-guard', { allowElevate: false })
  return true
}
