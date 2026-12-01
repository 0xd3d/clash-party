import { execFile } from 'node:child_process'
import path from 'node:path'
import { promisify } from 'node:util'
import { app } from 'electron'

const execute = promisify(execFile)

export interface WindowsBootLeakGuardStatus {
  protocolVersion: number
  serviceInstalled: boolean
  serviceRunning: boolean
  bootFiltersInstalled: boolean
  bootFilterCount: number
  disabled: boolean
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

async function runBootGuardCommand(
  command: 'boot-status' | 'install-boot-guard' | 'boot-disable' | 'uninstall-boot-guard'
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
  const { stdout } = await execute(helper, [command], {
    timeout: 15000,
    maxBuffer: 32 * 1024,
    encoding: 'utf8',
    windowsHide: true
  })
  return parseWindowsBootLeakGuardStatus(stdout)
}

export async function inspectWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('boot-status')
}

export async function installWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('install-boot-guard')
}

export async function disableWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('boot-disable')
}

export async function uninstallWindowsBootLeakGuard(): Promise<WindowsBootLeakGuardStatus> {
  return runBootGuardCommand('uninstall-boot-guard')
}
