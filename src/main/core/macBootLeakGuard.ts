import { readFile, writeFile } from 'fs/promises'
import path from 'path'
import { getAppConfig, getControledMihomoConfig } from '../config'
import { DEFAULT_MIHOMO_PORTS } from '../../shared/appConfig'
import { dataDir } from '../utils/dirs'
import { atomicWriteFile } from '../utils/safeFile'
import {
  collectLiteralProxyServerIPs,
  parseBootLeakPolicyFile,
  type BootLeakPolicySnapshot
} from './bootLeakPolicy'
import { getRuntimeConfig } from './factory'

const policyFileName = 'boot-leak-policy.json'

export function bootLeakPolicyPath(): string {
  return path.join(dataDir(), policyFileName)
}

export async function readBootLeakPolicyFile(): Promise<BootLeakPolicySnapshot | null> {
  try {
    return parseBootLeakPolicyFile(await readFile(bootLeakPolicyPath(), 'utf8'))
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw error
  }
}

export async function buildBootLeakPolicySnapshot(): Promise<BootLeakPolicySnapshot> {
  const [appConfig, controlled, runtime] = await Promise.all([
    getAppConfig(),
    getControledMihomoConfig(),
    getRuntimeConfig()
  ])
  const mixedPort =
    (typeof runtime['mixed-port'] === 'number' && runtime['mixed-port'] > 0
      ? runtime['mixed-port']
      : undefined) ??
    controlled['mixed-port'] ??
    DEFAULT_MIHOMO_PORTS.mixed
  const runtimeDns = runtime.dns
  const controlledDns = controlled.dns
  const rawListen =
    (typeof runtimeDns === 'object' && runtimeDns && typeof runtimeDns.listen === 'string'
      ? runtimeDns.listen
      : undefined) ??
    (typeof controlledDns === 'object' && controlledDns && typeof controlledDns.listen === 'string'
      ? controlledDns.listen
      : undefined)
  const dnsListen = rawListen ? rawListen.split(':').pop() : undefined
  const dnsListenPort = dnsListen && /^\d+$/.test(dnsListen) ? Number(dnsListen) : 1053
  const proxies = Array.isArray(runtime.proxies) ? runtime.proxies : []
  return {
    disabled: appConfig.macBootLeakGuard === false,
    mixedPort,
    dnsListenPort,
    proxyServers: collectLiteralProxyServerIPs(proxies)
  }
}

export async function syncBootLeakPolicy(): Promise<void> {
  if (process.platform !== 'darwin') return
  const snapshot = await buildBootLeakPolicySnapshot()
  await atomicWriteFile(
    bootLeakPolicyPath(),
    JSON.stringify({ version: 1, ...snapshot }, null, 2),
    {
      mode: 0o644
    }
  )
}

export async function touchBootLeakPolicyDisabled(disabled: boolean): Promise<void> {
  if (process.platform !== 'darwin') return
  let current: BootLeakPolicySnapshot
  try {
    current = (await readBootLeakPolicyFile()) ?? (await buildBootLeakPolicySnapshot())
  } catch {
    current = await buildBootLeakPolicySnapshot()
  }
  current.disabled = disabled
  await writeFile(bootLeakPolicyPath(), JSON.stringify({ version: 1, ...current }, null, 2), {
    encoding: 'utf8',
    mode: 0o644
  })
}
