import { ChildProcess, execFile, spawn } from 'child_process'
import { randomUUID } from 'crypto'
import { readFile, mkdir, rm, writeFile } from 'fs/promises'
import { promisify } from 'util'
import { setTimeout as delay } from 'timers/promises'
import path from 'path'
import os from 'os'
import { existsSync, watch, type FSWatcher as NodeFSWatcher } from 'fs'
import chokidar, { type FSWatcher as ChokidarWatcher } from 'chokidar'
import { app, dialog, ipcMain } from 'electron'
import { mainWindow } from '../window'
import {
  getAppConfig,
  patchAppConfig,
  getControledMihomoConfig,
  getProfileItem,
  patchControledMihomoConfig,
  manageSmartOverride
} from '../config'
import {
  dataDir,
  coreLogPath,
  mihomoCoreDir,
  mihomoCorePath,
  mihomoProfileWorkDir,
  mihomoTestDir,
  mihomoWorkConfigPath,
  mihomoWorkDir
} from '../utils/dirs'
import { uploadRuntimeConfigIfChanged } from '../resolve/gistApi'
import { startMonitor } from '../resolve/trafficMonitor'
import { ensureRuntimeFiles, safeShowErrorBox, initSystemProxy } from '../utils/init'
import { parseAgeSecretKeys } from '../utils/age'
import i18next from '../../shared/i18n'
import { managerLogger } from '../utils/logger'
import { createCoreLogWritableStream } from '../utils/logFile'
import type { TunRouteOrigin } from '../../shared/privacyRouting'
import {
  startMihomoTraffic,
  startMihomoConnections,
  startMihomoLogs,
  startMihomoMemory,
  stopMihomoConnections,
  stopMihomoTraffic,
  stopMihomoLogs,
  stopMihomoMemory,
  patchMihomoConfig,
  mihomoHotReloadConfig,
  getAxios
} from './mihomoApi'
import { generateProfile, getRuntimeConfig } from './factory'
import { syncControlDnsAfterApply, type DnsOverrideGuardResult } from './dnsOverrideGuard'
import { syncSmartModelToTestDir } from './smartModel'
import {
  checkAdminRestartForTun as checkAdminRestartForTunWithRestart,
  getSessionAdminStatus,
  requireWindowsTunPrivileges,
  setStopCoreBeforeAdminRestart
} from './permissions'
import {
  cleanupSocketFile,
  cleanupWindowsNamedPipes,
  isInaccessibleCoreProcess,
  validateWindowsPipeAccess,
  waitForCoreReady,
  verifyProcessOwner
} from './process'
import {
  startSystemDNSMonitoring,
  stopSystemDNSMonitoring,
  recoverDNS,
  updateSystemDNSRuntime
} from './dns'
import { shouldRecoverDNSBeforeCoreStart, shouldRestoreSystemDNS } from './coreStall'
import { SystemDNSListenerProof } from './systemDNSRuntime'
import { activateWindowsCoreProxy } from './startupProxy'
import { shutdownProtectedCore } from './protectedShutdown'
import { releaseMacDNSGuard } from './macDNSGuard'
import { syncBootLeakPolicy } from './macBootLeakGuard'
import { syncWindowsBootLeakGuardAfterCoreStart } from './windowsBootLeakGuard'
import {
  armNetworkGuard,
  bindNetworkGuard,
  inspectNetworkGuard,
  releaseNetworkGuard
} from './networkGuard'
import { ResumeReloadCoordinator } from './resumeReload'
import { applyNetworkProtectionPolicy } from './networkProtectionPolicy'
import {
  transitionNetworkProtection,
  type NetworkProtectionChange
} from './networkProtectionTransition'

// 重新导出权限相关函数
export {
  initAdminStatus,
  getSessionAdminStatus,
  checkAdminPrivileges,
  checkMihomoCorePermissions,
  checkHighPrivilegeCore,
  grantTunPermissions,
  restartAsAdmin,
  requestTunPermissions,
  showTunPermissionDialog,
  showErrorDialog,
  checkTunPermissions,
  manualGrantCorePermition
} from './permissions'

export { getDefaultDevice } from './dns'

const execFilePromise = promisify(execFile)
const ctlParam = process.platform === 'win32' ? '-ext-ctl-pipe' : '-ext-ctl-unix'
const coreHookTimeout = 30000
const automaticRestartDelay = 750
// macOS 释放 utun 通常需要 1-2 秒；等待 3 秒后再升级为 SIGKILL，
// 避免新核心启动时旧核心仍占用虚拟网卡。
const coreShutdownTimeout = 3000
// 同一次失败内核可能连打多行，10 秒内只提示一次，避免弹窗刷屏
const tunFailureReportInterval = 10000
const coreProcessNames = ['mihomo', 'mihomo-alpha', 'mihomo-smart'] as const

// 核心进程状态
interface CoreProcessWatchdog {
  process: ChildProcess
  corePid: number
}

let child: ChildProcess | null = null
const dnsIneligibleProcesses = new WeakSet<ChildProcess>()
const coreDNSStates = new WeakMap<
  ChildProcess,
  { proof: SystemDNSListenerProof; runtime: IMihomoConfig; routeOrigins?: TunRouteOrigin[] }
>()
let appliedCoreRevision = 0
let coreProcessWatchdog: CoreProcessWatchdog | null = null
let isRestarting = false
let isSystemSuspended = false
let coreStoppedIntentionally = false
let coreOperationPhase: 'initializing' | 'ready' | 'blocked' | 'shutting-down' = 'ready'
let coreOperationTail: Promise<void> = Promise.resolve()

export function getCoreOperationPhase(): typeof coreOperationPhase {
  return coreOperationPhase
}
let pendingRestart: Promise<void> | null = null
let cancelActiveStartup: ((reason: Error) => void) | null = null
let automaticRestartController: AbortController | null = null

// 文件监听器
let coreWatcher: ChokidarWatcher | null = null

type CoreStartupMode = 'log' | 'post-up'

interface CoreStartupHook {
  hookDir: string
  upFile: string
  upFileName: string
  postUpCommand: string
  postDownCommand: string
}

interface CoreHookWaiter {
  promise: Promise<void>
  attachProcess: (process: ChildProcess) => void
}

export function hasCoreProcess(): boolean {
  return Boolean(child && !child.killed && child.exitCode === null && child.signalCode === null)
}

export function getCurrentCorePID(): number | undefined {
  return child?.pid
}

export function getAppliedCoreConfig(): IMihomoConfig | null {
  if (!child || !hasCoreProcess() || dnsIneligibleProcesses.has(child)) return null
  const state = coreDNSStates.get(child)
  return state ? structuredClone(state.runtime) : null
}

export function getAppliedRouteOrigins(): TunRouteOrigin[] {
  if (!child || !hasCoreProcess() || dnsIneligibleProcesses.has(child)) return []
  return structuredClone(coreDNSStates.get(child)?.routeOrigins ?? [])
}

export function getAppliedCoreRevision(): number | undefined {
  if (!child || !hasCoreProcess() || dnsIneligibleProcesses.has(child)) return undefined
  return coreDNSStates.has(child) ? appliedCoreRevision : undefined
}

export function prepareSystemDNSReload(runtime: IMihomoConfig, corePid: number | undefined): void {
  if (!child || child.pid !== corePid) return
  const state = coreDNSStates.get(child)
  if (
    state &&
    (state.runtime.dns?.listen !== runtime.dns?.listen ||
      state.runtime.dns?.enable !== runtime.dns?.enable)
  ) {
    // A changed listener needs fresh binding evidence from this core's stdout.
    state.proof.clear()
  }
}

export function commitSystemDNSReload(
  runtime: IMihomoConfig,
  corePid: number | undefined,
  routeOrigins?: TunRouteOrigin[]
): void {
  if (!child || child.pid !== corePid || dnsIneligibleProcesses.has(child)) return
  const state = coreDNSStates.get(child)
  if (state) {
    state.runtime = structuredClone(runtime)
    state.routeOrigins = structuredClone(routeOrigins)
    appliedCoreRevision++
  }
  updateSystemDNSRuntime(runtime, corePid)
}

export function beginCoreInitialization(): void {
  coreOperationPhase = 'initializing'
}

export function completeCoreInitialization(canStart: boolean): void {
  if (coreOperationPhase !== 'shutting-down') {
    coreOperationPhase = canStart ? 'ready' : 'blocked'
  }
}

function ensureCoreOperationAllowed(): void {
  if (coreOperationPhase === 'initializing') {
    throw new Error('Core is still initializing')
  }
  if (coreOperationPhase === 'blocked') {
    throw new Error('Core startup is unavailable because startup safety checks did not pass')
  }
  if (coreOperationPhase === 'shutting-down') {
    throw new Error('Core startup was cancelled because the application is shutting down')
  }
}

function ensureNotShuttingDown(): void {
  if (coreOperationPhase === 'shutting-down') {
    throw new Error('Core startup was cancelled because the application is shutting down')
  }
}

function runCoreOperation<T>(operation: () => Promise<T>): Promise<T> {
  const current = coreOperationTail.then(operation, operation)
  coreOperationTail = current.then(
    () => undefined,
    () => undefined
  )
  return current
}

function cancelAutomaticRestart(): void {
  automaticRestartController?.abort()
  automaticRestartController = null
}

function stopCoreProcessWatchdog(corePid?: number): void {
  const watchdog = coreProcessWatchdog
  if (!watchdog || (corePid !== undefined && watchdog.corePid !== corePid)) return

  coreProcessWatchdog = null
  if (watchdog.process.pid) {
    try {
      process.kill(-watchdog.process.pid, 'SIGKILL')
    } catch {
      // The watchdog has already exited.
    }
  }
  watchdog.process.stdin?.destroy()
}

function startCoreProcessWatchdog(proc: ChildProcess, detached: boolean): void {
  if (process.platform !== 'linux' || detached || !proc.pid) return

  stopCoreProcessWatchdog()

  const corePid = proc.pid
  const watchdogProcess = spawn(
    'sh',
    ['-c', 'cat >/dev/null; kill -9 "$1" 2>/dev/null', 'mihomo-core-watchdog', `${corePid}`],
    {
      stdio: ['pipe', 'ignore', 'ignore'],
      detached: true
    }
  )
  coreProcessWatchdog = { process: watchdogProcess, corePid }

  const watchdogStdin = watchdogProcess.stdin as typeof watchdogProcess.stdin & {
    unref?: () => void
  }
  watchdogStdin.unref?.()
  watchdogProcess.unref()

  watchdogProcess.once('error', (error) => {
    if (coreProcessWatchdog?.process === watchdogProcess) {
      coreProcessWatchdog = null
    }
    watchdogProcess.stdin.destroy()
    managerLogger.warn('Failed to start core process watchdog', error)
  })
  watchdogProcess.once('exit', (code, signal) => {
    if (coreProcessWatchdog?.process !== watchdogProcess) return

    coreProcessWatchdog = null
    managerLogger.warn(
      `Core process watchdog exited unexpectedly, code: ${code}, signal: ${signal}`
    )
  })
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`
}

function hookTouchCommand(file: string): string {
  return process.platform === 'win32' ? `type nul > ${file}` : `: > ${shellQuote(file)}`
}

function coreHookDir(): string {
  if (process.platform === 'win32' && process.env.ProgramData) {
    return path.join(process.env.ProgramData, 'mihomo-party', 'core-hooks')
  }

  return path.join(dataDir(), 'core-hooks')
}

async function createCoreStartupHook(): Promise<CoreStartupHook> {
  const runId = randomUUID()
  const hookDir = coreHookDir()

  await rm(hookDir, { recursive: true, force: true })
  await mkdir(hookDir, { recursive: true })

  const upFileName = `${runId}.up`
  const downFileName = `${runId}.down`
  const upFile = path.join(hookDir, upFileName)
  const downFile = path.join(hookDir, downFileName)

  return {
    hookDir,
    upFile,
    upFileName,
    postUpCommand: hookTouchCommand(upFile),
    postDownCommand: hookTouchCommand(downFile)
  }
}

function createCoreHookWaiter(hook: CoreStartupHook): CoreHookWaiter {
  let watcher: NodeFSWatcher | undefined
  let timer: NodeJS.Timeout | undefined
  let attachedProcess: ChildProcess | undefined
  let completed = false

  let resolvePromise: () => void
  let rejectPromise: (reason?: unknown) => void

  const cleanup = (): void => {
    if (timer) {
      clearTimeout(timer)
      timer = undefined
    }
    if (watcher) {
      watcher.close()
      watcher = undefined
    }
    if (attachedProcess) {
      attachedProcess.off('close', handleClose)
      attachedProcess = undefined
    }
  }

  const complete = (error?: unknown): void => {
    if (completed) return
    completed = true
    cleanup()
    if (error) {
      rejectPromise(error)
    } else {
      resolvePromise()
    }
  }

  const handleClose = (code: number | null, signal: NodeJS.Signals | null): void => {
    complete(new Error(`Core startup failed before post-up, code: ${code}, signal: ${signal}`))
  }

  const promise = new Promise<void>((resolve, reject) => {
    resolvePromise = resolve
    rejectPromise = reject

    watcher = watch(hook.hookDir, (_eventType, filename) => {
      const changedFile = filename?.toString()
      if (changedFile === hook.upFileName || (!changedFile && existsSync(hook.upFile))) {
        complete()
      }
    })

    watcher.on('error', complete)

    timer = setTimeout(() => {
      complete(new Error(`Timed out waiting for core post-up: ${coreHookTimeout}ms`))
    }, coreHookTimeout)
  })

  return {
    promise,
    attachProcess: (process) => {
      attachedProcess = process
      attachedProcess.once('close', handleClose)
    }
  }
}

async function stopPidFileCore(): Promise<void> {
  const pidPath = path.join(dataDir(), 'core.pid')
  if (!existsSync(pidPath)) return

  const pidString = await readFile(pidPath, 'utf-8').catch(() => '')
  const pid = parseInt(pidString.trim())
  if (!isNaN(pid)) {
    try {
      if (await verifyProcessOwner(pid, coreProcessNames)) {
        process.kill(pid, 'SIGINT')
        const deadline = Date.now() + coreShutdownTimeout
        let stillRunning = true
        while (stillRunning && Date.now() < deadline) {
          await delay(50)
          try {
            process.kill(pid, 0)
          } catch {
            stillRunning = false
          }
        }
        if (stillRunning) {
          try {
            process.kill(pid, 'SIGKILL')
          } catch {
            // ignore
          }
        }
      } else if (await isInaccessibleCoreProcess(pid)) {
        // 提权内核只能由管理员结束：保留 core.pid，以管理员身份运行时再结束它
        managerLogger.warn(
          `PID ${pid} is a core running with higher privileges and cannot be stopped without admin rights`
        )
        return
      } else {
        managerLogger.info(`PID ${pid} is not a known mihomo process, skipping kill`)
      }
    } catch {
      // ignore
    }
  }

  await rm(pidPath).catch(() => {})
}

// 初始化核心文件监听
export function initCoreWatcher(): void {
  if (coreWatcher) return

  coreWatcher = chokidar.watch(path.join(mihomoCoreDir(), 'meta-update'), {})
  coreWatcher.on('unlinkDir', async () => {
    // 等待核心自我更新完成，避免与核心自动重启产生竞态
    await new Promise((resolve) => setTimeout(resolve, 3000))
    try {
      await restartCore(true)
    } catch (e) {
      safeShowErrorBox('mihomo.error.coreStartFailed', `${e}`)
    }
  })

  // 监听 restartCore 事件（用于 DNS 状态恢复等场景，避免循环依赖）
  ipcMain.removeAllListeners('restartCore')
  ipcMain.on('restartCore', async () => {
    await restartCore()
    mainWindow?.webContents.send('appConfigUpdated')
  })
}

// 清理核心文件监听
export function cleanupCoreWatcher(): void {
  if (coreWatcher) {
    coreWatcher.close()
    coreWatcher = null
  }
}

// 动态生成 IPC 路径
export const getMihomoIpcPath = (): string => {
  if (process.platform === 'win32') {
    const isAdmin = getSessionAdminStatus()
    const sessionId = process.env.SESSIONNAME || process.env.USERNAME || 'default'
    const processId = process.pid

    return isAdmin
      ? `\\\\.\\pipe\\MihomoParty\\mihomo-admin-${sessionId}-${processId}`
      : `\\\\.\\pipe\\MihomoParty\\mihomo-user-${sessionId}-${processId}`
  }

  const uid = process.getuid?.() || 'unknown'
  const processId = process.pid
  return `/tmp/mihomo-party-${uid}-${processId}.sock`
}

// 核心配置接口
interface CoreConfig {
  corePath: string
  workDir: string
  safePath?: string
  ipcPath: string
  logLevel: LogLevel
  tunEnabled: boolean
  autoSetDNS: boolean
  networkProtection: boolean
  cpuPriority: string
  ageSecretKey?: string
  detached: boolean
  startupMode: CoreStartupMode
  startupHook?: CoreStartupHook
  dnsGuard: DnsOverrideGuardResult
  runtimeConfig: IMihomoConfig
  routeOrigins?: TunRouteOrigin[]
}

function buildCoreEnv(safePath?: string, ageSecretKey?: string): NodeJS.ProcessEnv {
  const env = { ...process.env }
  const normalizedAgeSecretKey = parseAgeSecretKeys(ageSecretKey).join('\n')
  if (normalizedAgeSecretKey) {
    env.CLASH_AGE_SECRET_KEY = normalizedAgeSecretKey
  }
  if (!safePath) return env

  const existingSafePaths = env.SAFE_PATHS?.split(path.delimiter).filter(Boolean) ?? []
  env.SAFE_PATHS = existingSafePaths.includes(safePath)
    ? existingSafePaths.join(path.delimiter)
    : [...existingSafePaths, safePath].join(path.delimiter)
  return env
}

// 准备核心配置
async function prepareCore(
  detached: boolean,
  skipStop = false,
  forceStop = false
): Promise<CoreConfig> {
  await ensureRuntimeFiles()
  if (shouldRecoverDNSBeforeCoreStart({ hasCore: hasCoreProcess(), skipStop, forceStop })) {
    try {
      await recoverDNS({ force: true, timeout: 750 })
    } catch (error) {
      managerLogger.warn('Previous system DNS recovery remains pending', error)
    }
  }

  const [appConfig, mihomoConfig] = await Promise.all([getAppConfig(), getControledMihomoConfig()])

  let { diffWorkDir = false } = appConfig
  const {
    core = 'mihomo',
    autoSetDNS = true,
    mihomoCpuPriority = 'PRIORITY_NORMAL',
    coreStartupMode = 'log',
    testProfileOnStart = true,
    networkProtection = false
  } = appConfig
  if (appConfig.operationMode === 'simple') diffWorkDir = false

  let { 'log-level': logLevel = 'info' as LogLevel, tun } = mihomoConfig

  // 管理 Smart 内核覆写配置
  await manageSmartOverride()

  // generateProfile 返回实际使用的 current
  const { profileId: current, dnsGuard, runtimeConfig, routeOrigins } = await generateProfile()
  if (appConfig.operationMode === 'simple') {
    const simpleRuntime = await getRuntimeConfig()
    logLevel = simpleRuntime['log-level'] || 'info'
    tun = simpleRuntime.tun
  }
  await requireWindowsTunPrivileges(runtimeConfig)
  const ageSecretKey = (await getProfileItem(current))?.ageSecretKey || ''
  if (testProfileOnStart) {
    await checkProfile(current, core, diffWorkDir, ageSecretKey)
  }
  if (networkProtection) await armNetworkGuard(runtimeConfig, mihomoCorePath(core))
  // Only stop an existing bundled core after the next protected configuration is eligible.
  await stopPidFileCore()
  if (!skipStop && hasCoreProcess()) {
    await stopCoreInternal(forceStop)
  }
  await cleanupSocketFile()

  // 获取动态 IPC 路径
  const ipcPath = getMihomoIpcPath()
  managerLogger.info(`Using IPC path: ${ipcPath}`)

  if (process.platform === 'win32') {
    await validateWindowsPipeAccess(ipcPath)
  }

  const startupMode: CoreStartupMode = coreStartupMode === 'post-up' ? 'post-up' : 'log'
  const startupHook =
    !detached && startupMode === 'post-up' ? await createCoreStartupHook() : undefined

  return {
    corePath: mihomoCorePath(core),
    workDir: diffWorkDir ? mihomoProfileWorkDir(current) : mihomoWorkDir(),
    safePath: diffWorkDir ? mihomoWorkDir() : undefined,
    ipcPath,
    logLevel,
    tunEnabled: tun?.enable ?? false,
    autoSetDNS,
    networkProtection,
    cpuPriority: mihomoCpuPriority,
    ageSecretKey,
    detached,
    startupMode,
    startupHook,
    dnsGuard,
    runtimeConfig,
    routeOrigins
  }
}

// 启动核心进程
function spawnCoreProcess(config: CoreConfig): ChildProcess {
  const {
    corePath,
    workDir,
    safePath,
    ipcPath,
    cpuPriority,
    ageSecretKey,
    detached,
    startupMode,
    startupHook
  } = config

  const args = ['-d', workDir, ctlParam, ipcPath]
  if (startupHook) {
    args.push('-post-up', startupHook.postUpCommand, '-post-down', startupHook.postDownCommand)
    managerLogger.info(`Core startup mode: post-up, post-up command: ${startupHook.postUpCommand}`)
  } else if (!detached) {
    managerLogger.info(`Core startup mode: ${startupMode}`)
  }

  const proc = spawn(corePath, args, {
    detached,
    stdio: detached ? 'ignore' : undefined,
    env: buildCoreEnv(safePath, ageSecretKey)
  })

  if (process.platform === 'win32' && proc.pid) {
    os.setPriority(
      proc.pid,
      os.constants.priority[cpuPriority as keyof typeof os.constants.priority]
    )
  }

  if (!detached) {
    const stdout = createCoreLogWritableStream(coreLogPath)
    const stderr = createCoreLogWritableStream(coreLogPath)
    proc.stdout?.pipe(stdout)
    proc.stderr?.pipe(stderr)
  }

  return proc
}

// 设置核心进程事件监听
function setupCoreListeners(
  proc: ChildProcess,
  config: CoreConfig,
  hookWaiter: CoreHookWaiter | undefined,
  resolve: (value: Promise<void>[]) => void,
  reject: (reason: unknown) => void
): void {
  const { logLevel, startupMode } = config
  const dnsProof = new SystemDNSListenerProof()
  coreDNSStates.set(proc, {
    proof: dnsProof,
    runtime: structuredClone(config.runtimeConfig),
    routeOrigins: structuredClone(config.routeOrigins)
  })
  appliedCoreRevision++
  let startupSettled = false
  let protectedTunFailed = false
  let apiReadinessStarted = false
  const startupTimer =
    startupMode === 'log'
      ? setTimeout(() => {
          rejectStartup(new Error(`Timed out waiting for core API readiness: ${coreHookTimeout}ms`))
        }, coreHookTimeout)
      : undefined

  const resolveStartup = (value: Promise<void>[]): void => {
    if (startupSettled) return
    startupSettled = true
    if (startupTimer) clearTimeout(startupTimer)
    resolve(value)
  }

  const rejectStartup = (reason: unknown): void => {
    if (startupSettled) return
    startupSettled = true
    if (startupTimer) clearTimeout(startupTimer)
    if (child === proc) {
      child = null
      proc.kill('SIGTERM')
      stopCoreProcessWatchdog(proc.pid)
    }
    reject(reason)
  }

  const failProtectedWindowsTun = (reason: string): void => {
    protectedTunFailed = true
    dnsIneligibleProcesses.add(proc)
    stopCoreProcessWatchdog(proc.pid)
    stopMihomoTraffic()
    stopMihomoConnections()
    stopMihomoLogs()
    stopMihomoMemory()
    if (child === proc) child = null
    proc.kill('SIGTERM')
    rejectStartup(new Error(reason))
  }

  const startMihomoApiStreams = async (): Promise<void> => {
    await waitForCoreReady()
    if (config.networkProtection && proc.pid !== undefined) {
      await bindNetworkGuard(config.runtimeConfig, config.corePath, proc.pid)
      if (child !== proc || protectedTunFailed)
        throw new Error('Core changed during network protection activation')
    }
    const instance = await getAxios(true)
    await activateWindowsCoreProxy(
      process.platform,
      config.runtimeConfig,
      (timeout) => instance.get<never, IMihomoConfig>('/configs', { timeout }),
      () => child === proc && !protectedTunFailed && !dnsIneligibleProcesses.has(proc),
      initSystemProxy
    )
    await Promise.all([
      startMihomoTraffic(),
      startMihomoConnections(),
      startMihomoLogs(),
      startMihomoMemory()
    ])
  }

  const completeCoreStartup = async (): Promise<void> => {
    if (child !== proc || protectedTunFailed || dnsIneligibleProcesses.has(proc)) return
    try {
      await uploadRuntimeConfigIfChanged()
    } catch (error) {
      managerLogger.warn('Failed to sync runtime config to Gist', error)
    }
    try {
      await patchMihomoConfig({ 'log-level': logLevel })
    } finally {
      mainWindow?.webContents.send('groupsUpdated')
      mainWindow?.webContents.send('rulesUpdated')
    }
  }

  proc.once('error', (error) => {
    managerLogger.error('Core process error', error)
    rejectStartup(new Error(`Failed to start core process: ${error.message}`))
  })

  proc.on('close', async (code, signal) => {
    managerLogger.info(`Core closed, code: ${code}, signal: ${signal}`)
    stopCoreProcessWatchdog(proc.pid)
    if (protectedTunFailed) return

    if (child === proc) {
      stopSystemDNSMonitoring()
      child = null
    }

    if (coreOperationPhase === 'shutting-down') {
      rejectStartup(new Error('Core closed because the application is shutting down'))
      return
    }

    if (isRestarting) {
      managerLogger.info('Core closed during restart, skipping auto-restart')
      rejectStartup(new Error('Core startup was interrupted by restart'))
      return
    }

    if (coreOperationPhase === 'ready' && !isSystemSuspended) {
      managerLogger.info('Try Restart Core after unexpected exit')
      if (process.platform === 'darwin' && config.networkProtection) {
        try {
          await armNetworkGuard(config.runtimeConfig, config.corePath, { closeOldPublic: false })
        } catch (armError) {
          managerLogger.warn('Immediate macOS traffic-arm after unexpected exit failed', armError)
        }
      }
      try {
        await restartCoreAfterUnexpectedExit()
        resolveStartup([])
      } catch (error) {
        managerLogger.error('Automatic core recovery failed', error)
        rejectStartup(error)
      }
    } else {
      await runCoreOperation(() => stopCoreInternal())
      rejectStartup(new Error(`Core exited before startup completed, code: ${code}`))
    }
  })

  let lastTunFailureAt = 0

  proc.stdout?.on('data', async (data) => {
    const str = data.toString()
    dnsProof.record(str)

    // TUN 权限错误
    if (str.includes('configure tun interface: operation not permitted')) {
      lastTunFailureAt = Date.now()
      if (process.platform === 'win32' || config.networkProtection) {
        failProtectedWindowsTun(i18next.t('tun.error.tunPermissionDenied'))
        void dialog
          .showMessageBox({
            type: 'error',
            message: i18next.t('tun.error.tunPermissionDenied')
          })
          .catch(() => {})
        return
      }
      patchControledMihomoConfig({ tun: { enable: false } })
      mainWindow?.webContents.send('controledMihomoConfigUpdated')
      ipcMain.emit('updateTrayMenu')
      rejectStartup(i18next.t('tun.error.tunPermissionDenied'))
      return
    }

    // 其它虚拟网卡创建失败：内核只打印 "Start TUN listening error" 并在 ReCreateTun 的 defer 里
    // 把 tun.enable 置回 false，自身继续运行，界面却仍显示虚拟网卡已开启，
    // 用户只能看到"开了没效果"。把内核原始错误反馈出来，并同步关掉开关。
    const tunListenErrorLine = str
      .split('\n')
      .find((line: string) => line.includes('Start TUN listening error'))
    if (tunListenErrorLine && Date.now() - lastTunFailureAt > tunFailureReportInterval) {
      lastTunFailureAt = Date.now()
      managerLogger.error('TUN listening error detected:', tunListenErrorLine.trim())
      try {
        if (process.platform === 'win32' || config.networkProtection) {
          failProtectedWindowsTun(tunListenErrorLine.trim())
        } else {
          await patchControledMihomoConfig({ tun: { enable: false } })
        }
      } catch (error) {
        managerLogger.warn('Failed to disable TUN after listening error', error)
      }
      mainWindow?.webContents.send('controledMihomoConfigUpdated')
      ipcMain.emit('updateTrayMenu')
      // 不能用 showErrorBox/showMessageBoxSync：模态框会卡住主进程，内核 stdout 写满后会一起卡死
      dialog
        .showMessageBox({
          type: 'error',
          title: i18next.t('tun.error.tunStartFailed'),
          message: i18next.t('tun.error.tunStartFailed'),
          detail: tunListenErrorLine.trim()
        })
        .catch(() => {})
      return
    }

    // 控制器监听错误
    const isControllerError =
      (process.platform !== 'win32' && str.includes('External controller unix listen error')) ||
      (process.platform === 'win32' && str.includes('External controller pipe listen error'))

    if (isControllerError) {
      managerLogger.error('External controller listen error detected:', str)

      if (process.platform === 'win32') {
        managerLogger.info('Attempting Windows pipe cleanup and retry...')
        try {
          await cleanupWindowsNamedPipes(true)
          await new Promise((r) => setTimeout(r, 2000))
        } catch (cleanupError) {
          managerLogger.error('Pipe cleanup failed:', cleanupError)
        }
      }

      rejectStartup(i18next.t('mihomo.error.externalControllerListenError'))
      return
    }

    if (startupMode === 'post-up') {
      return
    }

    // API 就绪
    const isApiReady =
      (process.platform !== 'win32' && str.includes('RESTful API unix listening at')) ||
      (process.platform === 'win32' && str.includes('RESTful API pipe listening at'))

    if (isApiReady && !apiReadinessStarted) {
      apiReadinessStarted = true
      const providerReady = new Promise<void>((innerResolve) => {
        let completed = false
        const complete = (): void => {
          if (completed) return
          completed = true
          clearTimeout(timer)
          proc.stdout?.removeListener('data', observeProvider)
          completeCoreStartup()
            .catch((error) => managerLogger.warn('Failed to complete core startup', error))
            .finally(innerResolve)
        }
        const observeProvider = (chunk: Buffer | string): void => {
          if (chunk.toString().toLowerCase().includes('start initial compatible provider default'))
            complete()
        }
        const timer = setTimeout(complete, 5000)
        proc.stdout?.on('data', observeProvider)
        observeProvider(str)
      })
      try {
        if (process.platform === 'win32' || config.networkProtection) {
          await startMihomoApiStreams()
          resolveStartup([providerReady])
        } else {
          resolveStartup([providerReady])
          await startMihomoApiStreams()
        }
      } catch (error) {
        if (startupSettled) return
        if (process.platform === 'win32' || config.networkProtection)
          failProtectedWindowsTun(String(error))
        else rejectStartup(error)
      }
    }
  })

  if (startupMode === 'post-up') {
    if (!hookWaiter) {
      rejectStartup(new Error('Core post-up startup mode requires a startup hook'))
      return
    }

    hookWaiter.promise
      .then(async () => {
        managerLogger.info('Core post-up hook triggered')
        await startMihomoApiStreams()
        resolveStartup([completeCoreStartup()])
      })
      .catch(rejectStartup)
  }

  cancelActiveStartup = (reason) => rejectStartup(reason)
}

interface CoreStartAttempt {
  readiness: Promise<Promise<void>[]>
}

async function startCoreInternal(
  detached = false,
  skipStop = false,
  forceStop = false
): Promise<CoreStartAttempt> {
  ensureNotShuttingDown()
  coreStoppedIntentionally = false
  if (detached && (await getAppConfig()).networkProtection)
    throw new Error('Release network protection before switching to an unmonitored detached core')
  const config = await prepareCore(detached, skipStop, forceStop)
  ensureNotShuttingDown()
  const hookWaiter = config.startupHook ? createCoreHookWaiter(config.startupHook) : undefined
  const proc = spawnCoreProcess(config)
  hookWaiter?.attachProcess(proc)
  child = proc
  startCoreProcessWatchdog(proc, detached)

  if (detached) {
    managerLogger.info(
      `Core process detached successfully on ${process.platform}, PID: ${proc.pid}`
    )
    proc.unref()
    return { readiness: Promise.resolve([new Promise(() => {})]) }
  }

  const readiness = new Promise<Promise<void>[]>((resolve, reject) => {
    setupCoreListeners(proc, config, hookWaiter, resolve, reject)
  }).then(async (value) => {
    const corePid = proc.pid
    if (corePid !== undefined) {
      await startSystemDNSMonitoring(
        () =>
          child === proc &&
          !dnsIneligibleProcesses.has(proc) &&
          coreOperationPhase !== 'shutting-down' &&
          hasCoreProcess(),
        config.runtimeConfig,
        corePid,
        (address) => coreDNSStates.get(proc)?.proof.isReady(address) === true,
        async () => {
          if (
            child !== proc ||
            dnsIneligibleProcesses.has(proc) ||
            coreOperationPhase === 'shutting-down'
          )
            throw new Error('Core changed before macOS proxy activation')
          await initSystemProxy()
          mainWindow?.webContents.send('appConfigUpdated')
        }
      )
      if (process.platform === 'darwin') {
        try {
          await syncBootLeakPolicy()
        } catch (error) {
          managerLogger.warn('Boot leak policy sync failed', error)
        }
      } else if (process.platform === 'win32') {
        try {
          const appConfig = await getAppConfig()
          await syncWindowsBootLeakGuardAfterCoreStart(appConfig, config.runtimeConfig)
        } catch (error) {
          managerLogger.warn('Windows boot-leak guard sync failed', error)
        }
      }
    }
    // API 就绪后同步本次 DNS 保护结果。
    try {
      await syncControlDnsAfterApply(config.dnsGuard)
    } catch (error) {
      managerLogger.warn('Failed to sync DNS override state after core start', error)
    }
    return value
  })
  const activeCancel = cancelActiveStartup
  readiness.then(
    () => {
      if (cancelActiveStartup === activeCancel) cancelActiveStartup = null
    },
    () => {
      if (cancelActiveStartup === activeCancel) cancelActiveStartup = null
    }
  )

  return {
    readiness
  }
}

// 互斥只覆盖 prepare/spawn；API-ready 等待在队列外进行，避免 close handler 自重启死锁。
function queueCoreStart(detached = false, skipStop = false): Promise<Promise<void>[]> {
  return runCoreOperation(async () => {
    ensureNotShuttingDown()
    if (!detached && !skipStop && hasCoreProcess()) {
      return { readiness: Promise.resolve<Promise<void>[]>([]) }
    }
    return startCoreInternal(detached, skipStop)
  }).then((attempt) => attempt.readiness)
}

export function startCore(detached = false, skipStop = false): Promise<Promise<void>[]> {
  ensureCoreOperationAllowed()
  return queueCoreStart(detached, skipStop)
}

// 启动期唯一的例外入口：安全检查通过后由主流程调用，仍受退出状态保护。
export function startCoreForStartup(): Promise<Promise<void>[]> {
  if (coreOperationPhase === 'blocked') {
    throw new Error('Core startup is unavailable because startup safety checks did not pass')
  }
  ensureNotShuttingDown()
  return queueCoreStart()
}

async function stopCoreInternal(
  force = false,
  cancelStartup = true,
  releaseGuard = false
): Promise<void> {
  // A delayed readiness continuation must not create a new DNS session after this barrier.
  if (child) dnsIneligibleProcesses.add(child)
  stopSystemDNSMonitoring()
  // A forced restart is the stalled-core path: leave 127.0.0.1 in place so lookups fail closed.
  if (shouldRestoreSystemDNS(force, process.platform)) {
    try {
      await recoverDNS({ releaseGuard })
    } catch (error) {
      managerLogger.error('recover dns failed', error)
    }
  }

  const stoppedChild = stopCoreProcessAndStreams(cancelStartup)

  try {
    await ensureCoreProcessExited(stoppedChild)
  } catch (error) {
    managerLogger.error(
      `Core PID ${stoppedChild?.pid ?? 'unknown'} refused to exit within ${coreShutdownTimeout}ms`,
      error
    )
  }

  await cleanupStoppedCoreResources()
  if (releaseGuard) await releaseNetworkGuard()
}

function stopCoreProcessAndStreams(
  cancelStartup = true,
  keepWatchdog = false
): ChildProcess | null {
  if (child) dnsIneligibleProcesses.add(child)
  stopSystemDNSMonitoring()
  if (cancelStartup) {
    cancelActiveStartup?.(new Error('Core startup was cancelled by a stop request'))
    cancelActiveStartup = null
  }
  const stoppedChild = child
  if (child) {
    child.removeAllListeners()
    try {
      child.kill('SIGINT')
    } catch (error) {
      managerLogger.warn(`Failed to send SIGINT to core PID ${child.pid ?? 'unknown'}`, error)
    }
    child = null
  }

  if (!keepWatchdog) stopCoreProcessWatchdog()

  stopMihomoTraffic()
  stopMihomoConnections()
  stopMihomoLogs()
  stopMihomoMemory()

  return stoppedChild
}

async function cleanupStoppedCoreResources(): Promise<void> {
  try {
    await getAxios(true)
  } catch (error) {
    managerLogger.warn('Failed to refresh axios instance:', error)
  }

  await stopPidFileCore()
  await cleanupSocketFile()
}

export async function stopCore(force = false): Promise<void> {
  ensureCoreOperationAllowed()
  coreStoppedIntentionally = true
  cancelSystemResumeReload()
  cancelAutomaticRestart()
  return runCoreOperation(() => stopCoreInternal(force, true, true))
}

// 退出不等待启动/重启队列：先失效 DNS 接管任务并恢复系统 DNS，再终止子进程。
// SIGINT 之后必须确认核心真的退出：core.pid 只在轻量模式写入，普通运行时
// stopPidFileCore 是空操作，没有任何 SIGKILL 兜底。核心若在退出预算内没走完
// （例如 TUN 拆除慢），主进程 app.exit() 后它就成了孤儿进程。
// Linux watchdog 也要留到确认退出之后再撤，否则最后一道兜底先于核心消失。
export async function stopCoreForExit(): Promise<void> {
  coreOperationPhase = 'shutting-down'
  coreStoppedIntentionally = true
  cancelSystemResumeReload()
  cancelAutomaticRestart()
  stopSystemDNSMonitoring()
  await shutdownProtectedCore({
    restoreDNS: () => recoverDNS({ force: true, timeout: 750 }),
    stopCore: async () => {
      const stoppedChild = stopCoreProcessAndStreams(true, true)
      await Promise.allSettled([
        cleanupStoppedCoreResources(),
        ensureCoreProcessExited(stoppedChild).then(() => stopCoreProcessWatchdog(stoppedChild?.pid))
      ])
    },
    releaseGuard: async () => {
      if (process.platform === 'darwin') await releaseMacDNSGuard()
      await releaseNetworkGuard()
    },
    onError: (message, error) => managerLogger.error(message, error)
  })
}

/** User action only: enabling may restart this future build; disabling explicitly releases its lease. */
export async function configureNetworkProtection(change: NetworkProtectionChange): Promise<void> {
  await transitionNetworkProtection(change, {
    readSettings: getAppConfig,
    readRuntime: getRuntimeConfig,
    persist: patchAppConfig,
    stop: stopCore,
    recover: async () => {
      if (['darwin', 'win32'].includes(process.platform)) await releaseNetworkGuard(true)
    },
    restart: restartCore
  })
}

export async function prepareNetworkProtectionReload(runtime: IMihomoConfig): Promise<void> {
  const config = await getAppConfig()
  if (!config.networkProtection) return
  applyNetworkProtectionPolicy(runtime, config)
  const corePid = child?.pid
  if (!corePid) throw new Error('No protected core is available for reload')
  await armNetworkGuard(runtime, mihomoCorePath(config.core), {
    closeOldPublic: false,
    liveCorePid: corePid
  })
}

export async function commitNetworkProtectionReload(
  runtime: IMihomoConfig,
  corePid: number | undefined
): Promise<void> {
  const config = await getAppConfig()
  if (!config.networkProtection) return
  if (!corePid || child?.pid !== corePid) throw new Error('Core changed during protected reload')
  await bindNetworkGuard(runtime, mihomoCorePath(config.core), corePid)
}

setStopCoreBeforeAdminRestart(stopCore)

async function ensureCoreProcessExited(proc: ChildProcess | null): Promise<void> {
  if (!proc) return

  const waitForExit = async (): Promise<boolean> => {
    const deadline = Date.now() + coreShutdownTimeout
    while (proc.exitCode === null && proc.signalCode === null && Date.now() < deadline) {
      await delay(50)
    }
    return proc.exitCode !== null || proc.signalCode !== null
  }

  if (await waitForExit()) return
  managerLogger.warn(`Core PID ${proc.pid ?? 'unknown'} did not exit after SIGINT; sending SIGKILL`)
  proc.kill('SIGKILL')
  if (!(await waitForExit())) {
    throw new Error(`Core PID ${proc.pid ?? 'unknown'} is still running after SIGKILL`)
  }
}

async function restartCoreOnce(forceStop: boolean): Promise<void> {
  const startAttempt = await runCoreOperation(() => startCoreInternal(false, false, forceStop))
  await startAttempt.readiness
}

function trackCoreRestart(operation: () => Promise<void>): Promise<void> {
  if (pendingRestart) return pendingRestart

  isRestarting = true
  const restart = operation().finally(() => {
    isRestarting = false
    if (pendingRestart === restart) pendingRestart = null
  })
  pendingRestart = restart
  return restart
}

async function restartCoreAfterUnexpectedExit(): Promise<void> {
  ensureCoreOperationAllowed()
  const controller = new AbortController()
  automaticRestartController = controller
  try {
    await trackCoreRestart(async () => {
      try {
        await restartCoreOnce(true)
      } catch (error) {
        if (controller.signal.aborted || coreOperationPhase === 'shutting-down') throw error

        managerLogger.warn('Automatic core restart failed (attempt 1/2), retrying', error)
        await delay(automaticRestartDelay, undefined, { signal: controller.signal })
        await restartCoreOnce(true)
      }
    })
  } finally {
    if (automaticRestartController === controller) automaticRestartController = null
  }
}

export function restartCore(forceStop = false): Promise<void> {
  ensureCoreOperationAllowed()
  cancelSystemResumeReload()
  return trackCoreRestart(() => restartCoreOnce(forceStop))
}

function canRecoverMissingCore(): boolean {
  return (
    coreOperationPhase === 'ready' &&
    !isSystemSuspended &&
    !coreStoppedIntentionally &&
    !isRestarting &&
    !pendingRestart
  )
}

// 系统挂起会带走 TUN 网卡上的路由和 DNS 劫持规则：唤醒后内核进程还在、HTTP 代理端口
// 也还在，但 TUN 的 DNS 劫持已经不响应（#1231 报告者用 dig 复现过），于是浏览器拿到真实
// 解析结果，表现为「挂久了就没网」（#159）。用户的手动解法是去 DNS 设置里存一次，
// 那条路径走的就是 mihomoHotReloadConfig ——内核侧 executor.ApplyConfig 会重跑
// updateDNS / updateTun / updateIPTables 并 resolver.ResetConnection()，规则随之重建。
// 这里在 resume 后自动做同一件事，省去用户手动开关；若核心在休眠/DarkWake 期间异常丢失
// 或主网卡在休眠期间发生了切换，则直接走受保护的核心重启来恢复，避免陷入 fail-closed 断网死锁。
const resumeReloadCoordinator = new ResumeReloadCoordinator({
  hasCoreProcess,
  canRecoverMissingCore,
  shouldRestartInsteadOfReload: async () => {
    if (process.platform !== 'darwin') return false
    const { recheckPrimaryInterfaceAfterResume } = await import('../sys/networkInterfaceWatcher')
    return await recheckPrimaryInterfaceAfterResume()
  },
  isTunEnabled: async () => {
    const appConfig = await getAppConfig()
    if (appConfig.operationMode === 'simple') {
      return Boolean((await getRuntimeConfig()).tun?.enable)
    }
    return Boolean((await getControledMihomoConfig()).tun?.enable)
  },
  isNetworkProtectionEnabled: async () => {
    const appConfig = await getAppConfig()
    return appConfig.networkProtection === true
  },
  reloadConfig: () => mihomoHotReloadConfig(),
  inspectGuard: async () => {
    if (!['darwin', 'win32'].includes(process.platform)) return true
    const corePid = getCurrentCorePID()
    if (!corePid) return false
    const status = await inspectNetworkGuard()
    return Boolean(
      status.active &&
      status.corePid === corePid &&
      status.trafficLease !== false &&
      status.coreAlive !== false
    )
  },
  restartCoreProtected: () => trackCoreRestart(() => restartCoreOnce(true)),
  notifyStateChanged: () => {
    mainWindow?.webContents.send('appConfigUpdated')
  },
  onLog: (level, message, detail) => {
    if (detail !== undefined) managerLogger[level](message, detail)
    else managerLogger[level](message)
  }
})

export function handleSystemSuspend(): void {
  isSystemSuspended = true
  cancelSystemResumeReload()
}

export function handleSystemResume(): void {
  isSystemSuspended = false
  // 唤醒瞬间物理网卡通常还没重新连上，auto-detect-interface 会认到错误的出口，
  // 等一小会儿再重载。
  interfaceReloadCoordinator.cancel()
  resumeReloadCoordinator.schedule()
}

export function cancelSystemResumeReload(): void {
  resumeReloadCoordinator.cancel()
  interfaceReloadCoordinator.cancel()
}

const interfaceReloadCoordinator = new ResumeReloadCoordinator({
  reasonLabel: 'primary interface change',
  initialDelayMs: 1500,
  retryDelaysMs: [4000, 10_000],
  rescheduleIfInFlight: true,
  hasCoreProcess: () =>
    hasCoreProcess() &&
    coreOperationPhase === 'ready' &&
    !isSystemSuspended &&
    !isRestarting &&
    !pendingRestart,
  canRecoverMissingCore,
  isTunEnabled: async () => {
    const appConfig = await getAppConfig()
    if (appConfig.operationMode === 'simple') {
      return Boolean((await getRuntimeConfig()).tun?.enable)
    }
    return Boolean((await getControledMihomoConfig()).tun?.enable)
  },
  isNetworkProtectionEnabled: async () => {
    const appConfig = await getAppConfig()
    return appConfig.networkProtection === true
  },
  // On macOS, mihomo's PUT /configs hot-reload keeps the existing TUN listener and sing-tun's
  // DefaultInterfaceMonitor bound to the old physical interface (e.g. removed en9/en10), causing
  // `sendmsg: network is unreachable`. A protected core restart cleanly re-binds to the new
  // primary interface while preserving fail-closed PF/DNS protection throughout the swap.
  reloadConfig: () => trackCoreRestart(() => restartCoreOnce(true)),
  inspectGuard: async () => {
    if (!['darwin', 'win32'].includes(process.platform)) return true
    const corePid = getCurrentCorePID()
    if (!corePid) return false
    const status = await inspectNetworkGuard()
    return Boolean(
      status.active &&
      status.corePid === corePid &&
      status.trafficLease !== false &&
      status.coreAlive !== false
    )
  },
  restartCoreProtected: () => trackCoreRestart(() => restartCoreOnce(true)),
  notifyStateChanged: () => {
    mainWindow?.webContents.send('appConfigUpdated')
  },
  onLog: (level, message, detail) => {
    if (detail !== undefined) managerLogger[level](message, detail)
    else managerLogger[level](message)
  }
})

export function handlePrimaryInterfaceChange(
  previousInterface: string,
  nextInterface: string
): void {
  if (coreOperationPhase === 'shutting-down' || isSystemSuspended) return
  if (!hasCoreProcess() && !isRestarting && !pendingRestart && !canRecoverMissingCore()) return
  managerLogger.info(
    `Scheduling protected core restart after macOS primary interface switch (${previousInterface} -> ${nextInterface})`
  )
  resumeReloadCoordinator.cancel()
  interfaceReloadCoordinator.schedule()
}

export function cancelPrimaryInterfaceReload(): void {
  interfaceReloadCoordinator.cancel()
}

// 保持核心运行
export async function keepCoreAlive(): Promise<boolean> {
  try {
    await startCore(true)
    if (child?.pid) {
      await writeFile(path.join(dataDir(), 'core.pid'), child.pid.toString())
    }
    return Boolean(child?.pid)
  } catch (e) {
    safeShowErrorBox('mihomo.error.coreStartFailed', `${e}`)
    return false
  }
}

// 退出但保持核心运行
export async function quitWithoutCore(): Promise<void> {
  managerLogger.info(`Starting lightweight mode on platform: ${process.platform}`)
  if (!(await keepCoreAlive())) return
  await startMonitor(true)
  managerLogger.info('Exiting main process, core will continue running in background')
  app.exit()
}

// 检查配置文件
async function checkProfile(
  current: string | undefined,
  core: string = 'mihomo',
  diffWorkDir: boolean = false,
  ageSecretKey?: string
): Promise<void> {
  await checkProfileConfig(
    diffWorkDir ? mihomoWorkConfigPath(current) : mihomoWorkConfigPath('work'),
    core,
    ageSecretKey
  )
}

export interface CheckProfileOptions {
  workDir?: string
  // 调用方的预算 signal：中止后校验子进程被终止，校验按失败处理（调用方不得再写入）
  signal?: AbortSignal
  // 校验子进程的硬上限（毫秒）：防止一次 `-t` 无限期占住调用方持有的锁
  timeoutMs?: number
}

export async function checkProfileConfig(
  configPath: string,
  core: string = 'mihomo',
  ageSecretKey?: string,
  opts: CheckProfileOptions = {}
): Promise<void> {
  const corePath = mihomoCorePath(core)
  await syncSmartModelToTestDir()

  try {
    await execFilePromise(
      corePath,
      ['-t', '-f', configPath, '-d', opts.workDir ?? mihomoTestDir()],
      {
        env: buildCoreEnv(undefined, ageSecretKey),
        signal: opts.signal,
        timeout: opts.timeoutMs
      }
    )
  } catch (error) {
    managerLogger.error('Profile check failed', error)

    if (error instanceof Error && 'stdout' in error) {
      const { stdout, stderr } = error as { stdout: string; stderr?: string }
      managerLogger.info('Profile check stdout', stdout)
      managerLogger.info('Profile check stderr', stderr)

      const errorLines = stdout
        .split('\n')
        .filter((line) => line.includes('level=error') || line.includes('error'))
        .map((line) => {
          if (line.includes('level=error')) {
            return line.split('level=error')[1]?.trim() || line
          }
          return line.trim()
        })
        .filter((line) => line.length > 0)

      if (errorLines.length === 0) {
        const allLines = stdout.split('\n').filter((line) => line.trim().length > 0)
        // 内核根本没能启动时（动态链接失败、缺符号、架构不匹配）只有 stderr 有内容，
        // stdout 为空，此前拼出来的是一句没有任何原因的“配置检查失败”。
        const detailLines =
          allLines.length > 0
            ? allLines
            : (stderr ?? '').split('\n').filter((line) => line.trim().length > 0)
        throw new Error(
          `${i18next.t('mihomo.error.profileCheckFailed')}:\n${detailLines.join('\n')}`
        )
      } else {
        throw new Error(
          `${i18next.t('mihomo.error.profileCheckFailed')}:\n${errorLines.join('\n')}`
        )
      }
    } else {
      throw new Error(`${i18next.t('mihomo.error.profileCheckFailed')}: ${error}`)
    }
  }
}

// 权限检查入口（从 permissions.ts 调用）
export async function checkAdminRestartForTun(): Promise<void> {
  await checkAdminRestartForTunWithRestart(restartCore)
}
