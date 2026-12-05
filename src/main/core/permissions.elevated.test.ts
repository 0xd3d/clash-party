import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const CORE_DIR = 'C:\\Program Files\\Clash Party\\resources\\sidecar'

const mocks = vi.hoisted(() => ({
  execFile: vi.fn(),
  stat: vi.fn(),
  readFile: vi.fn(),
  existsSync: vi.fn(),
  checkAdminPrivileges: vi.fn(),
  getAppConfig: vi.fn()
}))

vi.mock('child_process', () => ({ execFile: mocks.execFile, exec: vi.fn() }))
vi.mock('fs/promises', () => ({
  stat: mocks.stat,
  readFile: mocks.readFile,
  readdir: vi.fn(),
  rm: vi.fn()
}))
vi.mock('fs', () => ({ existsSync: mocks.existsSync }))
vi.mock('electron', () => ({
  app: { exit: vi.fn(), getPath: () => 'C:\\data' },
  BrowserWindow: vi.fn(),
  Menu: { setApplicationMenu: vi.fn() },
  dialog: { showMessageBox: vi.fn() },
  ipcMain: { emit: vi.fn(), on: vi.fn(), handle: vi.fn() },
  screen: { getDisplayMatching: vi.fn() },
  shell: { openExternal: vi.fn() }
}))
vi.mock('../window', () => ({ mainWindow: null }))
vi.mock('../config', () => ({
  getAppConfig: mocks.getAppConfig,
  getControledMihomoConfig: vi.fn(),
  patchControledMihomoConfig: vi.fn()
}))
vi.mock('../utils/dirs', () => ({
  dataDir: () => 'C:\\data',
  mihomoCoreDir: () => CORE_DIR,
  mihomoCorePath: (core: string) => `${CORE_DIR}\\${core}.exe`
}))
vi.mock('../utils/logger', () => ({
  managerLogger: {
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
    debug: vi.fn()
  }
}))
vi.mock('../sys/autoRun', () => ({ checkAutoRun: vi.fn(), enableAutoRun: vi.fn() }))
vi.mock('../../shared/i18n', () => ({ default: { t: (k: string) => k } }))
vi.mock('./admin', () => ({ checkAdminPrivileges: mocks.checkAdminPrivileges }))
vi.mock('./macDNSGuard', () => ({ repairMacTrafficCores: vi.fn() }))

type ExecCallback = (err: Error | null, result?: { stdout: string; stderr: string }) => void

const originalPlatform = process.platform

describe('checkHighPrivilegeCore on Windows (#2322)', () => {
  let killSpy: ReturnType<typeof vi.spyOn> | undefined

  beforeEach(() => {
    vi.resetModules()
    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true })
    mocks.execFile.mockReset()
    mocks.stat.mockReset()
    mocks.readFile
      .mockReset()
      .mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }))
    mocks.existsSync.mockReset().mockReturnValue(true)
    mocks.checkAdminPrivileges.mockReset().mockResolvedValue(false)
    mocks.getAppConfig.mockReset().mockResolvedValue({ core: 'mihomo' })
  })

  afterEach(() => {
    killSpy?.mockRestore()
    killSpy = undefined
    Object.defineProperty(process, 'platform', { value: originalPlatform, configurable: true })
  })

  function mockPidFileCore(pid: number, killError?: string): void {
    mocks.readFile.mockResolvedValue(`${pid}\n`)
    killSpy = vi.spyOn(process, 'kill').mockImplementation(() => {
      if (killError) throw Object.assign(new Error(killError), { code: killError })
      return true
    })
  }

  it('gives the full process scan at least 10 seconds on slow machines', async () => {
    mocks.execFile.mockImplementation(
      (_file: string, _args: string[], _options: unknown, cb: ExecCallback) => {
        cb(null, {
          stdout: `"Clash Party.exe","${process.pid}","Console","1","10,000 K"`,
          stderr: ''
        })
      }
    )
    const { checkHighPrivilegeCore } = await import('./permissions')
    await checkHighPrivilegeCore()

    const scan = mocks.execFile.mock.calls.find(
      (call) => call[0] === 'tasklist' && !(call[1] as string[]).includes('/FI')
    )
    expect((scan?.[2] as { timeout: number }).timeout).toBeGreaterThanOrEqual(10000)
  })

  it('detects the elevated core from core.pid even when the full tasklist scan times out', async () => {
    mockPidFileCore(13848, 'EPERM')
    mocks.execFile.mockImplementation(
      (_file: string, args: string[], _options: unknown, cb: ExecCallback) => {
        if (args.includes('/FI')) {
          cb(null, { stdout: '"mihomo-smart.exe","13848","Console","1","50,000 K"', stderr: '' })
        } else {
          cb(new Error('Command failed: tasklist /FO CSV /NH'))
        }
      }
    )
    const { checkHighPrivilegeCore } = await import('./permissions')

    expect(await checkHighPrivilegeCore()).toBe(true)
    expect(killSpy).toHaveBeenCalledWith(13848, 0)
    const lookup = mocks.execFile.mock.calls.find((call) => (call[1] as string[]).includes('/FI'))
    expect((lookup?.[2] as { timeout: number }).timeout).toBeGreaterThanOrEqual(5000)
  })

  it('does not treat a PID reused by another executable as the core', async () => {
    mockPidFileCore(13848, 'EPERM')
    mocks.execFile.mockImplementation(
      (_file: string, args: string[], _options: unknown, cb: ExecCallback) => {
        if (args.includes('/FI')) {
          cb(null, { stdout: '"svchost.exe","13848","Services","0","9,000 K"', stderr: '' })
        } else {
          cb(null, {
            stdout: `"Clash Party.exe","${process.pid}","Console","1","10,000 K"`,
            stderr: ''
          })
        }
      }
    )
    const { checkHighPrivilegeCore } = await import('./permissions')
    expect(await checkHighPrivilegeCore()).toBe(false)
  })

  it('ignores a core it can still signal or one that has exited', async () => {
    for (const killError of [undefined, 'ESRCH']) {
      mockPidFileCore(13848, killError)
      mocks.execFile.mockImplementation(
        (_file: string, _args: string[], _options: unknown, cb: ExecCallback) => {
          cb(null, {
            stdout: `"Clash Party.exe","${process.pid}","Console","1","10,000 K"`,
            stderr: ''
          })
        }
      )
      const { checkHighPrivilegeCore } = await import('./permissions')
      expect(await checkHighPrivilegeCore()).toBe(false)
      expect(mocks.execFile.mock.calls.some((call) => (call[1] as string[]).includes('/FI'))).toBe(
        false
      )
      killSpy?.mockRestore()
      mocks.execFile.mockClear()
    }
  })
})
