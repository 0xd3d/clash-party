import { execFile } from 'child_process'
import { promisify } from 'util'
import path from 'path'

const execFilePromise = promisify(execFile)

export const WINDOWS_CORE_EXECUTABLES = ['mihomo.exe', 'mihomo-alpha.exe', 'mihomo-smart.exe']

// Best-effort check whether a PID is still alive without actually killing it.
// process.kill(pid, 0) throws ESRCH when the process is gone and EPERM when
// it is alive but owned by another user (we treat that as "alive, don't touch").
export function isPidAlive(pid: number): boolean {
  if (!Number.isFinite(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'ESRCH') return false
    // EPERM etc: assume alive so we err on the side of NOT deleting a live socket.
    return true
  }
}

function normalizeProcessName(name: string): string {
  return path
    .basename(name.trim())
    .replace(/\.exe$/i, '')
    .toLowerCase()
}

async function processNameMatches(
  pid: number,
  expectedNames: readonly string[],
  timeout = 1000
): Promise<boolean> {
  try {
    let processName = ''
    if (process.platform === 'win32') {
      const { stdout } = await execFilePromise(
        'tasklist',
        ['/FI', `PID eq ${pid}`, '/FO', 'CSV', '/NH'],
        { windowsHide: true, timeout }
      )
      const match = stdout.match(/^"([^"]+)","(\d+)"/m)
      if (!match || parseInt(match[2], 10) !== pid) return false
      processName = match[1]
    } else {
      const nameField = process.platform === 'darwin' ? 'ucomm=' : 'comm='
      const { stdout } = await execFilePromise('ps', ['-p', `${pid}`, '-o', nameField], {
        timeout
      })
      processName = stdout.trim().split(/\r?\n/, 1)[0] || ''
    }

    const normalizedName = normalizeProcessName(processName)
    return expectedNames.some((name) => normalizeProcessName(name) === normalizedName)
  } catch {
    return false
  }
}

export async function verifyProcessOwner(
  pid: number,
  expectedNames: readonly string[]
): Promise<boolean> {
  try {
    process.kill(pid, 0)
  } catch {
    return false
  }
  return processNameMatches(pid, expectedNames)
}

// Windows 上非管理员进程对提权进程发信号（包括探测用的 signal 0）会得到 EPERM：进程还在，只是本进程管不了。
// verifyProcessOwner 把它当成已退出，轻量模式留下的提权内核因此被当成「不是内核」跳过（#2322）
export async function isInaccessibleCoreProcess(pid: number): Promise<boolean> {
  if (process.platform !== 'win32') return false
  try {
    process.kill(pid, 0)
    return false
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EPERM') return false
  }
  // 只在 EPERM 时才会走到这里；任务列表在繁忙的机器上可能超过 3 秒，超时就会漏判
  return processNameMatches(pid, WINDOWS_CORE_EXECUTABLES, 5000)
}
