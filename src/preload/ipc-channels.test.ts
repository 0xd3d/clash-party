import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

describe('preload IPC channel allowlist parity', () => {
  it('allows every top-level IpcApi invoke method exposed to the renderer', () => {
    const preloadSource = readFileSync(path.resolve('src/preload/index.ts'), 'utf8')
    const rendererSource = readFileSync(path.resolve('src/renderer/src/utils/ipc.ts'), 'utf8')

    const preloadBlock = preloadSource.match(/const validInvokeChannels = \[([\s\S]*?)\] as const/)
    if (!preloadBlock) throw new Error('validInvokeChannels block not found')
    const allowedInvoke = new Set(
      Array.from(preloadBlock[1].matchAll(/'([^']+)'/g), (match) => match[1])
    )

    const apiBlock = rendererSource.match(/interface IpcApi \{([\s\S]*?)\n\}/)
    if (!apiBlock) throw new Error('IpcApi interface not found')
    const rendererMethods = Array.from(
      apiBlock[1].matchAll(/^ {2}([a-zA-Z0-9_]+):/gm),
      (match) => match[1]
    )

    const missing = rendererMethods.filter((method) => !allowedInvoke.has(method))
    expect(missing).toEqual([])
  })

  it('includes portableLanSyncUpdated in preload validListenChannels', () => {
    const preloadSource = readFileSync(path.resolve('src/preload/index.ts'), 'utf8')
    const listenBlock = preloadSource.match(/const validListenChannels = \[([\s\S]*?)\] as const/)
    if (!listenBlock) throw new Error('validListenChannels block not found')
    expect(listenBlock[1]).toContain("'portableLanSyncUpdated'")
  })
})
