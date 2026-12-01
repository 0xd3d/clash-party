import { readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { dialog } from 'electron'
import {
  decodePortableBundleText,
  extractPortableBundleFromYaml,
  isEncryptedPortableEnvelope,
  mergePortableBundleIntoProfileYaml,
  serializePortableBundle,
  type PortableBundlePlatform
} from '../../shared/portableBundle'
import { getCurrentProfileItem, getProfileItem, getProfileStr, setProfileStr } from '../config'
import { mainWindow } from '../window'
import { sharedLanPortableSyncServer, type ActiveLanSyncSession } from './portableSyncServer'

export interface ExportPortableBundleResult {
  filePath: string
  encrypted: boolean
  proxyCount: number
  groupCount: number
  ruleCount: number
}

export interface ImportPortableBundleResult {
  canceled?: boolean
  needsPassphrase?: boolean
  filePath?: string
  profileId?: string
  profileName?: string
  sourcePlatform?: PortableBundlePlatform
  addedProxies?: string[]
  updatedProxies?: string[]
  addedGroups?: string[]
  updatedGroups?: string[]
  addedRules?: string[]
  skippedPlatformRules?: string[]
}

function currentDesktopPlatform(): PortableBundlePlatform {
  if (process.platform === 'darwin') return 'macos'
  if (process.platform === 'win32') return 'windows'
  return 'linux'
}

async function resolveTargetProfile(profileId?: string): Promise<{ id: string; name: string }> {
  const item = profileId ? await getProfileItem(profileId) : await getCurrentProfileItem()
  if (!item?.id) {
    throw new Error('No active profile found to export or merge into')
  }
  return { id: item.id, name: item.name || item.id }
}

export async function exportPortableBundleFile(options?: {
  profileId?: string
  passphrase?: string
}): Promise<ExportPortableBundleResult | null> {
  const target = await resolveTargetProfile(options?.profileId)
  const yamlStr = await getProfileStr(target.id)
  const bundle = extractPortableBundleFromYaml(yamlStr, {
    profileName: target.name,
    sourcePlatform: currentDesktopPlatform()
  })

  const passphrase = options?.passphrase?.trim() || undefined
  const encrypted = Boolean(passphrase)
  const ext = encrypted ? 'cpbundle.enc' : 'cpbundle'
  const safeBaseName =
    target.name.replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-|-$/g, '') || 'clash-party'

  const saveDialogOptions = {
    title: '导出跨端便携配置包',
    defaultPath: `${safeBaseName}.${ext}`,
    filters: [
      {
        name: encrypted ? 'Encrypted Clash Party Portable Bundle' : 'Clash Party Portable Bundle',
        extensions: encrypted ? ['enc', 'cpbundle'] : ['cpbundle', 'json']
      }
    ]
  }
  const saveResult = mainWindow
    ? await dialog.showSaveDialog(mainWindow, saveDialogOptions)
    : await dialog.showSaveDialog(saveDialogOptions)
  if (saveResult.canceled || !saveResult.filePath) {
    return null
  }

  const serialized = serializePortableBundle(bundle, passphrase)
  await writeFile(saveResult.filePath, serialized, 'utf8')
  return {
    filePath: saveResult.filePath,
    encrypted,
    proxyCount: bundle.shared.proxies.length,
    groupCount: bundle.shared.proxyGroups.length,
    ruleCount: bundle.shared.customRules.length
  }
}

export async function importPortableBundleFile(options?: {
  profileId?: string
  filePath?: string
  passphrase?: string
}): Promise<ImportPortableBundleResult> {
  let filePath = options?.filePath?.trim()
  if (!filePath) {
    const openDialogOptions: Electron.OpenDialogOptions = {
      title: '增量导入跨端便携配置包',
      properties: ['openFile'],
      filters: [
        {
          name: 'Clash Party Portable Bundle',
          extensions: ['cpbundle', 'enc', 'json']
        }
      ]
    }
    const picked = mainWindow
      ? await dialog.showOpenDialog(mainWindow, openDialogOptions)
      : await dialog.showOpenDialog(openDialogOptions)
    if (picked.canceled || picked.filePaths.length === 0) {
      return { canceled: true }
    }
    filePath = picked.filePaths[0]
  }

  const rawText = await readFile(path.resolve(filePath), 'utf8')
  let parsedJson: unknown
  try {
    parsedJson = JSON.parse(rawText)
  } catch {
    throw new Error('便携配置包格式错误：不是有效的 JSON 文件')
  }

  const passphrase = options?.passphrase?.trim() || undefined
  if (isEncryptedPortableEnvelope(parsedJson) && !passphrase) {
    return { needsPassphrase: true, filePath }
  }

  const bundle = decodePortableBundleText(rawText, { passphrase })
  const target = await resolveTargetProfile(options?.profileId)
  const existingYaml = await getProfileStr(target.id)
  const merged = mergePortableBundleIntoProfileYaml(existingYaml, bundle, currentDesktopPlatform())

  await setProfileStr(target.id, merged.mergedYaml)
  return {
    filePath,
    profileId: target.id,
    profileName: bundle.profileName,
    sourcePlatform: bundle.sourcePlatform,
    addedProxies: merged.addedProxies,
    updatedProxies: merged.updatedProxies,
    addedGroups: merged.addedGroups,
    updatedGroups: merged.updatedGroups,
    addedRules: merged.addedRules,
    skippedPlatformRules: merged.skippedPlatformRules
  }
}

export async function startPortableLanSync(options?: {
  profileId?: string
  passphrase?: string
  ttlSeconds?: number
}): Promise<ActiveLanSyncSession> {
  const target = await resolveTargetProfile(options?.profileId)
  const yamlStr = await getProfileStr(target.id)
  const bundle = extractPortableBundleFromYaml(yamlStr, {
    profileName: target.name,
    sourcePlatform: currentDesktopPlatform()
  })

  return await sharedLanPortableSyncServer.start(bundle, {
    passphrase: options?.passphrase?.trim() || undefined,
    ttlMs: (options?.ttlSeconds ?? 90) * 1000,
    onConsumed: () => {
      mainWindow?.webContents.send('portableLanSyncUpdated', { status: 'consumed' })
    },
    onExpired: () => {
      mainWindow?.webContents.send('portableLanSyncUpdated', { status: 'expired' })
    }
  })
}

export async function stopPortableLanSync(): Promise<void> {
  await sharedLanPortableSyncServer.stop()
}

export async function getPortableLanSyncStatus(): Promise<ActiveLanSyncSession | null> {
  return sharedLanPortableSyncServer.getSession()
}
