import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto'
import { parse, stringify } from 'yaml'

export const PORTABLE_BUNDLE_FORMAT = 'clash-party-portable-bundle'
export const PORTABLE_BUNDLE_ENCRYPTED_FORMAT = 'clash-party-portable-bundle-encrypted'
export const PORTABLE_BUNDLE_VERSION = 1
export const PORTABLE_BUNDLE_PBKDF2_ITERATIONS = 200_000

export type PortableBundlePlatform = 'macos' | 'windows' | 'linux' | 'ios'

export interface PortableBundlePrivacyPreferences {
  dohNameservers: string[]
  ipv6: boolean
  strictLeakGuard: boolean
}

export interface PortableBundleSharedPayload {
  proxies: Array<Record<string, unknown>>
  proxyGroups: Array<Record<string, unknown>>
  customRules: string[]
  privacyPreferences: PortableBundlePrivacyPreferences
}

export interface ClashPartyPortableBundle {
  format: typeof PORTABLE_BUNDLE_FORMAT
  version: typeof PORTABLE_BUNDLE_VERSION
  exportedAt: string
  sourcePlatform: PortableBundlePlatform
  profileName: string
  shared: PortableBundleSharedPayload
}

export interface EncryptedPortableBundleEnvelope {
  format: typeof PORTABLE_BUNDLE_ENCRYPTED_FORMAT
  version: typeof PORTABLE_BUNDLE_VERSION
  kdf: 'pbkdf2-sha256' | 'raw-key'
  iterations: number
  salt: string
  cipher: 'aes-256-gcm'
  nonce: string
  ciphertext: string
  tag: string
}

export interface MergePortableBundleResult {
  mergedYaml: string
  addedProxies: string[]
  updatedProxies: string[]
  addedGroups: string[]
  updatedGroups: string[]
  addedRules: string[]
  skippedPlatformRules: string[]
}

const BUILTIN_RULE_PREFIXES_TO_SKIP = [
  'PROCESS-NAME,',
  'PROCESS-PATH,',
  'RULE-SET,',
  'GEOSITE,',
  'GEOIP,',
  'MATCH,',
  'NETWORK,',
  'DST-PORT,53,',
  'DST-PORT,853,',
  'DST-PORT,3478,',
  'DST-PORT,5349,',
  'AND,',
  'OR,',
  'NOT,'
]

const LEAK_GUARD_RULE_TARGETS = new Set(['REJECT', 'REJECT-DROP'])

const PORTABLE_CUSTOM_RULE_PREFIXES = [
  'DOMAIN,',
  'DOMAIN-SUFFIX,',
  'DOMAIN-KEYWORD,',
  'DOMAIN-REGEX,',
  'IP-CIDR,',
  'IP-CIDR6,'
]

const LOCAL_OR_DNS_IP_RULES = [
  '127.0.0.0/8',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '100.64.0.0/10',
  '169.254.0.0/16',
  '224.0.0.0/4',
  '255.255.255.255/32',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
  '1.1.1.1/32',
  '1.0.0.1/32',
  '8.8.8.8/32',
  '8.8.4.4/32',
  '9.9.9.9/32',
  '149.112.112.112/32',
  '223.5.5.5/32',
  '223.6.6.6/32',
  '119.29.29.29/32',
  '1.12.12.12/32',
  '120.53.53.53/32'
]

const BUILTIN_DOH_DOMAINS = new Set([
  'cloudflare-dns.com',
  'one.one.one.one',
  'dns.google',
  'dns.quad9.net',
  'dns.adguard.com',
  'dns.adguard-dns.com',
  'dns.alidns.com',
  'doh.pub',
  'dot.pub',
  'dns.nextdns.io',
  'dns.controld.com',
  'dns.mullvad.net',
  'dns.opendns.com'
])

export function isPortableCustomRule(rule: string): boolean {
  const trimmed = rule.trim()
  if (!trimmed) return false
  const upper = trimmed.toUpperCase()
  if (BUILTIN_RULE_PREFIXES_TO_SKIP.some((prefix) => upper.startsWith(prefix))) return false
  if (!PORTABLE_CUSTOM_RULE_PREFIXES.some((prefix) => upper.startsWith(prefix))) return false

  const parts = trimmed.split(',').map((part) => part.trim())
  if (parts.length < 3) return false
  const payload = parts[1].toLowerCase()
  const target = parts[2].toUpperCase()
  if (LEAK_GUARD_RULE_TARGETS.has(target)) return false
  if (BUILTIN_DOH_DOMAINS.has(payload)) return false
  if (LOCAL_OR_DNS_IP_RULES.includes(payload)) return false
  return true
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function asRecordArray(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) return []
  return value.filter((item): item is Record<string, unknown> =>
    Boolean(item && typeof item === 'object' && !Array.isArray(item))
  )
}

function extractDohNameservers(dnsObj: Record<string, unknown>): string[] {
  const ns = dnsObj.nameserver
  if (!Array.isArray(ns)) return ['https://1.1.1.1/dns-query']
  const list = ns
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.split('#')[0].trim())
    .filter((item) => item.startsWith('https://') || item.startsWith('h3://'))
  return list.length > 0 ? Array.from(new Set(list)) : ['https://1.1.1.1/dns-query']
}

export function extractPortableBundleFromYaml(
  profileYaml: string,
  options: {
    profileName: string
    sourcePlatform: PortableBundlePlatform
    exportedAt?: string
  }
): ClashPartyPortableBundle {
  const doc = asRecord(parse(profileYaml || ''))
  const proxies = asRecordArray(doc.proxies).filter(
    (proxy) => typeof proxy.name === 'string' && proxy.name.trim().length > 0
  )
  const proxyGroups = asRecordArray(doc['proxy-groups']).filter(
    (group) => typeof group.name === 'string' && group.name.trim().length > 0
  )
  const rawRules = Array.isArray(doc.rules)
    ? doc.rules.filter((item): item is string => typeof item === 'string')
    : []
  const customRules = Array.from(new Set(rawRules.filter(isPortableCustomRule)))
  const dnsObj = asRecord(doc.dns)

  return {
    format: PORTABLE_BUNDLE_FORMAT,
    version: PORTABLE_BUNDLE_VERSION,
    exportedAt: options.exportedAt ?? new Date().toISOString(),
    sourcePlatform: options.sourcePlatform,
    profileName: options.profileName.trim() || 'ClashParty-Profile',
    shared: {
      proxies,
      proxyGroups,
      customRules,
      privacyPreferences: {
        dohNameservers: extractDohNameservers(dnsObj),
        ipv6: Boolean(doc.ipv6 === true || dnsObj.ipv6 === true),
        strictLeakGuard: true
      }
    }
  }
}

export function isEncryptedPortableEnvelope(
  value: unknown
): value is EncryptedPortableBundleEnvelope {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const obj = value as Record<string, unknown>
  return (
    obj.format === PORTABLE_BUNDLE_ENCRYPTED_FORMAT &&
    obj.version === PORTABLE_BUNDLE_VERSION &&
    obj.cipher === 'aes-256-gcm' &&
    typeof obj.nonce === 'string' &&
    typeof obj.ciphertext === 'string' &&
    typeof obj.tag === 'string'
  )
}

export function validatePortableBundle(value: unknown): ClashPartyPortableBundle {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Invalid portable bundle: expected JSON object')
  }
  const obj = value as Record<string, unknown>
  if (obj.format !== PORTABLE_BUNDLE_FORMAT || obj.version !== PORTABLE_BUNDLE_VERSION) {
    throw new Error('Unsupported portable bundle format or version')
  }
  const shared = asRecord(obj.shared)
  const proxies = asRecordArray(shared.proxies)
  const proxyGroups = asRecordArray(shared.proxyGroups)
  const customRules = Array.isArray(shared.customRules)
    ? shared.customRules.filter((item): item is string => typeof item === 'string')
    : []
  const privacy = asRecord(shared.privacyPreferences)
  const dohNameservers = Array.isArray(privacy.dohNameservers)
    ? privacy.dohNameservers.filter((item): item is string => typeof item === 'string')
    : ['https://1.1.1.1/dns-query']

  if (proxies.length === 0 && proxyGroups.length === 0 && customRules.length === 0) {
    throw new Error('Portable bundle does not contain any proxies, proxy-groups, or custom rules')
  }

  return {
    format: PORTABLE_BUNDLE_FORMAT,
    version: PORTABLE_BUNDLE_VERSION,
    exportedAt: typeof obj.exportedAt === 'string' ? obj.exportedAt : new Date().toISOString(),
    sourcePlatform:
      obj.sourcePlatform === 'macos' ||
      obj.sourcePlatform === 'windows' ||
      obj.sourcePlatform === 'linux' ||
      obj.sourcePlatform === 'ios'
        ? obj.sourcePlatform
        : 'macos',
    profileName:
      typeof obj.profileName === 'string' && obj.profileName.trim()
        ? obj.profileName.trim()
        : 'Imported-Bundle',
    shared: {
      proxies,
      proxyGroups,
      customRules,
      privacyPreferences: {
        dohNameservers,
        ipv6: Boolean(privacy.ipv6),
        strictLeakGuard: privacy.strictLeakGuard !== false
      }
    }
  }
}

export function encryptPortableBundle(
  bundle: ClashPartyPortableBundle,
  passphrase: string,
  options?: { salt?: Buffer; nonce?: Buffer; iterations?: number }
): EncryptedPortableBundleEnvelope {
  if (!passphrase || passphrase.length < 4) {
    throw new Error('Encryption passphrase must be at least 4 characters')
  }
  const iterations = options?.iterations ?? PORTABLE_BUNDLE_PBKDF2_ITERATIONS
  const salt = options?.salt ?? randomBytes(16)
  const nonce = options?.nonce ?? randomBytes(12)
  const key = pbkdf2Sync(Buffer.from(passphrase, 'utf8'), salt, iterations, 32, 'sha256')
  const plaintext = Buffer.from(JSON.stringify(bundle), 'utf8')
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()

  return {
    format: PORTABLE_BUNDLE_ENCRYPTED_FORMAT,
    version: PORTABLE_BUNDLE_VERSION,
    kdf: 'pbkdf2-sha256',
    iterations,
    salt: salt.toString('base64'),
    cipher: 'aes-256-gcm',
    nonce: nonce.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    tag: tag.toString('base64')
  }
}

export function encryptPayloadWithRawKey(
  plaintextUtf8: string,
  rawKey32: Buffer,
  nonce?: Buffer
): EncryptedPortableBundleEnvelope {
  if (rawKey32.length !== 32) {
    throw new Error('Raw AES-256-GCM key must be 32 bytes')
  }
  const iv = nonce ?? randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', rawKey32, iv)
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(plaintextUtf8, 'utf8')),
    cipher.final()
  ])
  const tag = cipher.getAuthTag()
  return {
    format: PORTABLE_BUNDLE_ENCRYPTED_FORMAT,
    version: PORTABLE_BUNDLE_VERSION,
    kdf: 'raw-key',
    iterations: 0,
    salt: '',
    cipher: 'aes-256-gcm',
    nonce: iv.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    tag: tag.toString('base64')
  }
}

export function decryptEnvelopeToText(
  envelope: EncryptedPortableBundleEnvelope,
  secret: { passphrase?: string; rawKey32?: Buffer }
): string {
  const nonce = Buffer.from(envelope.nonce, 'base64')
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64')
  const tag = Buffer.from(envelope.tag, 'base64')
  if (nonce.length !== 12 || tag.length !== 16) {
    throw new Error('Invalid AES-256-GCM nonce or authentication tag length')
  }

  let key: Buffer
  if (envelope.kdf === 'raw-key') {
    if (!secret.rawKey32 || secret.rawKey32.length !== 32) {
      throw new Error('Missing 32-byte transport key for encrypted bundle')
    }
    key = secret.rawKey32
  } else {
    if (!secret.passphrase) {
      throw new Error('Passphrase is required to decrypt this portable bundle')
    }
    const salt = Buffer.from(envelope.salt, 'base64')
    if (
      salt.length < 8 ||
      !Number.isSafeInteger(envelope.iterations) ||
      envelope.iterations < 10_000
    ) {
      throw new Error('Invalid PBKDF2 parameters in encrypted bundle')
    }
    key = pbkdf2Sync(
      Buffer.from(secret.passphrase, 'utf8'),
      salt,
      envelope.iterations,
      32,
      'sha256'
    )
  }

  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAuthTag(tag)
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    return decrypted.toString('utf8')
  } catch {
    throw new Error('Failed to decrypt portable bundle (wrong passphrase or corrupted file)')
  }
}

export function decodePortableBundleText(
  rawText: string,
  options?: { passphrase?: string; rawKey32?: Buffer }
): ClashPartyPortableBundle {
  let parsed: unknown
  try {
    parsed = JSON.parse(rawText)
  } catch {
    throw new Error('Invalid portable bundle file: not valid JSON')
  }

  if (isEncryptedPortableEnvelope(parsed)) {
    const decryptedText = decryptEnvelopeToText(parsed, {
      passphrase: options?.passphrase,
      rawKey32: options?.rawKey32
    })
    // Support nested envelope (LAN transport raw-key wrapping a passphrase-encrypted bundle)
    return decodePortableBundleText(decryptedText, { passphrase: options?.passphrase })
  }

  return validatePortableBundle(parsed)
}

export function serializePortableBundle(
  bundle: ClashPartyPortableBundle,
  passphrase?: string
): string {
  if (passphrase && passphrase.trim().length > 0) {
    return JSON.stringify(encryptPortableBundle(bundle, passphrase.trim()), null, 2) + '\n'
  }
  return JSON.stringify(bundle, null, 2) + '\n'
}

/**
 * Incrementally merges a portable bundle into an existing target-platform YAML profile.
 * Preserves target-platform DNS, TUN, rule-providers, and built-in platform/leak-guard rules
 * while updating/adding proxies, proxy-groups, and safe custom rules.
 */
export function mergePortableBundleIntoProfileYaml(
  existingYaml: string,
  bundle: ClashPartyPortableBundle,
  targetPlatform: PortableBundlePlatform
): MergePortableBundleResult {
  const doc = asRecord(parse(existingYaml || ''))
  const existingProxies = asRecordArray(doc.proxies)
  const existingGroups = asRecordArray(doc['proxy-groups'])
  const existingRules = Array.isArray(doc.rules)
    ? doc.rules.filter((item): item is string => typeof item === 'string')
    : []

  const addedProxies: string[] = []
  const updatedProxies: string[] = []
  const mergedProxies: Array<Record<string, unknown>> = existingProxies.map((p) => ({ ...p }))
  const proxyIndexByName = new Map<string, number>()
  mergedProxies.forEach((p, idx) => {
    if (typeof p.name === 'string') proxyIndexByName.set(p.name, idx)
  })

  // Insert new proxies at the front (in bundle order) while updating existing ones in-place.
  const newProxiesToPrepend: Array<Record<string, unknown>> = []
  for (const incoming of bundle.shared.proxies) {
    const name = typeof incoming.name === 'string' ? incoming.name.trim() : ''
    if (!name) continue
    const existingIdx = proxyIndexByName.get(name)
    if (existingIdx !== undefined) {
      mergedProxies[existingIdx] = { ...incoming }
      updatedProxies.push(name)
    } else {
      newProxiesToPrepend.push({ ...incoming })
      addedProxies.push(name)
    }
  }
  doc.proxies = [...newProxiesToPrepend, ...mergedProxies]

  const addedGroups: string[] = []
  const updatedGroups: string[] = []
  const mergedGroups: Array<Record<string, unknown>> = existingGroups.map((g) => ({ ...g }))
  const groupIndexByName = new Map<string, number>()
  mergedGroups.forEach((g, idx) => {
    if (typeof g.name === 'string') groupIndexByName.set(g.name, idx)
  })

  for (const incoming of bundle.shared.proxyGroups) {
    const name = typeof incoming.name === 'string' ? incoming.name.trim() : ''
    if (!name) continue
    const nextGroup: Record<string, unknown> = { ...incoming }
    const existingIdx = groupIndexByName.get(name)
    if (existingIdx !== undefined) {
      // Preserve target-platform fail-closed empty-fallback when present on existing group
      const prevEmptyFallback = mergedGroups[existingIdx]['empty-fallback']
      if (prevEmptyFallback !== undefined && nextGroup['empty-fallback'] === undefined) {
        nextGroup['empty-fallback'] = prevEmptyFallback
      }
      if (
        targetPlatform === 'ios' &&
        (nextGroup.type === 'select' ||
          nextGroup.type === 'fallback' ||
          nextGroup.type === 'url-test' ||
          nextGroup.type === 'load-balance') &&
        nextGroup['empty-fallback'] === undefined
      ) {
        nextGroup['empty-fallback'] = 'REJECT'
      }
      mergedGroups[existingIdx] = nextGroup
      updatedGroups.push(name)
    } else {
      if (
        targetPlatform === 'ios' &&
        (nextGroup.type === 'select' ||
          nextGroup.type === 'fallback' ||
          nextGroup.type === 'url-test' ||
          nextGroup.type === 'load-balance') &&
        nextGroup['empty-fallback'] === undefined
      ) {
        nextGroup['empty-fallback'] = 'REJECT'
      }
      mergedGroups.push(nextGroup)
      groupIndexByName.set(name, mergedGroups.length - 1)
      addedGroups.push(name)
    }
  }
  doc['proxy-groups'] = mergedGroups

  const addedRules: string[] = []
  const skippedPlatformRules: string[] = []
  const existingRuleSet = new Set(existingRules.map((r) => r.trim()))
  const newCustomRules: string[] = []

  for (const rule of bundle.shared.customRules) {
    const trimmed = rule.trim()
    if (!trimmed) continue
    const upper = trimmed.toUpperCase()
    if (
      targetPlatform === 'ios' &&
      (upper.startsWith('PROCESS-NAME,') ||
        upper.startsWith('PROCESS-PATH,') ||
        upper.startsWith('RULE-SET,'))
    ) {
      skippedPlatformRules.push(trimmed)
      continue
    }
    if (!isPortableCustomRule(trimmed)) {
      skippedPlatformRules.push(trimmed)
      continue
    }
    if (!existingRuleSet.has(trimmed)) {
      newCustomRules.push(trimmed)
      existingRuleSet.add(trimmed)
      addedRules.push(trimmed)
    }
  }

  if (newCustomRules.length > 0) {
    // Insert custom rules right before the first broad routing rule (GEOSITE / RULE-SET / GEOIP / MATCH)
    // so top-level REJECT leak-guard rules stay at the top while custom rules take precedence over broad rules.
    const insertIdx = existingRules.findIndex((r) => {
      const upper = r.trim().toUpperCase()
      return (
        upper.startsWith('GEOSITE,') ||
        upper.startsWith('RULE-SET,') ||
        upper.startsWith('GEOIP,') ||
        upper.startsWith('MATCH,')
      )
    })
    if (insertIdx >= 0) {
      doc.rules = [
        ...existingRules.slice(0, insertIdx),
        ...newCustomRules,
        ...existingRules.slice(insertIdx)
      ]
    } else {
      doc.rules = [...existingRules, ...newCustomRules]
    }
  } else if (existingRules.length > 0) {
    doc.rules = existingRules
  }

  return {
    mergedYaml: stringify(doc, { lineWidth: 0 }),
    addedProxies,
    updatedProxies,
    addedGroups,
    updatedGroups,
    addedRules,
    skippedPlatformRules
  }
}

export interface LanSyncQrDescriptor {
  url: string
  token: string
  keyBase64Url: string
  requiresPassphrase: boolean
}

export function buildLanSyncUri(descriptor: LanSyncQrDescriptor): string {
  const params = new URLSearchParams({
    u: descriptor.url,
    t: descriptor.token,
    k: descriptor.keyBase64Url,
    e: descriptor.requiresPassphrase ? '1' : '0'
  })
  return `clashparty-sync://v1?${params.toString()}`
}

export function parseLanSyncUri(uri: string): LanSyncQrDescriptor {
  const trimmed = uri.trim()
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error('Invalid LAN sync QR code URI')
  }
  if (parsed.protocol !== 'clashparty-sync:' || parsed.hostname !== 'v1') {
    throw new Error('Unsupported LAN sync QR code scheme')
  }
  const url = parsed.searchParams.get('u')?.trim() ?? ''
  const token = parsed.searchParams.get('t')?.trim() ?? ''
  const keyBase64Url = parsed.searchParams.get('k')?.trim() ?? ''
  const requiresPassphrase = parsed.searchParams.get('e') === '1'
  if (!url || !token || !keyBase64Url) {
    throw new Error('Incomplete LAN sync QR code parameters')
  }
  const target = new URL(url)
  if (target.protocol !== 'http:') {
    throw new Error('LAN sync URL must use local HTTP transport')
  }
  return { url, token, keyBase64Url, requiresPassphrase }
}
