import { isIP } from 'node:net'
import { DEFAULT_LAN_ROUTE_EXCLUDE_ADDRESSES } from '../../shared/appConfig'
import {
  LOCAL_NETWORKS,
  parseAuditRule,
  publicUDPMatch,
  splitRuleFields
} from '../../shared/privacyRouting'

export const QQ_MUSIC_DNS_KEYS = new Set(['aqqmusic.tc.qq.com', '+.stream.qqmusic.qq.com'])
export const NETEASE_MUSIC_DNS_KEYS = new Set([
  'music.163.com',
  '+.music.163.com',
  '+.music.126.net',
  'httpdns.n.netease.com'
])
export const QQ_MUSIC_DNS_EXCEPTION = 'https://doh.pub/dns-query#DIRECT'
const PRESERVED_DIRECT_DNS_KEYS = new Set([...QQ_MUSIC_DNS_KEYS, ...NETEASE_MUSIC_DNS_KEYS])

/**
 * QQ Music, QQ, and WeChat stay direct only for Chinese domains or IPs.
 * Names are the Mac processes this core actually attributed, plus the Windows
 * executables. Commas and parentheses are mihomo AND syntax, so they cannot
 * appear in a name (Chromium helper titles such as "QQ Helper (Renderer)" are
 * omitted; the logged parent helper names are the ones that connected).
 */
export const DOMESTIC_MEDIA_CHAT_PROCESSES = [
  'NeteaseMusic',
  'NeteaseMusic Helper',
  'cloudmusic.exe',
  'QQMusic',
  'QQMusic.exe',
  'QQ',
  'QQ.exe',
  'QQ Helper',
  'QQEXDOC',
  'QQEXDOC Helper',
  'WeChat',
  'WeChat.exe',
  'Weixin.exe',
  'WeChatAppEx',
  'WeChatAppEx Helper'
] as const
for (const name of DOMESTIC_MEDIA_CHAT_PROCESSES) {
  if (/[,()&#\r\n]/.test(name)) throw new Error(`Unsafe domestic media process name: ${name}`)
}
const domesticProcessMatch = `(OR,(${DOMESTIC_MEDIA_CHAT_PROCESSES.map((name) => `(PROCESS-NAME,${name})`).join(',')}))`
/** Chinese destinations only. Anything else from these apps uses domesticMediaChatProxyRule. */
export const DOMESTIC_MEDIA_CHAT_DIRECT_RULE = `AND,(${domesticProcessMatch},(OR,((RULE-SET,cn-domain),(RULE-SET,cn-ip,no-resolve)))),DIRECT`
/** Default for the same apps once the Chinese whitelist misses. Placed before later DIRECT rules. */
export function domesticMediaChatProxyRule(target: string): string {
  if (!target || /[,&#\r\n]/.test(target))
    throw new Error('Unsafe protection target in domestic media rule')
  return `AND,(${domesticProcessMatch}),${target}`
}
export { LOCAL_NETWORKS } from '../../shared/privacyRouting'

export const ENCRYPTED_DNS_DOMAINS = [
  'cloudflare-dns.com',
  'one.one.one.one',
  'dns.google',
  'dns.quad9.net',
  'doh.pub',
  'dot.pub',
  'dns.alidns.com',
  'dns.nextdns.io',
  'dns.adguard-dns.com',
  'dns.adguard.com',
  'dns.controld.com',
  'dns.mullvad.net',
  'dns.opendns.com'
]
export const ENCRYPTED_DNS_IPS = [
  '1.1.1.1',
  '1.0.0.1',
  '8.8.8.8',
  '8.8.4.4',
  '9.9.9.9',
  '149.112.112.112',
  '223.5.5.5',
  '223.6.6.6',
  '1.12.12.12',
  '120.53.53.53',
  '94.140.14.14',
  '94.140.15.15',
  '208.67.222.222',
  '208.67.220.220',
  '76.76.2.0',
  '76.76.10.0',
  '2606:4700:4700::1111',
  '2606:4700:4700::1001',
  '2001:4860:4860::8888',
  '2001:4860:4860::8844',
  '2620:fe::fe',
  '2620:fe::9'
]

type Settings = Pick<
  IAppConfig,
  'networkProtection' | 'networkProtectionProxyGroup' | 'networkProtectionPublicUDP' | 'autoSetDNS'
>
type Entry = {
  name?: string
  type?: string
  proxies?: string[]
  'dialer-proxy'?: string
  use?: string[]
  'include-all'?: boolean
  'include-all-proxies'?: boolean
  'include-all-providers'?: boolean
}

/**
 * Narrowed UDP REJECT rules (e.g. `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` to stop QUIC-over-QUIC
 * HTTP/3 stalls) can never leak traffic; hoist them ahead of the blanket `NETWORK,UDP,<target>` rule
 * so they remain effective when public UDP protection is enabled.
 */
function isExplicitPublicUdpRejectRule(raw: string): boolean {
  const parsed = parseAuditRule(raw)
  const target = parsed.target.toUpperCase()
  if (target !== 'REJECT' && target !== 'REJECT-DROP') return false
  if (parsed.type !== 'AND') return false
  if (publicUDPMatch(parsed.type, parsed.payload) !== 'possible') return false
  const payload = parsed.payload.trim()
  if (!payload.startsWith('(') || !payload.endsWith(')')) return false
  const children = splitRuleFields(payload.slice(1, -1))
  return children.some((child) => {
    const trimmed = child.trim()
    const inner = trimmed.startsWith('(') && trimmed.endsWith(')') ? trimmed.slice(1, -1) : trimmed
    const [kind, value = ''] = splitRuleFields(inner)
    return kind?.toUpperCase() === 'NETWORK' && value.trim().toLowerCase() === 'udp'
  })
}

/** A protected target cannot include a DIRECT fallback, opaque providers or cycles. */
export function protectionTarget(profile: Partial<IMihomoConfig>, selected = ''): string {
  const rules = (profile.rules ?? []) as string[]
  const name =
    selected.trim() ||
    [...rules]
      .reverse()
      .find((r) => r.startsWith('MATCH,'))
      ?.split(',')[1]
      ?.trim()
  if (!name || /[,&#\r\n]/.test(name))
    throw new Error('Choose a proxy-only protection group or a MATCH proxy target')
  const groups = (profile['proxy-groups'] ?? []) as Entry[]
  const entries = [...(profile.proxies ?? []), ...groups] as Entry[]
  const verify = (target: string, ancestors: Set<string>): void => {
    if (
      ancestors.has(target) ||
      /^(GLOBAL|DNS|DIRECT|COMPATIBLE|PASS|REJECT(?:-DROP)?)$/i.test(target)
    )
      throw new Error('Protection target has a direct fallback, unsupported target or cycle')
    const matches = entries.filter((e) => e.name === target)
    if (matches.length !== 1)
      throw new Error('Protection target must resolve to one explicit proxy or group')
    const entry = matches[0]
    if (
      entry.use?.length ||
      entry['include-all'] ||
      entry['include-all-proxies'] ||
      entry['include-all-providers']
    )
      throw new Error('Opaque provider membership cannot establish a proxy-only protection target')
    if (groups.includes(entry)) {
      if (!Array.isArray(entry.proxies) || !entry.proxies.length)
        throw new Error('Empty or implicit protection group')
      for (const child of entry.proxies) verify(child, new Set([...ancestors, target]))
    } else if (!entry.type || /^(direct|reject|pass|compatible)$/i.test(entry.type)) {
      throw new Error('Protection requires a concrete proxy transport')
    } else if (typeof entry['dialer-proxy'] === 'string' && entry['dialer-proxy'].trim()) {
      verify(entry['dialer-proxy'].trim(), new Set([...ancestors, target]))
    }
  }
  verify(name, new Set())
  return name
}

function encryptedServer(value: string): { base: string; fragment: string[]; host: string } {
  if (!/^(https|tls|quic|h3):\/\//i.test(value))
    throw new Error('Protection requires encrypted DNS upstreams')
  const hash = value.indexOf('#')
  const base = hash < 0 ? value : value.slice(0, hash)
  let fragment: string
  try {
    fragment = hash < 0 ? '' : decodeURIComponent(value.slice(hash + 1))
  } catch {
    throw new Error('Invalid encrypted DNS fragment encoding')
  }
  let host: string
  try {
    host = new URL(base).hostname.replace(/^\[|\]$/g, '')
  } catch {
    throw new Error('Invalid encrypted DNS endpoint')
  }
  if (!host) throw new Error('Missing encrypted DNS endpoint')
  return { base, fragment: fragment.split('&').filter(Boolean), host }
}

function bindDNS(value: string, target: string): string {
  const parsed = encryptedServer(value)
  const options = parsed.fragment
    .filter((part) => part.includes('='))
    .map((part) => {
      const equals = part.indexOf('=')
      return `${encodeURIComponent(part.slice(0, equals))}=${encodeURIComponent(part.slice(equals + 1))}`
    })
  // Go URL parsing decodes Fragment before splitting '&'. Encode parameter values and
  // put the single proxy token last so an upstream cannot override the selected proxy.
  return `${parsed.base}#${[...options, encodeURIComponent(target)].join('&')}`
}

/** Node/bootstrap DNS is independent of the node it resolves: no recursive proxy dependency. */
function assertBootstrap(values: string[] | undefined): void {
  if (!values?.length) throw new Error('Provide independent IP-address encrypted bootstrap DNS')
  for (const value of values) {
    const server = encryptedServer(value)
    const adapters = server.fragment.filter((part) => !part.includes('='))
    if (!isIP(server.host) || adapters.length > 1 || adapters.some((name) => name !== 'DIRECT'))
      throw new Error(
        'Bootstrap DNS must be encrypted, use a literal IP, and be independent of the proxy'
      )
  }
}

const DEFAULT_BOOTSTRAP_DNS = 'https://1.12.12.12/dns-query#DIRECT'
const DEFAULT_BUSINESS_DNS = 'https://1.1.1.1/dns-query'
const BUILTIN_NON_PROXY_TARGET = /^(GLOBAL|DNS|DIRECT|COMPATIBLE|PASS|REJECT(?:-DROP)?)$/i
const ENCRYPTED_DNS_SCHEME = /^(https|tls|quic|h3):\/\//i
const LEAKY_DIRECT_DOMAIN_SUFFIXES = [
  'google.com',
  'googleapis.com',
  'gstatic.com',
  'googleusercontent.com',
  'googletagmanager.com',
  'googletagservices.com',
  'googletraveladservices.com',
  'copilot.microsoft.com',
  'copilot.cloud.microsoft'
] as const

function isEncryptedDnsUrl(value: unknown): value is string {
  return typeof value === 'string' && ENCRYPTED_DNS_SCHEME.test(value.trim())
}

function matchesSuffix(host: string, suffix: string): boolean {
  return host === suffix || host.endsWith(`.${suffix}`)
}

function resolveCandidateTargetName(profile: Partial<IMihomoConfig>, selected = ''): string {
  const rules = (profile.rules ?? []) as string[]
  return (
    selected.trim() ||
    [...rules]
      .reverse()
      .find((r) => r.startsWith('MATCH,'))
      ?.split(',')[1]
      ?.trim() ||
    ''
  )
}

/**
 * Third-party subscriptions commonly include DIRECT/REJECT in their main select/MATCH group.
 * Strip those non-proxy members from the runtime copy of groups reachable from the protection
 * target, then re-verify strictly via protectionTarget() so cycles/opaque/empty groups still fail.
 */
function sanitizeProtectionTargetGroups(profile: IMihomoConfig, selected = ''): string {
  try {
    return protectionTarget(profile, selected)
  } catch (error) {
    if (
      !(error instanceof Error) ||
      !error.message.includes('Protection target has a direct fallback')
    ) {
      throw error
    }
  }
  const root = resolveCandidateTargetName(profile, selected)
  if (!root || /[,&#\r\n]/.test(root) || BUILTIN_NON_PROXY_TARGET.test(root)) {
    return protectionTarget(profile, selected)
  }
  const groups = (profile['proxy-groups'] ?? []) as Entry[]
  const proxies = (profile.proxies ?? []) as Entry[]
  const visited = new Set<string>()
  const sanitize = (name: string, ancestors: Set<string>): void => {
    if (ancestors.has(name) || visited.has(name)) return
    const group = groups.find((entry) => entry.name === name)
    if (group) {
      visited.add(name)
      if (
        group.use?.length ||
        group['include-all'] ||
        group['include-all-proxies'] ||
        group['include-all-providers'] ||
        !Array.isArray(group.proxies)
      ) {
        return
      }
      const nextAncestors = new Set([...ancestors, name])
      const filtered = group.proxies.filter((member) => !BUILTIN_NON_PROXY_TARGET.test(member))
      if (filtered.length > 0) {
        group.proxies = filtered
        for (const member of filtered) sanitize(member, nextAncestors)
      }
      return
    }
    const proxy = proxies.find((entry) => entry.name === name)
    if (typeof proxy?.['dialer-proxy'] === 'string' && proxy['dialer-proxy'].trim()) {
      visited.add(name)
      sanitize(proxy['dialer-proxy'].trim(), new Set([...ancestors, name]))
    }
  }
  sanitize(root, new Set())
  return protectionTarget(profile, selected)
}

function normalizeProtectionDns(profile: IMihomoConfig): IMihomoDNSConfig {
  const rawDns = (profile.dns ? structuredClone(profile.dns) : {}) as IMihomoDNSConfig & {
    enabled?: boolean
  }
  if (rawDns.enable !== true) {
    delete rawDns.enabled
    rawDns.enable = true
    rawDns.listen = rawDns.listen || '127.0.0.1:53'
    rawDns['enhanced-mode'] = rawDns['enhanced-mode'] || 'fake-ip'
    rawDns['fake-ip-range'] = rawDns['fake-ip-range'] || '198.18.0.1/16'
    if (!Array.isArray(rawDns['fake-ip-filter']) || rawDns['fake-ip-filter'].length === 0) {
      rawDns['fake-ip-filter'] = ['+.lan', '+.local']
    }
    rawDns.ipv6 = rawDns.ipv6 ?? false
    rawDns['prefer-h3'] = rawDns['prefer-h3'] ?? false
    rawDns['use-hosts'] = false
    rawDns['use-system-hosts'] = false
  }
  const existingDefault = Array.isArray(rawDns['default-nameserver'])
    ? rawDns['default-nameserver']
    : []
  if (!existingDefault.length || !existingDefault.some(isEncryptedDnsUrl)) {
    rawDns['default-nameserver'] = [DEFAULT_BOOTSTRAP_DNS]
  }
  const existingProxyServer = Array.isArray(rawDns['proxy-server-nameserver'])
    ? rawDns['proxy-server-nameserver']
    : []
  if (!existingProxyServer.length || !existingProxyServer.some(isEncryptedDnsUrl)) {
    rawDns['proxy-server-nameserver'] = [...(rawDns['default-nameserver'] ?? [])]
  }
  const existingBusiness = Array.isArray(rawDns.nameserver) ? rawDns.nameserver : []
  const encryptedBusiness = existingBusiness.filter(isEncryptedDnsUrl)
  if (encryptedBusiness.length === 0) {
    rawDns.nameserver = [DEFAULT_BUSINESS_DNS]
    rawDns.fallback = []
  } else {
    rawDns.nameserver = encryptedBusiness
    if (Array.isArray(rawDns.fallback)) {
      rawDns.fallback = rawDns.fallback.filter(isEncryptedDnsUrl)
    }
  }
  if (Array.isArray(rawDns['direct-nameserver'])) {
    rawDns['direct-nameserver'] = rawDns['direct-nameserver'].filter(isEncryptedDnsUrl)
  }
  return rawDns
}

function ensureProtectionRuleProviders(profile: IMihomoConfig, target: string): void {
  const record = profile as unknown as Record<string, unknown>
  const existing = (record['rule-providers'] ?? {}) as Record<string, unknown>
  const providers: Record<string, unknown> = { ...existing }
  if (!providers['cn-domain']) {
    providers['cn-domain'] = {
      type: 'http',
      behavior: 'domain',
      format: 'mrs',
      url: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs',
      path: './rulesets/cn.mrs',
      interval: 86400,
      proxy: target
    }
  }
  if (!providers['cn-ip']) {
    providers['cn-ip'] = {
      type: 'http',
      behavior: 'ipcidr',
      format: 'mrs',
      url: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.mrs',
      path: './rulesets/cn-ip.mrs',
      interval: 86400,
      proxy: target
    }
  }
  record['rule-providers'] = providers
}

function stripLeakyGoogleDirectRules(profile: IMihomoConfig): void {
  const rules = profile.rules as unknown[] | undefined
  if (!Array.isArray(rules) || rules.length === 0) return
  const directFirstGroups = new Set<string>(['DIRECT'])
  for (const group of (profile['proxy-groups'] ?? []) as Entry[]) {
    if (
      group.name &&
      Array.isArray(group.proxies) &&
      group.proxies[0]?.toUpperCase() === 'DIRECT'
    ) {
      directFirstGroups.add(group.name)
    }
  }
  profile.rules = rules.filter((entry) => {
    if (typeof entry !== 'string') return true
    const parsed = parseAuditRule(entry)
    if (!parsed) return true
    if (parsed.type !== 'DOMAIN' && parsed.type !== 'DOMAIN-SUFFIX') return true
    const fields = splitRuleFields(entry)
    const dest = fields[2]?.trim()
    if (!dest || !directFirstGroups.has(dest)) return true
    const domain = parsed.payload.trim().toLowerCase()
    return !LEAKY_DIRECT_DOMAIN_SUFFIXES.some((suffix) => matchesSuffix(domain, suffix))
  }) as []
}

/** Applied after overrides, in both standard and simple compilation paths. No stored profile edits. */
export function applyNetworkProtectionPolicy(profile: IMihomoConfig, settings: Settings): void {
  if (!settings.networkProtection) return
  if (process.platform === 'darwin' && settings.autoSetDNS === false)
    throw new Error('Enable local system DNS takeover before network protection')
  if (profile.tun?.enable !== true || profile.mode !== 'rule')
    throw new Error('Network protection requires an enabled TUN in rule mode')
  const target = sanitizeProtectionTargetGroups(profile, settings.networkProtectionProxyGroup)
  const proxies = (profile.proxies ?? []) as Entry[]
  const groups = (profile['proxy-groups'] ?? []) as Array<Entry & { 'empty-fallback'?: string }>
  const hardened = new Set<string>()
  const harden = (name: string): void => {
    if (hardened.has(name)) return
    hardened.add(name)
    const group = groups.find((entry) => entry.name === name)
    if (group) {
      group['empty-fallback'] = 'REJECT'
      for (const member of group.proxies ?? []) harden(member)
      return
    }
    const proxy = proxies.find((entry) => entry.name === name)
    if (typeof proxy?.['dialer-proxy'] === 'string' && proxy['dialer-proxy'].trim()) {
      harden(proxy['dialer-proxy'].trim())
    }
  }
  harden(target)
  const dns = normalizeProtectionDns(profile)
  assertBootstrap(dns['default-nameserver'])
  if (!dns['proxy-server-nameserver']?.length)
    dns['proxy-server-nameserver'] = [...(dns['default-nameserver'] ?? [])]
  assertBootstrap(dns['proxy-server-nameserver'])
  for (const key of ['nameserver', 'fallback', 'direct-nameserver'] as const) {
    if (dns[key]?.length) dns[key] = dns[key].map((s) => bindDNS(s, target))
  }
  if (!dns.nameserver?.length) throw new Error('Network protection requires encrypted business DNS')
  const policy: NonNullable<IMihomoDNSConfig['nameserver-policy']> = {}
  for (const [key, raw] of Object.entries(dns['nameserver-policy'] ?? {})) {
    const values = (typeof raw === 'string' ? [raw] : raw).filter(isEncryptedDnsUrl)
    if (!values.length) continue
    policy[key] = values.map((server) =>
      PRESERVED_DIRECT_DNS_KEYS.has(key) && server === QQ_MUSIC_DNS_EXCEPTION
        ? server
        : bindDNS(server, target)
    )
  }
  dns['nameserver-policy'] = policy
  const nodePolicy = (dns as unknown as Record<string, unknown>)['proxy-server-nameserver-policy']
  if (nodePolicy !== undefined) {
    if (!nodePolicy || typeof nodePolicy !== 'object' || Array.isArray(nodePolicy))
      throw new Error('Invalid node bootstrap DNS policy')
    for (const value of Object.values(nodePolicy))
      assertBootstrap(typeof value === 'string' ? [value] : (value as string[]))
  }
  const resolverHosts = new Set([...ENCRYPTED_DNS_DOMAINS, ...ENCRYPTED_DNS_IPS])
  for (const values of [
    dns.nameserver,
    dns.fallback,
    dns['direct-nameserver'],
    dns['proxy-server-nameserver'],
    dns['default-nameserver'],
    ...Object.values(policy)
  ]) {
    for (const value of typeof values === 'string' ? [values] : (values ?? []))
      resolverHosts.add(encryptedServer(value).host.toLowerCase())
  }
  dns['respect-rules'] = false // Every business upstream is explicitly bound; exceptions remain explicit.
  const explicitUdpRejectRules =
    settings.networkProtectionPublicUDP !== false
      ? Array.from(
          new Set(
            ((profile.rules ?? []) as unknown[]).filter(
              (rule): rule is string =>
                typeof rule === 'string' && isExplicitPublicUdpRejectRule(rule)
            )
          )
        )
      : []
  const prefix = [
    // A hardcoded router/LAN resolver must not bypass business DNS through DIRECT.
    ...[53, 853].map((port) => `DST-PORT,${port},${target}`),
    ...[...resolverHosts]
      .filter((host) => !isIP(host))
      .map((domain) => `DOMAIN-SUFFIX,${domain},${target}`),
    ...[...resolverHosts]
      .filter((ip) => isIP(ip))
      .map(
        (ip) =>
          `${ip.includes(':') ? 'IP-CIDR6' : 'IP-CIDR'},${ip}/${ip.includes(':') ? 128 : 32},${target},no-resolve`
      ),
    ...LOCAL_NETWORKS.map(
      (cidr) => `${cidr.includes(':') ? 'IP-CIDR6' : 'IP-CIDR'},${cidr},DIRECT,no-resolve`
    ),
    'DOMAIN-SUFFIX,local,DIRECT',
    'DOMAIN-SUFFIX,lan,DIRECT',
    ...[3478, 5349].map((port) => `DST-PORT,${port},${target}`),
    DOMESTIC_MEDIA_CHAT_DIRECT_RULE,
    // Whitelist miss: these apps go to the proxy before any later DIRECT rule, including GEOIP,CN.
    domesticMediaChatProxyRule(target),
    ...explicitUdpRejectRules,
    ...(settings.networkProtectionPublicUDP !== false ? [`NETWORK,UDP,${target}`] : [])
  ]
  const guardedPrefix = prefix.flatMap((rule) => {
    const fields = rule.split(',')
    const policyIndex = fields.length - (fields.at(-1) === 'no-resolve' ? 2 : 1)
    if (fields[policyIndex] !== target) return [rule]
    fields[policyIndex] = 'REJECT'
    return [rule, fields.join(',')]
  })
  ensureProtectionRuleProviders(profile, target)
  stripLeakyGoogleDirectRules(profile)
  profile.rules = [
    ...guardedPrefix,
    ...(profile.rules ?? []).filter((r) => !guardedPrefix.includes(r))
  ] as []
  profile.dns = dns
  const existingExcludes = Array.isArray(profile.tun?.['route-exclude-address'])
    ? profile.tun['route-exclude-address']
    : []
  const mergedExcludes = Array.from(
    new Set([...existingExcludes, ...DEFAULT_LAN_ROUTE_EXCLUDE_ADDRESSES])
  )
  profile.tun = {
    ...profile.tun,
    'auto-route': true,
    'auto-detect-interface': true,
    'strict-route': true,
    'dns-hijack': ['any:53', 'tcp://any:53'],
    'route-exclude-address': mergedExcludes
  }
  delete (profile as unknown as Record<string, unknown>)['interface-name']
}
