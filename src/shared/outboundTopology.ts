import { parseAuditRule, splitRuleFields } from './privacyRouting'

export type OutboundNode = {
  name: string
  type?: string
  proxies?: string[]
  dialerProxy?: string
  dynamicMembers: boolean
  isGroup: boolean
  emptyFallback?: string
}

export type ChainedProxyBinding = {
  proxyName: string
  dialerProxy: string
  isLeafCoupled: boolean
  suggestedTransitGroup?: string
}

export type DiscoveredOutboundRoles = {
  primaryEgress?: string
  transitGroups: string[]
  chainedProxies: ChainedProxyBinding[]
}

const AUTO_TRANSIT_GROUP_TYPES = new Set(['fallback', 'url-test', 'load-balance'])

function strings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : []
}

export function isRejectTarget(target: string): boolean {
  return ['REJECT', 'REJECT-DROP', 'REJECT-TINYGIF'].includes(target.toUpperCase())
}

export function isBuiltInTarget(target: string, allowRules = false): boolean {
  const upper = target.toUpperCase()
  return (
    upper === 'DIRECT' ||
    upper === 'PASS' ||
    upper === 'COMPATIBLE' ||
    upper === 'GLOBAL' ||
    isRejectTarget(upper) ||
    (allowRules && upper === 'RULES')
  )
}

export function namedOutbounds(value: unknown, isGroup = false): OutboundNode[] {
  if (!Array.isArray(value)) return []
  return value.flatMap((item: unknown) => {
    if (!item || typeof item !== 'object' || !('name' in item) || typeof item.name !== 'string') {
      return []
    }
    const record = item as Record<string, unknown>
    const dialerRaw =
      typeof record['dialer-proxy'] === 'string' ? record['dialer-proxy'].trim() : ''
    return [
      {
        name: item.name,
        type: typeof record.type === 'string' ? record.type : undefined,
        proxies: 'proxies' in record ? strings(record.proxies) : undefined,
        dialerProxy: !isGroup && dialerRaw ? dialerRaw : undefined,
        dynamicMembers:
          ('use' in record && strings(record.use).length > 0) ||
          record['include-all'] === true ||
          record['include-all-providers'] === true ||
          record['include-all-proxies'] === true,
        isGroup,
        emptyFallback:
          typeof record['empty-fallback'] === 'string' ? record['empty-fallback'] : undefined
      }
    ]
  })
}

export function collectOutboundNodes(profile: Partial<IMihomoConfig>): OutboundNode[] {
  return [
    ...namedOutbounds(profile.proxies, false),
    ...namedOutbounds(profile['proxy-groups'], true)
  ]
}

export function isDirectTarget(target: string, outbounds: OutboundNode[]): boolean {
  return (
    target.toUpperCase() === 'DIRECT' ||
    outbounds.find((outbound) => outbound.name === target)?.type?.toLowerCase() === 'direct'
  )
}

export function maySelectDirect(
  target: string,
  outbounds: OutboundNode[],
  seen = new Set<string>()
): boolean {
  if (isDirectTarget(target, outbounds) || ['GLOBAL', 'COMPATIBLE'].includes(target.toUpperCase()))
    return true
  if (seen.has(target)) return false
  seen.add(target)
  const outbound = outbounds.find((item) => item.name === target)
  const nextTargets = [
    ...(outbound?.proxies ?? []),
    ...(outbound?.emptyFallback ? [outbound.emptyFallback] : []),
    ...(outbound?.dialerProxy ? [outbound.dialerProxy] : [])
  ]
  return nextTargets.some((member) => maySelectDirect(member, outbounds, seen))
}

export function hasUnknownMembers(
  target: string,
  outbounds: OutboundNode[],
  seen = new Set<string>()
): boolean {
  if (isRejectTarget(target) || target.toUpperCase() === 'DIRECT') return false
  const outbound = outbounds.find((item) => item.name === target)
  if (!outbound || seen.has(target) || outbound.dynamicMembers) return true
  if (!outbound.isGroup) {
    if (!outbound.dialerProxy) return false
    seen.add(target)
    const unknown = hasUnknownMembers(outbound.dialerProxy, outbounds, seen)
    seen.delete(target)
    return unknown
  }
  if (!outbound.proxies?.length) return true
  seen.add(target)
  const unknown = [
    ...outbound.proxies,
    ...(outbound.emptyFallback ? [outbound.emptyFallback] : [])
  ].some((member) => hasUnknownMembers(member, outbounds, seen))
  seen.delete(target)
  return unknown
}

export function hasOutboundCycle(
  target: string,
  outbounds: OutboundNode[],
  ancestors = new Set<string>()
): boolean {
  if (isBuiltInTarget(target, true)) return false
  if (ancestors.has(target)) return true
  const outbound = outbounds.find((item) => item.name === target)
  if (!outbound) return false
  const nextAncestors = new Set([...ancestors, target])
  const children = outbound.isGroup
    ? [...(outbound.proxies ?? []), ...(outbound.emptyFallback ? [outbound.emptyFallback] : [])]
    : outbound.dialerProxy
      ? [outbound.dialerProxy]
      : []
  return children.some((child) => hasOutboundCycle(child, outbounds, nextAncestors))
}

export function parseDnsOutbound(server: string): string | undefined {
  const fragment = server.split('#')[1]
  if (!fragment) return undefined
  const target = fragment.split('&').find((option) => {
    return !option.includes('=') && !['h3', 'skip-cert-verify'].includes(option.toLowerCase())
  })
  if (!target) return undefined
  try {
    return decodeURIComponent(target)
  } catch {
    return target
  }
}

function rewriteDnsOutbound(server: string, renameMap: Readonly<Record<string, string>>): string {
  const hashIndex = server.indexOf('#')
  if (hashIndex < 0) return server
  const base = server.slice(0, hashIndex)
  const rawFragment = server.slice(hashIndex + 1)
  const rewrittenParts = rawFragment.split('&').map((part) => {
    if (part.includes('=') || ['h3', 'skip-cert-verify'].includes(part.toLowerCase())) return part
    let decoded = part
    try {
      decoded = decodeURIComponent(part)
    } catch {
      decoded = part
    }
    const replacement = renameMap[decoded]
    if (!replacement) return part
    // Preserve readable vs percent-encoded style only when needed for URI safety.
    return part.includes('%') ? encodeURIComponent(replacement) : replacement
  })
  return `${base}#${rewrittenParts.join('&')}`
}

function hasProxyProviders(profile: Partial<IMihomoConfig>): boolean {
  const providers = (profile as Record<string, unknown>)['proxy-providers']
  return Boolean(providers && typeof providers === 'object' && Object.keys(providers).length > 0)
}

export function findBrokenOutboundRefs(
  profile: Partial<IMihomoConfig>,
  outbounds: OutboundNode[] = collectOutboundNodes(profile),
  rules: ReturnType<typeof parseAuditRule>[] = strings(profile.rules).map(parseAuditRule)
): string[] {
  const known = new Set(outbounds.map((item) => item.name))
  const broken = new Set<string>()
  const providersConfigured = hasProxyProviders(profile)

  for (const node of outbounds) {
    if (!node.isGroup && node.dialerProxy) {
      if (!isBuiltInTarget(node.dialerProxy) && !known.has(node.dialerProxy)) {
        broken.add(`dialer-proxy(${node.name}->${node.dialerProxy})`)
      }
    }
    if (node.isGroup) {
      for (const member of node.proxies ?? []) {
        if (!isBuiltInTarget(member) && !known.has(member) && !providersConfigured) {
          broken.add(`group(${node.name}->${member})`)
        }
      }
      if (
        node.emptyFallback &&
        !isBuiltInTarget(node.emptyFallback) &&
        !known.has(node.emptyFallback)
      ) {
        broken.add(`empty-fallback(${node.name}->${node.emptyFallback})`)
      }
    }
  }

  const dns = profile.dns
  const dnsServers: string[] = [
    ...strings(dns?.nameserver),
    ...strings(dns?.fallback),
    ...Object.values(dns?.['nameserver-policy'] ?? {}).flatMap((entry) =>
      typeof entry === 'string' ? [entry] : strings(entry)
    )
  ]
  for (const server of dnsServers) {
    const outbound = parseDnsOutbound(server)
    if (outbound && !isBuiltInTarget(outbound, true) && !known.has(outbound)) {
      broken.add(`dns(${outbound})`)
    }
  }

  const ruleProviders = (profile as Record<string, unknown>)['rule-providers']
  if (ruleProviders && typeof ruleProviders === 'object' && !Array.isArray(ruleProviders)) {
    for (const [providerName, raw] of Object.entries(ruleProviders as Record<string, unknown>)) {
      if (!raw || typeof raw !== 'object') continue
      const proxy = (raw as Record<string, unknown>).proxy
      if (typeof proxy === 'string' && proxy.trim()) {
        const target = proxy.trim()
        if (!isBuiltInTarget(target) && !known.has(target)) {
          broken.add(`rule-provider(${providerName}->${target})`)
        }
      }
    }
  }

  for (const rule of rules) {
    if (rule.type === 'SUB-RULE') continue
    if (rule.target && !isBuiltInTarget(rule.target) && !known.has(rule.target)) {
      broken.add(`rule(${rule.target})`)
    }
  }

  return [...broken]
}

export function findUnsafeDialerProxies(
  profile: Partial<IMihomoConfig>,
  outbounds: OutboundNode[] = collectOutboundNodes(profile)
): string[] {
  const known = new Set(outbounds.map((item) => item.name))
  const unsafe = new Set<string>()
  for (const node of outbounds) {
    if (node.isGroup || !node.dialerProxy) continue
    const target = node.dialerProxy
    if (hasOutboundCycle(node.name, outbounds)) {
      unsafe.add(`cycle(${node.name}->${target})`)
      continue
    }
    if (!isBuiltInTarget(target) && !known.has(target)) continue
    if (maySelectDirect(target, outbounds)) {
      unsafe.add(`direct-fallback(${node.name}->${target})`)
    }
  }
  return [...unsafe]
}

export function discoverOutboundRoles(profile: Partial<IMihomoConfig>): DiscoveredOutboundRoles {
  const outbounds = collectOutboundNodes(profile)
  const byName = new Map(outbounds.map((node) => [node.name, node]))
  const groups = outbounds.filter((node) => node.isGroup)

  const rules = strings(profile.rules).map(parseAuditRule)
  const matchTarget = [...rules].reverse().find((rule) => rule.type === 'MATCH')?.target
  const primaryEgress =
    matchTarget && byName.has(matchTarget)
      ? matchTarget
      : groups.find((group) => group.type?.toLowerCase() === 'select')?.name

  const transitSet = new Set<string>()
  const primaryNode = primaryEgress ? byName.get(primaryEgress) : undefined
  if (primaryNode?.isGroup) {
    for (const member of primaryNode.proxies ?? []) {
      const child = byName.get(member)
      if (child?.isGroup && AUTO_TRANSIT_GROUP_TYPES.has((child.type ?? '').toLowerCase())) {
        transitSet.add(child.name)
      }
    }
  }
  for (const group of groups) {
    if (AUTO_TRANSIT_GROUP_TYPES.has((group.type ?? '').toLowerCase())) {
      transitSet.add(group.name)
    }
  }
  for (const node of outbounds) {
    if (!node.isGroup && node.dialerProxy) {
      const target = byName.get(node.dialerProxy)
      if (target?.isGroup) transitSet.add(target.name)
    }
  }

  const transitGroups = [...transitSet]
  const chainedProxies: ChainedProxyBinding[] = []
  for (const node of outbounds) {
    const dialerProxy = node.dialerProxy
    if (node.isGroup || !dialerProxy) continue
    const target = byName.get(dialerProxy)
    const isLeafCoupled = Boolean(target && !target.isGroup)
    let suggestedTransitGroup: string | undefined
    if (isLeafCoupled) {
      suggestedTransitGroup = transitGroups.find((groupName) => {
        const group = byName.get(groupName)
        return (
          group?.isGroup &&
          AUTO_TRANSIT_GROUP_TYPES.has((group.type ?? '').toLowerCase()) &&
          (group.proxies ?? []).includes(dialerProxy) &&
          !maySelectDirect(groupName, outbounds) &&
          !hasUnknownMembers(groupName, outbounds) &&
          !group.proxies?.includes(node.name)
        )
      })
    }
    chainedProxies.push({
      proxyName: node.name,
      dialerProxy,
      isLeafCoupled,
      ...(suggestedTransitGroup ? { suggestedTransitGroup } : {})
    })
  }

  return { primaryEgress, transitGroups, chainedProxies }
}

function rewriteRuleTarget(rawRule: string, renameMap: Readonly<Record<string, string>>): string {
  const fields = splitRuleFields(rawRule)
  if (fields.length < 2) return rawRule
  if (fields[0].trim().toUpperCase() === 'SUB-RULE') return rawRule
  const last = fields[fields.length - 1].trim().toLowerCase()
  const targetIndex =
    last === 'no-resolve' || last === 'src' ? fields.length - 2 : fields.length - 1
  if (targetIndex < 1) return rawRule
  const currentTarget = fields[targetIndex].trim()
  const nextTarget = renameMap[currentTarget]
  if (!nextTarget) return rawRule
  fields[targetIndex] = nextTarget
  return fields.join(',')
}

/**
 * Atomically rewrites outbound references across proxies (dialer-proxy), proxy-groups,
 * DNS fragments, rule-providers, and rules without touching unrelated fields.
 */
export function rewriteOutboundReferences<T extends Partial<IMihomoConfig>>(
  profile: T,
  renameMap: Readonly<Record<string, string>>
): T {
  const next = structuredClone(profile)
  const keys = Object.keys(renameMap).filter(
    (key) => key && renameMap[key] && key !== renameMap[key]
  )
  if (keys.length === 0) return next

  if (Array.isArray(next.proxies)) {
    for (const proxy of next.proxies as unknown[]) {
      if (!proxy || typeof proxy !== 'object') continue
      const record = proxy as Record<string, unknown>
      if (typeof record['dialer-proxy'] === 'string') {
        const replacement = renameMap[record['dialer-proxy'].trim()]
        if (replacement) record['dialer-proxy'] = replacement
      }
    }
  }

  if (Array.isArray(next['proxy-groups'])) {
    for (const group of next['proxy-groups'] as unknown[]) {
      if (!group || typeof group !== 'object') continue
      const record = group as Record<string, unknown>
      if (Array.isArray(record.proxies)) {
        const rewritten = record.proxies.map((entry) =>
          typeof entry === 'string' && renameMap[entry] ? renameMap[entry] : entry
        )
        // Deduplicate while preserving order if two old names merge into one target
        record.proxies = Array.from(new Set(rewritten))
      }
      if (typeof record['empty-fallback'] === 'string' && renameMap[record['empty-fallback']]) {
        record['empty-fallback'] = renameMap[record['empty-fallback']]
      }
    }
  }

  if (next.dns && typeof next.dns === 'object') {
    for (const key of ['nameserver', 'fallback', 'direct-nameserver'] as const) {
      const list = next.dns[key]
      if (Array.isArray(list)) {
        next.dns[key] = list.map((server) =>
          typeof server === 'string' ? rewriteDnsOutbound(server, renameMap) : server
        )
      }
    }
    const policy = next.dns['nameserver-policy']
    if (policy && typeof policy === 'object') {
      for (const [domain, raw] of Object.entries(policy)) {
        if (typeof raw === 'string') {
          policy[domain] = rewriteDnsOutbound(raw, renameMap)
        } else if (Array.isArray(raw)) {
          policy[domain] = raw.map((server) =>
            typeof server === 'string' ? rewriteDnsOutbound(server, renameMap) : server
          )
        }
      }
    }
  }

  const ruleProviders = (next as Record<string, unknown>)['rule-providers']
  if (ruleProviders && typeof ruleProviders === 'object' && !Array.isArray(ruleProviders)) {
    for (const raw of Object.values(ruleProviders as Record<string, unknown>)) {
      if (!raw || typeof raw !== 'object') continue
      const record = raw as Record<string, unknown>
      if (typeof record.proxy === 'string' && renameMap[record.proxy.trim()]) {
        record.proxy = renameMap[record.proxy.trim()]
      }
    }
  }

  if (Array.isArray(next.rules)) {
    next.rules = (next.rules as unknown[]).map((rule) =>
      typeof rule === 'string' ? rewriteRuleTarget(rule, renameMap) : rule
    ) as typeof next.rules
  }

  return next
}

/**
 * Decouples chained proxies whose `dialer-proxy` pins a single concrete leaf proxy that is
 * already managed by a safe automatic transit group (fallback/url-test/load-balance), rebinding
 * them to that transit group so future transit swaps require zero changes on landing proxies.
 */
export function decoupleDialerProxiesToTransitGroup<T extends Partial<IMihomoConfig>>(
  profile: T,
  explicitTransitGroup?: string
): { profile: T; rebound: Array<{ proxyName: string; from: string; to: string }> } {
  const next = structuredClone(profile)
  const outbounds = collectOutboundNodes(next)
  const roles = discoverOutboundRoles(next)
  const rebound: Array<{ proxyName: string; from: string; to: string }> = []

  if (!Array.isArray(next.proxies)) return { profile: next, rebound }

  for (const binding of roles.chainedProxies) {
    if (!binding.isLeafCoupled) continue
    const targetGroup = explicitTransitGroup ?? binding.suggestedTransitGroup
    if (!targetGroup) continue
    const groupNode = outbounds.find((node) => node.isGroup && node.name === targetGroup)
    if (!groupNode) continue
    if (!(groupNode.proxies ?? []).includes(binding.dialerProxy)) continue
    if (maySelectDirect(targetGroup, outbounds) || hasUnknownMembers(targetGroup, outbounds)) {
      continue
    }

    const proxyRecord = (next.proxies as unknown[]).find((item): item is Record<string, unknown> =>
      Boolean(
        item &&
        typeof item === 'object' &&
        (item as Record<string, unknown>).name === binding.proxyName
      )
    )
    if (!proxyRecord) continue
    proxyRecord['dialer-proxy'] = targetGroup
    if (hasOutboundCycle(binding.proxyName, collectOutboundNodes(next))) {
      proxyRecord['dialer-proxy'] = binding.dialerProxy
      continue
    }
    rebound.push({ proxyName: binding.proxyName, from: binding.dialerProxy, to: targetGroup })
  }

  return { profile: next, rebound }
}
