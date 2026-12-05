import {
  TUN_SCOPE_KEYS,
  isLocalDestination,
  ipRange,
  sameHost,
  parseAuditRule,
  publicUDPMatch,
  type TunRouteOrigin
} from './privacyRouting'
import {
  collectOutboundNodes,
  discoverOutboundRoles,
  findBrokenOutboundRefs,
  findUnsafeDialerProxies,
  hasUnknownMembers,
  isDirectTarget,
  isRejectTarget,
  maySelectDirect,
  parseDnsOutbound
} from './outboundTopology'
export type PrivacyAuditFinding = {
  id: string
  level: 'pass' | 'warning' | 'error' | 'info'
  detail?: string
  origin?: TunRouteOrigin
  reason?:
    | 'inactive'
    | 'previousConnection'
    | 'tunnelUnavailable'
    | 'trafficUnconfirmed'
    | 'statusUnavailable'
}

export type PrivacyProtectionReport = {
  platform: NodeJS.Platform
  source: 'applied' | 'unavailable'
  findings: PrivacyAuditFinding[]
  diagnostics?: { id: string; value: string }[]
}

function strings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : []
}

/** Read-only configuration hints. No sockets, OS changes, or network leak measurements. */
export function auditPrivacyConfig(
  profile: Partial<IMihomoConfig>,
  platform: NodeJS.Platform,
  appConfig?: Pick<IAppConfig, 'autoSetDNS'>,
  origins: TunRouteOrigin[] = []
): PrivacyAuditFinding[] {
  const findings: PrivacyAuditFinding[] = []
  const add = (id: string, level: PrivacyAuditFinding['level'], detail?: string): void => {
    findings.push({ id, level, ...(detail === undefined ? {} : { detail }) })
  }
  const tun = profile.tun
  add('tunEnabled', tun?.enable === true ? 'pass' : 'error')
  add('autoRoute', tun?.['auto-route'] === true ? 'pass' : 'warning')
  add(
    'strictRoute',
    tun?.['strict-route'] === true ? (platform === 'darwin' ? 'info' : 'pass') : 'warning'
  )

  const hijack = strings(tun?.['dns-hijack']).map((entry) => entry.trim().toLowerCase())
  const ipv6Enabled = profile.ipv6 === true
  const udpHijackPattern = ipv6Enabled ? /^(udp:\/\/)?any:53$/ : /^(udp:\/\/)?(any|0\.0\.0\.0):53$/
  const tcpHijackPattern = ipv6Enabled ? /^tcp:\/\/any:53$/ : /^tcp:\/\/(any|0\.0\.0\.0):53$/
  add('dnsHijackUdp', hijack.some((entry) => udpHijackPattern.test(entry)) ? 'pass' : 'warning')
  add('dnsHijackTcp', hijack.some((entry) => tcpHijackPattern.test(entry)) ? 'pass' : 'warning')
  if (platform === 'win32') {
    add('windowsRouting', 'info')
    const mode = tun?.['dns-mode'] || (tun?.['auto-route'] ? 'hijack' : 'disabled')
    add(
      'windowsDnsMode',
      mode === 'disabled'
        ? 'error'
        : mode === 'hijack' && tun?.['auto-route'] === true && tun?.['strict-route'] === true
          ? 'pass'
          : 'warning'
    )
  }
  if (platform === 'darwin') {
    add('macSystemDNS', appConfig?.autoSetDNS === true ? 'info' : 'warning')
  }
  for (const key of TUN_SCOPE_KEYS) {
    const values = tun?.[key]
    if (!Array.isArray(values)) continue
    for (const value of values) {
      const address = String(value)
      const origin = origins.find((entry) => entry.key === key && entry.value === address) ?? {
        key,
        value: address,
        source: 'runtime' as const
      }
      let id = 'routeScopeLimit'
      let level: PrivacyAuditFinding['level'] = 'warning'
      if (key === 'route-exclude-address') {
        const node = (
          profile.proxies as unknown as { server?: unknown; type?: string }[] | undefined
        )?.some(
          (proxy) =>
            !!proxy.type &&
            !/^(direct|reject|pass|compatible)$/i.test(proxy.type) &&
            typeof proxy.server === 'string' &&
            sameHost(address, proxy.server)
        )
        if (node) {
          id = 'routeProxyEndpoint'
          level = 'info'
        } else if (isLocalDestination(address)) {
          id = 'routeLocalExclusion'
          level = 'info'
        } else id = ipRange(address) ? 'routePublicExclusion' : 'routeUnknownExclusion'
      } else if (
        key === 'route-address' &&
        strings(tun?.['route-address']).includes('0.0.0.0/0') &&
        strings(tun?.['route-address']).includes('::/0')
      ) {
        id = 'routeCaptureRange'
        level = 'info'
      }
      findings.push({ id, level, detail: address, origin })
    }
  }

  const dns = profile.dns
  add('dnsEnabled', dns?.enable === true ? 'pass' : 'error')
  const outbounds = collectOutboundNodes(profile)
  const upstreams = [...strings(dns?.nameserver), ...strings(dns?.fallback)]
  if (upstreams.length === 0) {
    add('dnsUpstreamsMissing', 'warning')
  } else {
    const encrypted = upstreams.filter((server) => /^(https|tls|quic|h3):\/\//i.test(server.trim()))
    add('dnsEncrypted', encrypted.length === upstreams.length ? 'pass' : 'warning')
    const explicitProxyCount = upstreams.filter((server) => {
      const outbound = parseDnsOutbound(server)
      return (
        outbound &&
        !['DIRECT', 'RULES', 'GLOBAL'].includes(outbound.toUpperCase()) &&
        outbounds.some((item) => item.name === outbound) &&
        !maySelectDirect(outbound, outbounds) &&
        !hasUnknownMembers(outbound, outbounds)
      )
    }).length
    add('dnsProxyOutbound', explicitProxyCount === upstreams.length ? 'pass' : 'warning')
  }
  if (
    dns?.['respect-rules'] ||
    upstreams.some((server) => parseDnsOutbound(server)?.toUpperCase() === 'RULES')
  ) {
    add('dnsRuleRouting', 'info')
    if (strings(dns?.['proxy-server-nameserver']).length === 0) add('dnsBootstrap', 'warning')
  }
  const auxiliaryUpstreams = [
    ...strings(dns?.['default-nameserver']),
    ...strings(dns?.['proxy-server-nameserver']),
    ...strings(dns?.['direct-nameserver'])
  ]
  if (auxiliaryUpstreams.some((server) => !/^(https|tls|quic|h3):\/\//i.test(server.trim()))) {
    add('dnsAuxiliary', 'warning')
  }
  const policyCount = Object.keys(dns?.['nameserver-policy'] ?? {}).length
  if (policyCount > 0) add('dnsPolicy', 'info', String(policyCount))
  add('ipv6Config', 'info', `${profile.ipv6 === true} / ${dns?.ipv6 === true}`)
  add('lanAccess', profile['allow-lan'] === true ? 'warning' : 'pass')

  const rules = strings(profile.rules).map(parseAuditRule)
  const blanketIndex = rules.findIndex(
    (rule) =>
      (rule.type === 'NETWORK' && rule.payload.toLowerCase() === 'udp') || rule.type === 'MATCH'
  )
  if (profile.mode === 'direct') {
    add('udpDirectMode', 'error')
  } else if (profile.mode === 'global') {
    add('udpGlobalMode', 'warning')
  } else if (blanketIndex === -1) {
    add('udpRouting', 'warning')
  } else {
    const blanket = rules[blanketIndex]
    if (isDirectTarget(blanket.target, outbounds)) {
      add('udpDirect', 'error')
    } else {
      add(
        'udpRouting',
        isRejectTarget(blanket.target) ||
          (outbounds.some((item) => item.name === blanket.target) &&
            !hasUnknownMembers(blanket.target, outbounds))
          ? 'pass'
          : 'warning'
      )
      if (!isRejectTarget(blanket.target)) add('udpProxySupport', 'info')
      if (maySelectDirect(blanket.target, outbounds))
        add('udpGroupSelection', 'warning', blanket.raw)
    }
    for (const rule of rules.slice(0, blanketIndex)) {
      const scope = publicUDPMatch(rule.type, rule.payload)
      if (scope === 'excluded') continue
      if (maySelectDirect(rule.target, outbounds)) add('udpRuleOrdering', 'warning', rule.raw)
      if (scope === 'unknown') add('udpComplexRules', 'warning', rule.raw)
      else if (
        !isRejectTarget(rule.target) &&
        !maySelectDirect(rule.target, outbounds) &&
        hasUnknownMembers(rule.target, outbounds)
      )
        add('udpUnknownTarget', 'warning', rule.raw)
    }
  }

  const brokenRefs = findBrokenOutboundRefs(profile, outbounds, rules)
  if (brokenRefs.length > 0) {
    add('brokenOutboundRef', 'error', brokenRefs.join(', '))
  }
  const unsafeDialers = findUnsafeDialerProxies(profile, outbounds)
  if (unsafeDialers.length > 0) {
    add('unsafeDialerProxy', 'error', unsafeDialers.join(', '))
  }
  const leafCouplings = discoverOutboundRoles(profile)
    .chainedProxies.filter((item) => item.isLeafCoupled && item.suggestedTransitGroup)
    .map((item) => `${item.proxyName}:${item.dialerProxy}->${item.suggestedTransitGroup}`)
  if (leafCouplings.length > 0) {
    add('dialerProxyLeafCoupling', 'info', leafCouplings.join(', '))
  }

  return findings
}

export function requiredNativeChecks(platform: NodeJS.Platform): string[] {
  return platform === 'darwin' ? ['macDNSGuard', 'networkGuard'] : ['networkGuard']
}
export function nativeProtectionConfirmed(report: PrivacyProtectionReport): boolean {
  return (
    report.source === 'applied' &&
    requiredNativeChecks(report.platform).every((id) =>
      report.findings.some((finding) => finding.id === id && finding.level === 'pass')
    )
  )
}

export function nativeGuardReason(
  guard: { active: boolean; corePid?: number | null; coreAlive?: boolean; trafficLease?: boolean },
  expectedPid: number
): PrivacyAuditFinding['reason'] {
  if (!guard.active) return 'inactive'
  if (guard.corePid !== expectedPid) return 'previousConnection'
  if (guard.coreAlive === false) return 'tunnelUnavailable'
  if (guard.trafficLease === false) return 'trafficUnconfirmed'
  return undefined
}
