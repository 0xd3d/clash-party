import { describe, expect, it } from 'vitest'
import { auditPrivacyConfig } from '../../shared/privacyAudit'
import {
  applyNetworkProtectionPolicy,
  DOMESTIC_MEDIA_CHAT_DIRECT_RULE,
  DOMESTIC_MEDIA_CHAT_PROCESSES,
  QQ_MUSIC_DNS_EXCEPTION,
  domesticMediaChatProxyRule,
  protectionTarget
} from './networkProtectionPolicy'

function profile(): IMihomoConfig & { dns: IMihomoDNSConfig } {
  return {
    mode: 'rule',
    tun: { enable: true, device: 'virtual-test' },
    ipv6: true,
    'interface-name': 'old-manual-interface',
    proxies: [{ name: 'Node', type: 'vless', server: '198.51.100.10', port: 443 }],
    'proxy-groups': [{ name: 'Protected', type: 'select', proxies: ['Node'] }],
    rules: ['DOMAIN-SUFFIX,qq.com,DIRECT', 'GEOIP,CN,DIRECT', 'MATCH,Protected'],
    dns: {
      enable: true,
      'default-nameserver': ['https://1.1.1.1/dns-query'],
      nameserver: ['https://dns.google/dns-query#DIRECT&h3=true'],
      'nameserver-policy': {
        'aqqmusic.tc.qq.com': [QQ_MUSIC_DNS_EXCEPTION],
        '+.stream.qqmusic.qq.com': QQ_MUSIC_DNS_EXCEPTION,
        'music.163.com': [QQ_MUSIC_DNS_EXCEPTION],
        '+.music.163.com': QQ_MUSIC_DNS_EXCEPTION,
        '+.music.126.net': [QQ_MUSIC_DNS_EXCEPTION],
        'httpdns.n.netease.com': QQ_MUSIC_DNS_EXCEPTION,
        '+.other.test': ['https://doh.pub/dns-query#DIRECT']
      }
    }
  } as unknown as IMihomoConfig & { dns: IMihomoDNSConfig }
}
const enabled = { networkProtection: true }
describe('protected runtime policy', () => {
  it('does not allow later or percent-encoded DNS fragment adapters to override protection', () => {
    for (const fragment of [
      'h3=true&DIRECT',
      'h3=true%26DIRECT',
      'h3=true%2526DIRECT',
      'Proxy&%44IRECT'
    ]) {
      const value = profile()
      value.dns.nameserver = [`https://dns.google/dns-query#${fragment}`]
      applyNetworkProtectionPolicy(value, enabled)
      const decoded = decodeURIComponent(new URL(value.dns.nameserver[0]).hash.slice(1))
      const adapters = decoded.split('&').filter((part) => !part.includes('='))
      expect(adapters).toEqual(['Protected'])
    }
    const value = profile()
    value.dns['default-nameserver'] = ['https://1.1.1.1/dns-query#DIRECT&Protected']
    expect(() => applyNetworkProtectionPolicy(value, enabled)).toThrow('independent')
  })
  it('makes all reachable filtered groups reject an empty result instead of COMPATIBLE direct', () => {
    const value = profile()
    const group = {
      name: 'Protected',
      type: 'select',
      proxies: ['Node'],
      'exclude-filter': '.*',
      'empty-fallback': 'DIRECT'
    }
    value['proxy-groups'] = [group] as unknown as []
    applyNetworkProtectionPolicy(value, enabled)
    expect(group['empty-fallback']).toBe('REJECT')
  })

  it('keeps stored domestic/LAN/QQ exceptions and routes public DNS/UDP before country shortcuts', () => {
    const value = profile()
    const original = [...(value.rules ?? [])]
    applyNetworkProtectionPolicy(value, enabled)
    const rules = value.rules as unknown as string[]
    expect(rules.indexOf('NETWORK,UDP,Protected')).toBeLessThan(rules.indexOf('GEOIP,CN,DIRECT'))
    const directAt = rules.indexOf(DOMESTIC_MEDIA_CHAT_DIRECT_RULE)
    const proxyRule = domesticMediaChatProxyRule('Protected')
    expect(rules[directAt + 1]).toBe(proxyRule)
    expect(rules[directAt + 2]).toBe(proxyRule.replace(/,Protected$/, ',REJECT'))
    expect(rules[directAt + 3]).toBe('NETWORK,UDP,Protected')
    expect(directAt).toBeLessThan(rules.indexOf('DOMAIN-SUFFIX,qq.com,DIRECT'))
    expect(rules.indexOf(proxyRule)).toBeLessThan(rules.indexOf('GEOIP,CN,DIRECT'))
    expect(rules.filter((rule) => rule === DOMESTIC_MEDIA_CHAT_DIRECT_RULE)).toHaveLength(1)
    for (const name of [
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
      'WeChatAppEx Helper',
      'NeteaseMusic',
      'NeteaseMusic Helper',
      'cloudmusic.exe'
    ]) {
      expect(DOMESTIC_MEDIA_CHAT_PROCESSES).toContain(name)
    }
    expect(DOMESTIC_MEDIA_CHAT_DIRECT_RULE).toContain('(RULE-SET,cn-domain)')
    expect(DOMESTIC_MEDIA_CHAT_DIRECT_RULE).toContain('(RULE-SET,cn-ip,no-resolve)')
    expect(DOMESTIC_MEDIA_CHAT_DIRECT_RULE.endsWith(',DIRECT')).toBe(true)
    expect(rules).toContain('IP-CIDR,127.0.0.0/8,DIRECT,no-resolve')
    expect(rules.indexOf('DST-PORT,53,Protected')).toBeLessThan(
      rules.indexOf('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve')
    )
    expect(rules.indexOf('DST-PORT,853,Protected')).toBeLessThan(
      rules.indexOf('IP-CIDR6,fe80::/10,DIRECT,no-resolve')
    )
    expect(rules).toContain('IP-CIDR6,fe80::/10,DIRECT,no-resolve')
    // Even a known resolver mapped to a LAN address must not win the LAN DIRECT rule.
    expect(rules.indexOf('DOMAIN-SUFFIX,dns.google,Protected')).toBeLessThan(
      rules.indexOf('IP-CIDR,192.168.0.0/16,DIRECT,no-resolve')
    )
    expect(rules.slice(-3)).toEqual(original)
    expect(value.dns?.nameserver).toEqual(['https://dns.google/dns-query#h3=true&Protected'])
    expect(value.dns?.['nameserver-policy']?.['aqqmusic.tc.qq.com']).toEqual([
      QQ_MUSIC_DNS_EXCEPTION
    ])
    expect(value.dns?.['nameserver-policy']?.['+.stream.qqmusic.qq.com']).toEqual([
      QQ_MUSIC_DNS_EXCEPTION
    ])
    for (const key of [
      'music.163.com',
      '+.music.163.com',
      '+.music.126.net',
      'httpdns.n.netease.com'
    ]) {
      expect(value.dns?.['nameserver-policy']?.[key]).toEqual([QQ_MUSIC_DNS_EXCEPTION])
    }
    expect(value.dns?.['nameserver-policy']?.['+.other.test']).toEqual([
      'https://doh.pub/dns-query#Protected'
    ])
    expect(value).not.toHaveProperty('interface-name')
    expect(value.tun?.['auto-detect-interface']).toBe(true)
    expect(value.dns?.['proxy-server-nameserver']).toEqual(['https://1.1.1.1/dns-query'])
    const once = structuredClone(value)
    applyNetworkProtectionPolicy(value, enabled)
    expect(value).toEqual(once)
  })
  it('changes only the policy field when a target name equals a rule predicate', () => {
    for (const name of ['local', '53', '1.1.1.1/32']) {
      const value = profile()
      value['proxy-groups'] = [{ name, type: 'select', proxies: ['Node'] }] as unknown as []
      value.rules = [`MATCH,${name}`] as unknown as []
      applyNetworkProtectionPolicy(value, enabled)
      const rules = value.rules as unknown as string[]
      expect(rules).toContain(`DST-PORT,53,${name}`)
      expect(rules).toContain('DST-PORT,53,REJECT')
      expect(rules).toContain('DOMAIN-SUFFIX,local,DIRECT')
      expect(rules).not.toContain('DST-PORT,REJECT,53')
    }
  })
  it('does not modify any unprotected profile or silently enable a TUN', () => {
    const value = profile()
    const saved = structuredClone(value)
    applyNetworkProtectionPolicy(value, { networkProtection: false })
    expect(value).toEqual(saved)
    value.tun = { enable: false }
    expect(() => applyNetworkProtectionPolicy(value, enabled)).toThrow('enabled TUN')
  })
  it('rejects direct fallback, provider membership and recursive groups', () => {
    const value = profile()
    value['proxy-groups'] = [{ name: 'Protected', proxies: ['Node', 'DIRECT'] }] as unknown as []
    expect(() => protectionTarget(value)).toThrow('direct fallback')
    value['proxy-groups'] = [{ name: 'Protected', proxies: ['Protected'] }] as unknown as []
    expect(() => protectionTarget(value)).toThrow('cycle')
    value['proxy-groups'] = [{ name: 'Protected', use: ['subscription'] }] as unknown as []
    expect(() => protectionTarget(value)).toThrow('Opaque')
    value['proxy-groups'] = [{ name: 'Protected', type: 'select' }] as unknown as []
    expect(() => protectionTarget(value)).toThrow('implicit')
  })
  it('rejects recursive/domain bootstrap and preserves only the exact authorized QQ exception', () => {
    const value = profile()
    value.dns['default-nameserver'] = ['https://dns.google/dns-query#Protected']
    expect(() => applyNetworkProtectionPolicy(value, enabled)).toThrow('literal IP')
    value.dns['default-nameserver'] = ['https://1.1.1.1/dns-query']
    value.dns['nameserver-policy'] = {
      'aqqmusic.tc.qq.com': 'https://another.test/dns-query#DIRECT',
      'music.163.com': 'https://doh.pub/dns-query#DIRECT&extra'
    }
    applyNetworkProtectionPolicy(value, enabled)
    expect(value.dns['nameserver-policy']['aqqmusic.tc.qq.com']).toEqual([
      'https://another.test/dns-query#Protected'
    ])
    expect(value.dns['nameserver-policy']['music.163.com']).toEqual([
      'https://doh.pub/dns-query#Protected'
    ])
  })
  it('preserves DNS URL query/options and supports deliberately retaining domestic UDP', () => {
    const value = profile()
    value.dns.nameserver = ['https://dns.google/dns-query?x=1#h3=true']
    applyNetworkProtectionPolicy(value, { ...enabled, networkProtectionPublicUDP: false })
    expect(value.dns.nameserver).toEqual(['https://dns.google/dns-query?x=1#h3=true&Protected'])
    const rules = value.rules as unknown as string[]
    expect(rules).not.toContain('NETWORK,UDP,Protected')
    expect(rules).toContain('DST-PORT,3478,Protected')
    const proxyRule = domesticMediaChatProxyRule('Protected')
    expect(rules.indexOf(DOMESTIC_MEDIA_CHAT_DIRECT_RULE)).toBe(rules.indexOf(proxyRule) - 1)
    expect(rules.indexOf(proxyRule)).toBeLessThan(rules.indexOf('GEOIP,CN,DIRECT'))
  })

  it('hoists explicit narrowed UDP REJECT rules (e.g. QUIC UDP/443) before blanket NETWORK,UDP idempotently', () => {
    const value = profile()
    const quicReject = 'AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'
    const directAttempt = 'AND,((NETWORK,UDP),(DST-PORT,443)),DIRECT'
    const domainReject = 'DOMAIN-SUFFIX,ads.example.com,REJECT'
    const rulesetReject = 'AND,((NETWORK,UDP),(RULE-SET,ads)),REJECT'
    value.rules = [
      quicReject,
      directAttempt,
      domainReject,
      rulesetReject,
      'GEOIP,CN,DIRECT',
      'MATCH,Protected'
    ] as unknown as []

    applyNetworkProtectionPolicy(value, enabled)
    const rules = value.rules as unknown as string[]
    const quicAt = rules.indexOf(quicReject)
    const udpProxyAt = rules.indexOf('NETWORK,UDP,Protected')
    const udpRejectAt = rules.indexOf('NETWORK,UDP,REJECT')

    expect(quicAt).toBeGreaterThan(-1)
    expect(quicAt).toBe(udpProxyAt - 1)
    expect(udpRejectAt).toBe(udpProxyAt + 1)
    expect(rules.filter((r) => r === quicReject)).toHaveLength(1)
    expect(rules.indexOf(directAttempt)).toBeGreaterThan(udpRejectAt)
    expect(rules.indexOf(domainReject)).toBeGreaterThan(udpRejectAt)
    expect(rules.indexOf(rulesetReject)).toBeGreaterThan(udpRejectAt)

    const findings = auditPrivacyConfig(value, 'darwin', { autoSetDNS: true })
    expect(findings.filter((f) => f.detail === quicReject)).toEqual([])

    const once = structuredClone(value)
    applyNetworkProtectionPolicy(value, enabled)
    expect(value).toEqual(once)
  })

  it('includes RFC1918 LAN route-exclude-address entries idempotently without audit warnings', () => {
    const value = profile()
    value.tun = {
      enable: true,
      device: 'utun1500',
      'route-exclude-address': ['100.64.0.0/10', '192.168.0.0/16']
    }
    applyNetworkProtectionPolicy(value, enabled)
    expect(value.tun?.['route-exclude-address']).toEqual([
      '100.64.0.0/10',
      '192.168.0.0/16',
      '10.0.0.0/8',
      '172.16.0.0/12'
    ])

    const findings = auditPrivacyConfig(value, 'darwin', { autoSetDNS: true })
    const routeWarnings = findings.filter((f) => f.level === 'warning' && f.id.startsWith('route'))
    expect(routeWarnings).toEqual([])
  })

  it('transitively verifies and hardens dialer-proxy transit groups against DIRECT leaks and cycles', () => {
    const safeChained = profile()
    safeChained.proxies = [
      { name: 'Transit-1', type: 'hysteria2', server: '198.51.100.10', port: 443 },
      { name: 'Transit-2', type: 'vless', server: '198.51.100.10', port: 443 },
      {
        name: 'Landing',
        type: 'http',
        server: 'proxy.example.net',
        port: 44445,
        'dialer-proxy': 'Auto-Transit'
      }
    ] as unknown as []
    const transitGroup = {
      name: 'Auto-Transit',
      type: 'fallback',
      proxies: ['Transit-1', 'Transit-2']
    } as Record<string, unknown>
    safeChained['proxy-groups'] = [
      { name: 'Protected', type: 'select', proxies: ['Landing'] },
      transitGroup
    ] as unknown as []

    applyNetworkProtectionPolicy(safeChained, enabled)
    expect(transitGroup['empty-fallback']).toBe('REJECT')

    const leakyTransit = structuredClone(safeChained)
    const groups = leakyTransit['proxy-groups'] as unknown as Array<Record<string, unknown>>
    groups[1].proxies = ['Transit-1', 'DIRECT']
    expect(() => protectionTarget(leakyTransit)).toThrow('direct fallback')

    const cyclicTransit = structuredClone(safeChained)
    const cyclicGroups = cyclicTransit['proxy-groups'] as unknown as Array<Record<string, unknown>>
    cyclicGroups[1].proxies = ['Landing']
    expect(() => protectionTarget(cyclicTransit)).toThrow('cycle')
  })

  it('auto-adapts third-party airport profiles (DIRECT in MATCH group, plaintext DNS, missing cn rule-providers, leaky Google direct rules) idempotently', () => {
    const airport = {
      mode: 'rule',
      tun: { enable: true, device: 'Mihomo' },
      dns: {
        enabled: true,
        nameserver: ['119.29.29.29', '223.5.5.5'],
        fallback: ['8.8.8.8', 'tls://1.0.0.1:853']
      },
      proxies: [
        { name: 'JP-Node', type: 'vless', server: 'jp.example.com', port: 443 },
        { name: 'US-Node', type: 'hysteria2', server: 'us.example.com', port: 443 }
      ],
      'proxy-groups': [
        {
          name: '🚀 节点选择',
          type: 'select',
          proxies: ['🔄 自动切换', 'DIRECT', 'JP-Node', 'US-Node']
        },
        { name: '🔄 自动切换', type: 'url-test', proxies: ['JP-Node', 'US-Node'] },
        { name: '🎯 全球直连', type: 'select', proxies: ['DIRECT', '🚀 节点选择'] },
        { name: 'Ⓜ️ 微软服务', type: 'select', proxies: ['DIRECT', '🚀 节点选择'] },
        { name: '🐟 漏网之鱼', type: 'select', proxies: ['🚀 节点选择', 'DIRECT'] }
      ],
      rules: [
        'DOMAIN,dl.google.com,🎯 全球直连',
        'DOMAIN-SUFFIX,mtalk.google.com,🎯 全球直连',
        'DOMAIN-SUFFIX,googletagmanager.com,🎯 全球直连',
        'DOMAIN-SUFFIX,copilot.microsoft.com,Ⓜ️ 微软服务',
        'DOMAIN-SUFFIX,gemini.google.com,🚀 节点选择',
        'DOMAIN-SUFFIX,baidu.com,🎯 全球直连',
        'GEOIP,CN,🎯 全球直连',
        'MATCH,🐟 漏网之鱼'
      ]
    } as unknown as IMihomoConfig

    applyNetworkProtectionPolicy(airport, enabled)

    // Protection chain stripped DIRECT/REJECT and hardened empty-fallback; domestic group untouched
    const groups = airport['proxy-groups'] as unknown as Array<Record<string, unknown>>
    expect(groups.find((g) => g.name === '🐟 漏网之鱼')?.proxies).toEqual(['🚀 节点选择'])
    expect(groups.find((g) => g.name === '🚀 节点选择')?.proxies).toEqual([
      '🔄 自动切换',
      'JP-Node',
      'US-Node'
    ])
    expect(groups.find((g) => g.name === '🎯 全球直连')?.proxies).toEqual(['DIRECT', '🚀 节点选择'])
    expect(protectionTarget(airport)).toBe('🐟 漏网之鱼')

    // Plaintext/typo DNS upgraded to encrypted fake-ip DNS bound to target
    expect(airport.dns?.enable).toBe(true)
    expect(airport.dns?.['default-nameserver']).toEqual(['https://1.12.12.12/dns-query#DIRECT'])
    expect(airport.dns?.['proxy-server-nameserver']).toEqual([
      'https://1.12.12.12/dns-query#DIRECT'
    ])
    expect(airport.dns?.nameserver).toEqual([
      `https://1.1.1.1/dns-query#${encodeURIComponent('🐟 漏网之鱼')}`
    ])

    // Missing cn-domain / cn-ip rule-providers auto-injected via target
    const providers = airport['rule-providers'] as unknown as Record<
      string,
      Record<string, unknown>
    >
    expect(providers['cn-domain']?.proxy).toBe('🐟 漏网之鱼')
    expect(providers['cn-ip']?.proxy).toBe('🐟 漏网之鱼')

    // Leaky Google/Copilot direct rules stripped; explicit proxy rule & domestic rules kept
    const rules = airport.rules as unknown as string[]
    expect(rules).not.toContain('DOMAIN,dl.google.com,🎯 全球直连')
    expect(rules).not.toContain('DOMAIN-SUFFIX,mtalk.google.com,🎯 全球直连')
    expect(rules).not.toContain('DOMAIN-SUFFIX,googletagmanager.com,🎯 全球直连')
    expect(rules).not.toContain('DOMAIN-SUFFIX,copilot.microsoft.com,Ⓜ️ 微软服务')
    expect(rules).toContain('DOMAIN-SUFFIX,gemini.google.com,🚀 节点选择')
    expect(rules).toContain('DOMAIN-SUFFIX,baidu.com,🎯 全球直连')

    // Still rejects DIRECT-only group with no concrete proxy
    const directOnly = {
      mode: 'rule',
      tun: { enable: true, device: 'Mihomo' },
      proxies: [],
      'proxy-groups': [{ name: 'Bad', type: 'select', proxies: ['DIRECT'] }],
      rules: ['MATCH,Bad']
    } as unknown as IMihomoConfig
    expect(() => applyNetworkProtectionPolicy(directOnly, enabled)).toThrow()

    // Idempotent on second call
    const once = structuredClone(airport)
    applyNetworkProtectionPolicy(airport, enabled)
    expect(airport).toEqual(once)
  })
})
