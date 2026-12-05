import { describe, expect, it } from 'vitest'
import {
  collectOutboundNodes,
  decoupleDialerProxiesToTransitGroup,
  discoverOutboundRoles,
  findBrokenOutboundRefs,
  findUnsafeDialerProxies,
  hasOutboundCycle,
  maySelectDirect,
  rewriteOutboundReferences
} from './outboundTopology'

function sampleProfile(): Partial<IMihomoConfig> {
  return {
    proxies: [
      { name: 'Transit-A-Hy2', type: 'hysteria2', server: '203.0.113.10', port: 443 },
      { name: 'Transit-A-VLESS', type: 'vless', server: '203.0.113.10', port: 443 },
      {
        name: 'Landing-US-1',
        type: 'http',
        server: 'proxy.example.net',
        port: 44445,
        'dialer-proxy': 'Transit-A-Hy2'
      },
      {
        name: 'Landing-US-2',
        type: 'http',
        server: 'proxy.example.net',
        port: 44445,
        'dialer-proxy': 'Transit-A-Hy2'
      }
    ],
    'proxy-groups': [
      {
        name: 'Egress',
        type: 'select',
        proxies: ['Auto-Transit', 'Transit-A-Hy2', 'Transit-A-VLESS'],
        'empty-fallback': 'REJECT'
      },
      {
        name: 'Auto-Transit',
        type: 'fallback',
        proxies: ['Transit-A-Hy2', 'Transit-A-VLESS'],
        'empty-fallback': 'REJECT'
      },
      {
        name: 'AI-Landing',
        type: 'select',
        proxies: ['Landing-US-1', 'Landing-US-2'],
        'empty-fallback': 'REJECT'
      }
    ],
    dns: {
      enable: true,
      nameserver: ['https://1.1.1.1/dns-query#Egress'],
      'nameserver-policy': {
        '+.ai.example.com': ['https://1.1.1.1/dns-query#AI-Landing'],
        'aqqmusic.tc.qq.com': ['https://doh.pub/dns-query#DIRECT']
      }
    },
    'rule-providers': {
      'non-cn': {
        type: 'http',
        behavior: 'domain',
        url: 'https://rules.example.net/non-cn.mrs',
        path: './rulesets/non-cn.mrs',
        proxy: 'Egress'
      }
    },
    rules: ['DOMAIN-SUFFIX,ai.example.com,AI-Landing', 'NETWORK,UDP,Egress', 'MATCH,Egress']
  } as unknown as Partial<IMihomoConfig>
}

describe('outboundTopology', () => {
  it('discovers logical roles without hardcoded node or country names', () => {
    const roles = discoverOutboundRoles(sampleProfile())
    expect(roles.primaryEgress).toBe('Egress')
    expect(roles.transitGroups).toEqual(['Auto-Transit'])
    expect(roles.chainedProxies).toEqual([
      {
        proxyName: 'Landing-US-1',
        dialerProxy: 'Transit-A-Hy2',
        isLeafCoupled: true,
        suggestedTransitGroup: 'Auto-Transit'
      },
      {
        proxyName: 'Landing-US-2',
        dialerProxy: 'Transit-A-Hy2',
        isLeafCoupled: true,
        suggestedTransitGroup: 'Auto-Transit'
      }
    ])
  })

  it('decouples leaf-bound dialer-proxy entries onto the transit group cleanly', () => {
    const { profile, rebound } = decoupleDialerProxiesToTransitGroup(sampleProfile())
    expect(rebound).toEqual([
      { proxyName: 'Landing-US-1', from: 'Transit-A-Hy2', to: 'Auto-Transit' },
      { proxyName: 'Landing-US-2', from: 'Transit-A-Hy2', to: 'Auto-Transit' }
    ])
    expect(findBrokenOutboundRefs(profile)).toEqual([])
    expect(findUnsafeDialerProxies(profile)).toEqual([])

    const rolesAfter = discoverOutboundRoles(profile)
    expect(rolesAfter.chainedProxies.every((c) => !c.isLeafCoupled)).toBe(true)
    expect(rolesAfter.chainedProxies.every((c) => c.dialerProxy === 'Auto-Transit')).toBe(true)
  })

  it('refuses to decouple onto a transit group that allows DIRECT fallback', () => {
    const leaky = sampleProfile()
    const groups = leaky['proxy-groups'] as unknown as Array<Record<string, unknown>>
    groups[1].proxies = ['Transit-A-Hy2', 'DIRECT']
    const { rebound } = decoupleDialerProxiesToTransitGroup(leaky)
    expect(rebound).toEqual([])
  })

  it('detects broken group members, dialer-proxy targets, DNS outbounds, rule-providers, and rules', () => {
    const broken = sampleProfile()
    const groups = broken['proxy-groups'] as unknown as Array<Record<string, unknown>>
    groups[0].proxies = ['Auto-Transit', 'Removed-Node']
    ;(broken.proxies as unknown as Array<Record<string, unknown>>)[2]['dialer-proxy'] =
      'Gone-Transit'
    if (broken.dns) {
      broken.dns.nameserver = ['https://1.1.1.1/dns-query#Missing%20DNS%20Group']
    }
    ;(broken as Record<string, unknown>)['rule-providers'] = {
      demo: { proxy: 'Missing-Provider-Proxy' }
    }
    broken.rules = [
      'SUB-RULE,(NETWORK,tcp),my-subrule',
      'DOMAIN-SUFFIX,x.test,Missing-Rule-Group',
      'MATCH,Egress'
    ] as unknown as []

    const refs = findBrokenOutboundRefs(broken)
    expect(refs).not.toContain('rule(my-subrule)')
    expect(refs).toContain('group(Egress->Removed-Node)')
    expect(refs).toContain('dialer-proxy(Landing-US-1->Gone-Transit)')
    expect(refs).toContain('dns(Missing DNS Group)')
    expect(refs).toContain('rule-provider(demo->Missing-Provider-Proxy)')
    expect(refs).toContain('rule(Missing-Rule-Group)')
  })

  it('detects dialer-proxy cycles and DIRECT leaks transitively', () => {
    const cyclic = sampleProfile()
    const groups = cyclic['proxy-groups'] as unknown as Array<Record<string, unknown>>
    groups[1].proxies = ['Landing-US-1']
    ;(cyclic.proxies as unknown as Array<Record<string, unknown>>)[2]['dialer-proxy'] =
      'Auto-Transit'

    const outbounds = collectOutboundNodes(cyclic)
    expect(hasOutboundCycle('Landing-US-1', outbounds)).toBe(true)
    expect(findUnsafeDialerProxies(cyclic)).toContain('cycle(Landing-US-1->Auto-Transit)')

    const directLeak = sampleProfile()
    ;(directLeak.proxies as unknown as Array<Record<string, unknown>>)[2]['dialer-proxy'] = 'DIRECT'
    expect(maySelectDirect('AI-Landing', collectOutboundNodes(directLeak))).toBe(true)
    expect(findUnsafeDialerProxies(directLeak)).toContain('direct-fallback(Landing-US-1->DIRECT)')
  })

  it('atomically rewrites all outbound references when swapping node or group names', () => {
    const decoupled = decoupleDialerProxiesToTransitGroup(sampleProfile()).profile
    const rewritten = rewriteOutboundReferences(decoupled, {
      'Transit-A-Hy2': 'Transit-JP-Hy2',
      Egress: 'Global-Egress',
      'AI-Landing': 'US-AI'
    })

    // Rename concrete proxy definitions to simulate full swap
    for (const p of rewritten.proxies as unknown as Array<Record<string, unknown>>) {
      if (p.name === 'Transit-A-Hy2') p.name = 'Transit-JP-Hy2'
    }
    for (const g of rewritten['proxy-groups'] as unknown as Array<Record<string, unknown>>) {
      if (g.name === 'Egress') g.name = 'Global-Egress'
      if (g.name === 'AI-Landing') g.name = 'US-AI'
    }

    expect(findBrokenOutboundRefs(rewritten)).toEqual([])
    expect(rewritten.dns?.nameserver).toEqual(['https://1.1.1.1/dns-query#Global-Egress'])
    expect(rewritten.dns?.['nameserver-policy']?.['+.ai.example.com']).toEqual([
      'https://1.1.1.1/dns-query#US-AI'
    ])
    expect(rewritten.rules).toEqual([
      'DOMAIN-SUFFIX,ai.example.com,US-AI',
      'NETWORK,UDP,Global-Egress',
      'MATCH,Global-Egress'
    ])
    const rp = (rewritten as Record<string, Record<string, { proxy: string }>>)['rule-providers']
    expect(rp['non-cn'].proxy).toBe('Global-Egress')
  })
})
