import { randomBytes } from 'node:crypto'
import { parse } from 'yaml'
import { describe, expect, it } from 'vitest'
import {
  buildLanSyncUri,
  decodePortableBundleText,
  encryptPayloadWithRawKey,
  encryptPortableBundle,
  extractPortableBundleFromYaml,
  mergePortableBundleIntoProfileYaml,
  parseLanSyncUri,
  serializePortableBundle
} from './portableBundle'

const DESKTOP_YAML = `
proxies:
  - name: KR-Primary-Hy2
    type: hysteria2
    server: 210.126.232.127
    port: 443
    password: secret-hy2-password
    sni: www.cloudflare.com
  - name: KR-Primary
    type: vless
    server: 210.126.232.127
    port: 443
    uuid: 00000000-0000-0000-0000-000000000000
proxy-groups:
  - name: 🌐 海外出口
    type: select
    proxies:
      - ⚡ 自动切线
      - KR-Primary-Hy2
      - KR-Primary
  - name: ⚡ 自动切线
    type: fallback
    proxies:
      - KR-Primary-Hy2
      - KR-Primary
    url: https://www.gstatic.com/generate_204
    interval: 30
dns:
  enable: true
  nameserver:
    - https://1.1.1.1/dns-query#🌐 海外出口
rules:
  - PROCESS-NAME,WeChat,DIRECT
  - DOMAIN-SUFFIX,claude.app,🌐 海外出口
  - RULE-SET,cn-domain,DIRECT
  - MATCH,🌐 海外出口
`

const EXISTING_IOS_YAML = `
proxies:
  - name: KR-Primary
    type: vless
    server: 210.126.232.127
    port: 443
    uuid: old-uuid
proxy-groups:
  - name: 🌐 海外出口
    type: select
    proxies:
      - KR-Primary
    empty-fallback: REJECT
rules:
  - DST-PORT,3478,REJECT
  - DST-PORT,5349,REJECT
  - DST-PORT,53,REJECT
  - GEOSITE,cn,DIRECT
  - GEOSITE,geolocation-!cn,🌐 海外出口
  - MATCH,🌐 海外出口
`

describe('cross-platform portable bundle', () => {
  it('extracts shared proxies, proxy-groups, and safe custom rules while stripping desktop-only rules', () => {
    const bundle = extractPortableBundleFromYaml(DESKTOP_YAML, {
      profileName: 'KR-Hy2',
      sourcePlatform: 'macos'
    })
    expect(bundle.shared.proxies.map((p) => p.name)).toEqual(['KR-Primary-Hy2', 'KR-Primary'])
    expect(bundle.shared.proxyGroups.map((g) => g.name)).toEqual(['🌐 海外出口', '⚡ 自动切线'])
    expect(bundle.shared.customRules).toEqual(['DOMAIN-SUFFIX,claude.app,🌐 海外出口'])
    expect(bundle.shared.privacyPreferences.dohNameservers).toEqual(['https://1.1.1.1/dns-query'])
  })

  it('incrementally merges desktop bundle into iOS YAML while preserving iOS leak rules and empty-fallback', () => {
    const bundle = extractPortableBundleFromYaml(DESKTOP_YAML, {
      profileName: 'KR-Hy2',
      sourcePlatform: 'macos'
    })
    const result = mergePortableBundleIntoProfileYaml(EXISTING_IOS_YAML, bundle, 'ios')
    expect(result.addedProxies).toEqual(['KR-Primary-Hy2'])
    expect(result.updatedProxies).toEqual(['KR-Primary'])
    expect(result.addedGroups).toEqual(['⚡ 自动切线'])
    expect(result.updatedGroups).toEqual(['🌐 海外出口'])
    expect(result.addedRules).toEqual(['DOMAIN-SUFFIX,claude.app,🌐 海外出口'])

    const merged = parse(result.mergedYaml) as Record<string, unknown>
    const groups = merged['proxy-groups'] as Array<Record<string, unknown>>
    const mainGroup = groups.find((g) => g.name === '🌐 海外出口')
    expect(mainGroup?.['empty-fallback']).toBe('REJECT')
    expect(mainGroup?.proxies).toEqual(['⚡ 自动切线', 'KR-Primary-Hy2', 'KR-Primary'])

    const rules = merged.rules as string[]
    expect(rules.indexOf('DST-PORT,3478,REJECT')).toBe(0)
    expect(rules.indexOf('DOMAIN-SUFFIX,claude.app,🌐 海外出口')).toBeLessThan(
      rules.indexOf('GEOSITE,cn,DIRECT')
    )
    expect(rules.some((r) => r.includes('PROCESS-NAME'))).toBe(false)
    expect(rules.some((r) => r.includes('RULE-SET'))).toBe(false)
  })

  it('round-trips plaintext, passphrase-encrypted (PBKDF2+AES-256-GCM), and LAN raw-key envelopes', () => {
    const bundle = extractPortableBundleFromYaml(DESKTOP_YAML, {
      profileName: 'KR-Hy2',
      sourcePlatform: 'macos',
      exportedAt: '2026-12-01T00:00:00.000Z'
    })

    // Plaintext
    const plainText = serializePortableBundle(bundle)
    expect(decodePortableBundleText(plainText)).toEqual(bundle)

    // Passphrase-encrypted
    const encText = serializePortableBundle(bundle, 'my-strong-passphrase')
    expect(encText).not.toContain('secret-hy2-password')
    expect(() => decodePortableBundleText(encText)).toThrow('Passphrase is required')
    expect(() => decodePortableBundleText(encText, { passphrase: 'wrong-password' })).toThrow(
      'Failed to decrypt'
    )
    expect(decodePortableBundleText(encText, { passphrase: 'my-strong-passphrase' })).toEqual(
      bundle
    )

    // Nested LAN raw-key transport envelope wrapping passphrase-encrypted payload
    const rawKey = randomBytes(32)
    const transportEnvelope = encryptPayloadWithRawKey(encText, rawKey)
    expect(
      decodePortableBundleText(JSON.stringify(transportEnvelope), {
        rawKey32: rawKey,
        passphrase: 'my-strong-passphrase'
      })
    ).toEqual(bundle)
  })

  it('produces deterministic PBKDF2 + AES-256-GCM output for cross-platform Swift CryptoKit interop', () => {
    const bundle = extractPortableBundleFromYaml(DESKTOP_YAML, {
      profileName: 'InteropVector',
      sourcePlatform: 'macos',
      exportedAt: '2026-12-01T00:00:00.000Z'
    })
    const salt = Buffer.from('00112233445566778899aabbccddeeff', 'hex')
    const nonce = Buffer.from('0102030405060708090a0b0c', 'hex')
    const env = encryptPortableBundle(bundle, 'interop-pass', { salt, nonce, iterations: 10_000 })
    expect(env.kdf).toBe('pbkdf2-sha256')
    expect(env.cipher).toBe('aes-256-gcm')
    expect(Buffer.from(env.tag, 'base64').length).toBe(16)
    expect(decodePortableBundleText(JSON.stringify(env), { passphrase: 'interop-pass' })).toEqual(
      bundle
    )
  })

  it('builds and parses compact LAN QR sync URIs', () => {
    const uri = buildLanSyncUri({
      url: 'http://192.168.1.223:54321/bundle',
      token: 'abcdef0123456789',
      keyBase64Url: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      requiresPassphrase: true
    })
    expect(uri.startsWith('clashparty-sync://v1?')).toBe(true)
    expect(parseLanSyncUri(uri)).toEqual({
      url: 'http://192.168.1.223:54321/bundle',
      token: 'abcdef0123456789',
      keyBase64Url: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      requiresPassphrase: true
    })
  })
})
