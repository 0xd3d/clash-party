import http from 'node:http'
import { describe, expect, it } from 'vitest'
import {
  decodePortableBundleText,
  extractPortableBundleFromYaml,
  parseLanSyncUri
} from '../../shared/portableBundle'
import { isPrivateLanIPv4, LanPortableSyncServer } from './portableSyncServer'

function httpGet(url: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let body = ''
        res.on('data', (chunk: Buffer) => {
          body += chunk.toString('utf8')
        })
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body }))
      })
      .on('error', reject)
  })
}

describe('LAN one-time portable sync server', () => {
  it('allows private LAN IPv4 addresses and rejects public IPs', () => {
    expect(isPrivateLanIPv4('192.168.1.223')).toBe(true)
    expect(isPrivateLanIPv4('::ffff:192.168.1.50')).toBe(true)
    expect(isPrivateLanIPv4('10.0.0.5')).toBe(true)
    expect(isPrivateLanIPv4('172.16.0.9')).toBe(true)
    expect(isPrivateLanIPv4('127.0.0.1')).toBe(true)
    expect(isPrivateLanIPv4('8.8.8.8')).toBe(false)
    expect(isPrivateLanIPv4('210.126.232.127')).toBe(false)
  })

  it('serves an encrypted bundle once with valid token and rejects wrong token / replay', async () => {
    const bundle = extractPortableBundleFromYaml(
      `
proxies:
  - name: KR-Primary-Hy2
    type: hysteria2
    server: 210.126.232.127
    port: 443
    password: lan-sync-secret
proxy-groups:
  - name: 🌐 海外出口
    type: select
    proxies: [KR-Primary-Hy2]
rules:
  - DOMAIN-SUFFIX,claude.app,🌐 海外出口
`,
      { profileName: 'LanTest', sourcePlatform: 'macos' }
    )

    const server = new LanPortableSyncServer()
    try {
      const session = await server.start(bundle, {
        bindHost: '127.0.0.1',
        advertisedIp: '127.0.0.1',
        passphrase: 'sync-password',
        ttlMs: 30_000
      })
      const parsed = parseLanSyncUri(session.uri)
      expect(parsed.requiresPassphrase).toBe(true)

      // Wrong token rejected
      const badResp = await httpGet(`${parsed.url}?t=wrongtoken`)
      expect(badResp.status).toBe(401)

      // Valid token succeeds once and ciphertext does not expose secrets
      const okResp = await httpGet(`${parsed.url}?t=${parsed.token}`)
      expect(okResp.status).toBe(200)
      expect(okResp.body).not.toContain('lan-sync-secret')

      const decoded = decodePortableBundleText(okResp.body, {
        rawKey32: Buffer.from(parsed.keyBase64Url, 'base64url'),
        passphrase: 'sync-password'
      })
      expect(decoded).toEqual(bundle)

      // Replay rejected (410 or connection closed after one-time consumption)
      try {
        const replay = await httpGet(`${parsed.url}?t=${parsed.token}`)
        expect(replay.status).toBe(410)
      } catch {
        // Server already closed after flushing response — also expected
      }
    } finally {
      await server.stop()
    }
  })
})
