import { describe, expect, it } from 'vitest'
import {
  buildStunBindingRequest,
  evaluateLiveLeakReport,
  parseStunMappedAddress
} from './check-live-leak'

describe('live leak check helpers', () => {
  it('builds a valid RFC 5389 STUN binding request and parses XOR-MAPPED-ADDRESS', () => {
    const txId = Buffer.from('0102030405060708090a0b0c', 'hex')
    const { packet } = buildStunBindingRequest(txId)
    expect(packet.length).toBe(20)
    expect(packet.readUInt16BE(0)).toBe(0x0001)
    expect(packet.readUInt32BE(4)).toBe(0x2112a442)
    expect(packet.subarray(8, 20).equals(txId)).toBe(true)

    // Construct a mock STUN Binding Success response with XOR-MAPPED-ADDRESS for 203.0.113.42:54321
    const resp = Buffer.alloc(32)
    resp.writeUInt16BE(0x0101, 0)
    resp.writeUInt16BE(12, 2)
    resp.writeUInt32BE(0x2112a442, 4)
    txId.copy(resp, 8)
    resp.writeUInt16BE(0x0020, 20) // XOR-MAPPED-ADDRESS
    resp.writeUInt16BE(8, 22)
    resp[24] = 0
    resp[25] = 0x01 // IPv4
    resp.writeUInt16BE(54321 ^ 0x2112, 26)
    resp.writeUInt32BE((((203 << 24) | (0 << 16) | (113 << 8) | 42) ^ 0x2112a442) >>> 0, 28)

    expect(parseStunMappedAddress(resp, txId)).toEqual({ ip: '203.0.113.42', port: 54321 })
    expect(parseStunMappedAddress(resp, Buffer.alloc(12))).toBeNull()
  })

  it('passes when exit IP, DNS resolvers, and STUN probes are all clean', () => {
    const report = evaluateLiveLeakReport({
      exitIp: { ip: '210.126.232.127', country: 'KR', city: 'Seoul', org: 'AS138195' },
      expectedCountry: 'KR',
      resolvers: [{ ip: '172.71.122.10', countryCode: 'KR', countryName: 'South Korea' }],
      stunProbes: [
        {
          server: 'stun.cloudflare.com',
          port: 3478,
          reachable: false,
          mappedIp: null,
          mappedPort: null
        }
      ]
    })
    expect(report.ok).toBe(true)
    expect(report.ipScore.status).toBe('pass')
    expect(report.dns.status).toBe('pass')
    expect(report.webrtc.status).toBe('pass')
  })

  it('fails on domestic CN DNS leak or direct STUN IP exposure and warns on DNS drift', () => {
    const cnLeak = evaluateLiveLeakReport({
      exitIp: { ip: '210.126.232.127', country: 'KR' },
      resolvers: [{ ip: '202.96.128.86', countryCode: 'CN' }],
      stunProbes: []
    })
    expect(cnLeak.ok).toBe(false)
    expect(cnLeak.dns.status).toBe('fail')
    expect(cnLeak.dns.domesticLeak).toBe(true)

    const drift = evaluateLiveLeakReport({
      exitIp: { ip: '210.126.232.127', country: 'KR' },
      resolvers: [{ ip: '172.253.1.1', countryCode: 'JP' }],
      stunProbes: []
    })
    expect(drift.ok).toBe(true)
    expect(drift.dns.status).toBe('warn')
    expect(drift.dns.driftedCountries).toEqual(['JP'])

    const stunLeak = evaluateLiveLeakReport({
      exitIp: { ip: '210.126.232.127', country: 'KR' },
      resolvers: [{ ip: '172.71.122.10', countryCode: 'KR' }],
      stunProbes: [
        {
          server: 'stun.cloudflare.com',
          port: 3478,
          reachable: true,
          mappedIp: '113.108.1.2',
          mappedPort: 40000
        }
      ]
    })
    expect(stunLeak.ok).toBe(false)
    expect(stunLeak.webrtc.status).toBe('fail')
    expect(stunLeak.webrtc.leakedIps).toEqual(['113.108.1.2'])
  })
})
