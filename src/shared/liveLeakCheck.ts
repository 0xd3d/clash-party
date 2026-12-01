import { randomBytes } from 'node:crypto'

const STUN_MAGIC_COOKIE = 0x2112a442
const STUN_BINDING_REQUEST = 0x0001
const STUN_BINDING_SUCCESS = 0x0101
const STUN_ATTR_MAPPED_ADDRESS = 0x0001
const STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020

export interface StunProbeResult {
  server: string
  port: number
  reachable: boolean
  mappedIp: string | null
  mappedPort: number | null
  error?: string
}

export interface ExitIpReport {
  ip: string
  country: string
  city?: string
  org?: string
  isDatacenter?: boolean
  isProxy?: boolean
  isVpn?: boolean
  isAbuser?: boolean
  abuserScore?: string
}

export interface DnsResolverEntry {
  ip: string
  countryCode: string
  countryName?: string
  asn?: string
}

export interface LiveLeakEvaluation {
  ok: boolean
  checkedAt?: string
  transportMode?: 'tun' | 'proxy'
  exitIp: ExitIpReport | null
  expectedCountry: string | null
  dns: {
    status: 'pass' | 'warn' | 'fail'
    resolvers: DnsResolverEntry[]
    domesticLeak: boolean
    driftedCountries: string[]
    detail: string
  }
  webrtc: {
    status: 'pass' | 'fail'
    probes: StunProbeResult[]
    leakedIps: string[]
    detail: string
  }
  ipScore: {
    status: 'pass' | 'warn' | 'fail'
    detail: string
  }
}

export function buildStunBindingRequest(transactionId?: Buffer): {
  packet: Buffer
  transactionId: Buffer
} {
  const txId = transactionId ?? randomBytes(12)
  if (txId.length !== 12) throw new Error('STUN transaction ID must be 12 bytes')
  const packet = Buffer.alloc(20)
  packet.writeUInt16BE(STUN_BINDING_REQUEST, 0)
  packet.writeUInt16BE(0, 2)
  packet.writeUInt32BE(STUN_MAGIC_COOKIE, 4)
  txId.copy(packet, 8)
  return { packet, transactionId: txId }
}

export function parseStunMappedAddress(
  response: Buffer,
  expectedTxId?: Buffer
): { ip: string; port: number } | null {
  if (response.length < 20) return null
  const msgType = response.readUInt16BE(0)
  const msgLen = response.readUInt16BE(2)
  const cookie = response.readUInt32BE(4)
  if (msgType !== STUN_BINDING_SUCCESS || cookie !== STUN_MAGIC_COOKIE) return null
  if (expectedTxId && !response.subarray(8, 20).equals(expectedTxId)) return null

  const end = Math.min(response.length, 20 + msgLen)
  let offset = 20
  let fallbackMapped: { ip: string; port: number } | null = null

  while (offset + 4 <= end) {
    const attrType = response.readUInt16BE(offset)
    const attrLen = response.readUInt16BE(offset + 2)
    const valueStart = offset + 4
    const valueEnd = valueStart + attrLen
    if (valueEnd > end) break

    if (attrType === STUN_ATTR_XOR_MAPPED_ADDRESS && attrLen >= 8) {
      const family = response[valueStart + 1]
      if (family === 0x01) {
        const port = response.readUInt16BE(valueStart + 2) ^ (STUN_MAGIC_COOKIE >>> 16)
        const xIp = response.readUInt32BE(valueStart + 4) ^ STUN_MAGIC_COOKIE
        const ip = [(xIp >>> 24) & 0xff, (xIp >>> 16) & 0xff, (xIp >>> 8) & 0xff, xIp & 0xff].join(
          '.'
        )
        return { ip, port }
      }
    } else if (attrType === STUN_ATTR_MAPPED_ADDRESS && attrLen >= 8) {
      const family = response[valueStart + 1]
      if (family === 0x01) {
        const port = response.readUInt16BE(valueStart + 2)
        const ip = [
          response[valueStart + 4],
          response[valueStart + 5],
          response[valueStart + 6],
          response[valueStart + 7]
        ].join('.')
        fallbackMapped = { ip, port }
      }
    }

    // STUN attributes are padded to 4-byte boundaries
    offset = valueStart + Math.ceil(attrLen / 4) * 4
  }

  return fallbackMapped
}

export function evaluateLiveLeakReport(input: {
  exitIp: ExitIpReport | null
  expectedCountry?: string | null
  resolvers: DnsResolverEntry[]
  stunProbes: StunProbeResult[]
}): LiveLeakEvaluation {
  const exitIp = input.exitIp
  const expectedCountry = (input.expectedCountry || exitIp?.country || '').toUpperCase() || null

  // 1. IP score / exit check
  let ipStatus: 'pass' | 'warn' | 'fail' = 'pass'
  let ipDetail = 'Unable to resolve exit IP'
  if (!exitIp) {
    ipStatus = 'fail'
  } else if (exitIp.country.toUpperCase() === 'CN') {
    ipStatus = 'fail'
    ipDetail = `Exit IP ${exitIp.ip} is in CN (traffic is not proxied)`
  } else if (expectedCountry && exitIp.country.toUpperCase() !== expectedCountry) {
    ipStatus = 'warn'
    ipDetail = `Exit IP ${exitIp.ip} is in ${exitIp.country}, expected ${expectedCountry}`
  } else {
    const flags: string[] = []
    if (exitIp.isAbuser) flags.push('abuser')
    if (exitIp.isProxy) flags.push('proxy')
    if (exitIp.isVpn) flags.push('vpn')
    if (exitIp.isDatacenter) flags.push('datacenter')
    const scorePart = exitIp.abuserScore ? `abuserScore=${exitIp.abuserScore}` : ''
    ipStatus = exitIp.isAbuser ? 'warn' : 'pass'
    ipDetail = [
      `${exitIp.ip} (${exitIp.country}${exitIp.city ? `/${exitIp.city}` : ''}, ${exitIp.org ?? 'unknown ASN'})`,
      scorePart,
      flags.length ? `flags=[${flags.join(',')}]` : ''
    ]
      .filter(Boolean)
      .join(' ')
  }

  // 2. DNS leak & drift check
  const domesticLeak = input.resolvers.some((r) => r.countryCode.toUpperCase() === 'CN')
  const driftedCountries = Array.from(
    new Set(
      input.resolvers
        .map((r) => r.countryCode.toUpperCase())
        .filter((cc) => cc && cc !== 'CN' && expectedCountry && cc !== expectedCountry)
    )
  )
  let dnsStatus: 'pass' | 'warn' | 'fail' = 'pass'
  let dnsDetail = 'No DNS resolvers captured (endpoint unreachable)'
  if (domesticLeak) {
    dnsStatus = 'fail'
    dnsDetail = 'DOMESTIC (CN) DNS LEAK DETECTED'
  } else if (input.resolvers.length === 0) {
    dnsStatus = 'warn'
  } else if (driftedCountries.length > 0) {
    dnsStatus = 'warn'
    dnsDetail = `No CN leak, but DNS drifted to [${driftedCountries.join(', ')}] (expected ${expectedCountry})`
  } else {
    dnsStatus = 'pass'
    dnsDetail = `All ${input.resolvers.length} resolver(s) clean in ${expectedCountry ?? 'remote region'}`
  }

  // 3. WebRTC / STUN leak check
  const leakedIps = Array.from(
    new Set(
      input.stunProbes
        .map((p) => p.mappedIp)
        .filter((ip): ip is string => Boolean(ip && (!exitIp || ip !== exitIp.ip)))
    )
  )
  const webrtcStatus: 'pass' | 'fail' = leakedIps.length > 0 ? 'fail' : 'pass'
  const webrtcDetail =
    leakedIps.length > 0
      ? `STUN/WebRTC direct UDP leak exposed IP(s): ${leakedIps.join(', ')}`
      : input.stunProbes.some((p) => p.reachable)
        ? `STUN UDP routed through exit IP ${exitIp?.ip ?? 'unknown'} (no direct leak)`
        : 'STUN UDP probes blocked/timed out (zero direct UDP exposure)'

  const ok = ipStatus !== 'fail' && dnsStatus !== 'fail' && webrtcStatus !== 'fail'
  return {
    ok,
    exitIp,
    expectedCountry,
    dns: {
      status: dnsStatus,
      resolvers: input.resolvers,
      domesticLeak,
      driftedCountries,
      detail: dnsDetail
    },
    webrtc: {
      status: webrtcStatus,
      probes: input.stunProbes,
      leakedIps,
      detail: webrtcDetail
    },
    ipScore: {
      status: ipStatus,
      detail: ipDetail
    }
  }
}
