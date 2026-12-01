import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'

const execFileAsync = promisify(execFile)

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

async function curlJson<T>(url: string, proxy: string, timeoutSec = 10): Promise<T | null> {
  try {
    const args = ['-sS', '--max-time', String(timeoutSec), '-L']
    if (proxy) args.push('-x', proxy)
    args.push(url)
    const { stdout } = await execFileAsync('curl', args, { timeout: (timeoutSec + 2) * 1000 })
    return JSON.parse(stdout) as T
  } catch {
    return null
  }
}

async function fetchExitIpReport(proxy: string): Promise<ExitIpReport | null> {
  const ipinfo = await curlJson<{
    ip?: string
    country?: string
    city?: string
    org?: string
  }>('https://ipinfo.io/json', proxy, 10)
  if (!ipinfo?.ip) return null

  const report: ExitIpReport = {
    ip: ipinfo.ip,
    country: (ipinfo.country ?? '').toUpperCase(),
    city: ipinfo.city,
    org: ipinfo.org
  }

  const ipapi = await curlJson<{
    is_datacenter?: boolean
    is_proxy?: boolean
    is_vpn?: boolean
    is_abuser?: boolean
    company?: { abuser_score?: string }
    asn?: { abuser_score?: string }
  }>(`https://api.ipapi.is/?q=${encodeURIComponent(ipinfo.ip)}`, proxy, 10)
  if (ipapi) {
    report.isDatacenter = ipapi.is_datacenter
    report.isProxy = ipapi.is_proxy
    report.isVpn = ipapi.is_vpn
    report.isAbuser = ipapi.is_abuser
    report.abuserScore = ipapi.company?.abuser_score ?? ipapi.asn?.abuser_score
  }
  return report
}

async function runBashWsDnsLeakTest(proxy: string): Promise<DnsResolverEntry[]> {
  const testId = String(100000 + (randomBytes(3).readUIntBE(0, 3) % 899999))
  // Trigger 4 unique subdomain lookups through the proxy so bash.ws records the resolvers
  await Promise.all(
    [1, 2, 3, 4].map((n) =>
      execFileAsync(
        'curl',
        [
          '-sS',
          '-o',
          '/dev/null',
          '--max-time',
          '6',
          '-x',
          proxy,
          `https://${n}.${testId}.bash.ws`
        ],
        { timeout: 8000 }
      ).catch(() => {})
    )
  )
  const rows = await curlJson<
    Array<{ ip?: string; country?: string; country_name?: string; asn?: string; type?: string }>
  >(`https://bash.ws/dnsleak/test/${testId}?json`, proxy, 10)
  if (!Array.isArray(rows)) return []
  return rows
    .filter(
      (
        row
      ): row is {
        ip: string
        country?: string
        country_name?: string
        asn?: string
        type?: string
      } => Boolean(row.type === 'dns' && row.ip)
    )
    .map((row) => ({
      ip: row.ip,
      countryCode: (row.country ?? '').toUpperCase(),
      countryName: row.country_name,
      asn: row.asn
    }))
}

async function probeStun(server: string, port: number, timeoutMs = 3000): Promise<StunProbeResult> {
  return await new Promise<StunProbeResult>((resolve) => {
    const socket = createSocket('udp4')
    const { packet, transactionId } = buildStunBindingRequest()
    let settled = false
    const finish = (result: StunProbeResult): void => {
      if (settled) return
      settled = true
      try {
        socket.close()
      } catch {
        // ignore
      }
      resolve(result)
    }
    const timer = setTimeout(() => {
      finish({ server, port, reachable: false, mappedIp: null, mappedPort: null, error: 'timeout' })
    }, timeoutMs)

    socket.on('error', (err) => {
      clearTimeout(timer)
      finish({
        server,
        port,
        reachable: false,
        mappedIp: null,
        mappedPort: null,
        error: err.message
      })
    })
    socket.on('message', (msg) => {
      const mapped = parseStunMappedAddress(msg, transactionId)
      if (!mapped) return
      clearTimeout(timer)
      finish({
        server,
        port,
        reachable: true,
        mappedIp: mapped.ip,
        mappedPort: mapped.port
      })
    })
    socket.send(packet, port, server, (err) => {
      if (err) {
        clearTimeout(timer)
        finish({
          server,
          port,
          reachable: false,
          mappedIp: null,
          mappedPort: null,
          error: err.message
        })
      }
    })
  })
}

async function main(): Promise<void> {
  const args = process.argv.slice(2)
  let proxy = 'http://127.0.0.1:7890'
  let expectedCountry: string | null = null
  let jsonOutput = false

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--proxy' && args[i + 1]) {
      proxy = args[++i]
    } else if (args[i] === '--expected-country' && args[i + 1]) {
      expectedCountry = args[++i].toUpperCase()
    } else if (args[i] === '--json') {
      jsonOutput = true
    }
  }

  const [exitIp, resolvers, stunProbes] = await Promise.all([
    fetchExitIpReport(proxy),
    runBashWsDnsLeakTest(proxy),
    Promise.all([probeStun('stun.cloudflare.com', 3478), probeStun('stun.l.google.com', 19302)])
  ])

  const evaluation = evaluateLiveLeakReport({
    exitIp,
    expectedCountry,
    resolvers,
    stunProbes
  })

  if (jsonOutput) {
    process.stdout.write(JSON.stringify(evaluation, null, 2) + '\n')
  } else {
    const tag = (s: 'pass' | 'warn' | 'fail'): string =>
      s === 'pass' ? '[PASS]' : s === 'warn' ? '[WARN]' : '[FAIL]'
    process.stdout.write(`Clash Party Live Leak Check (proxy=${proxy})\n`)
    process.stdout.write(
      `  ${tag(evaluation.ipScore.status)} IP / Score : ${evaluation.ipScore.detail}\n`
    )
    process.stdout.write(`  ${tag(evaluation.dns.status)} DNS Leak   : ${evaluation.dns.detail}\n`)
    for (const r of evaluation.dns.resolvers) {
      process.stdout.write(
        `         - ${r.ip} (${r.countryCode}${r.countryName ? ` / ${r.countryName}` : ''}${r.asn ? `, ${r.asn}` : ''})\n`
      )
    }
    process.stdout.write(
      `  ${tag(evaluation.webrtc.status)} WebRTC/STUN: ${evaluation.webrtc.detail}\n`
    )
  }

  if (!evaluation.ok) {
    process.exitCode = 1
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  void main()
}
