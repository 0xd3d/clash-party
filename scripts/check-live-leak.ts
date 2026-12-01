import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { promisify } from 'node:util'
import { fileURLToPath } from 'node:url'
import {
  buildStunBindingRequest,
  evaluateLiveLeakReport,
  parseStunMappedAddress,
  type DnsResolverEntry,
  type ExitIpReport,
  type LiveLeakEvaluation,
  type StunProbeResult
} from '../src/shared/liveLeakCheck'

export {
  buildStunBindingRequest,
  evaluateLiveLeakReport,
  parseStunMappedAddress,
  type DnsResolverEntry,
  type ExitIpReport,
  type LiveLeakEvaluation,
  type StunProbeResult
}

const execFileAsync = promisify(execFile)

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
