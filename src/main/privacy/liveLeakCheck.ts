import { randomBytes } from 'node:crypto'
import { createSocket } from 'node:dgram'
import http from 'node:http'
import https from 'node:https'
import tls from 'node:tls'
import { getControledMihomoConfig } from '../config'
import { getAppliedCoreConfig } from '../core/manager'
import {
  buildStunBindingRequest,
  evaluateLiveLeakReport,
  parseStunMappedAddress,
  type DnsResolverEntry,
  type ExitIpReport,
  type LiveLeakEvaluation,
  type StunProbeResult
} from '../../shared/liveLeakCheck'

const MAX_RESPONSE_BYTES = 256 * 1024

function httpsGetOverDirect(url: URL, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const req = https.get(
      {
        hostname: url.hostname,
        port: url.port ? Number(url.port) : 443,
        path: `${url.pathname}${url.search}`,
        headers: {
          'User-Agent': 'ClashParty-LiveLeakCheck/1.0',
          Accept: 'application/json,*/*'
        },
        timeout: timeoutMs
      },
      (res) => {
        const chunks: Buffer[] = []
        let total = 0
        res.on('data', (chunk: Buffer) => {
          total += chunk.length
          if (total <= MAX_RESPONSE_BYTES) chunks.push(chunk)
        })
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
        res.on('error', reject)
      }
    )
    req.on('timeout', () => {
      req.destroy(new Error('Request timed out'))
    })
    req.on('error', reject)
  })
}

function httpsGetOverProxy(url: URL, proxyPort: number, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const targetPort = url.port ? Number(url.port) : 443
    let settled = false
    const done = (fn: () => void): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      fn()
    }

    const connectReq = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method: 'CONNECT',
      path: `${url.hostname}:${targetPort}`
    })

    const timer = setTimeout(() => {
      connectReq.destroy()
      done(() => reject(new Error('Proxy request timed out')))
    }, timeoutMs)

    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy()
        done(() => reject(new Error(`Proxy CONNECT failed with HTTP ${res.statusCode}`)))
        return
      }
      const tlsSocket = tls.connect({
        socket,
        servername: url.hostname
      })
      const req = https.request(
        {
          hostname: url.hostname,
          port: targetPort,
          path: `${url.pathname}${url.search}`,
          method: 'GET',
          createConnection: () => tlsSocket,
          headers: {
            Host: url.host,
            'User-Agent': 'ClashParty-LiveLeakCheck/1.0',
            Accept: 'application/json,*/*',
            Connection: 'close'
          }
        },
        (httpRes) => {
          const chunks: Buffer[] = []
          let total = 0
          httpRes.on('data', (chunk: Buffer) => {
            total += chunk.length
            if (total <= MAX_RESPONSE_BYTES) chunks.push(chunk)
          })
          httpRes.on('end', () => {
            tlsSocket.destroy()
            done(() => resolve(Buffer.concat(chunks).toString('utf8')))
          })
          httpRes.on('error', (err) => {
            tlsSocket.destroy()
            done(() => reject(err))
          })
        }
      )
      req.on('error', (err) => {
        tlsSocket.destroy()
        done(() => reject(err))
      })
      req.end()
    })

    connectReq.on('error', (err) => done(() => reject(err)))
    connectReq.end()
  })
}

async function fetchJson<T>(
  rawUrl: string,
  proxyPort: number | null,
  timeoutMs = 10_000
): Promise<T | null> {
  try {
    const url = new URL(rawUrl)
    const body =
      proxyPort !== null
        ? await httpsGetOverProxy(url, proxyPort, timeoutMs)
        : await httpsGetOverDirect(url, timeoutMs)
    return JSON.parse(body) as T
  } catch {
    return null
  }
}

async function touchHttps(
  rawUrl: string,
  proxyPort: number | null,
  timeoutMs = 6000
): Promise<void> {
  try {
    const url = new URL(rawUrl)
    if (proxyPort !== null) {
      await httpsGetOverProxy(url, proxyPort, timeoutMs)
    } else {
      await httpsGetOverDirect(url, timeoutMs)
    }
  } catch {
    // Subdomain probes only need to trigger DNS resolution
  }
}

async function fetchExitIpReport(proxyPort: number | null): Promise<ExitIpReport | null> {
  const ipinfo = await fetchJson<{
    ip?: string
    country?: string
    city?: string
    org?: string
  }>('https://ipinfo.io/json', proxyPort, 10_000)
  if (!ipinfo?.ip) return null

  const report: ExitIpReport = {
    ip: ipinfo.ip,
    country: (ipinfo.country ?? '').toUpperCase(),
    city: ipinfo.city,
    org: ipinfo.org
  }

  const ipapi = await fetchJson<{
    is_datacenter?: boolean
    is_proxy?: boolean
    is_vpn?: boolean
    is_abuser?: boolean
    company?: { abuser_score?: string }
    asn?: { abuser_score?: string }
  }>(`https://api.ipapi.is/?q=${encodeURIComponent(ipinfo.ip)}`, proxyPort, 8000)
  if (ipapi) {
    report.isDatacenter = ipapi.is_datacenter
    report.isProxy = ipapi.is_proxy
    report.isVpn = ipapi.is_vpn
    report.isAbuser = ipapi.is_abuser
    report.abuserScore = ipapi.company?.abuser_score ?? ipapi.asn?.abuser_score
  }
  return report
}

async function runDnsLeakTest(proxyPort: number | null): Promise<DnsResolverEntry[]> {
  const testId = String(100000 + (randomBytes(3).readUIntBE(0, 3) % 899999))
  await Promise.all(
    [1, 2, 3, 4].map((n) => touchHttps(`https://${n}.${testId}.bash.ws`, proxyPort, 6000))
  )
  const rows = await fetchJson<
    Array<{ ip?: string; country?: string; country_name?: string; asn?: string; type?: string }>
  >(`https://bash.ws/dnsleak/test/${testId}?json`, proxyPort, 10_000)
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

export async function runLiveLeakCheck(): Promise<LiveLeakEvaluation> {
  const applied = getAppliedCoreConfig()
  const controlled = await getControledMihomoConfig()
  const tunEnabled = applied?.tun?.enable === true || controlled.tun?.enable === true
  const rawMixedPort = applied?.['mixed-port'] ?? controlled['mixed-port']
  const mixedPort = typeof rawMixedPort === 'number' && rawMixedPort > 0 ? rawMixedPort : null
  // When TUN is active, use real OS DNS + TUN routing so OS-level DNS/routing leaks are also caught.
  const proxyPort = tunEnabled ? null : mixedPort

  const [exitIp, resolvers, stunProbes] = await Promise.all([
    fetchExitIpReport(proxyPort),
    runDnsLeakTest(proxyPort),
    Promise.all([probeStun('stun.cloudflare.com', 3478), probeStun('stun.l.google.com', 19302)])
  ])

  const evaluation = evaluateLiveLeakReport({
    exitIp,
    resolvers,
    stunProbes
  })

  return {
    ...evaluation,
    checkedAt: new Date().toISOString(),
    transportMode: tunEnabled ? 'tun' : 'proxy'
  }
}
