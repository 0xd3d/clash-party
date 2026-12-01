import { randomBytes, timingSafeEqual } from 'node:crypto'
import http, { type Server } from 'node:http'
import os from 'node:os'
import {
  buildLanSyncUri,
  encryptPayloadWithRawKey,
  serializePortableBundle,
  type ClashPartyPortableBundle
} from '../../shared/portableBundle'

export interface ActiveLanSyncSession {
  id: string
  uri: string
  url: string
  lanIp: string
  port: number
  expiresAt: string
  requiresPassphrase: boolean
  consumed: boolean
}

export function isPrivateLanIPv4(ip: string): boolean {
  const normalized = ip.startsWith('::ffff:') ? ip.slice(7) : ip
  const parts = normalized.split('.').map(Number)
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return normalized === '::1'
  }
  const [a, b] = parts
  if (a === 127) return true
  if (a === 10) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  return false
}

export function detectPreferredLanIPv4(): string {
  const interfaces = os.networkInterfaces()
  const candidates: Array<{ name: string; address: string; priority: number }> = []

  for (const [name, list] of Object.entries(interfaces)) {
    if (!list) continue
    const lower = name.toLowerCase()
    if (
      lower.startsWith('lo') ||
      lower.startsWith('utun') ||
      lower.startsWith('tun') ||
      lower.startsWith('awdl') ||
      lower.startsWith('llw') ||
      lower.startsWith('bridge') ||
      lower.startsWith('vethernet') ||
      lower.startsWith('docker')
    ) {
      continue
    }
    for (const addr of list) {
      if (addr.family !== 'IPv4' || addr.internal) continue
      // Skip Clash fake-ip range 198.18.0.0/15 and link-local 169.254.0.0/16
      if (addr.address.startsWith('198.18.') || addr.address.startsWith('198.19.')) continue
      if (addr.address.startsWith('169.254.')) continue
      if (!isPrivateLanIPv4(addr.address)) continue
      const priority =
        lower === 'en0' || lower.includes('wi-fi') || lower.includes('ethernet') ? 0 : 1
      candidates.push({ name, address: addr.address, priority })
    }
  }

  candidates.sort((a, b) => a.priority - b.priority)
  return candidates[0]?.address ?? '127.0.0.1'
}

export class LanPortableSyncServer {
  private server: Server | null = null
  private expiryTimer: ReturnType<typeof setTimeout> | null = null
  private session: ActiveLanSyncSession | null = null

  getSession(): ActiveLanSyncSession | null {
    return this.session ? { ...this.session } : null
  }

  async start(
    bundle: ClashPartyPortableBundle,
    options?: {
      passphrase?: string
      ttlMs?: number
      bindHost?: string
      advertisedIp?: string
      onConsumed?: () => void
      onExpired?: () => void
    }
  ): Promise<ActiveLanSyncSession> {
    await this.stop()

    const ttlMs = Math.max(10_000, Math.min(options?.ttlMs ?? 90_000, 300_000))
    const passphrase = options?.passphrase?.trim() || undefined
    const innerPayload = serializePortableBundle(bundle, passphrase)
    const transportKey = randomBytes(32)
    const encryptedTransport = JSON.stringify(encryptPayloadWithRawKey(innerPayload, transportKey))
    const tokenBuf = randomBytes(16)
    const tokenHex = tokenBuf.toString('hex')
    const sessionId = randomBytes(8).toString('hex')
    const lanIp = options?.advertisedIp ?? detectPreferredLanIPv4()

    const server = http.createServer((req, res) => {
      const remoteAddress = req.socket.remoteAddress ?? ''
      if (!isPrivateLanIPv4(remoteAddress)) {
        res.writeHead(403, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Forbidden: LAN clients only' }))
        return
      }

      if (req.method !== 'GET' || !req.url) {
        res.writeHead(405)
        res.end()
        return
      }

      let reqUrl: URL
      try {
        reqUrl = new URL(req.url, 'http://localhost')
      } catch {
        res.writeHead(400)
        res.end()
        return
      }

      if (reqUrl.pathname !== '/bundle') {
        res.writeHead(404)
        res.end()
        return
      }

      const providedToken = reqUrl.searchParams.get('t') ?? ''
      const providedBuf = Buffer.from(providedToken, 'utf8')
      const expectedBuf = Buffer.from(tokenHex, 'utf8')
      if (providedBuf.length !== expectedBuf.length || !timingSafeEqual(providedBuf, expectedBuf)) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Invalid sync token' }))
        return
      }

      if (!this.session || this.session.consumed) {
        res.writeHead(410, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Sync session already consumed or expired' }))
        return
      }

      this.session.consumed = true
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
      })
      res.end(encryptedTransport, () => {
        options?.onConsumed?.()
        // Close shortly after flushing response so the client receives all bytes cleanly
        setTimeout(() => {
          void this.stop()
        }, 300)
      })
    })

    await new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, options?.bindHost ?? '0.0.0.0', () => {
        server.removeListener('error', reject)
        resolve()
      })
    })

    const addr = server.address()
    if (!addr || typeof addr === 'string') {
      server.close()
      throw new Error('Failed to resolve ephemeral LAN sync server port')
    }

    const url = `http://${lanIp}:${addr.port}/bundle`
    const uri = buildLanSyncUri({
      url,
      token: tokenHex,
      keyBase64Url: transportKey.toString('base64url'),
      requiresPassphrase: Boolean(passphrase)
    })

    this.server = server
    this.session = {
      id: sessionId,
      uri,
      url,
      lanIp,
      port: addr.port,
      expiresAt: new Date(Date.now() + ttlMs).toISOString(),
      requiresPassphrase: Boolean(passphrase),
      consumed: false
    }

    this.expiryTimer = setTimeout(() => {
      this.expiryTimer = null
      options?.onExpired?.()
      void this.stop()
    }, ttlMs)

    const active = this.getSession()
    if (!active) {
      throw new Error('Failed to initialize LAN sync session')
    }
    return active
  }

  async stop(): Promise<void> {
    if (this.expiryTimer) {
      clearTimeout(this.expiryTimer)
      this.expiryTimer = null
    }
    const server = this.server
    this.server = null
    this.session = null
    if (server) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve())
      })
    }
  }
}

export const sharedLanPortableSyncServer = new LanPortableSyncServer()
