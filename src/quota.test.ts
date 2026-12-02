import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'

import { describe, expect, it } from 'vitest'

import type { Logger, ResolvedConfig } from './config'
import type { CredentialStore, Grant, PersistedState } from './credentials'
import {
  QuotaError,
  createQuotaClient,
  createQuotaGatedSessionBridge,
  quotaExceeded,
} from './quota'
import type { SessionBridge } from './session-bridge'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

const GRANT: Grant = {
  issuer: 'https://www.example.com',
  relay: 'wss://mp.example.com',
  clientId: 'dsh-remote',
  nodeId: 'node-1',
  accessToken: 'at_1',
  refreshToken: 'ort_1',
  expiresAt: Date.now() + 3_600_000,
  domain: 'example.com',
}

interface TestServer {
  relayUrl: string
  requests: Array<{ url: string; authorization: string }>
  close(): Promise<void>
}

async function startServer(
  handler: (request: IncomingMessage, response: ServerResponse) => void,
): Promise<TestServer> {
  const requests: Array<{ url: string; authorization: string }> = []
  const server = createServer((request, response) => {
    requests.push({
      url: request.url ?? '',
      authorization: String(request.headers.authorization ?? ''),
    })
    handler(request, response)
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as AddressInfo).port
  return {
    relayUrl: `ws://127.0.0.1:${port}`,
    requests,
    async close() {
      server.closeAllConnections()
      await new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

function writeJson(response: ServerResponse, status: number, body: unknown): void {
  response.statusCode = status
  response.setHeader('content-type', 'application/json')
  response.end(JSON.stringify(body))
}

function storeWith(state: PersistedState): CredentialStore {
  return {
    async load() {
      return structuredClone(state)
    },
    async saveGrant() {},
    async saveIdentity() {},
    async saveNodeName() {},
    async setPin() {},
    async clearPin() {},
    async clear() {},
  }
}

function configFor(relayUrl: string): ResolvedConfig {
  return {
    issuerUrl: 'https://www.example.com',
    relayUrl,
    clientId: 'dsh-remote',
    nodeName: 'test-node',
    notifyOnTurnEnd: true,
    notifyOnApproval: true,
    webuiE2ee: false,
  }
}

async function errorOf(promise: Promise<unknown>): Promise<QuotaError> {
  try {
    await promise
  } catch (err) {
    return err as QuotaError
  }
  throw new Error('expected the quota request to reject')
}

describe('quota client', () => {
  it('loads the account quota over HTTP with a bearer token', async () => {
    const server = await startServer((_request, response) => {
      writeJson(response, 200, {
        code: 0,
        data: { tier_code: 'pro', max_sessions: 3, used_sessions: 1 },
      })
    })
    try {
      const client = createQuotaClient({
        config: configFor(`${server.relayUrl}/`),
        store: storeWith({ grant: GRANT, pins: {} }),
        refreshToken: async () => null,
        log: LOG,
      })
      await expect(client.load()).resolves.toEqual({ tierCode: 'pro', maxSessions: 3, usedSessions: 1 })
      expect(server.requests).toEqual([{ url: '/dsh-tunnel/quota', authorization: 'Bearer at_1' }])
    } finally {
      await server.close()
    }
  })

  it('refreshes once on 401 and retries with the new token', async () => {
    let calls = 0
    const server = await startServer((_request, response) => {
      calls += 1
      if (calls === 1) {
        writeJson(response, 401, { code: 401, message: 'access token expired' })
        return
      }
      writeJson(response, 200, { code: 0, data: { tier_code: 'plus', max_sessions: 5, used_sessions: 2 } })
    })
    let refreshes = 0
    try {
      const client = createQuotaClient({
        config: configFor(server.relayUrl),
        store: storeWith({ grant: GRANT, pins: {} }),
        refreshToken: async () => {
          refreshes += 1
          return { ...GRANT, accessToken: 'at_2', refreshToken: 'ort_2' }
        },
        log: LOG,
      })
      await expect(client.load()).resolves.toEqual({ tierCode: 'plus', maxSessions: 5, usedSessions: 2 })
      expect(refreshes).toBe(1)
      expect(server.requests.map((request) => request.authorization)).toEqual(['Bearer at_1', 'Bearer at_2'])
    } finally {
      await server.close()
    }
  })

  it('keeps the original 401 reason when refresh is unavailable', async () => {
    const server = await startServer((_request, response) => {
      writeJson(response, 401, { code: 401, message: 'access token expired' })
    })
    try {
      const client = createQuotaClient({
        config: configFor(server.relayUrl),
        store: storeWith({ grant: GRANT, pins: {} }),
        refreshToken: async () => null,
        log: LOG,
      })
      const error = await errorOf(client.load())
      expect(error.code).toBe('REMOTE_QUOTA_HTTP')
      expect(error.status).toBe(401)
      expect(error.message).toContain('access token expired')
      expect(server.requests).toHaveLength(1)
    } finally {
      await server.close()
    }
  })

  it('does not refresh more than once when the token is still rejected', async () => {
    const server = await startServer((_request, response) => {
      writeJson(response, 401, { code: 401, message: 'access token rejected' })
    })
    let refreshes = 0
    try {
      const client = createQuotaClient({
        config: configFor(server.relayUrl),
        store: storeWith({ grant: GRANT, pins: {} }),
        refreshToken: async () => {
          refreshes += 1
          return { ...GRANT, accessToken: 'at_2' }
        },
        log: LOG,
      })
      const error = await errorOf(client.load())
      expect(error.code).toBe('REMOTE_QUOTA_HTTP')
      expect(error.status).toBe(401)
      expect(refreshes).toBe(1)
      expect(server.requests.map((request) => request.authorization)).toEqual(['Bearer at_1', 'Bearer at_2'])
    } finally {
      await server.close()
    }
  })

  it('throws on non-2xx responses with status and reason', async () => {
    const server = await startServer((_request, response) => {
      writeJson(response, 403, { code: 403, message: 'remote control is not enabled' })
    })
    try {
      const client = createQuotaClient({
        config: configFor(server.relayUrl),
        store: storeWith({ grant: GRANT, pins: {} }),
        refreshToken: async () => null,
        log: LOG,
      })
      const error = await errorOf(client.load())
      expect(error).toBeInstanceOf(QuotaError)
      expect(error.code).toBe('REMOTE_QUOTA_HTTP')
      expect(error.status).toBe(403)
      expect(error.message).toContain('HTTP 403')
      expect(error.message).toContain('remote control is not enabled')
    } finally {
      await server.close()
    }
  })

  it('throws when the relay returns code !== 0', async () => {
    const server = await startServer((_request, response) => {
      writeJson(response, 200, { code: 40301, message: 'remote control is not enabled' })
    })
    try {
      const client = createQuotaClient({
        config: configFor(server.relayUrl),
        store: storeWith({ grant: GRANT, pins: {} }),
        refreshToken: async () => null,
        log: LOG,
      })
      const error = await errorOf(client.load())
      expect(error.code).toBe('REMOTE_QUOTA_RESPONSE')
      expect(error.message).toContain('HTTP 200')
      expect(error.message).toContain('code=40301')
      expect(error.message).toContain('remote control is not enabled')
    } finally {
      await server.close()
    }
  })

  it('rejects malformed quota numbers', async () => {
    const server = await startServer((_request, response) => {
      writeJson(response, 200, {
        code: 0,
        data: { tier_code: 'pro', max_sessions: '3', used_sessions: 1 },
      })
    })
    try {
      const client = createQuotaClient({
        config: configFor(server.relayUrl),
        store: storeWith({ grant: GRANT, pins: {} }),
        refreshToken: async () => null,
        log: LOG,
      })
      const error = await errorOf(client.load())
      expect(error.code).toBe('REMOTE_QUOTA_RESPONSE')
      expect(error.message).toContain('会话数无效')
    } finally {
      await server.close()
    }
  })

  it('reports a missing grant without dialing the relay', async () => {
    const client = createQuotaClient({
      config: configFor('ws://127.0.0.1:1'),
      store: storeWith({ pins: {} }),
      refreshToken: async () => null,
      log: LOG,
    })
    const error = await errorOf(client.load())
    expect(error.code).toBe('REMOTE_QUOTA_NO_GRANT')
  })
})

describe('quotaExceeded', () => {
  it('treats maxSessions <= 0 as unlimited', () => {
    expect(quotaExceeded({ maxSessions: 0, usedSessions: 99 })).toBe(false)
    expect(quotaExceeded({ maxSessions: -1, usedSessions: 99 })).toBe(false)
  })

  it('rejects at or above the limit and allows below it', () => {
    expect(quotaExceeded({ maxSessions: 3, usedSessions: 2 })).toBe(false)
    expect(quotaExceeded({ maxSessions: 3, usedSessions: 3 })).toBe(true)
    expect(quotaExceeded({ maxSessions: 3, usedSessions: 4 })).toBe(true)
  })
})

function memoryBridge(initial: string[] = []): SessionBridge {
  const shared = new Set(initial)
  return {
    get shared() {
      return [...shared]
    },
    isShared: (sessionId) => shared.has(sessionId),
    status: (sessionId) => ({ shared: sessionId ? shared.has(sessionId) : shared.size > 0 }),
    async toggle(sessionId, enabled) {
      if (enabled) shared.add(sessionId)
      else shared.delete(sessionId)
      return { ok: true }
    },
    async stopAll() {
      shared.clear()
    },
    dispose() {
      shared.clear()
    },
  }
}

describe('quota-gated session bridge', () => {
  it('rejects a new share at the account limit', async () => {
    const bridge = memoryBridge()
    const gated = createQuotaGatedSessionBridge(bridge, {
      loadQuota: async () => ({ tierCode: 'free', maxSessions: 1, usedSessions: 1 }),
      log: LOG,
    })
    const result = await gated.toggle('s1', true)
    expect(result.ok).toBe(false)
    expect(result.code).toBe('REMOTE_QUOTA_EXCEEDED')
    expect(result.error).toContain('远控会话已达档位上限（1 个）')
    expect(bridge.shared).toEqual([])
  })

  it('allows a blank session even at the account limit', async () => {
    const bridge = memoryBridge()
    const gated = createQuotaGatedSessionBridge(bridge, {
      loadQuota: async () => ({ tierCode: 'free', maxSessions: 1, usedSessions: 1 }),
      log: LOG,
      isBlankSession: async () => true,
    })
    await expect(gated.toggle('blank-1', true)).resolves.toEqual({ ok: true })
    expect(bridge.shared).toEqual(['blank-1'])
  })

  it('allows sharing below the limit', async () => {
    const bridge = memoryBridge()
    const gated = createQuotaGatedSessionBridge(bridge, {
      loadQuota: async () => ({ tierCode: 'pro', maxSessions: 3, usedSessions: 1 }),
      log: LOG,
    })
    await expect(gated.toggle('s1', true)).resolves.toEqual({ ok: true })
    expect(bridge.shared).toEqual(['s1'])
  })

  it('skips the quota request for idempotent enable and for disable', async () => {
    let loads = 0
    const bridge = memoryBridge(['s1'])
    const gated = createQuotaGatedSessionBridge(bridge, {
      loadQuota: async () => {
        loads += 1
        return { tierCode: 'free', maxSessions: 1, usedSessions: 1 }
      },
      log: LOG,
    })
    await expect(gated.toggle('s1', true)).resolves.toEqual({ ok: true })
    await expect(gated.toggle('s2', false)).resolves.toEqual({ ok: true })
    expect(loads).toBe(0)
  })

  it('fails open when the quota lookup fails', async () => {
    const warnings: unknown[] = []
    const log: Logger = {
      debug: () => undefined,
      info: () => undefined,
      warn: (...args: unknown[]) => {
        warnings.push(args[0])
      },
      error: () => undefined,
    }
    const bridge = memoryBridge()
    const gated = createQuotaGatedSessionBridge(bridge, {
      loadQuota: async () => {
        throw new Error('network down')
      },
      log,
    })
    await expect(gated.toggle('s1', true)).resolves.toEqual({ ok: true })
    expect(bridge.shared).toEqual(['s1'])
    expect(warnings).toHaveLength(1)
    expect(String(warnings[0])).toContain('按放行处理')
    expect(String(warnings[0])).toContain('network down')
  })
})
