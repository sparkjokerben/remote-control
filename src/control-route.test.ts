import type { IncomingMessage, ServerResponse } from 'node:http'
import { Readable } from 'node:stream'

import type { Context } from '@deepseek-ai/cordis'
import { describe, expect, it, vi } from 'vitest'

import type { Logger } from './config'
import type { RemoteCommandController, RemoteCommandResult } from './controller'
import { CONTROL_ROUTE_PATH, registerControlRoute, type ControlRouteDeps } from './control-route'
import type { ClientInfo, E2eeBridge } from './e2ee-bridge'
import type { SessionBridge } from './session-bridge'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

interface FakeResponse {
  headersSent: boolean
  statusCode: number
  body: string
  headers: Record<string, string>
  writeHead(code: number, headers?: Record<string, string>): FakeResponse
  end(chunk?: string): void
}

function createResponse(): FakeResponse {
  const res: FakeResponse = {
    headersSent: false,
    statusCode: 0,
    body: '',
    headers: {},
    writeHead(code, headers) {
      this.statusCode = code
      this.headers = { ...(headers ?? {}) }
      this.headersSent = true
      return this
    },
    end(chunk) {
      if (typeof chunk === 'string') this.body = chunk
    },
  }
  return res
}

function createRequest(method: string, url: string, body?: unknown): IncomingMessage {
  const payload = body === undefined ? '' : JSON.stringify(body)
  const stream = Readable.from(payload ? [payload] : [])
  return Object.assign(stream, {
    method,
    url,
    headers: { host: '127.0.0.1:3080' },
  }) as unknown as IncomingMessage
}

interface RouteLike {
  kind: string
  path: string
  handler(req: IncomingMessage, res: ServerResponse): void | Promise<void>
}

function setup(options: { admission?: () => unknown; loggedIn?: () => boolean | Promise<boolean> } = {}) {
  const routes: RouteLike[] = []
  const dispose = vi.fn()
  const services: Record<string, unknown> = {
    webServer: {
      register(route: RouteLike) {
        routes.push(route)
        return dispose
      },
    },
    connection: {
      admit: vi.fn(options.admission ?? (() => ({ peer: {} }))),
    },
  }
  const ctx = {
    get(name: string) {
      return services[name]
    },
  } as unknown as Context
  const session = {
    shared: ['session-1'],
    isShared: vi.fn((id: string) => id === 'session-1'),
    status: vi.fn(() => ({ shared: true })),
    toggle: vi.fn(async (): Promise<{ ok: boolean; error?: string }> => ({ ok: true })),
    stopAll: vi.fn(async () => undefined),
    dispose: vi.fn(),
  } satisfies SessionBridge
  const e2ee = {
    safetyNumbers: vi.fn(() => []),
    pendingApprovals: vi.fn(() => []),
    clients: vi.fn((): ClientInfo[] => []),
    approve: vi.fn(async () => ({ ok: true, approved: 0 })),
    reject: vi.fn(async (): Promise<{ ok: boolean; rejected: number; error?: string }> => ({ ok: true, rejected: 0 })),
    reset: vi.fn(async () => ({ ok: true, reset: 0 })),
    dropAll: vi.fn(),
    handleText: vi.fn(),
    dispose: vi.fn(),
  } satisfies E2eeBridge
  const onChanged = vi.fn()
  const controller = {
    session: vi.fn(async () => ({ kind: 'success' as const, text: 'session ok' })),
    status: vi.fn(async () => ({ kind: 'success' as const, text: 'status text' })),
    approve: vi.fn(async () => ({ kind: 'success' as const, text: 'approved' })),
    reset: vi.fn(async () => ({ kind: 'success' as const, text: 'reset ok' })),
    name: vi.fn(async (): Promise<RemoteCommandResult> => ({ kind: 'success', text: 'name ok' })),
    hostName: vi.fn(async () => 'DeepSeek Harness'),
    login: vi.fn(async (): Promise<RemoteCommandResult> => ({ kind: 'success', text: 'login ok' })),
    logout: vi.fn(async () => ({ kind: 'success' as const, text: 'logout ok' })),
  } satisfies RemoteCommandController
  const deps: ControlRouteDeps = {
    runtime: { session, e2ee },
    controller,
    log: LOG,
    onChanged,
    ...(options.loggedIn ? { loggedIn: options.loggedIn } : {}),
  }
  const unregister = registerControlRoute(ctx, deps)
  return { routes, dispose, unregister, session, e2ee, controller, ctx, deps, onChanged }
}

async function run(route: RouteLike, req: IncomingMessage, res: FakeResponse): Promise<void> {
  await route.handler(req, res as unknown as ServerResponse)
  await new Promise((resolve) => setTimeout(resolve, 0))
}

function jsonOf(res: FakeResponse): any {
  return JSON.parse(res.body)
}

describe('control route', () => {
  it('registers one exact POST route and skips silently without a webServer', () => {
    const harness = setup()
    expect(harness.routes).toHaveLength(1)
    expect(harness.routes[0]).toMatchObject({ kind: 'exact', path: CONTROL_ROUTE_PATH })
    expect(CONTROL_ROUTE_PATH).toBe('/api/gooftoken-remote/control')

    const skip = registerControlRoute({ get: () => undefined } as unknown as Context, harness.deps)
    expect(typeof skip).toBe('function')
    expect(() => skip()).not.toThrow()
  })

  it('rejects requests without a live owner browser session', async () => {
    const harness = setup({ admission: () => ({ rejection: 401 }) })
    const res = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'status' }), res)
    expect(res.statusCode).toBe(401)
    expect(jsonOf(res)).toEqual({
      ok: false,
      error: { code: 'REMOTE_CONTROL_UNAUTHORIZED', message: 'a valid owner browser session is required' },
    })
    expect(harness.session.toggle).not.toHaveBeenCalled()
  })

  it('reports forbidden for untrusted hosts', async () => {
    const harness = setup({ admission: () => ({ rejection: 403 }) })
    const res = createResponse()
    await run(harness.routes[0], createRequest('GET', CONTROL_ROUTE_PATH), res)
    expect(res.statusCode).toBe(403)
    expect(jsonOf(res).error.code).toBe('REMOTE_CONTROL_FORBIDDEN')
  })

  it('answers GET status for a session', async () => {
    const harness = setup()
    const res = createResponse()
    await run(harness.routes[0], createRequest('GET', `${CONTROL_ROUTE_PATH}?sessionId=session-1`), res)
    expect(res.statusCode).toBe(200)
    expect(res.headers['content-type']).toBe('application/json; charset=utf-8')
    expect(jsonOf(res)).toEqual({
      ok: true,
      data: {
        sessions: ['session-1'],
        safetyNumbers: [],
        pendingApprovals: [],
        clients: [],
        hostName: 'DeepSeek Harness',
        session: { shared: true },
      },
    })
    expect(harness.session.status).toHaveBeenCalledWith('session-1')
  })

  it('reports known clients in GET and POST status responses', async () => {
    const harness = setup()
    const client = {
      clientId: 'client-1',
      safetyNumber: '11111 22222 33333 44444',
      pending: false,
    }
    harness.e2ee.clients.mockReturnValue([client])

    const getRes = createResponse()
    await run(harness.routes[0], createRequest('GET', `${CONTROL_ROUTE_PATH}?sessionId=session-1`), getRes)
    expect(jsonOf(getRes).data.clients).toEqual([client])

    const statusRes = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'status' }), statusRes)
    expect(jsonOf(statusRes).data.clients).toEqual([client])
  })

  it('reports login state in GET and POST status responses', async () => {
    const signedIn = setup({ loggedIn: async () => true })
    const getRes = createResponse()
    await run(signedIn.routes[0], createRequest('GET', CONTROL_ROUTE_PATH), getRes)
    expect(jsonOf(getRes).data.loggedIn).toBe(true)

    const statusRes = createResponse()
    await run(signedIn.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'status' }), statusRes)
    expect(jsonOf(statusRes).data.loggedIn).toBe(true)

    const signedOut = setup({ loggedIn: async () => false })
    const signedOutRes = createResponse()
    await run(signedOut.routes[0], createRequest('GET', CONTROL_ROUTE_PATH), signedOutRes)
    expect(jsonOf(signedOutRes).data.loggedIn).toBe(false)

    const failing = setup({
      loggedIn: async () => {
        throw new Error('credentials unavailable')
      },
    })
    const failingRes = createResponse()
    await run(failing.routes[0], createRequest('GET', CONTROL_ROUTE_PATH), failingRes)
    expect(failingRes.statusCode).toBe(200)
    expect(jsonOf(failingRes).data).not.toHaveProperty('loggedIn')
  })

  it('handles session.toggle and reports toggle failures', async () => {
    const harness = setup()
    const sessionRes = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, { action: 'session.toggle', sessionId: 'session-1', enabled: true }),
      sessionRes,
    )
    expect(harness.session.toggle).toHaveBeenCalledWith('session-1', true)
    expect(harness.onChanged).toHaveBeenCalledTimes(1)
    expect(jsonOf(sessionRes)).toEqual({
      ok: true,
      data: { session: { shared: true } },
    })

    harness.session.toggle.mockResolvedValueOnce({ ok: false, error: 'session is not available' })
    const failed = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, { action: 'session.toggle', sessionId: 'session-1', enabled: false }),
      failed,
    )
    expect(jsonOf(failed)).toMatchObject({
      ok: false,
      error: { code: 'REMOTE_SESSION_TOGGLE_FAILED', message: 'session is not available' },
    })
    expect(harness.onChanged).toHaveBeenCalledTimes(1)
  })

  it('approves a pending client by safety number', async () => {
    const harness = setup()
    harness.e2ee.approve.mockResolvedValueOnce({ ok: true, approved: 1 })
    const approved = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, {
        action: 'e2ee.approve',
        safetyNumber: '12345 67890 12345 67890',
      }),
      approved,
    )
    expect(harness.e2ee.approve).toHaveBeenCalledWith('12345 67890 12345 67890')
    expect(jsonOf(approved)).toMatchObject({ ok: true, data: { approved: 1 } })

    const missingNumber = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, { action: 'e2ee.approve' }),
      missingNumber,
    )
    expect(missingNumber.statusCode).toBe(400)
  })

  it('rejects a pending client by safety number', async () => {
    const harness = setup()
    harness.e2ee.reject.mockResolvedValueOnce({ ok: true, rejected: 1 })
    const rejected = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, {
        action: 'e2ee.reject',
        safetyNumber: '12345 67890 12345 67890',
      }),
      rejected,
    )
    expect(harness.e2ee.reject).toHaveBeenCalledWith('12345 67890 12345 67890')
    expect(jsonOf(rejected)).toMatchObject({ ok: true, data: { rejected: 1 } })

    harness.e2ee.reject.mockResolvedValueOnce({ ok: false, rejected: 0, error: 'no match' })
    const failed = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, { action: 'e2ee.reject', safetyNumber: '1' }),
      failed,
    )
    expect(jsonOf(failed)).toMatchObject({
      ok: false,
      error: { code: 'REMOTE_E2EE_REJECT_FAILED', message: 'no match' },
    })

    const missingNumber = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'e2ee.reject' }), missingNumber)
    expect(missingNumber.statusCode).toBe(400)
  })

  it('returns command text for status and runs reset/login/logout', async () => {
    const harness = setup()

    const status = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'status' }), status)
    expect(harness.controller.status).toHaveBeenCalledTimes(1)
    expect(harness.controller.hostName).toHaveBeenCalledTimes(1)
    expect(jsonOf(status)).toMatchObject({
      ok: true,
      data: { text: 'status text', kind: 'success', hostName: 'DeepSeek Harness' },
    })

    const reset = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, { action: 'e2ee.reset', value: 'client-1' }),
      reset,
    )
    expect(harness.controller.reset).toHaveBeenCalledWith('client-1')
    expect(jsonOf(reset)).toEqual({ ok: true, data: { text: 'reset ok' } })

    const missingValue = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'e2ee.reset' }), missingValue)
    expect(missingValue.statusCode).toBe(400)

    const login = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, {
        action: 'login',
        callbackUrl: 'http://127.0.0.1/callback?code=x',
      }),
      login,
    )
    expect(harness.controller.login).toHaveBeenCalledWith('http://127.0.0.1/callback?code=x')
    expect(jsonOf(login)).toEqual({ ok: true, data: { text: 'login ok' } })
    expect(harness.onChanged).toHaveBeenCalledTimes(1)

    const logout = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'logout' }), logout)
    expect(harness.controller.logout).toHaveBeenCalledTimes(1)
    expect(jsonOf(logout)).toEqual({ ok: true, data: { text: 'logout ok' } })
    expect(harness.onChanged).toHaveBeenCalledTimes(2)
  })

  it('renames the host title through the control route', async () => {
    const harness = setup()
    const renamed = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, { action: 'host.name', title: '  工作 Mac  ' }),
      renamed,
    )
    expect(harness.controller.name).toHaveBeenCalledWith('工作 Mac')
    expect(jsonOf(renamed)).toEqual({ ok: true, data: { text: 'name ok' } })

    harness.controller.name.mockResolvedValueOnce({ kind: 'error', text: '标题最多 32 个字符。' })
    const failed = createResponse()
    await run(
      harness.routes[0],
      createRequest('POST', CONTROL_ROUTE_PATH, { action: 'host.name', title: 'x' }),
      failed,
    )
    expect(jsonOf(failed)).toMatchObject({
      ok: false,
      error: { code: 'REMOTE_CONTROL_ACTION_FAILED', message: '标题最多 32 个字符。' },
    })

    const missing = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'host.name' }), missing)
    expect(missing.statusCode).toBe(400)
  })

  it('maps command failures to ok:false and rejects without a controller', async () => {
    const harness = setup()
    harness.controller.login.mockResolvedValueOnce({ kind: 'error', text: 'login failed' })
    const failed = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'login' }), failed)
    expect(jsonOf(failed)).toEqual({
      ok: false,
      error: { code: 'REMOTE_CONTROL_ACTION_FAILED', message: 'login failed' },
      data: { text: 'login failed' },
    })
    expect(harness.onChanged).not.toHaveBeenCalled()

    const withoutController = { ...harness.deps, controller: undefined }
    const routes: RouteLike[] = []
    const ctx = {
      get: (name: string) =>
        name === 'webServer'
          ? {
              register(route: RouteLike) {
                routes.push(route)
                return () => undefined
              },
            }
          : name === 'connection'
            ? { admit: () => ({ peer: {} }) }
            : undefined,
    } as unknown as Context
    registerControlRoute(ctx, withoutController)
    const unavailable = createResponse()
    await run(routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'logout' }), unavailable)
    expect(unavailable.statusCode).toBe(503)
    expect(jsonOf(unavailable).error.code).toBe('REMOTE_CONTROL_UNAVAILABLE')
  })

  it('rejects malformed bodies, unknown actions and wrong methods', async () => {
    const harness = setup()

    const bad = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'nope' }), bad)
    expect(bad.statusCode).toBe(400)
    expect(jsonOf(bad).error.code).toBe('REMOTE_CONTROL_BAD_REQUEST')

    const missing = createResponse()
    await run(harness.routes[0], createRequest('POST', CONTROL_ROUTE_PATH, { action: 'session.toggle' }), missing)
    expect(missing.statusCode).toBe(400)

    const invalid = createResponse()
    const invalidReq = Object.assign(Readable.from(['{not json']), {
      method: 'POST',
      url: CONTROL_ROUTE_PATH,
      headers: { host: '127.0.0.1:3080' },
    }) as unknown as IncomingMessage
    await run(harness.routes[0], invalidReq, invalid)
    expect(invalid.statusCode).toBe(400)
    expect(jsonOf(invalid).error.code).toBe('REMOTE_CONTROL_BAD_REQUEST')

    const wrongMethod = createResponse()
    await run(harness.routes[0], createRequest('PUT', CONTROL_ROUTE_PATH), wrongMethod)
    expect(wrongMethod.statusCode).toBe(405)
    expect(jsonOf(wrongMethod).error.code).toBe('REMOTE_CONTROL_METHOD_NOT_ALLOWED')
  })

  it('unregisters the route through the returned disposer', () => {
    const harness = setup()
    harness.unregister()
    expect(harness.dispose).toHaveBeenCalledTimes(1)
  })
})
