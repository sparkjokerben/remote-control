import { EventEmitter } from 'node:events'

import type { Context } from '@deepseek-ai/cordis'
import { describe, expect, it, vi } from 'vitest'

import type { Logger } from './config'
import { registerSharedEvents, SHARED_EVENTS_PATH } from './shared-events'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

class FakeResponse extends EventEmitter {
  status = 0
  headers: Record<string, string> = {}
  chunks: string[] = []
  ended = false
  destroyed = false

  writeHead(status: number, headers?: Record<string, string>): this {
    this.status = status
    this.headers = { ...(headers ?? {}) }
    return this
  }

  write(chunk: string): boolean {
    this.chunks.push(chunk)
    return true
  }

  end(): void {
    this.ended = true
  }

  destroy(): void {
    this.destroyed = true
  }
}

function setup(options: { admitted?: boolean; shared?: () => readonly string[] } = {}) {
  const routes: Array<{
    kind: string
    path: string
    handler(req: unknown, res: unknown): void
  }> = []
  const unregister = vi.fn()
  const services: Record<string, unknown> = {
    webServer: {
      register(route: (typeof routes)[number]) {
        routes.push(route)
        return unregister
      },
    },
    connection: {
      admit: () => (options.admitted === false ? { rejection: 401 } : { peer: {} }),
    },
  }
  const ctx = {
    get(name: string) {
      return services[name]
    },
  } as unknown as Context
  const hub = registerSharedEvents(ctx, {
    shared: options.shared ?? (() => ['s1']),
    log: LOG,
  })
  return { routes, unregister, hub }
}

function request(method = 'GET'): EventEmitter & { method: string; headers: Record<string, string> } {
  const req = new EventEmitter() as EventEmitter & { method: string; headers: Record<string, string> }
  req.method = method
  req.headers = { cookie: 'owner=1' }
  return req
}

function connect(route: { handler(req: unknown, res: unknown): void }, method = 'GET') {
  const req = request(method)
  const res = new FakeResponse()
  route.handler(req, res)
  return { req, res }
}

describe('shared session SSE', () => {
  it('sends the current snapshot on connect and broadcasts changes', () => {
    const { routes, hub } = setup()
    expect(routes[0]?.kind).toBe('exact')
    expect(routes[0]?.path).toBe(SHARED_EVENTS_PATH)

    const { res } = connect(routes[0]!)
    expect(res.status).toBe(200)
    expect(res.headers['content-type']).toContain('text/event-stream')
    expect(res.chunks.join('')).toContain('"type":"sessions","sessions":["s1"]')

    hub.publish(['s2', 's3'])
    expect(res.chunks.join('')).toContain('"sessions":["s2","s3"]')
  })

  it('rejects unauthorized clients and non-GET requests', () => {
    const unauthorized = setup({ admitted: false })
    const bad = connect(unauthorized.routes[0]!)
    expect(bad.res.status).toBe(401)
    expect(bad.res.chunks).toEqual([])

    const normal = setup()
    const post = connect(normal.routes[0]!, 'POST')
    expect(post.res.status).toBe(405)
    expect(post.res.headers.allow).toBe('GET')
  })

  it('stops writing to closed clients and disposes the route', () => {
    const { routes, hub, unregister } = setup()
    const { res } = connect(routes[0]!)
    const second = connect(routes[0]!).res
    res.emit('close')
    const before = res.chunks.length
    hub.publish(['s2'])
    expect(res.chunks.length).toBe(before)
    expect(second.chunks.join('')).toContain('"sessions":["s2"]')

    hub.dispose()
    expect(second.ended).toBe(true)
    expect(unregister).toHaveBeenCalledTimes(1)
  })

  it('is a no-op without a web server', () => {
    const ctx = { get: () => undefined } as unknown as Context
    const hub = registerSharedEvents(ctx, { shared: () => [], log: LOG })
    expect(() => {
      hub.publish(['s1'])
      hub.dispose()
    }).not.toThrow()
  })
})
