import { PassThrough } from 'node:stream'
import type { IncomingMessage, ServerResponse } from 'node:http'

import type { Context } from '@deepseek-ai/cordis'
import { describe, expect, it, vi } from 'vitest'

import type { Logger } from './config'
import { registerPromptGate, type PromptGateDeps } from './prompt-gate'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

const SESSION_ID = 'session-test-1'
const PROMPT = JSON.stringify({
  type: 'client-request',
  rpcId: 'rpc-1',
  method: 'session/prompt',
  payload: { args: { request: { requestId: 'r1', sessionId: SESSION_ID, mode: 'queue', content: [] } } },
})

function request(body = PROMPT): IncomingMessage {
  const req = new PassThrough() as PassThrough & { method?: string; url?: string }
  req.method = 'POST'
  req.url = '/api/session/prompt'
  req.end(body)
  return req as unknown as IncomingMessage
}

function response() {
  const res = {
    status: 0,
    headers: {} as Record<string, string>,
    body: '',
    writeHead(status: number, headers?: Record<string, string>) {
      this.status = status
      this.headers = { ...(headers ?? {}) }
      return this
    },
    end(body?: string) {
      if (typeof body === 'string') this.body = body
    },
  }
  return res
}

function setup(overrides: Partial<PromptGateDeps> = {}) {
  let listener:
    | ((req: IncomingMessage, res: ServerResponse, next: () => Promise<void>) => Promise<void>)
    | undefined
  const ctx = {
    on(name: string, handler: typeof listener) {
      if (name === 'connection/request') listener = handler
      return () => undefined
    },
  } as unknown as Context
  const deps: PromptGateDeps = {
    isSessionShared: () => true,
    isSessionBlank: async () => true,
    loadQuota: async () => ({ tierCode: 'go', maxSessions: 1, usedSessions: 1 }),
    log: LOG,
    ...overrides,
  }
  const dispose = registerPromptGate(ctx, deps)
  if (!listener) throw new Error('listener not registered')
  return { listener, dispose }
}

async function readAll(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

describe('prompt gate', () => {
  it('blocks a blank shared prompt at the quota limit without consuming the body', async () => {
    const { listener } = setup()
    const req = request()
    const res = response()
    const next = vi.fn(async () => undefined)
    await listener(req, res as unknown as ServerResponse, next)
    expect(next).not.toHaveBeenCalled()
    expect(res.status).toBe(200)
    expect(JSON.parse(res.body)).toMatchObject({
      type: 'server-response',
      rpcId: 'rpc-1',
      result: { ok: false, error: { code: 'REMOTE_QUOTA_EXCEEDED' } },
    })
  })

  it('lets a started session through and replays the consumed prefix', async () => {
    const { listener } = setup({ isSessionBlank: async () => false })
    const req = request()
    const res = response()
    let forwarded = ''
    const next = vi.fn(async () => {
      forwarded = await readAll(req)
    })
    await listener(req, res as unknown as ServerResponse, next)
    expect(next).toHaveBeenCalledTimes(1)
    expect(forwarded).toBe(PROMPT)
    expect(res.status).toBe(0)
  })

  it('lets a blank session start below the limit', async () => {
    const { listener } = setup({
      loadQuota: async () => ({ tierCode: 'go', maxSessions: 2, usedSessions: 1 }),
    })
    const req = request()
    const res = response()
    let forwarded = ''
    const next = vi.fn(async () => {
      forwarded = await readAll(req)
    })
    await listener(req, res as unknown as ServerResponse, next)
    expect(next).toHaveBeenCalledTimes(1)
    expect(forwarded).toBe(PROMPT)
  })

  it('ignores other API paths', async () => {
    const { listener } = setup()
    const req = request()
    req.url = '/api/session/list'
    const res = response()
    const next = vi.fn(async () => undefined)
    await listener(req, res as unknown as ServerResponse, next)
    expect(next).toHaveBeenCalledTimes(1)
    expect(res.status).toBe(0)
  })
})
