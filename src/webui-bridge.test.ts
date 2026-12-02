import { createServer, type Server } from 'node:http'
import { runInNewContext } from 'node:vm'

import type { Context } from '@deepseek-ai/cordis'
import { WebSocketServer, type WebSocket as WsSocket } from 'ws'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { Logger } from './config'
import type { Tunnel } from './tunnel'
import {
  BINARY_KIND_HTTP_BODY,
  BINARY_KIND_HTTP_END,
  BINARY_KIND_WS_BINARY,
  BINARY_KIND_WS_TEXT,
  MAX_BINARY_PAYLOAD_BYTES,
  MAX_WS_MESSAGE_BYTES,
  type TunnelFrame,
} from './tunnel-protocol'
import {
  createWebUiBridge,
  filterSessionData,
  injectWebUiShim,
  MAX_JSON_RESPONSE_BYTES,
  sanitizeHeaderValue,
  type WebUiBridge,
  type WebUiBridgeDeps,
} from './webui-bridge'
import { open, openWsMessage, seal, sealWsMessage } from './webui-e2ee'
import { createWebUiKeyRegistry, type WebUiKeyRegistry } from './webui-keys'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

const PAGE_HTML =
  '<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"><title>dsh</title></head><body><div id="root" class="dsh-root">ui</div></body></html>'

const SESSION_PAYLOAD = {
  sessions: [
    { id: 'shared-1', title: 'shared' },
    { id: 'secret-1', title: 'secret' },
    { sessionId: 'secret-2', title: 'secret-2' },
  ],
  selected: 'secret-1',
  byId: {
    'shared-1': { title: 'shared' },
    'secret-1': { title: 'secret' },
  },
}

const cleanup: Array<() => Promise<void> | void> = []

afterEach(async () => {
  while (cleanup.length > 0) await cleanup.pop()!()
})

interface BridgeHarness {
  bridge: WebUiBridge
  keys: WebUiKeyRegistry
  text: TunnelFrame[]
  binary: Array<{ kind: number; streamId: number; payload: Uint8Array; more: boolean }>
  origin: string
  server: Server
  wss: WebSocketServer
  state: {
    cookie: string
    method: string
    wsCloseCode?: number
    wsUrl?: string
    requests: string[]
    shared: Set<string>
    all: string[]
  }
  statusHandlers: Set<(status: string) => void>
  sockets: WsSocket[]
}

async function createHarness(overrides: Partial<WebUiBridgeDeps> = {}): Promise<BridgeHarness> {
  const state = {
    cookie: '',
    method: '',
    wsCloseCode: undefined as number | undefined,
    wsUrl: undefined as string | undefined,
    requests: [] as string[],
    shared: new Set(['shared-1']),
    all: ['shared-1', 'secret-1', 'secret-2'],
  }
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://local')
    state.cookie = req.headers.cookie ?? ''
    state.method = req.method ?? ''
    state.requests.push(url.pathname + url.search)
    if (url.pathname === '/' && url.searchParams.get('token') === 't') {
      res.writeHead(303, {
        'set-cookie': 'dsh-auth-test=secret; Path=/; HttpOnly; Max-Age=60',
        location: './',
      })
      res.end()
      return
    }
    if (url.pathname === '/page') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(PAGE_HTML)
      return
    }
    if (url.pathname === '/big-page') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<html><head></head><body>${'x'.repeat(150 * 1024)}</body></html>`)
      return
    }
    if (url.pathname === '/sessions.json') {
      // 分两块写出，验证节点侧会先缓冲再过滤。
      const body = JSON.stringify(SESSION_PAYLOAD)
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
      res.write(body.slice(0, 30))
      res.end(body.slice(30))
      return
    }
    if (url.pathname === '/big-json') {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
      res.end(
        JSON.stringify({
          items: [{ id: 'shared-1' }, { id: 'secret-1' }],
          pad: 'x'.repeat(MAX_JSON_RESPONSE_BYTES + 1024),
        }),
      )
      return
    }
    if (url.pathname === '/echo') {
      const chunks: Buffer[] = []
      req.on('data', (chunk: Buffer) => chunks.push(chunk))
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'x-method': req.method ?? '' })
        res.end(Buffer.concat(chunks))
      })
      return
    }
    if (url.pathname === '/api/session/prompt') {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' })
      res.end(
        JSON.stringify({
          type: 'server-response',
          rpcId: 'upstream',
          result: { ok: true, value: { sessionId: 'shared-1' } },
        }),
      )
      return
    }
    res.writeHead(404, { 'content-type': 'text/plain' })
    res.end('not found')
  })
  const sockets: WsSocket[] = []
  const wss = new WebSocketServer({ server, path: '/ws' })
  wss.on('connection', (socket, request) => {
    sockets.push(socket)
    const url = new URL(request.url ?? '/ws', 'http://local')
    state.wsUrl = request.url ?? ''
    socket.on('message', (data, isBinary) => {
      socket.send(data, { binary: isBinary })
    })
    socket.on('close', (code) => {
      state.wsCloseCode = code
    })
    if (url.searchParams.get('filter') === '1') {
      socket.send(JSON.stringify(SESSION_PAYLOAD))
    }
  })

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve())
  })
  const address = server.address()
  const port = typeof address === 'object' && address ? address.port : 0
  const origin = `http://127.0.0.1:${port}`

  const text: TunnelFrame[] = []
  const binary: Array<{ kind: number; streamId: number; payload: Uint8Array; more: boolean }> = []
  const statusHandlers = new Set<(status: string) => void>()
  const tunnel = {
    status: 'online',
    async connect() {},
    disconnect() {},
    sendText(frame: TunnelFrame) {
      text.push(frame)
    },
    sendBinary(kind: number, streamId: number, payload: Uint8Array, more = false) {
      binary.push({ kind, streamId, payload, more })
    },
    onText() {
      return () => true
    },
    onBinary() {
      return () => true
    },
    onStatus(handler: (status: string) => void) {
      statusHandlers.add(handler)
      return () => statusHandlers.delete(handler)
    },
    dispose() {},
  } as unknown as Tunnel
  const services: Record<string, unknown> = {
    webServer: { getOrigin: () => origin, protocol: 'http:', host: '127.0.0.1', port },
    connection: {
      authenticatedUrl: (base: string) => `${base}?token=t`,
    },
  }
  const ctx = {
    get(name: string) {
      return services[name]
    },
  } as unknown as Context
  const keys = createWebUiKeyRegistry()
  const deps: WebUiBridgeDeps = {
    tunnel,
    log: LOG,
    keys,
    isSessionShared: (sessionId) => state.shared.has(sessionId),
    allSessionIds: () => [...state.all],
    ...overrides,
  }
  const harness: BridgeHarness = {
    bridge: createWebUiBridge(ctx, deps),
    keys,
    text,
    binary,
    origin,
    server,
    wss,
    state,
    statusHandlers,
    sockets,
  }
  cleanup.push(async () => {
    harness.bridge.stopAll()
    await new Promise<void>((resolve) => wss.close(() => resolve()))
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })
  return harness
}

function bodyOf(harness: BridgeHarness, streamId: number): string {
  return Buffer.concat(
    harness.binary
      .filter((entry) => entry.streamId === streamId && entry.kind === BINARY_KIND_HTTP_BODY)
      .map((entry) => Buffer.from(entry.payload)),
  ).toString('utf8')
}

function framesFor(harness: BridgeHarness, streamId: number, kind: number) {
  return harness.binary.filter((entry) => entry.streamId === streamId && entry.kind === kind)
}

function wsTextOf(harness: BridgeHarness, streamId: number): string {
  return Buffer.concat(
    framesFor(harness, streamId, BINARY_KIND_WS_TEXT).map((entry) => Buffer.from(entry.payload)),
  ).toString('utf8')
}

async function waitForHttp(harness: BridgeHarness, streamId: number): Promise<TunnelFrame | undefined> {
  await vi.waitFor(
    () => {
      expect(harness.text.some((frame) => frame.t === 'http.res' && frame.streamId === streamId)).toBe(true)
      expect(framesFor(harness, streamId, BINARY_KIND_HTTP_END)).toHaveLength(1)
    },
    { timeout: 5000 },
  )
  return harness.text.find((frame) => frame.t === 'http.res' && frame.streamId === streamId)
}

async function waitForWsOpen(harness: BridgeHarness, streamId: number): Promise<void> {
  await vi.waitFor(
    () => {
      expect(harness.text.some((frame) => frame.t === 'ws.ack' && frame.streamId === streamId && frame.ok === true)).toBe(true)
    },
    { timeout: 5000 },
  )
}

describe('webui bridge', () => {
  it('injects the base URL shim first in head, plus viewport/safe-area shims', () => {
    const output = injectWebUiShim(PAGE_HTML)
    expect(output).toContain(
      '<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover">',
    )
    expect(output).toContain(
      ':where(html,body,#root){height:100dvh;min-height:100%;-webkit-text-size-adjust:100%;box-sizing:border-box}',
    )
    expect(output).toContain(':where([data-composer-seat]){touch-action:none}')
    expect(output).toContain('data-gt-anchor-clone')
    expect(output).toContain('anchor-name')
    expect(output).toContain(
      ':where(body){padding-top:env(safe-area-inset-top);padding-bottom:env(safe-area-inset-bottom)}',
    )
    expect(output).toContain('@media (orientation:landscape) and (max-height:520px)')
    expect(output).toContain('env(safe-area-inset-left)')
    expect(output).toContain('--gt-vvh')
    expect(output).toContain('<div id="root" class="dsh-root">ui</div>')
    expect(output).not.toContain('content="width=device-width, initial-scale=1"')
    expect(output).toMatch(/<style data-gt-remote-webui="1">/)
    expect(output).toMatch(/<script data-gt-remote-webui="1">/)

    // 主题垫片位于 head 最前，URL 归一化垫片紧随其后并覆盖全部网络原语。
    expect(output).toContain('<script data-gt-remote-webui="theme">')
    expect(output).toContain('<script data-gt-remote-webui="base">')
    expect(output).toContain('<script data-gt-remote-webui="e2ee">')
    expect(output.indexOf('data-gt-remote-webui="theme"')).toBeLessThan(
      output.indexOf('data-gt-remote-webui="base"'),
    )
    expect(output.indexOf('data-gt-remote-webui="base"')).toBeLessThan(
      output.indexOf('<meta name="viewport"'),
    )
    // E2EE 垫片紧随 base 垫片，先于 WebUI 应用脚本执行。
    expect(output.indexOf('data-gt-remote-webui="base"')).toBeLessThan(
      output.indexOf('data-gt-remote-webui="e2ee"'),
    )
    expect(output.indexOf('data-gt-remote-webui="e2ee"')).toBeLessThan(
      output.indexOf('data-gt-remote-webui="1"'),
    )
    for (const marker of [
      'base[data-gt-remote-base]',
      'window.fetch',
      'XMLHttpRequest.prototype.open',
      'window.WebSocket',
      'window.EventSource',
      'navigator.sendBeacon',
    ]) {
      expect(output).toContain(marker)
    }

    // 幂等：重复应用不再插入第二份垫片。
    expect(injectWebUiShim(output)).toBe(output)

    const headless = injectWebUiShim('<div>bare</div>')
    expect(headless).toContain('<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover">')
    expect(headless).toContain('<div>bare</div>')
    expect(headless).toContain('data-gt-remote-webui="base"')
    expect(injectWebUiShim('')).toBe('')
  })

  it('seeds the requested session before boot and rejects unsafe ids', () => {
    const seeded = injectWebUiShim(PAGE_HTML, 'session-ui')
    expect(seeded).toContain('sessionId:"session-ui"')
    expect(injectWebUiShim(PAGE_HTML, '</script><script>alert(1)')).not.toContain('alert(1)')
    expect(injectWebUiShim(PAGE_HTML, 'bad id')).not.toContain('dsh.sessions.current')
  })

  it('resolves system theme to the mini program theme via theme param', () => {
    const html = injectWebUiShim(PAGE_HTML)
    const themeScript: string = /<script data-gt-remote-webui="theme">([\s\S]*?)<\/script>/.exec(html)?.[1] ?? ''
    expect(themeScript).toBeTruthy()

    function runTheme(search: string, hash: string, osDark: boolean) {
      const replaced: string[] = []
      const styles: string[] = []
      const native = (query: string) => ({
        matches: query.includes('dark') ? osDark : query.includes('light') ? !osDark : false,
        media: query,
      })
      const sandbox: Record<string, any> = {
        location: { search, hash, pathname: '/dsh/node-1/', href: 'https://mp.test/dsh/node-1/' },
        history: {
          replaceState: (_state: unknown, _title: string, url: string) => {
            replaced.push(url)
          },
        },
        document: {
          createElement: () => ({ setAttribute: () => undefined, appendChild: () => undefined }),
          createTextNode: (text: string) => {
            styles.push(text)
            return {}
          },
          head: { appendChild: () => undefined },
        },
      }
      sandbox.window = sandbox
      sandbox.matchMedia = native
      runInNewContext(themeScript, sandbox)
      return { sandbox, replaced, styles, native }
    }

    // 查询串 theme 优先：小程序深色 + 系统浅色 → 深色，且从 URL 移除该参数。
    {
      const { sandbox, replaced, styles } = runTheme('?ticket=t&session=s1&theme=dark', '', false)
      expect(sandbox.__gtMpTheme).toBe('dark')
      expect(sandbox.matchMedia('(prefers-color-scheme: dark)').matches).toBe(true)
      expect(sandbox.matchMedia('(prefers-color-scheme: light)').matches).toBe(false)
      expect(sandbox.matchMedia('(min-width: 100px)').matches).toBe(false)
      expect(replaced).toEqual(['/dsh/node-1/?ticket=t&session=s1'])
      expect(styles.some((css: string) => css.includes('#151517'))).toBe(true)
    }
    // 只有 theme 参数时移除后不留 `?`。
    {
      const { sandbox, replaced } = runTheme('?theme=light', '', true)
      expect(sandbox.matchMedia('(PREFERS-COLOR-SCHEME: DARK)').matches).toBe(false)
      expect(sandbox.matchMedia('(prefers-color-scheme: light)').matches).toBe(true)
      expect(replaced).toEqual(['/dsh/node-1/'])
    }
    // 兼容片段写法，且保留 E2EE 的 gt=。
    {
      const { sandbox, replaced, styles } = runTheme('?ticket=t', '#gt=a.b&gt-theme=dark', false)
      expect(sandbox.__gtMpTheme).toBe('dark')
      expect(replaced).toEqual(['/dsh/node-1/?ticket=t#gt=a.b'])
      expect(styles.some((css: string) => css.includes('#151517'))).toBe(true)
    }
    // 无参数：完全不 patch。
    {
      const { sandbox, native, replaced, styles } = runTheme('?ticket=t', '#gt=a.b', true)
      expect(sandbox.matchMedia).toBe(native)
      expect(sandbox.__gtMpTheme).toBeUndefined()
      expect(replaced).toEqual([])
      expect(styles).toEqual([])
    }
    // 非法值：完全不 patch。
    {
      const { sandbox, native } = runTheme('?theme=blue', '', true)
      expect(sandbox.matchMedia).toBe(native)
    }
  })

  it('executes the URL shim and routes root-absolute requests through the BFF prefix', () => {
    const html = injectWebUiShim(PAGE_HTML)
    const script = /<script data-gt-remote-webui="base">([\s\S]*?)<\/script>/.exec(html)?.[1]
    expect(script).toBeTruthy()
    if (!script) throw new Error('base shim is missing')

    const seen: string[] = []
    const base = { getAttribute: () => '/dsh/node-1/' }
    const originalXhrOpen = (url: string): void => {
      seen.push(`xhr:${url}`)
    }
    function FakeWebSocket(this: { url?: string }, url: string): void {
      this.url = url
      seen.push(`ws:${url}`)
    }
    const sandbox: Record<string, any> = {
      document: {
        querySelector: (selector: string) => (selector.includes('data-gt-remote-base') ? base : null),
      },
      location: {
        href: 'https://mp.example.com/dsh/node-1/',
        pathname: '/dsh/node-1/',
        host: 'mp.example.com',
      },
      URL,
      Request: class {},
      navigator: {
        sendBeacon: (url: string) => {
          seen.push(`beacon:${url}`)
          return true
        },
      },
      XMLHttpRequest: { prototype: { open: (_method: string, url: string) => originalXhrOpen(url) } },
      EventSource: FakeWebSocket,
      fetch: (input: string) => {
        seen.push(`fetch:${input}`)
        return Promise.resolve()
      },
    }
    sandbox.window = sandbox
    sandbox.WebSocket = FakeWebSocket
    runInNewContext(script, sandbox)

    void sandbox.fetch('/api/sessions')
    void sandbox.fetch('/dsh/node-1/api/sessions')
    void sandbox.fetch('//cdn.example.com/lib.js')
    void sandbox.fetch('https://mp.example.com/api/absolute')
    sandbox.navigator.sendBeacon('/beacon')
    Object.create(sandbox.XMLHttpRequest.prototype).open('GET', '/api/xhr')
    new sandbox.WebSocket('/api/ws')

    expect(seen).toEqual([
      'fetch:/dsh/node-1/api/sessions',
      'fetch:/dsh/node-1/api/sessions',
      'fetch://cdn.example.com/lib.js',
      'fetch:https://mp.example.com/dsh/node-1/api/absolute',
      'beacon:/dsh/node-1/beacon',
      'xhr:/dsh/node-1/api/xhr',
      'ws:/dsh/node-1/api/ws',
    ])
  })

  it('proxies HTTP requests with the owner cookie and injects HTML only', async () => {
    const harness = await createHarness()

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 1,
      method: 'GET',
      path: '/page',
      query: '',
      headers: { accept: ['text/html'] },
      hasBody: false,
    })
    const response = await waitForHttp(harness, 1)
    expect(response).toMatchObject({ status: 200, hasBody: true })
    const html = bodyOf(harness, 1)
    expect(html).toContain('width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover')
    expect(html).toContain('--gt-vvh')
    expect(html).toContain('data-gt-remote-webui="base"')
    expect(html).toContain('class="dsh-root"')
    expect(harness.state.cookie).toContain('dsh-auth-test=secret')

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 2,
      method: 'POST',
      path: '/echo',
      query: '',
      headers: { 'content-type': ['text/plain'] },
      hasBody: true,
    })
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 2, new Uint8Array(Buffer.from('hello ')))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 2, new Uint8Array(Buffer.from('world')))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_END, 2, new Uint8Array(0))
    const echoed = await waitForHttp(harness, 2)
    expect(echoed).toMatchObject({ status: 200, hasBody: true })
    expect(harness.state.method).toBe('POST')
    expect(bodyOf(harness, 2)).toBe('hello world')
  })

  it('blocks the first prompt on a blank shared session when the quota is full', async () => {
    const harness = await createHarness({
      sessionBlank: async () => true,
      sessionQuota: async () => ({ tierCode: 'go', maxSessions: 1, usedSessions: 1 }),
    })
    const body = JSON.stringify({
      type: 'client-request',
      rpcId: 'rpc-prompt-1',
      method: 'session/prompt',
      payload: { args: { request: { sessionId: 'shared-1', content: [] } } },
    })

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 91,
      method: 'POST',
      path: '/api/session/prompt',
      query: '',
      headers: { 'content-type': ['application/json'] },
      hasBody: true,
    })
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 91, new Uint8Array(Buffer.from(body)))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_END, 91, new Uint8Array(0))

    const response = await waitForHttp(harness, 91)
    expect(response).toMatchObject({ status: 200, hasBody: true })
    const parsed = JSON.parse(bodyOf(harness, 91))
    expect(parsed).toMatchObject({
      type: 'server-response',
      rpcId: 'rpc-prompt-1',
      result: { ok: false, error: { code: 'REMOTE_QUOTA_EXCEEDED' } },
    })
    expect(parsed.result.error.message).toContain('1 个')
    // 被拦截的首发没有到达宿主 WebServer。
    expect(harness.state.requests).not.toContain('/api/session/prompt')
  })

  it('allows a blank shared session to start below the quota', async () => {
    const harness = await createHarness({
      sessionBlank: async () => true,
      sessionQuota: async () => ({ tierCode: 'go', maxSessions: 1, usedSessions: 0 }),
    })
    const body = JSON.stringify({
      type: 'client-request',
      rpcId: 'rpc-prompt-2',
      method: 'session/prompt',
      payload: { args: { request: { sessionId: 'shared-1', content: [] } } },
    })

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 92,
      method: 'POST',
      path: '/api/session/prompt',
      query: '',
      headers: { 'content-type': ['application/json'] },
      hasBody: true,
    })
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 92, new Uint8Array(Buffer.from(body)))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_END, 92, new Uint8Array(0))

    const response = await waitForHttp(harness, 92)
    expect(response).toMatchObject({ status: 200 })
    expect(harness.state.requests).toContain('/api/session/prompt')
    expect(JSON.parse(bodyOf(harness, 92))).toMatchObject({ result: { ok: true } })
  })

  it('allows an already started session to continue when the quota is full', async () => {
    const harness = await createHarness({
      sessionBlank: async () => false,
      sessionQuota: async () => ({ tierCode: 'go', maxSessions: 1, usedSessions: 1 }),
    })
    const body = JSON.stringify({
      type: 'client-request',
      rpcId: 'rpc-prompt-3',
      method: 'session/prompt',
      payload: { args: { request: { sessionId: 'shared-1', content: [] } } },
    })

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 93,
      method: 'POST',
      path: '/api/session/prompt',
      query: '',
      headers: { 'content-type': ['application/json'] },
      hasBody: true,
    })
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 93, new Uint8Array(Buffer.from(body)))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_END, 93, new Uint8Array(0))

    await waitForHttp(harness, 93)
    expect(harness.state.requests).toContain('/api/session/prompt')
  })

  it('fails open when the quota lookup fails', async () => {
    const harness = await createHarness({
      sessionBlank: async () => true,
      sessionQuota: async () => {
        throw new Error('quota unavailable')
      },
    })
    const body = JSON.stringify({
      type: 'client-request',
      rpcId: 'rpc-prompt-4',
      method: 'session/prompt',
      payload: { args: { request: { sessionId: 'shared-1', content: [] } } },
    })

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 94,
      method: 'POST',
      path: '/api/session/prompt',
      query: '',
      headers: { 'content-type': ['application/json'] },
      hasBody: true,
    })
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 94, new Uint8Array(Buffer.from(body)))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_END, 94, new Uint8Array(0))

    await waitForHttp(harness, 94)
    expect(harness.state.requests).toContain('/api/session/prompt')
  })

  it('encrypts the prompt quota rejection for E2EE clients', async () => {
    const harness = await createHarness({
      sessionBlank: async () => true,
      sessionQuota: async () => ({ tierCode: 'go', maxSessions: 1, usedSessions: 1 }),
    })
    const entry = harness.keys.issue('mp-test')
    if (!entry) throw new Error('key issue failed')
    const body = JSON.stringify({
      type: 'client-request',
      rpcId: 'rpc-prompt-5',
      method: 'session/prompt',
      payload: { args: { request: { sessionId: 'shared-1', content: [] } } },
    })

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 95,
      method: 'POST',
      path: '/api/session/prompt',
      query: '',
      headers: {
        'x-gt-webui': [entry.webuiId],
        'x-gt-enc': ['1'],
        'content-type': ['application/json'],
      },
      hasBody: true,
    })
    const sealed = seal(entry.key, new TextEncoder().encode(body))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 95, sealed)
    harness.bridge.handleBinary(BINARY_KIND_HTTP_END, 95, new Uint8Array(0))

    const response = await waitForHttp(harness, 95)
    const headers = (response as unknown as { headers: Record<string, string[]> }).headers
    expect(headers['x-gt-enc']).toEqual(['1'])
    const ciphertext = Buffer.concat(
      framesFor(harness, 95, BINARY_KIND_HTTP_BODY).map((frame) => Buffer.from(frame.payload)),
    )
    const parsed = JSON.parse(Buffer.from(open(entry.key, ciphertext)).toString('utf8'))
    expect(parsed).toMatchObject({
      rpcId: 'rpc-prompt-5',
      result: { ok: false, error: { code: 'REMOTE_QUOTA_EXCEEDED' } },
    })
  })

  it('rejects HTTP path or query containing a known non-shared session id', async () => {
    const harness = await createHarness()

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 21,
      method: 'GET',
      path: '/sessions/secret-1',
      query: '',
      headers: {},
      hasBody: false,
    })
    const pathResponse = await waitForHttp(harness, 21)
    expect(pathResponse).toMatchObject({ status: 403, hasBody: true })
    expect(JSON.parse(bodyOf(harness, 21))).toMatchObject({
      error: { code: 'DSH_SESSION_NOT_SHARED' },
    })

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 22,
      method: 'GET',
      path: '/page',
      query: 'session=secret-2',
      headers: {},
      hasBody: false,
    })
    const queryResponse = await waitForHttp(harness, 22)
    expect(queryResponse).toMatchObject({ status: 403 })
    // 被拒绝的请求没有到达本机 WebServer。
    expect(harness.state.requests.some((value) => value.includes('secret-2'))).toBe(false)
  })

  it('filters known non-shared sessions from JSON HTTP responses', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({
      t: 'http.req',
      streamId: 31,
      method: 'GET',
      path: '/sessions.json',
      query: '',
      headers: { accept: ['application/json'] },
      hasBody: false,
    })
    const response = await waitForHttp(harness, 31)
    expect(response).toMatchObject({ status: 200, hasBody: true })
    const body = bodyOf(harness, 31)
    const parsed = JSON.parse(body)
    expect(parsed.sessions).toEqual([{ id: 'shared-1', title: 'shared' }])
    expect(parsed.byId).toEqual({ 'shared-1': { title: 'shared' } })
    // 字符串值不做递归扫描，只删除会话数组/对象键。
    expect(parsed.selected).toBe('secret-1')
    const headers = (response as unknown as { headers: Record<string, string[]> }).headers
    expect(headers['content-length']).toEqual([String(Buffer.byteLength(body))])
  })

  it('streams JSON responses unchanged when they exceed the buffer cap', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({
      t: 'http.req',
      streamId: 32,
      method: 'GET',
      path: '/big-json',
      query: '',
      headers: { accept: ['application/json'] },
      hasBody: false,
    })
    await waitForHttp(harness, 32)
    const body = bodyOf(harness, 32)
    expect(body.length).toBeGreaterThan(MAX_JSON_RESPONSE_BYTES)
    const parsed = JSON.parse(body)
    expect(parsed.items).toEqual([{ id: 'shared-1' }, { id: 'secret-1' }])
  })

  it('routes binary frames for HTTP bodies and WebSocket text/binary messages', async () => {
    const harness = await createHarness()

    harness.bridge.handleText({ t: 'ws.open', streamId: 7, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 7)

    harness.bridge.handleBinary(BINARY_KIND_WS_TEXT, 7, new Uint8Array(Buffer.from('ping')))
    await vi.waitFor(
      () => {
        expect(wsTextOf(harness, 7)).toBe('ping')
      },
      { timeout: 3000 },
    )

    harness.bridge.handleBinary(BINARY_KIND_WS_BINARY, 7, new Uint8Array([1, 2, 3, 4]))
    await vi.waitFor(
      () => {
        const echoed = framesFor(harness, 7, BINARY_KIND_WS_BINARY)
        expect(echoed).toHaveLength(1)
        expect([...echoed[0].payload]).toEqual([1, 2, 3, 4])
      },
      { timeout: 3000 },
    )

    // 未知 streamId 的二进制帧必须被静默丢弃。
    harness.bridge.handleBinary(BINARY_KIND_WS_TEXT, 999, new Uint8Array([9]))
    harness.bridge.handleText({ t: 'http.abort', streamId: 999 })

    harness.bridge.handleText({ t: 'ws.close', streamId: 7, code: 1000, reason: 'bye' })
    await vi.waitFor(() => expect(harness.state.wsCloseCode).toBe(1000), { timeout: 3000 })
  })

  it('rejects WebSocket opens and messages for known non-shared sessions', async () => {
    const harness = await createHarness()

    harness.bridge.handleText({
      t: 'ws.open',
      streamId: 41,
      path: '/ws',
      query: 'session=secret-1',
      headers: {},
    })
    await vi.waitFor(
      () => {
        expect(
          harness.text.some(
            (frame) =>
              frame.t === 'ws.ack' &&
              frame.streamId === 41 &&
              frame.ok === false &&
              frame.error === 'DSH_SESSION_NOT_SHARED',
          ),
        ).toBe(true)
      },
      { timeout: 3000 },
    )

    harness.bridge.handleText({ t: 'ws.open', streamId: 42, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 42)
    harness.bridge.handleBinary(
      BINARY_KIND_WS_TEXT,
      42,
      new Uint8Array(Buffer.from(JSON.stringify({ action: 'open', sessionId: 'secret-1' }))),
    )
    await vi.waitFor(
      () => {
        expect(
          harness.text.some((frame) => frame.t === 'ws.close' && frame.streamId === 42 && frame.code === 1008),
        ).toBe(true)
      },
      { timeout: 3000 },
    )
    expect(wsTextOf(harness, 42)).not.toContain('secret-1')
  })

  it('filters known non-shared sessions from WebSocket JSON text', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({
      t: 'ws.open',
      streamId: 43,
      path: '/ws',
      query: 'filter=1',
      headers: {},
    })
    await waitForWsOpen(harness, 43)
    await vi.waitFor(
      () => {
        expect(wsTextOf(harness, 43).length).toBeGreaterThan(0)
      },
      { timeout: 3000 },
    )
    const parsed = JSON.parse(wsTextOf(harness, 43))
    expect(parsed.sessions).toEqual([{ id: 'shared-1', title: 'shared' }])
    expect(parsed.byId).toEqual({ 'shared-1': { title: 'shared' } })
  })

  it('drops filtered event frames and replays them when sessions get shared', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({
      t: 'ws.open',
      streamId: 51,
      path: '/ws',
      query: '',
      headers: {},
    })
    await waitForWsOpen(harness, 51)
    // 浏览器在 mux 上打开 $events 流，插件据此补发事件。
    harness.bridge.handleBinary(
      BINARY_KIND_WS_TEXT,
      51,
      new Uint8Array(Buffer.from(JSON.stringify({ type: 'open', streamId: 'ev-1', endpoint: '$events' }))),
    )
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))

    const added = {
      type: 'item',
      streamId: 'ev-1',
      value: { type: 'emit', event: 'api-session/added', args: [{ sessionId: 'secret-1', title: 'secret' }] },
    }
    harness.sockets[0]!.send(JSON.stringify(added))
    // 参数被过滤空的事件帧整帧丢弃：空参数会让 DSH 客户端监听器崩溃。
    await new Promise((resolve) => setTimeout(resolve, 200))
    const frames = () =>
      framesFor(harness, 51, BINARY_KIND_WS_TEXT)
        .map((entry) => Buffer.from(entry.payload).toString('utf8'))
        .filter((text) => text.includes('api-session/'))
    expect(frames()).toHaveLength(0)

    // 真实链路里 sessionBridge 先把会话加入共享集合，再回调补发事件。
    harness.state.shared.add('secret-1')
    harness.bridge.notifySessionShared('secret-1', true)
    await vi.waitFor(() => expect(frames()).toHaveLength(1), { timeout: 3000 })
    expect(JSON.parse(frames()[0]!)).toEqual(added)

    harness.state.shared.delete('secret-1')
    harness.bridge.notifySessionShared('secret-1', false)
    await vi.waitFor(() => expect(frames()).toHaveLength(2), { timeout: 3000 })
    expect(JSON.parse(frames()[1]!)).toEqual({
      type: 'item',
      streamId: 'ev-1',
      value: { type: 'emit', event: 'api-session/removed', args: ['secret-1'] },
    })
  })

  it('replays the current host summary when sharing instead of the cached event payload', async () => {
    const fresh = { sessionId: 'secret-1', title: 'renamed later', running: true, updatedAt: 42 }
    const harness = await createHarness({ sessionSummary: async () => fresh })
    harness.bridge.handleText({ t: 'ws.open', streamId: 53, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 53)
    harness.bridge.handleBinary(
      BINARY_KIND_WS_TEXT,
      53,
      new Uint8Array(Buffer.from(JSON.stringify({ type: 'open', streamId: 'ev-2', endpoint: '$events' }))),
    )
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))
    const stale = {
      type: 'item',
      streamId: 'ev-2',
      value: { type: 'emit', event: 'api-session/added', args: [{ sessionId: 'secret-1', title: 'secret' }] },
    }
    harness.sockets[0]!.send(JSON.stringify(stale))
    await new Promise((resolve) => setTimeout(resolve, 200))

    harness.state.shared.add('secret-1')
    harness.bridge.notifySessionShared('secret-1', true)
    await vi.waitFor(
      () => {
        const texts = framesFor(harness, 53, BINARY_KIND_WS_TEXT)
          .map((entry) => Buffer.from(entry.payload).toString('utf8'))
          .filter((text) => text.includes('api-session/added'))
        expect(texts).toHaveLength(1)
        expect(JSON.parse(texts[0]!)).toEqual({
          type: 'item',
          streamId: 'ev-2',
          value: { type: 'emit', event: 'api-session/added', args: [fresh] },
        })
      },
      { timeout: 3000 },
    )
  })

  it('falls back to the cached event payload when the host summary is unavailable', async () => {
    const harness = await createHarness({ sessionSummary: async () => null })
    harness.bridge.handleText({ t: 'ws.open', streamId: 54, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 54)
    harness.bridge.handleBinary(
      BINARY_KIND_WS_TEXT,
      54,
      new Uint8Array(Buffer.from(JSON.stringify({ type: 'open', streamId: 'ev-3', endpoint: '$events' }))),
    )
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))
    const added = {
      type: 'item',
      streamId: 'ev-3',
      value: { type: 'emit', event: 'api-session/added', args: [{ sessionId: 'secret-1', title: 'secret' }] },
    }
    harness.sockets[0]!.send(JSON.stringify(added))
    await new Promise((resolve) => setTimeout(resolve, 200))

    harness.state.shared.add('secret-1')
    harness.bridge.notifySessionShared('secret-1', true)
    await vi.waitFor(
      () => {
        const texts = framesFor(harness, 54, BINARY_KIND_WS_TEXT)
          .map((entry) => Buffer.from(entry.payload).toString('utf8'))
          .filter((text) => text.includes('api-session/added'))
        expect(texts).toHaveLength(1)
        expect(JSON.parse(texts[0]!)).toEqual(added)
      },
      { timeout: 3000 },
    )
  })

  it('does not replay added when the session is unshared again before the summary resolves', async () => {
    let release: ((value: unknown) => void) | undefined
    const pending = new Promise((resolve) => {
      release = resolve
    })
    const harness = await createHarness({ sessionSummary: () => pending as Promise<unknown> })
    harness.bridge.handleText({ t: 'ws.open', streamId: 55, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 55)
    harness.bridge.handleBinary(
      BINARY_KIND_WS_TEXT,
      55,
      new Uint8Array(Buffer.from(JSON.stringify({ type: 'open', streamId: 'ev-4', endpoint: '$events' }))),
    )
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))
    harness.state.shared.add('secret-1')
    harness.bridge.notifySessionShared('secret-1', true)
    harness.state.shared.delete('secret-1')
    release?.({ sessionId: 'secret-1', title: 'late' })
    await new Promise((resolve) => setTimeout(resolve, 200))
    const texts = framesFor(harness, 55, BINARY_KIND_WS_TEXT)
      .map((entry) => Buffer.from(entry.payload).toString('utf8'))
      .filter((text) => text.includes('api-session/added'))
    expect(texts).toHaveLength(0)
  })

  it('seals replayed session events for E2EE WebUI streams', async () => {
    const harness = await createHarness()
    const entry = harness.keys.issue('mp-test')
    if (!entry) throw new Error('key issue failed')
    harness.bridge.handleText({
      t: 'ws.open',
      streamId: 56,
      path: '/ws',
      query: `gt_webui=${entry.webuiId}&gt_enc=1`,
      headers: {},
    })
    await waitForWsOpen(harness, 56)
    // 远端浏览器在加密 WS 上打开 $events 流（文本帧加密后为二进制隧道帧）。
    harness.bridge.handleBinary(
      BINARY_KIND_WS_BINARY,
      56,
      sealWsMessage(
        entry.key,
        0,
        new TextEncoder().encode(JSON.stringify({ type: 'open', streamId: 'ev-5', endpoint: '$events' })),
      ),
    )
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))

    const added = {
      type: 'item',
      streamId: 'ev-5',
      value: { type: 'emit', event: 'api-session/added', args: [{ sessionId: 'secret-1', title: 'secret' }] },
    }
    // 上游 socket 是明文；参数被过滤空后整帧丢弃并缓存摘要。
    harness.sockets[0]!.send(JSON.stringify(added))
    await new Promise((resolve) => setTimeout(resolve, 200))

    harness.state.shared.add('secret-1')
    harness.bridge.notifySessionShared('secret-1', true)
    const decode = () =>
      framesFor(harness, 56, BINARY_KIND_WS_BINARY).flatMap((frame) => {
        try {
          const opened = openWsMessage(entry.key, frame.payload)
          return [JSON.parse(Buffer.from(opened.payload).toString('utf8')) as unknown]
        } catch {
          return []
        }
      })
    await vi.waitFor(
      () => {
        expect(
          decode().some(
            (value) =>
              (value as { type?: string; value?: { event?: string } }).type === 'item' &&
              (value as { value?: { event?: string } }).value?.event === 'api-session/added',
          ),
        ).toBe(true)
      },
      { timeout: 3000 },
    )
    expect(decode().find((value) => (value as { type?: string }).type === 'item')).toEqual(added)
  })

  it('replays the workspace upsert so shared sessions regroup under their workspace', async () => {
    const harness = await createHarness({ sessionSummary: async () => null })
    harness.bridge.handleText({ t: 'ws.open', streamId: 57, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 57)
    // 远端浏览器打开 workspace/follow 流。
    harness.bridge.handleBinary(
      BINARY_KIND_WS_TEXT,
      57,
      new Uint8Array(
        Buffer.from(JSON.stringify({ type: 'open', streamId: 'wf-1', endpoint: 'workspace/follow' })),
      ),
    )
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))
    const upsert = {
      type: 'item',
      streamId: 'wf-1',
      value: {
        type: 'upsert',
        workspace: {
          workspaceId: 'w1',
          path: '/x',
          title: 'x',
          sessionIds: ['shared-1', 'secret-1'],
        },
      },
    }
    harness.sockets[0]!.send(JSON.stringify(upsert))
    const upserts = () =>
      framesFor(harness, 57, BINARY_KIND_WS_TEXT)
        .map((entry) => Buffer.from(entry.payload).toString('utf8'))
        .filter((entry) => entry.includes('"upsert"'))
        .map((entry) => JSON.parse(entry) as { value: { workspace: { sessionIds: string[] } } })
    // 未共享会话先被过滤掉。
    await vi.waitFor(
      () => {
        expect(upserts()).toHaveLength(1)
        expect(upserts()[0]!.value.workspace.sessionIds).toEqual(['shared-1'])
      },
      { timeout: 3000 },
    )

    harness.state.shared.add('secret-1')
    harness.bridge.notifySessionShared('secret-1', true)
    // 共享后补发工作区 upsert，把会话放回对应工作区分组。
    await vi.waitFor(
      () => {
        const frames = upserts()
        expect(frames.length).toBeGreaterThanOrEqual(2)
        expect(frames.at(-1)!.value.workspace.sessionIds).toEqual(['shared-1', 'secret-1'])
      },
      { timeout: 3000 },
    )
  })

  it('recovers workspace membership from the follow baseline when sharing', async () => {
    const harness = await createHarness({ sessionSummary: async () => null })
    harness.bridge.handleText({ t: 'ws.open', streamId: 58, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 58)
    harness.bridge.handleBinary(
      BINARY_KIND_WS_TEXT,
      58,
      new Uint8Array(
        Buffer.from(JSON.stringify({ type: 'open', streamId: 'wf-2', endpoint: 'workspace/follow' })),
      ),
    )
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))
    // WebUI 打开时的基线：workspace.sessionIds 里混有未共享会话，会被过滤。
    harness.sockets[0]!.send(
      JSON.stringify({
        type: 'item',
        streamId: 'wf-2',
        value: {
          type: 'baseline',
          value: {
            items: [
              {
                workspaceId: 'w1',
                path: '/x',
                title: 'x',
                sessionIds: ['shared-1', 'secret-1'],
              },
            ],
            archivedSessionIds: [],
            pinnedSessionIds: [],
          },
        },
      }),
    )
    const upserts = () =>
      framesFor(harness, 58, BINARY_KIND_WS_TEXT)
        .map((entry) => Buffer.from(entry.payload).toString('utf8'))
        .filter((entry) => entry.includes('"upsert"'))
        .map((entry) => JSON.parse(entry) as { value: { workspace: { sessionIds: string[] } } })

    // 基线先被过滤转发（此时 secret-1 未共享），插件同时缓存了原始工作区视图。
    await vi.waitFor(
      () => {
        const baseline = framesFor(harness, 58, BINARY_KIND_WS_TEXT)
          .map((entry) => Buffer.from(entry.payload).toString('utf8'))
          .filter((entry) => entry.includes('"baseline"'))
        expect(baseline).toHaveLength(1)
        expect(baseline[0]).toContain('"sessionIds":["shared-1"]')
      },
      { timeout: 3000 },
    )

    harness.state.shared.add('secret-1')
    harness.bridge.notifySessionShared('secret-1', true)
    await vi.waitFor(
      () => {
        expect(upserts()).toHaveLength(1)
        expect(upserts()[0]!.value.workspace.sessionIds).toEqual(['shared-1', 'secret-1'])
      },
      { timeout: 3000 },
    )
  })

  it('forwards shared-session event frames unchanged', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({ t: 'ws.open', streamId: 52, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 52)
    await vi.waitFor(() => expect(harness.sockets).toHaveLength(1))
    const added = {
      type: 'item',
      streamId: 'ev-1',
      value: { type: 'emit', event: 'api-session/added', args: [{ sessionId: 'shared-1', title: 'shared' }] },
    }
    harness.sockets[0]!.send(JSON.stringify(added))
    await vi.waitFor(
      () => {
        const texts = framesFor(harness, 52, BINARY_KIND_WS_TEXT)
          .map((entry) => Buffer.from(entry.payload).toString('utf8'))
          .filter((text) => text.includes('api-session/added'))
        expect(texts).toHaveLength(1)
        expect(JSON.parse(texts[0]!)).toEqual(added)
      },
      { timeout: 3000 },
    )
  })

  it('fragments and reassembles WebSocket messages larger than the 64 KiB frame limit', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({ t: 'ws.open', streamId: 9, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 9)

    const message = Buffer.alloc(150 * 1024)
    for (let index = 0; index < message.length; index += 1) message[index] = 97 + (index % 26)
    const cut = MAX_BINARY_PAYLOAD_BYTES
    harness.bridge.handleBinary(BINARY_KIND_WS_TEXT, 9, new Uint8Array(message.subarray(0, cut)), true)
    harness.bridge.handleBinary(BINARY_KIND_WS_TEXT, 9, new Uint8Array(message.subarray(cut)), false)

    await vi.waitFor(
      () => {
        const frames = framesFor(harness, 9, BINARY_KIND_WS_TEXT)
        expect(frames.some((frame) => !frame.more)).toBe(true)
      },
      { timeout: 3000 },
    )
    const frames = framesFor(harness, 9, BINARY_KIND_WS_TEXT)
    expect(frames.length).toBeGreaterThan(1)
    expect(frames.slice(0, -1).every((frame) => frame.more)).toBe(true)
    expect(frames[frames.length - 1]?.more).toBe(false)
    expect(Buffer.concat(frames.map((frame) => Buffer.from(frame.payload))).equals(message)).toBe(true)
  })

  it('fragments HTTP bodies larger than the 64 KiB frame limit', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({
      t: 'http.req',
      streamId: 11,
      method: 'GET',
      path: '/big-page',
      query: '',
      headers: {},
      hasBody: false,
    })
    await waitForHttp(harness, 11)
    const frames = framesFor(harness, 11, BINARY_KIND_HTTP_BODY)
    expect(frames.length).toBeGreaterThan(1)
    for (const frame of frames) {
      expect(frame.payload.byteLength).toBeLessThanOrEqual(MAX_BINARY_PAYLOAD_BYTES)
    }
    const html = bodyOf(harness, 11)
    expect(html).toContain('<body>')
    expect(html.length).toBeGreaterThan(150 * 1024)
  })

  it('closes the WebSocket with 1009 when a reassembled message exceeds the 16 MiB cap', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({ t: 'ws.open', streamId: 12, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 12)

    harness.bridge.handleBinary(BINARY_KIND_WS_TEXT, 12, new Uint8Array(MAX_WS_MESSAGE_BYTES + 1))
    await vi.waitFor(
      () => {
        expect(
          harness.text.some((frame) => frame.t === 'ws.close' && frame.streamId === 12 && frame.code === 1009),
        ).toBe(true)
      },
      { timeout: 3000 },
    )
  })

  it('cleans active streams on stopAll', async () => {
    const harness = await createHarness()
    harness.bridge.handleText({ t: 'ws.open', streamId: 51, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 51)

    harness.bridge.stopAll()
    harness.bridge.handleBinary(BINARY_KIND_WS_TEXT, 51, new Uint8Array(Buffer.from('dropped')))
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(framesFor(harness, 51, BINARY_KIND_WS_TEXT)).toHaveLength(0)
  })

  it('reports upstream failures when webServer/connection are unavailable', async () => {
    const ctx = { get: () => undefined } as unknown as Context
    const deps: WebUiBridgeDeps = {
      tunnel: {
        sendText() {},
        sendBinary() {},
        onStatus() {
          return () => true
        },
      } as unknown as Tunnel,
      log: LOG,
      keys: createWebUiKeyRegistry(),
      isSessionShared: () => false,
      allSessionIds: () => [],
    }
    const text: TunnelFrame[] = []
    deps.tunnel.sendText = (frame: TunnelFrame) => {
      text.push(frame)
    }
    const bridge = createWebUiBridge(ctx, deps)
    bridge.handleText({
      t: 'http.req',
      streamId: 5,
      method: 'GET',
      path: '/page',
      query: '',
      headers: {},
      hasBody: false,
    })
    await vi.waitFor(
      () => {
        expect(text.some((frame) => frame.t === 'http.abort' && frame.streamId === 5)).toBe(true)
      },
      { timeout: 3000 },
    )
    bridge.stopAll()
  })

  it('cleans streams when the tunnel goes offline', async () => {
    const harness = await createHarness()
    expect(harness.statusHandlers.size).toBe(1)

    harness.bridge.handleText({ t: 'ws.open', streamId: 8, path: '/ws', query: '', headers: {} })
    await waitForWsOpen(harness, 8)
    for (const handler of harness.statusHandlers) handler('offline')
    harness.bridge.handleBinary(BINARY_KIND_WS_TEXT, 8, new Uint8Array(Buffer.from('dropped')))
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(framesFor(harness, 8, BINARY_KIND_WS_TEXT)).toHaveLength(0)
  })

  it('decrypts E2EE request bodies and encrypts responses', async () => {
    const harness = await createHarness()
    const entry = harness.keys.issue('mp-test')
    if (!entry) throw new Error('key issue failed')

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 61,
      method: 'POST',
      path: '/echo',
      query: '',
      headers: { 'x-gt-webui': [entry.webuiId], 'x-gt-enc': ['1'], 'content-type': ['text/plain'] },
      hasBody: true,
    })
    const sealed = seal(entry.key, new TextEncoder().encode('hello e2ee'))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 61, sealed.subarray(0, 10))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_BODY, 61, sealed.subarray(10))
    harness.bridge.handleBinary(BINARY_KIND_HTTP_END, 61, new Uint8Array(0))

    const response = await waitForHttp(harness, 61)
    expect(response).toMatchObject({ status: 200, hasBody: true })
    const headers = (response as unknown as { headers: Record<string, string[]> }).headers
    expect(headers['x-gt-enc']).toEqual(['1'])
    expect(headers['content-length']).toBeUndefined()
    expect(headers['x-gt-webui']).toBeUndefined()
    const ciphertext = Buffer.concat(
      framesFor(harness, 61, BINARY_KIND_HTTP_BODY).map((frame) => Buffer.from(frame.payload)),
    )
    expect(Buffer.from(open(entry.key, ciphertext)).toString('utf8')).toBe('hello e2ee')
  })

  it('encrypts GET responses while still filtering non-shared sessions', async () => {
    const harness = await createHarness()
    const entry = harness.keys.issue('mp-test')
    if (!entry) throw new Error('key issue failed')
    harness.bridge.handleText({
      t: 'http.req',
      streamId: 62,
      method: 'GET',
      path: '/sessions.json',
      query: '',
      headers: { 'x-gt-webui': [entry.webuiId], 'x-gt-enc': ['1'] },
      hasBody: false,
    })
    const response = await waitForHttp(harness, 62)
    const headers = (response as unknown as { headers: Record<string, string[]> }).headers
    expect(headers['x-gt-enc']).toEqual(['1'])
    const ciphertext = Buffer.concat(
      framesFor(harness, 62, BINARY_KIND_HTTP_BODY).map((frame) => Buffer.from(frame.payload)),
    )
    const parsed = JSON.parse(Buffer.from(open(entry.key, ciphertext)).toString('utf8'))
    expect(parsed.sessions).toEqual([{ id: 'shared-1', title: 'shared' }])
    expect(parsed.byId).toEqual({ 'shared-1': { title: 'shared' } })
  })

  it('rejects HTTP and WS requests whose webui key is missing or expired', async () => {
    const harness = await createHarness()

    harness.bridge.handleText({
      t: 'http.req',
      streamId: 63,
      method: 'GET',
      path: '/page',
      query: '',
      headers: { 'x-gt-webui': ['missing-key'] },
      hasBody: false,
    })
    const response = await waitForHttp(harness, 63)
    expect(response).toMatchObject({ status: 403 })
    expect(JSON.parse(bodyOf(harness, 63))).toMatchObject({
      error: { code: 'REMOTE_WEBUI_KEY_INVALID' },
    })

    harness.bridge.handleText({
      t: 'ws.open',
      streamId: 64,
      path: '/ws',
      query: 'gt_webui=missing-key&gt_enc=1',
      headers: {},
    })
    await vi.waitFor(
      () => {
        expect(
          harness.text.some(
            (frame) =>
              frame.t === 'ws.ack' &&
              frame.streamId === 64 &&
              frame.ok === false &&
              frame.error === 'REMOTE_WEBUI_KEY_INVALID',
          ),
        ).toBe(true)
        expect(
          harness.text.some(
            (frame) => frame.t === 'ws.close' && frame.streamId === 64 && frame.code === 1008,
          ),
        ).toBe(true)
      },
      { timeout: 3000 },
    )
  })

  it('encrypts and decrypts WebSocket messages and strips E2EE query params upstream', async () => {
    const harness = await createHarness()
    const entry = harness.keys.issue('mp-test')
    if (!entry) throw new Error('key issue failed')
    harness.bridge.handleText({
      t: 'ws.open',
      streamId: 65,
      path: '/ws',
      query: `gt_webui=${entry.webuiId}&gt_enc=1`,
      headers: {},
    })
    await waitForWsOpen(harness, 65)
    expect(harness.state.wsUrl ?? '').not.toContain('gt_webui')
    expect(harness.state.wsUrl ?? '').not.toContain('gt_enc')

    harness.bridge.handleBinary(
      BINARY_KIND_WS_BINARY,
      65,
      sealWsMessage(entry.key, 0, new TextEncoder().encode('ping')),
    )
    await vi.waitFor(
      () => {
        expect(framesFor(harness, 65, BINARY_KIND_WS_BINARY)).toHaveLength(1)
      },
      { timeout: 3000 },
    )
    const outbound = framesFor(harness, 65, BINARY_KIND_WS_BINARY)[0].payload
    const opened = openWsMessage(entry.key, outbound)
    expect(opened.type).toBe(0)
    expect(Buffer.from(opened.payload).toString('utf8')).toBe('ping')
  })

  it('closes an E2EE WebSocket once its key is revoked', async () => {
    const harness = await createHarness()
    const entry = harness.keys.issue('mp-test')
    if (!entry) throw new Error('key issue failed')
    harness.bridge.handleText({
      t: 'ws.open',
      streamId: 66,
      path: '/ws',
      query: `gt_webui=${entry.webuiId}`,
      headers: {},
    })
    await waitForWsOpen(harness, 66)
    harness.keys.revoke(entry.webuiId)
    harness.bridge.handleBinary(
      BINARY_KIND_WS_BINARY,
      66,
      sealWsMessage(entry.key, 0, new TextEncoder().encode('after-revoke')),
    )
    await vi.waitFor(
      () => {
        expect(
          harness.text.some(
            (frame) => frame.t === 'ws.close' && frame.streamId === 66 && frame.code === 1008,
          ),
        ).toBe(true)
      },
      { timeout: 3000 },
    )
  })
})

describe('sanitizeHeaderValue', () => {
  it('drops Latin-1-incompatible values such as the WeChat DevTools UA', () => {
    expect(sanitizeHeaderValue('Mozilla/5.0 (Macintosh)')).toBe('Mozilla/5.0 (Macintosh)')
    expect(sanitizeHeaderValue('微信开发者工具/2.02')).toBeUndefined()
    expect(sanitizeHeaderValue(['ok', '微信开发者工具/2.02'])).toEqual(['ok'])
    expect(sanitizeHeaderValue(['微信开发者工具/2.02'])).toBeUndefined()
    expect(sanitizeHeaderValue('line\nbreak')).toBeUndefined()
  })
})

describe('filterSessionData', () => {
  it('removes blocked array entries, object keys and recurses without touching other values', () => {
    const blocked = new Set(['secret-1', 'secret-2'])
    const result = filterSessionData(
      {
        sessions: [
          { id: 'shared-1', nested: [{ id: 'secret-2' }] },
          { id: 'secret-1' },
          { sessionId: 'secret-2' },
        ],
        byId: { 'shared-1': { ok: true }, 'secret-1': { ok: false } },
        label: 'secret-1',
      },
      blocked,
    )
    expect(result.changed).toBe(true)
    expect(result.value).toEqual({
      sessions: [{ id: 'shared-1', nested: [] }],
      byId: { 'shared-1': { ok: true } },
      label: 'secret-1',
    })

    const untouched = { sessions: [{ id: 'shared-1' }] }
    expect(filterSessionData(untouched, blocked)).toEqual({ value: untouched, changed: false })
  })

  it('filters every non-shared session id by predicate, including unknown ids', () => {
    const value = {
      result: { value: { items: [{ sessionId: 'session-shared' }, { sessionId: 'session-other' }] } },
      workspace: { sessionIds: ['session-shared', 'session-other'], archivedSessionIds: ['session-other'] },
      projections: { 'session-shared': { ok: true }, 'session-other': { ok: false } },
      models: [{ id: 'model-1', title: 'keep' }],
    }
    const result = filterSessionData(value, new Set(), (id) => id === 'session-shared')
    expect(result.changed).toBe(true)
    expect(result.value).toEqual({
      result: { value: { items: [{ sessionId: 'session-shared' }] } },
      workspace: { sessionIds: ['session-shared'], archivedSessionIds: [] },
      projections: { 'session-shared': { ok: true } },
      models: [{ id: 'model-1', title: 'keep' }],
    })
  })
})
