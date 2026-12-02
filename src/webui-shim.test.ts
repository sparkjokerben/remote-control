import { webcrypto } from 'node:crypto'
import { runInNewContext } from 'node:vm'

import { describe, expect, it } from 'vitest'

import { open, openWsMessage, seal, sealWsMessage } from './webui-e2ee'
import { WEBUI_E2EE_SHIM_JS } from './webui-shim'

const WEBUI_ID = Buffer.alloc(16, 3).toString('base64url')
const KEY = Buffer.alloc(32, 5).toString('base64url')

interface PrepareInit {
  method?: string
  body?: Uint8Array
  headers?: Headers
}

class FakeWebSocket {
  static CONNECTING = 0
  static OPEN = 1
  static CLOSING = 2
  static CLOSED = 3

  url: string
  binaryType = 'blob'
  sent: ArrayBuffer[] = []
  onmessage: ((event: { data: unknown }) => void) | null = null
  listeners: Array<(event: { data: unknown }) => void> = []

  constructor(url: string) {
    this.url = String(url)
  }

  send(data: unknown): void {
    this.sent.push(data as ArrayBuffer)
  }

  addEventListener(type: string, fn: (event: { data: unknown }) => void): void {
    if (type === 'message') this.listeners.push(fn)
  }

  removeEventListener(type: string, fn: (event: { data: unknown }) => void): void {
    if (type !== 'message') return
    const index = this.listeners.indexOf(fn)
    if (index >= 0) this.listeners.splice(index, 1)
  }

  emit(data: unknown): void {
    for (const fn of [...this.listeners]) fn({ data })
  }
}

interface Sandbox {
  location: {
    href: string
    pathname: string
    search: string
    hash: string
    origin: string
  }
  fetch(input: unknown, init?: PrepareInit): Promise<Response>
  WebSocket: new (url: string) => FakeWebSocket
  crypto: typeof webcrypto
}

function createSandbox(): {
  sandbox: Record<string, any>
  storage: Map<string, string>
  replaced: string[]
  requests: Array<{ input: unknown; init: PrepareInit }>
} {
  const storage = new Map<string, string>()
  const replaced: string[] = []
  const requests: Array<{ input: unknown; init: PrepareInit }> = []
  const sandbox: Record<string, any> = {
    location: {
      href: 'https://mp.example.com/dsh/node-1/',
      pathname: '/dsh/node-1/',
      search: '',
      hash: `#gt=${WEBUI_ID}.${KEY}`,
      origin: 'https://mp.example.com',
    },
    history: {
      replaceState: (_state: unknown, _title: string, url: string) => {
        replaced.push(url)
      },
    },
    sessionStorage: {
      get length() {
        return storage.size
      },
      key: (index: number) => [...storage.keys()][index] ?? null,
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => {
        storage.set(key, value)
      },
    },
    crypto: webcrypto,
    fetch: async (input: unknown, init: PrepareInit) => {
      requests.push({ input, init })
      return new Response(seal(KEY, new TextEncoder().encode('world')), {
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'text/plain', 'x-gt-enc': '1', 'content-length': '5' },
      })
    },
    WebSocket: FakeWebSocket,
    // 与宿主共用同一套内建，避免跨 realm 的 instanceof 失败。
    ArrayBuffer,
    Uint8Array,
    URL,
    URLSearchParams,
    Headers,
    Request,
    Response,
    MessageEvent,
    TextEncoder,
    TextDecoder,
    Promise,
    Object,
  }
  sandbox.window = sandbox
  return { sandbox, storage, replaced, requests }
}

async function settle(predicate: () => boolean): Promise<void> {
  for (let attempt = 0; attempt < 300; attempt += 1) {
    if (predicate()) return
    // WebCrypto 的 Promise 可能在宏任务中结算，微任务循环不够。
    await new Promise((resolve) => setTimeout(resolve, 0))
  }
  throw new Error('condition was not met')
}

describe('WebUI E2EE shim', () => {
  it('reads the fragment, stores the key and rewrites fetch requests/responses', async () => {
    const { sandbox, storage, replaced, requests } = createSandbox()
    runInNewContext(WEBUI_E2EE_SHIM_JS, sandbox)

    expect(storage.get(`gt-webui-key:${WEBUI_ID}`)).toBe(KEY)
    expect(replaced).toEqual(['/dsh/node-1/'])

    const response = await (sandbox as unknown as Sandbox).fetch('/api/data', {
      method: 'POST',
      body: new TextEncoder().encode('hello'),
    })
    expect(await response.text()).toBe('world')
    expect(response.headers.get('x-gt-enc')).toBeNull()
    expect(response.headers.get('content-length')).toBeNull()

    const request = requests[0]
    expect(request.init.headers?.get('x-gt-webui')).toBe(WEBUI_ID)
    expect(request.init.headers?.get('x-gt-enc')).toBe('1')
    expect(Buffer.from(open(KEY, request.init.body as Uint8Array)).toString('utf8')).toBe('hello')
  })

  it('adds E2EE headers to bodyless requests without changing the body', async () => {
    const { sandbox, requests } = createSandbox()
    runInNewContext(WEBUI_E2EE_SHIM_JS, sandbox)
    const response = await (sandbox as unknown as Sandbox).fetch('/api/list')
    expect(await response.text()).toBe('world')
    expect(requests[0].init.body).toBeUndefined()
    expect(requests[0].init.headers?.get('x-gt-webui')).toBe(WEBUI_ID)
  })

  it('patches WebSocket URLs and encrypts/decrypts messages', async () => {
    const { sandbox } = createSandbox()
    runInNewContext(WEBUI_E2EE_SHIM_JS, sandbox)
    const socket = new (sandbox as unknown as Sandbox).WebSocket('/api/ws?foo=1')
    expect(socket.url).toContain('foo=1')
    expect(socket.url).toContain(`gt_webui=${WEBUI_ID}`)
    expect(socket.url).toContain('gt_enc=1')
    expect(socket.binaryType).toBe('arraybuffer')

    socket.send('hello')
    await settle(() => socket.sent.length > 0)
    const outbound = openWsMessage(KEY, new Uint8Array(socket.sent[0]))
    expect(outbound.type).toBe(0)
    expect(Buffer.from(outbound.payload).toString('utf8')).toBe('hello')

    let received: unknown
    socket.onmessage = (event) => {
      received = event.data
    }
    const incoming = sealWsMessage(KEY, 0, new TextEncoder().encode('world'))
    socket.emit(incoming.buffer)
    await settle(() => received !== undefined)
    expect(received).toBe('world')
  })

  it('does not patch anything when crypto.subtle is unavailable', () => {
    const { sandbox } = createSandbox()
    sandbox.crypto = {}
    const originalFetch = sandbox.fetch
    runInNewContext(WEBUI_E2EE_SHIM_JS, sandbox)
    expect(sandbox.fetch).toBe(originalFetch)
    expect(sandbox.WebSocket).toBe(FakeWebSocket)
  })
})
