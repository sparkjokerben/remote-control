import { describe, expect, it, vi } from 'vitest'

import type { Logger } from './config'
import type { CredentialStore, DeviceIdentity } from './credentials'
import {
  bundleHash,
  completeHandshake,
  createHandshakeInit,
  createRatchet,
  createSeededRng,
  generateDeviceKeys,
  type HandshakeAck,
  type RatchetSession,
} from './crypto/index'
import { createE2eeBridge, type E2eeBridge, type E2eeBridgeDeps } from './e2ee-bridge'
import type { Tunnel } from './tunnel'
import type { TunnelFrame } from './tunnel-protocol'
import { createWebUiKeyRegistry, type WebUiKeyRegistry } from './webui-keys'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

interface HarnessOptions {
  webuiE2ee?: boolean
  shared?: string[]
}

interface Harness {
  bridge: E2eeBridge
  deps: E2eeBridgeDeps
  keys: WebUiKeyRegistry
  tunnelText: TunnelFrame[]
  pins: Record<string, string>
  shared: string[]
  nodeIdentity: DeviceIdentity
  clientIdentity: DeviceIdentity
  clientId: string
  clientRng: (length: number) => Uint8Array
}

function createHarness(options: HarnessOptions = {}): Harness {
  const nodeRng = createSeededRng(new Uint8Array(32).fill(3))
  const clientRng = createSeededRng(new Uint8Array(32).fill(7))
  const nodeIdentity: DeviceIdentity = generateDeviceKeys(nodeRng)
  const clientIdentity: DeviceIdentity = generateDeviceKeys(clientRng)
  const clientId = `mp-${clientIdentity.bundle.keyId}`
  const pins: Record<string, string> = {}
  const store: CredentialStore = {
    async load() {
      return { identity: nodeIdentity, pins: { ...pins } }
    },
    async saveGrant() {},
    async saveIdentity() {},
    async saveNodeName() {},
    async setPin(peerId, hash) {
      pins[peerId] = hash
    },
    async clearPin(peerId) {
      delete pins[peerId]
    },
    async clear() {},
  }
  const tunnelText: TunnelFrame[] = []
  const tunnel = {
    status: 'online',
    async connect() {},
    disconnect() {},
    sendText(frame: TunnelFrame) {
      tunnelText.push(frame)
    },
    sendBinary() {},
    onText() {
      return () => true
    },
    onBinary() {
      return () => true
    },
    onStatus() {
      return () => true
    },
    dispose() {},
  } as unknown as Tunnel
  const keys = createWebUiKeyRegistry()
  const shared = options.shared ?? ['session-1']
  const deps: E2eeBridgeDeps = {
    store,
    tunnel,
    rng: nodeRng,
    log: LOG,
    identity: async () => nodeIdentity,
    webuiE2ee: options.webuiE2ee ?? true,
    sharedSessions: () => shared,
    keys,
  }
  return {
    bridge: createE2eeBridge(deps),
    deps,
    keys,
    tunnelText,
    pins,
    shared,
    nodeIdentity,
    clientIdentity,
    clientId,
    clientRng,
  }
}

interface ClientReader {
  next(): any
  drain(): any[]
  pending(): number
}

function createReader(harness: Harness, ratchet: RatchetSession): ClientReader {
  let consumed = 0
  const frames = (): TunnelFrame[] => harness.tunnelText.filter((frame) => frame.t === 'e2ee.env')
  const next = (): any => {
    const frame = frames()[consumed]
    if (!frame) throw new Error('no more node frames')
    consumed += 1
    return ratchet.decryptJson(frame.frame as { v: 1; seq: number; nonce: string; ct: string })
  }
  return {
    next,
    drain() {
      const out: any[] = []
      while (consumed < frames().length) out.push(next())
      return out
    },
    pending() {
      return frames().length - consumed
    },
  }
}

function ackFrames(harness: Harness): TunnelFrame[] {
  return harness.tunnelText.filter(
    (frame) => frame.t === 'e2ee.msg' && (frame.msg as { t?: string } | undefined)?.t === 'handshake.ack',
  )
}

function errorFrames(harness: Harness): TunnelFrame[] {
  return harness.tunnelText.filter(
    (frame) => frame.t === 'e2ee.msg' && (frame.msg as { t?: string } | undefined)?.t === 'handshake.err',
  )
}

async function connectClient(
  harness: Harness,
  identity: DeviceIdentity = harness.clientIdentity,
  clientId = harness.clientId,
): Promise<{ ratchet: RatchetSession; reader: ClientReader }> {
  const rng = harness.clientRng
  const created = createHandshakeInit({
    nodeId: harness.nodeIdentity.bundle.keyId,
    clientId,
    identity,
    nodeKey: harness.nodeIdentity.bundle,
    rng,
  })
  harness.bridge.handleText({
    t: 'e2ee.msg',
    nodeId: harness.nodeIdentity.bundle.keyId,
    msg: created.init,
  })
  // 首次连接需要主机显式批准安全码后节点才应答 ack。
  await vi.waitFor(() => {
    expect(harness.bridge.pendingApprovals()).toHaveLength(1)
  })
  const pending = harness.bridge.pendingApprovals()[0]
  const approved = await harness.bridge.approve(pending.safetyNumber)
  if (!approved.ok) throw new Error(`client approval failed: ${approved.error ?? 'unknown error'}`)
  await vi.waitFor(() => {
    expect(ackFrames(harness)).toHaveLength(1)
  })
  const completed = completeHandshake(created.context, ackFrames(harness)[0]?.msg as HandshakeAck)
  if (!completed.ok) throw new Error(`client handshake failed: ${completed.error.code}`)
  const ratchet = createRatchet({
    nodeId: harness.nodeIdentity.bundle.keyId,
    senderId: completed.session.sendSenderId,
    peerSenderId: completed.session.recvSenderId,
    sendChainKey: completed.session.sendChainKey,
    recvChainKey: completed.session.recvChainKey,
  })
  return { ratchet, reader: createReader(harness, ratchet) }
}

function sendEncrypted(harness: Harness, ratchet: RatchetSession, message: unknown): void {
  harness.bridge.handleText({
    t: 'e2ee.env',
    nodeId: harness.nodeIdentity.bundle.keyId,
    frame: ratchet.encryptJson(message),
  })
}

async function flush(): Promise<void> {
  await Promise.resolve()
  await Promise.resolve()
  await new Promise((resolve) => setTimeout(resolve, 0))
}

describe('host-level E2EE bridge', () => {
  it('completes one X3DH handshake for the whole host and carries ping/pong', async () => {
    const harness = createHarness()
    const { ratchet, reader } = await connectClient(harness)

    expect(harness.pins[harness.clientId]).toBe(bundleHash(harness.clientIdentity.bundle))
    expect(harness.bridge.safetyNumbers()).toHaveLength(1)
    expect(harness.bridge.safetyNumbers()[0]).toMatchObject({ clientId: harness.clientId })
    expect(harness.bridge.clients()).toEqual([
      expect.objectContaining({ clientId: harness.clientId, pending: false }),
    ])
    expect(harness.tunnelText.some((frame) => frame.t === 'e2ee.env')).toBe(false)

    sendEncrypted(harness, ratchet, { t: 'ping', ts: 42 })
    await flush()
    expect(reader.next()).toEqual({ t: 'pong', ts: 42 })

    sendEncrypted(harness, ratchet, { t: 'prompt', text: 'continue', mode: 'followup' })
    await flush()
    expect(reader.next()).toMatchObject({ t: 'error', code: 'REMOTE_E2EE_BAD_MESSAGE' })

    harness.bridge.dispose()
  })

  it('keeps one pairing per host when more sessions are shared', async () => {
    const harness = createHarness()
    const { reader } = await connectClient(harness)
    expect(harness.bridge.pendingApprovals()).toHaveLength(0)

    // 会话集合变化不影响宿主级配对：同一客户端再次握手不再需要批准。
    harness.shared.push('session-2')
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(ackFrames(harness)).toHaveLength(2)
    })
    expect(harness.bridge.pendingApprovals()).toHaveLength(0)
    expect(reader.pending()).toBe(0)

    harness.bridge.dispose()
  })

  it('rejects a client identity change with handshake.err and keeps the TOFU pin', async () => {
    const harness = createHarness()
    await connectClient(harness)

    const pinned = harness.pins[harness.clientId]
    const rogueRng = createSeededRng(new Uint8Array(32).fill(11))
    const rogueIdentity = generateDeviceKeys(rogueRng)
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: rogueIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: rogueRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(errorFrames(harness)).toHaveLength(1)
    })
    const err = errorFrames(harness)[0]?.msg as { code?: string }
    expect(err.code).toBe('IDENTITY_KEY_CHANGED')
    expect(harness.pins[harness.clientId]).toBe(pinned)

    harness.bridge.dispose()
  })

  it('holds a first-time client until the host approves its safety number', async () => {
    const harness = createHarness()
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })

    await vi.waitFor(() => {
      expect(harness.bridge.pendingApprovals()).toHaveLength(1)
    })
    // 批准前不得回 ack，也不得钉死身份。
    expect(harness.tunnelText).toHaveLength(0)
    expect(harness.pins[harness.clientId]).toBeUndefined()
    const pending = harness.bridge.pendingApprovals()[0]
    expect(pending).toMatchObject({ clientId: harness.clientId })
    expect(pending).not.toHaveProperty('sessionId')

    const wrong = await harness.bridge.approve('00000 00000 00000 00000')
    expect(wrong.ok).toBe(false)
    expect(harness.tunnelText).toHaveLength(0)

    // 接受无分隔的 20 位数字，主机输入习惯不必严格匹配分组。
    const approved = await harness.bridge.approve(pending.safetyNumber.replace(/\s/g, ''))
    expect(approved).toEqual({ ok: true, approved: 1 })
    expect(harness.bridge.pendingApprovals()).toHaveLength(0)
    await vi.waitFor(() => {
      expect(ackFrames(harness)).toHaveLength(1)
    })
    expect(harness.pins[harness.clientId]).toBe(bundleHash(harness.clientIdentity.bundle))

    harness.bridge.dispose()
  })

  it('rejects a pending client without pinning or sending an ack', async () => {
    const harness = createHarness()
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })

    await vi.waitFor(() => {
      expect(harness.bridge.pendingApprovals()).toHaveLength(1)
    })
    const pending = harness.bridge.pendingApprovals()[0]

    const rejected = await harness.bridge.reject(pending.safetyNumber)
    expect(rejected).toEqual({ ok: true, rejected: 1 })
    expect(harness.bridge.pendingApprovals()).toHaveLength(0)
    expect(ackFrames(harness)).toHaveLength(0)
    expect(harness.pins[harness.clientId]).toBeUndefined()
    const errors = errorFrames(harness)
    expect(errors).toHaveLength(1)
    expect((errors[0]?.msg as { code?: string }).code).toBe('REJECTED')

    const again = await harness.bridge.reject(pending.safetyNumber)
    expect(again.ok).toBe(false)

    harness.bridge.dispose()
  })

  it('accepts a previously approved client without another approval', async () => {
    const harness = createHarness()
    await connectClient(harness)

    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(ackFrames(harness)).toHaveLength(2)
    })
    expect(harness.bridge.pendingApprovals()).toHaveLength(0)

    harness.bridge.dispose()
  })

  it('rejects a client id that is not bound to its device key', async () => {
    const harness = createHarness()
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: 'mp-attacker-chosen',
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(errorFrames(harness)).toHaveLength(1)
    })
    expect(harness.bridge.pendingApprovals()).toHaveLength(0)
    expect(harness.pins[harness.clientId]).toBeUndefined()
    expect(harness.tunnelText.some((frame) => frame.t === 'e2ee.env')).toBe(false)

    harness.bridge.dispose()
  })

  it('does not trust a legacy pin for an unbound client id', async () => {
    const harness = createHarness()
    harness.pins['legacy-client'] = bundleHash(harness.clientIdentity.bundle)
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: 'legacy-client',
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(errorFrames(harness)).toHaveLength(1)
    })
    expect(harness.tunnelText.some((frame) => frame.t === 'e2ee.env')).toBe(false)

    harness.bridge.dispose()
  })

  it('caps pending approvals at the host level', async () => {
    const harness = createHarness()
    for (let index = 0; index < 9; index += 1) {
      const rng = createSeededRng(new Uint8Array(32).fill(20 + index))
      const identity = generateDeviceKeys(rng)
      const created = createHandshakeInit({
        nodeId: harness.nodeIdentity.bundle.keyId,
        clientId: `mp-${identity.bundle.keyId}`,
        identity,
        nodeKey: harness.nodeIdentity.bundle,
        rng,
      })
      harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
      if (index < 7) {
        await vi.waitFor(() => {
          expect(harness.bridge.pendingApprovals()).toHaveLength(index + 1)
        })
      } else {
        await flush()
      }
    }
    expect(harness.bridge.pendingApprovals()).toHaveLength(8)
    expect(harness.bridge.pendingApprovals().every((entry) => entry.safetyNumber.length === 23)).toBe(true)

    harness.bridge.dispose()
  })

  it('accepts handshakes while the host shares no session', async () => {
    const harness = createHarness({ shared: [] })
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(harness.bridge.pendingApprovals()).toHaveLength(1)
    })
    expect(harness.bridge.pendingApprovals()[0]).toMatchObject({ clientId: harness.clientId })
    // 首次连接仍需主机批准，批准前不发送 ack。
    expect(harness.tunnelText).toHaveLength(0)

    harness.bridge.dispose()
  })

  it('rejects a handshake whose nodeId is not this host', async () => {
    const harness = createHarness()
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({
      t: 'e2ee.msg',
      nodeId: harness.nodeIdentity.bundle.keyId,
      msg: { ...created.init, nodeId: 'node-2' },
    })
    await flush()
    expect(harness.tunnelText).toHaveLength(0)
    expect(harness.bridge.pendingApprovals()).toHaveLength(0)

    harness.bridge.dispose()
  })

  it('resets a pinned client key so the client can pair again', async () => {
    const harness = createHarness()
    await connectClient(harness)
    expect(harness.pins[harness.clientId]).toBe(bundleHash(harness.clientIdentity.bundle))

    const reset = await harness.bridge.reset(harness.clientId)
    expect(reset.ok).toBe(true)
    expect(reset.reset).toBeGreaterThanOrEqual(1)
    expect(harness.pins[harness.clientId]).toBeUndefined()
    expect(harness.bridge.clients()).toHaveLength(0)

    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: harness.clientId,
      identity: harness.clientIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: harness.clientRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(harness.bridge.pendingApprovals()).toHaveLength(1)
    })

    harness.bridge.dispose()
  })

  it('issues host-level WebUI keys through the ratchet, releases and revokes them', async () => {
    const harness = createHarness()
    const { ratchet, reader } = await connectClient(harness)

    sendEncrypted(harness, ratchet, { t: 'webui.prepare', v: 1, requestId: 'req-1' })
    await flush()
    const issued = reader.next() as {
      t: string
      requestId: string
      webuiId: string
      key: string
      sessions: string[]
      expiresAt: number
    }
    expect(issued).toMatchObject({ t: 'webui.prepare.ok', requestId: 'req-1', sessions: ['session-1'] })
    expect(issued).not.toHaveProperty('sessionId')
    const entry = harness.keys.lookup(issued.webuiId)
    expect(entry).toMatchObject({ clientId: harness.clientId, key: issued.key })
    expect(entry).not.toHaveProperty('sessionId')
    expect(issued.expiresAt).toBeGreaterThan(Date.now())

    sendEncrypted(harness, ratchet, { t: 'webui.release', v: 1, webuiId: issued.webuiId })
    await flush()
    expect(harness.keys.lookup(issued.webuiId)).toBeUndefined()

    // 退出登录/插件卸载会撤销该客户端剩余的全部 key。
    sendEncrypted(harness, ratchet, { t: 'webui.prepare', v: 1, requestId: 'req-2' })
    await flush()
    const second = reader.next() as { webuiId: string }
    expect(harness.keys.lookup(second.webuiId)).toBeDefined()
    harness.bridge.dropAll()
    expect(harness.keys.lookup(second.webuiId)).toBeUndefined()

    harness.bridge.dispose()
  })

  it('allows host-level pairing and WebUI keys with zero shared sessions', async () => {
    const harness = createHarness({ shared: [] })
    const { ratchet, reader } = await connectClient(harness)
    expect(harness.bridge.safetyNumbers()).toHaveLength(1)
    expect(harness.shared).toHaveLength(0)

    sendEncrypted(harness, ratchet, { t: 'webui.prepare', v: 1, requestId: 'empty' })
    await flush()
    const issued = reader.next() as {
      t: string
      requestId: string
      webuiId: string
      sessions: string[]
    }
    expect(issued).toMatchObject({ t: 'webui.prepare.ok', requestId: 'empty', sessions: [] })
    expect(harness.keys.lookup(issued.webuiId)).toBeDefined()

    harness.bridge.dispose()
  })

  it('rejects webui.prepare when E2EE is disabled or the key store is full', async () => {
    const harness = createHarness()
    const { ratchet, reader } = await connectClient(harness)

    harness.deps.webuiE2ee = false
    sendEncrypted(harness, ratchet, { t: 'webui.prepare', v: 1, requestId: 'off' })
    await flush()
    expect(reader.next()).toMatchObject({ t: 'webui.prepare.err', requestId: 'off', code: 'E2EE_DISABLED' })

    harness.deps.webuiE2ee = true
    // 宿主级密钥表被其它客户端占满后，新的 prepare 返回 KEY_STORE_FULL。
    for (let index = 0; index < 16; index += 1) {
      expect(harness.keys.issue(`other-${index}`)).not.toBeNull()
    }
    sendEncrypted(harness, ratchet, { t: 'webui.prepare', v: 1, requestId: 'full' })
    await flush()
    expect(reader.next()).toMatchObject({ t: 'webui.prepare.err', requestId: 'full', code: 'KEY_STORE_FULL' })

    harness.bridge.dispose()
  })

  it('routes ciphertext to the matching client ratchet only', async () => {
    const harness = createHarness()
    const first = await connectClient(harness)
    const secondRng = createSeededRng(new Uint8Array(32).fill(9))
    const secondIdentity = generateDeviceKeys(secondRng)
    const secondClientId = `mp-${secondIdentity.bundle.keyId}`
    const created = createHandshakeInit({
      nodeId: harness.nodeIdentity.bundle.keyId,
      clientId: secondClientId,
      identity: secondIdentity,
      nodeKey: harness.nodeIdentity.bundle,
      rng: secondRng,
    })
    harness.bridge.handleText({ t: 'e2ee.msg', nodeId: harness.nodeIdentity.bundle.keyId, msg: created.init })
    await vi.waitFor(() => {
      expect(harness.bridge.pendingApprovals()).toHaveLength(1)
    })
    const approved = await harness.bridge.approve(harness.bridge.pendingApprovals()[0].safetyNumber)
    expect(approved.ok).toBe(true)
    const ack = ackFrames(harness)[1]?.msg as HandshakeAck
    const completed = completeHandshake(created.context, ack)
    if (!completed.ok) throw new Error(completed.error.code)
    const secondRatchet = createRatchet({
      nodeId: harness.nodeIdentity.bundle.keyId,
      senderId: completed.session.sendSenderId,
      peerSenderId: completed.session.recvSenderId,
      sendChainKey: completed.session.sendChainKey,
      recvChainKey: completed.session.recvChainKey,
    })

    sendEncrypted(harness, secondRatchet, { t: 'ping', ts: 7 })
    await flush()
    const envFrames = harness.tunnelText.filter((frame) => frame.t === 'e2ee.env')
    expect(envFrames).toHaveLength(1)
    expect(secondRatchet.decryptJson(envFrames[0].frame as never)).toEqual({ t: 'pong', ts: 7 })
    // 第一个客户端的棘轮解不开发给第二个客户端的帧：棘轮按客户端而不是按会话路由。
    expect(() => first.ratchet.decrypt(envFrames[0].frame as never)).toThrow()
    expect(harness.bridge.clients()).toHaveLength(2)

    harness.bridge.dispose()
  })
})
