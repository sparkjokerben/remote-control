/**
 * 宿主级 E2EE 桥（契约 §2）：一次 X3DH 握手、一条对称棘轮、一个 20 位安全码，
 * 对应一对「节点身份 × 客户端身份」，与会话无关。宿主登录后隧道即在线；
 * 共享集合只决定 WebUI 里哪些内容可见（见 session-bridge / webui-bridge）。
 *
 * 首次连接的客户端不自动 TOFU：先校验 clientId 与设备密钥的绑定，把已验签的
 * 握手放入待批准队列；主机核对安全码并显式批准后才发送 ack、写入公钥钉死
 * 并下发 WebUI 数据面密钥。棘轮只承载 webui.prepare / webui.release / ping。
 */
import type { Logger } from './config.js'
import type { CredentialStore, DeviceIdentity, PersistedState } from './credentials.js'
import {
  acceptHandshakeInit,
  createRatchet,
  RatchetError,
  verifyDeviceBundle,
  type AcceptHandshakeSuccess,
  type DeviceKeyBundle,
  type EncryptedFrame,
  type HandshakeErr,
  type HandshakeInit,
  type Rng,
  type RatchetSession,
} from './crypto/index.js'
import type { Tunnel } from './tunnel.js'
import type { TunnelFrame } from './tunnel-protocol.js'
import type { WebUiKeyRegistry } from './webui-keys.js'

export interface E2eeBridgeDeps {
  store: CredentialStore
  tunnel: Tunnel
  rng: Rng
  log: Logger
  /** 宿主身份；nodeId 恒等于该身份 bundle 的 keyId。 */
  identity(): Promise<DeviceIdentity>
  /** WebUI 数据面 E2EE 开关；关闭时 `webui.prepare` 回复 E2EE_DISABLED。 */
  webuiE2ee: boolean
  /** 当前共享会话；可为空：登录后的宿主即使 0 共享也允许握手并打开 WebUI。 */
  sharedSessions(): string[]
  /** 与 WebUI 桥共享的宿主级临时密钥登记表。 */
  keys: WebUiKeyRegistry
}

/** 等待主机显式批准的客户端（契约 §2.5）。 */
export interface PendingApproval {
  clientId: string
  safetyNumber: string
  receivedAt: number
}

/** 已连接或待批准的小程序客户端；E2EE 以宿主为单位，不区分会话。 */
export interface ClientInfo {
  clientId: string
  safetyNumber: string
  pending: boolean
}

export interface ApproveResult {
  ok: boolean
  approved: number
  error?: string
}

export interface RejectResult {
  ok: boolean
  rejected: number
  error?: string
}

export interface ResetResult {
  ok: boolean
  reset: number
  error?: string
}

export interface SafetyNumberEntry {
  clientId: string
  safetyNumber: string
}

export interface E2eeBridge {
  /** 已建立棘轮的客户端及其安全码；宿主级安全码按客户端列出。 */
  safetyNumbers(): SafetyNumberEntry[]
  /** 未批准的客户端握手；主机对比安全码后用 approve() 放行。 */
  pendingApprovals(): PendingApproval[]
  approve(safetyNumber: string): Promise<ApproveResult>
  /** 拒绝待批准客户端：丢弃握手并向客户端回传 REJECTED 错误。 */
  reject(safetyNumber: string): Promise<RejectResult>
  clients(): ClientInfo[]
  /** 按 clientId 或安全码清理客户端密钥钉死、棘轮与待批准握手，用于重新配对。 */
  reset(raw: string): Promise<ResetResult>
  /** 退出登录/插件卸载清理：丢弃内存中的棘轮、待批准与数据面密钥。 */
  dropAll(): void
  handleText(frame: TunnelFrame): void
  dispose(): void
}

export type E2eeBridgeErrorCode = 'REMOTE_E2EE_BAD_MESSAGE'

interface RatchetEntry {
  clientId: string
  nodeId: string
  ratchet: RatchetSession
  safetyNumber: string
}

/** 未批准客户端：握手已验签但链密钥只留在内存，批准后才发送 ack。 */
interface PendingHandshake {
  clientId: string
  peerBundleHash: string
  safetyNumber: string
  receivedAt: number
  result: AcceptHandshakeSuccess
}

// E2EE 授权上限：阻止中继用大量伪造客户端耗尽内存或放大推送。
const MAX_CLIENTS = 8
const MAX_PENDING = 8
const PENDING_APPROVAL_TTL_MS = 5 * 60_000

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

/** 主机输入的安全码可能丢空格或多空格；统一成 4×5 位分组。 */
function normalizeSafetyNumber(value: string): string {
  const digits = value.replace(/\D/g, '')
  if (digits.length === 20) {
    return [digits.slice(0, 5), digits.slice(5, 10), digits.slice(10, 15), digits.slice(15, 20)].join(' ')
  }
  return value.trim().replace(/\s+/g, ' ')
}

/** 客户端 id 必须是设备密钥 id 的确定性绑定（小程序为 mp-<keyId>）。 */
function clientIdBindsBundle(clientId: string, bundle: DeviceKeyBundle): boolean {
  return clientId === bundle.keyId || clientId === `mp-${bundle.keyId}`
}

/** 只读取自有属性，避免 clientId=constructor/__proto__ 命中原型链。 */
function pinOf(state: PersistedState, clientId: string): string | undefined {
  return Object.prototype.hasOwnProperty.call(state.pins, clientId) ? state.pins[clientId] : undefined
}

/**
 * 创建宿主级 E2EE 桥。棘轮、待批准握手与安全码只保存在内存；
 * 设备身份与 TOFU 钉死走凭据存储。dispose() 负责全部清理。
 */
export function createE2eeBridge(deps: E2eeBridgeDeps): E2eeBridge {
  const ratchets = new Map<string, RatchetEntry>()
  const pendingHandshakes = new Map<string, PendingHandshake>()
  let disposed = false

  function prunePendingHandshakes(): void {
    const now = Date.now()
    for (const [clientId, pending] of pendingHandshakes) {
      if (now - pending.receivedAt > PENDING_APPROVAL_TTL_MS) pendingHandshakes.delete(clientId)
    }
    while (pendingHandshakes.size > MAX_PENDING) {
      const oldest = pendingHandshakes.keys().next().value
      if (oldest === undefined) break
      pendingHandshakes.delete(oldest)
    }
  }

  function hasRatchetCapacity(clientId: string): boolean {
    if (ratchets.has(clientId)) return true
    return ratchets.size < MAX_CLIENTS
  }

  function sendHandshakeError(
    nodeId: string,
    clientId: string,
    message: string,
    code: HandshakeErr['code'] = 'INVALID_SIGNATURE',
  ): void {
    const error: HandshakeErr = {
      t: 'handshake.err',
      v: 2,
      nodeId,
      clientId,
      code,
      message,
    }
    deps.tunnel.sendText({ t: 'e2ee.msg', nodeId, msg: error })
  }

  function installRatchet(clientId: string, nodeId: string, result: AcceptHandshakeSuccess): RatchetEntry {
    const entry: RatchetEntry = {
      clientId,
      nodeId,
      ratchet: createRatchet({
        nodeId,
        senderId: result.session.sendSenderId,
        peerSenderId: result.session.recvSenderId,
        sendChainKey: result.session.sendChainKey,
        recvChainKey: result.session.recvChainKey,
      }),
      safetyNumber: result.session.safetyNumber,
    }
    ratchets.set(clientId, entry)
    return entry
  }

  /** 批准只发生在主机显式比对安全码之后；批准前不发送 ack。 */
  async function activatePendingHandshake(pending: PendingHandshake, identity: DeviceIdentity): Promise<boolean> {
    const nodeId = identity.bundle.keyId
    if (!hasRatchetCapacity(pending.clientId)) {
      deps.log.warn(`e2ee-bridge: E2EE 客户端数量已达上限，丢弃待批准客户端 ${pending.clientId}`)
      return false
    }
    let state: PersistedState
    try {
      state = await deps.store.load()
    } catch (err) {
      deps.log.warn(`e2ee-bridge: 读取 TOFU 钉失败: ${messageOf(err)}`)
      return false
    }
    const pinned = pinOf(state, pending.clientId)
    // 待批准期间若该 clientId 已被钉到另一份密钥，视为身份变更并拒绝。
    if (pinned !== undefined && pinned !== pending.peerBundleHash) {
      deps.log.warn(`e2ee-bridge: 客户端 ${pending.clientId} 的密钥在批准前发生变化，拒绝握手`)
      return false
    }
    installRatchet(pending.clientId, nodeId, pending.result)
    if (pinned === undefined) {
      try {
        await deps.store.setPin(pending.clientId, pending.peerBundleHash)
      } catch (err) {
        deps.log.warn(`e2ee-bridge: 保存 TOFU 公钥钉失败: ${messageOf(err)}`)
      }
    }
    deps.tunnel.sendText({ t: 'e2ee.msg', nodeId, msg: pending.result.ack })
    deps.log.info(`e2ee-bridge: 已建立宿主级 E2EE（客户端 ${pending.clientId}，安全码 ${pending.safetyNumber}）`)
    return true
  }

  function emitToEntry(entry: RatchetEntry, message: unknown): void {
    let frame: EncryptedFrame
    try {
      frame = entry.ratchet.encryptJson(message)
    } catch (err) {
      deps.log.warn(`e2ee-bridge: 加密消息失败: ${messageOf(err)}`)
      return
    }
    deps.tunnel.sendText({ t: 'e2ee.env', nodeId: entry.nodeId, frame })
  }

  function reportError(entry: RatchetEntry, code: E2eeBridgeErrorCode, message: string): void {
    deps.log.warn(`e2ee-bridge: ${code}: ${message}`)
    emitToEntry(entry, { t: 'error', code, message })
  }

  async function handleHandshakeFrame(frame: TunnelFrame): Promise<void> {
    const init = frame.msg as HandshakeInit | undefined
    if (!init || typeof init !== 'object' || init.t !== 'handshake.init') {
      deps.log.debug('e2ee-bridge: 忽略无效的握手帧')
      return
    }
    const clientId = typeof init.clientId === 'string' ? init.clientId : ''
    if (!clientId) {
      deps.log.debug('e2ee-bridge: 握手帧缺少 clientId')
      return
    }
    let identity: DeviceIdentity
    try {
      identity = await deps.identity()
    } catch (err) {
      deps.log.warn(`e2ee-bridge: 本机 E2EE 身份不可用: ${messageOf(err)}`)
      sendHandshakeError(typeof init.nodeId === 'string' ? init.nodeId : '', clientId, 'node identity is unavailable')
      return
    }
    const nodeId = identity.bundle.keyId
    if (init.nodeId !== nodeId) {
      deps.log.warn('e2ee-bridge: 握手帧的 nodeId 与本机身份不一致')
      return
    }
    if (typeof frame.nodeId === 'string' && frame.nodeId !== nodeId) {
      deps.log.warn('e2ee-bridge: 握手帧外层 nodeId 与 init.nodeId 不一致，拒绝握手')
      return
    }
    let state: PersistedState
    try {
      state = await deps.store.load()
    } catch (err) {
      deps.log.warn(`e2ee-bridge: 读取 TOFU 钉失败: ${messageOf(err)}`)
      sendHandshakeError(nodeId, clientId, 'credential store is unavailable')
      return
    }
    const pinnedClientHash = pinOf(state, clientId)
    if (pinnedClientHash === undefined) {
      // 首次使用的客户端不得自动 TOFU：先校验 clientId 与设备密钥的绑定，
      // 再由主机对比安全码显式批准；批准前不发送 ack。
      if (!verifyDeviceBundle(init.clientKey) || !clientIdBindsBundle(clientId, init.clientKey)) {
        deps.log.warn(`e2ee-bridge: 客户端 ${clientId} 的设备密钥未绑定到 clientId，拒绝握手`)
        sendHandshakeError(nodeId, clientId, 'client identity is not authorized')
        return
      }
      if (!hasRatchetCapacity(clientId)) {
        deps.log.warn('e2ee-bridge: E2EE 客户端数量已达上限，拒绝握手')
        sendHandshakeError(nodeId, clientId, 'too many E2EE clients')
        return
      }
      prunePendingHandshakes()
      if (!pendingHandshakes.has(clientId) && pendingHandshakes.size >= MAX_PENDING) {
        deps.log.warn('e2ee-bridge: 待批准客户端数量已达上限，丢弃握手')
        return
      }
      const probe = acceptHandshakeInit({ nodeId, init, identity, rng: deps.rng })
      if (!probe.ok) {
        deps.log.warn(`e2ee-bridge: 握手失败 ${probe.error.code}`)
        deps.tunnel.sendText({ t: 'e2ee.msg', nodeId, msg: probe.error })
        return
      }
      pendingHandshakes.set(clientId, {
        clientId,
        peerBundleHash: probe.peerBundleHash,
        safetyNumber: probe.session.safetyNumber,
        receivedAt: Date.now(),
        result: probe,
      })
      deps.log.warn(
        `e2ee-bridge: 客户端 ${clientId} 首次连接宿主，等待宿主弹窗批准；` +
          `无头环境可运行 /remote approve ${probe.session.safetyNumber}`,
      )
      return
    }

    const result = acceptHandshakeInit({
      nodeId,
      init,
      identity,
      rng: deps.rng,
      pinnedClientHash,
    })
    if (!result.ok) {
      deps.log.warn(`e2ee-bridge: 握手失败 ${result.error.code}`)
      deps.tunnel.sendText({ t: 'e2ee.msg', nodeId, msg: result.error })
      return
    }
    const boundClientId = result.session.clientId
    // 旧版本可能钉过任意的 clientId；升级后仍要求 clientId 与设备密钥绑定。
    if (!clientIdBindsBundle(boundClientId, init.clientKey)) {
      deps.log.warn(`e2ee-bridge: 已钉死客户端 ${boundClientId} 的 clientId 未绑定设备密钥，拒绝握手`)
      sendHandshakeError(nodeId, boundClientId, 'client identity is not authorized')
      return
    }
    if (!hasRatchetCapacity(boundClientId)) {
      deps.log.warn('e2ee-bridge: E2EE 客户端数量已达上限，拒绝握手')
      sendHandshakeError(nodeId, boundClientId, 'too many E2EE clients')
      return
    }
    installRatchet(boundClientId, nodeId, result)
    pendingHandshakes.delete(boundClientId)
    deps.tunnel.sendText({ t: 'e2ee.msg', nodeId, msg: result.ack })
    deps.log.info(`e2ee-bridge: 宿主级 E2EE 已就绪（客户端 ${boundClientId}）`)
  }

  function listPendingApprovals(): PendingApproval[] {
    prunePendingHandshakes()
    const out: PendingApproval[] = []
    for (const pending of pendingHandshakes.values()) {
      out.push({
        clientId: pending.clientId,
        safetyNumber: pending.safetyNumber,
        receivedAt: pending.receivedAt,
      })
    }
    return out
  }

  function listClients(): ClientInfo[] {
    prunePendingHandshakes()
    const out: ClientInfo[] = []
    for (const entry of ratchets.values()) {
      out.push({ clientId: entry.clientId, safetyNumber: entry.safetyNumber, pending: false })
    }
    for (const pending of pendingHandshakes.values()) {
      if (ratchets.has(pending.clientId)) continue
      out.push({ clientId: pending.clientId, safetyNumber: pending.safetyNumber, pending: true })
    }
    return out
  }

  /** 显式重置：清理待批准握手、棘轮或已钉死的客户端公钥，不触碰其它客户端。 */
  async function resetClient(raw: string): Promise<ResetResult> {
    if (disposed) return { ok: false, reset: 0, error: 'e2ee bridge is disposed' }
    const value = typeof raw === 'string' ? raw.trim() : ''
    if (!value) return { ok: false, reset: 0, error: 'client id or safety number is required' }
    const digits = value.replace(/\D/g, '')
    const normalized = digits.length === 20 ? normalizeSafetyNumber(value) : ''
    let reset = 0
    prunePendingHandshakes()
    if (normalized) {
      for (const [clientId, pending] of [...pendingHandshakes]) {
        if (pending.safetyNumber !== normalized) continue
        pendingHandshakes.delete(clientId)
        reset += 1
      }
      for (const [clientId, entry] of [...ratchets]) {
        if (entry.safetyNumber !== normalized) continue
        ratchets.delete(clientId)
        deps.keys.revokeClient(clientId)
        reset += 1
      }
      if (reset === 0) return { ok: false, reset: 0, error: 'no client matched the given safety number' }
      return { ok: true, reset }
    }
    const removed = ratchets.delete(value)
    if (removed) reset += 1
    if (pendingHandshakes.delete(value)) reset += 1
    deps.keys.revokeClient(value)
    try {
      const state = await deps.store.load()
      if (state && Object.prototype.hasOwnProperty.call(state.pins, value)) {
        await deps.store.clearPin(value)
        reset += 1
      }
    } catch (err) {
      return { ok: false, reset, error: `credential store is unavailable: ${messageOf(err)}` }
    }
    if (reset === 0) return { ok: false, reset: 0, error: 'no client matched the given id or safety number' }
    return { ok: true, reset }
  }

  async function approveClients(rawSafetyNumber: string): Promise<ApproveResult> {
    if (disposed) return { ok: false, approved: 0, error: 'e2ee bridge is disposed' }
    const requested = typeof rawSafetyNumber === 'string' ? normalizeSafetyNumber(rawSafetyNumber) : ''
    if (!requested) return { ok: false, approved: 0, error: 'safety number is required' }
    let identity: DeviceIdentity
    try {
      identity = await deps.identity()
    } catch (err) {
      return { ok: false, approved: 0, error: `node identity is unavailable: ${messageOf(err)}` }
    }
    prunePendingHandshakes()
    // 先摘下匹配项，避免两个并发的 approve 重复建立同一客户端。
    const matches: PendingHandshake[] = []
    for (const [clientId, pending] of pendingHandshakes) {
      if (pending.safetyNumber !== requested) continue
      pendingHandshakes.delete(clientId)
      matches.push(pending)
    }
    if (matches.length === 0) {
      return { ok: false, approved: 0, error: 'no pending client matches this safety number' }
    }
    let approved = 0
    for (const pending of matches) {
      try {
        if (await activatePendingHandshake(pending, identity)) approved += 1
      } catch (err) {
        deps.log.warn(`e2ee-bridge: 批准客户端失败: ${messageOf(err)}`)
      }
    }
    if (approved === 0) {
      return { ok: false, approved: 0, error: 'pending client is no longer valid; ask the client to retry the handshake' }
    }
    return { ok: true, approved }
  }

  /** 拒绝待批准客户端：从队列移除并回传 REJECTED，避免客户端一直等到超时。 */
  async function rejectClients(rawSafetyNumber: string): Promise<RejectResult> {
    if (disposed) return { ok: false, rejected: 0, error: 'e2ee bridge is disposed' }
    const requested = typeof rawSafetyNumber === 'string' ? normalizeSafetyNumber(rawSafetyNumber) : ''
    if (!requested) return { ok: false, rejected: 0, error: 'safety number is required' }
    let identity: DeviceIdentity
    try {
      identity = await deps.identity()
    } catch (err) {
      return { ok: false, rejected: 0, error: `node identity is unavailable: ${messageOf(err)}` }
    }
    prunePendingHandshakes()
    let rejected = 0
    for (const [clientId, pending] of [...pendingHandshakes]) {
      if (pending.safetyNumber !== requested) continue
      pendingHandshakes.delete(clientId)
      sendHandshakeError(identity.bundle.keyId, clientId, 'host rejected the pairing request', 'REJECTED')
      rejected += 1
    }
    if (rejected === 0) return { ok: false, rejected: 0, error: 'no pending client matches this safety number' }
    deps.log.info(`e2ee-bridge: 已拒绝 ${rejected} 个待批准客户端`)
    return { ok: true, rejected }
  }

  async function handleEnvFrame(frame: TunnelFrame): Promise<void> {
    const encrypted = frame.frame as EncryptedFrame | undefined
    if (!encrypted || typeof encrypted !== 'object') {
      deps.log.debug('e2ee-bridge: 忽略无效的 e2ee.env')
      return
    }
    if (ratchets.size === 0) {
      deps.log.debug('e2ee-bridge: 尚未握手，丢弃密文帧')
      return
    }
    for (const entry of ratchets.values()) {
      let value: TunnelFrame
      try {
        value = entry.ratchet.decryptJson<TunnelFrame>(encrypted)
      } catch (err) {
        if (err instanceof RatchetError && err.code === 'INVALID_INPUT') {
          reportError(entry, 'REMOTE_E2EE_BAD_MESSAGE', 'decrypted payload is not valid JSON')
          return
        }
        if (err instanceof RatchetError) continue
        throw err
      }
      handleClientMessage(entry, value)
      return
    }
    deps.log.warn('e2ee-bridge: 密文帧无法用任何客户端棘轮解密')
  }

  function handleClientMessage(entry: RatchetEntry, message: TunnelFrame): void {
    switch (message.t) {
      case 'ping': {
        emitToEntry(entry, { t: 'pong', ts: typeof message.ts === 'number' ? message.ts : Date.now() })
        return
      }
      case 'webui.prepare': {
        const requestId = typeof message.requestId === 'string' ? message.requestId : ''
        const err = { t: 'webui.prepare.err', v: 1, requestId }
        if (!deps.webuiE2ee) {
          emitToEntry(entry, { ...err, code: 'E2EE_DISABLED' })
          return
        }
        // 0 个共享会话也签发：远端可打开 WebUI 并新建会话。
        const sessions = deps.sharedSessions()
        const issued = deps.keys.issue(entry.clientId)
        if (!issued) {
          emitToEntry(entry, { ...err, code: 'KEY_STORE_FULL' })
          return
        }
        emitToEntry(entry, {
          t: 'webui.prepare.ok',
          v: 1,
          requestId,
          webuiId: issued.webuiId,
          key: issued.key,
          expiresAt: issued.expiresAt,
          sessions,
        })
        return
      }
      case 'webui.release': {
        const webuiId = typeof message.webuiId === 'string' ? message.webuiId : ''
        if (!webuiId) return
        // 只允许撤销当前客户端签发的 key。
        const issued = deps.keys.lookup(webuiId)
        if (issued && issued.clientId === entry.clientId) deps.keys.revoke(webuiId)
        return
      }
      default:
        reportError(entry, 'REMOTE_E2EE_BAD_MESSAGE', `unsupported client message type ${String(message.t)}`)
    }
  }

  return {
    safetyNumbers() {
      return [...ratchets.values()].map((entry) => ({
        clientId: entry.clientId,
        safetyNumber: entry.safetyNumber,
      }))
    },
    pendingApprovals() {
      return listPendingApprovals()
    },
    approve(rawSafetyNumber) {
      return approveClients(rawSafetyNumber)
    },
    reject(rawSafetyNumber) {
      return rejectClients(rawSafetyNumber)
    },
    clients() {
      return listClients()
    },
    reset(raw) {
      return resetClient(raw)
    },
    dropAll() {
      ratchets.clear()
      pendingHandshakes.clear()
      deps.keys.revokeAll()
    },
    handleText(frame) {
      if (disposed || !frame || typeof frame.t !== 'string') return
      if (frame.t === 'e2ee.msg') {
        void handleHandshakeFrame(frame).catch((err: unknown) => {
          deps.log.warn(`e2ee-bridge: 处理握手帧失败: ${messageOf(err)}`)
        })
        return
      }
      if (frame.t === 'e2ee.env') {
        void handleEnvFrame(frame).catch((err: unknown) => {
          deps.log.warn(`e2ee-bridge: 处理密文帧失败: ${messageOf(err)}`)
        })
      }
    },
    dispose() {
      if (disposed) return
      disposed = true
      ratchets.clear()
      pendingHandshakes.clear()
    },
  }
}
