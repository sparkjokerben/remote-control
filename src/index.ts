/**
 * 插件入口与 Host 核心组装（契约 §6.1）：配置解析、凭据、OIDC、隧道、
 * 会话共享桥 / 宿主级 E2EE 桥 / WebUI 桥 / 控制路由的接线，以及 `/remote` 菜单状态机。
 */
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'

import type { Context } from '@deepseek-ai/cordis'

import { autoShareTarget, type AutoShareSession } from './auto-share.js'
import { registerRemoteCommand } from './commands.js'
import type { RemoteCommandController, RemoteCommandResult } from './controller.js'
import { resolveConfig, resolveDomain, type Config as RemoteControlConfig, type Logger, type ResolvedConfig } from './config.js'
import { registerControlRoute } from './control-route.js'
import { createCredentialStore, type CredentialStore, type DeviceIdentity, type Grant } from './credentials.js'
import { generateDeviceKeys, systemRng, type Rng } from './crypto/index.js'
import { createE2eeBridge, type E2eeBridge } from './e2ee-bridge.js'
import { createOidcClient, type OidcClient, type OidcError, type OidcLogin } from './oidc.js'
import { registerPromptGate } from './prompt-gate.js'
import { createNotifyBridge, type NotifyBridge } from './notify-bridge.js'
import { createQuotaClient, createQuotaGatedSessionBridge, type SessionQuota } from './quota.js'
import { createSessionBridge, type SessionBridge } from './session-bridge.js'
import { registerSharedEvents, type SharedEventsHub } from './shared-events.js'
import { createTunnel, type Tunnel, type TunnelStatus } from './tunnel.js'
import type { HelloAckFrame, SessionSummary, StateSyncFrame } from './tunnel-protocol.js'
import { createWebUiBridge, type WebUiBridge } from './webui-bridge.js'
import { createWebUiKeyRegistry } from './webui-keys.js'

export { Config } from './config.js'
export type { Logger } from './config.js'

export const name = 'remote-control'
export const inject = ['agents', 'sessions', 'credentials', 'commands']

const GRANT_SKEW_MS = 60_000

const requireFromHere = createRequire(import.meta.url)

function readPluginVersion(): string {
  try {
    const pkg = requireFromHere('../package.json') as { version?: unknown }
    return typeof pkg.version === 'string' ? pkg.version : '0.0.0'
  } catch {
    return '0.0.0'
  }
}

const PLUGIN_VERSION = readPluginVersion()
const DSH_VERSION = process.env.DSH_VERSION?.trim() || 'unknown'

type ResumeAction =
  | { kind: 'session'; sessionId: string }
  | { kind: 'connect' }

/** 兼容不同 cordis 版本的 ctx.on 签名（与 notify-bridge 一致）。 */
interface HostContextLike {
  on?(
    name: string,
    listener: (...args: any[]) => unknown,
    options?: { prepend?: boolean; global?: boolean },
  ): () => unknown
}

function success(text: string): RemoteCommandResult {
  return { kind: 'success', text }
}

function failure(text: string): RemoteCommandResult {
  return { kind: 'error', text }
}

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

function isHeadless(): boolean {
  return Boolean(process.env.SSH_CONNECTION || process.env.SSH_CLIENT || process.env.CI) || !process.stdin.isTTY
}

/** 非无头环境直接用系统默认浏览器打开 OIDC 授权页。 */
function openExternalUrl(url: string): void {
  const platform = process.platform
  const command = platform === 'darwin' ? 'open' : platform === 'win32' ? 'cmd' : 'xdg-open'
  const args = platform === 'win32' ? ['/c', 'start', '', url] : [url]
  try {
    const child = spawn(command, args, { stdio: 'ignore', detached: true })
    child.on('error', () => undefined)
    child.unref()
  } catch {
    // 无桌面环境时忽略，授权 URL 仍会显示在命令结果里。
  }
}

function formatExpiry(ms: number): string {
  const iso = new Date(ms).toISOString()
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`
}

function loginInstruction(login: OidcLogin): string {
  const lines = [`需要登录 GoofToken，请在浏览器打开：`, login.authorizationUrl]
  if (isHeadless()) {
    lines.push('当前为无头环境：请在宿主机的浏览器打开上面的 URL 完成授权；也可执行 /remote login <完整回调 URL>。')
  } else {
    lines.push('浏览器完成授权后会自动继续。')
  }
  return lines.join('\n')
}

export function apply(ctx: Context, config: RemoteControlConfig): void {
  const cordisLogger = ctx.logger('remote-control')
  const emit = (method: 'debug' | 'info' | 'warn' | 'error') => (...args: unknown[]) =>
    (cordisLogger[method] as (...values: unknown[]) => void)(...args)
  const log: Logger = {
    debug: emit('debug'),
    info: emit('info'),
    warn: emit('warn'),
    error: emit('error'),
  }

  if (!config.enabled) {
    log.info('remote-control 已禁用')
    return
  }

  let resolved: ResolvedConfig
  try {
    resolved = resolveConfig(config)
  } catch (err) {
    log.error(`remote-control 配置无效: ${messageOf(err)}`)
    return
  }
  const domain = resolveDomain(config, resolved.issuerUrl)

  const store: CredentialStore = createCredentialStore(ctx, log)
  const rng: Rng = systemRng
  // 会话桥发放、WebUI 桥消费的 WebUI 数据面密钥；仅驻留内存。
  const webuiKeys = createWebUiKeyRegistry()

  let disposed = false
  /** 退出登录清理期间暂停隧道重连，避免凭据清理前又重新连上。 */
  let loggingOut = false
  const pendingAutoShare = new Set<string>()
  /** 新建后尚未发送首条消息的共享会话；空白会话不占配额。 */
  const blankSessions = new Set<string>()
  /** 已经历 turn/start 的会话；用于首发后立即按非空白上报。 */
  const startedSessions = new Set<string>()
  const autoShareSince = Date.now()
  let sessionBridge: SessionBridge | null = null
  let e2eeBridge: E2eeBridge | null = null
  let webuiBridge: WebUiBridge | null = null
  let sharedEvents: SharedEventsHub | null = null
  let notifyBridge: NotifyBridge | null = null
  let helloAck: HelloAckFrame | null = null
  let pendingLogin: OidcLogin | null = null
  let pendingAction: ResumeAction | null = null
  let loginCompletion: Promise<Grant> | null = null
  let loginStart: Promise<OidcLogin> | null = null
  let announcePromise: Promise<void> | null = null

  // ---- 身份与凭据 -------------------------------------------------------

  async function ensureIdentity(): Promise<DeviceIdentity> {
    const state = await store.load()
    if (state.identity) return state.identity
    const generated = generateDeviceKeys(rng)
    await store.saveIdentity(generated)
    log.info(`已生成本机 E2EE 设备密钥：${generated.bundle.keyId}`)
    return generated
  }

  async function currentNodeId(): Promise<string> {
    const identity = await ensureIdentity()
    const state = await store.load()
    if (state.grant && state.grant.nodeId !== identity.bundle.keyId) {
      await store.saveGrant({ ...state.grant, nodeId: identity.bundle.keyId })
      log.info(`节点 id 已更新为 ${identity.bundle.keyId}`)
    }
    return identity.bundle.keyId
  }

  async function validGrant(): Promise<Grant | null> {
    const state = await store.load()
    const grant = state.grant
    if (!grant) return null
    if (grant.expiresAt - Date.now() > GRANT_SKEW_MS) return grant
    if (!grant.refreshToken) return null
    try {
      const refreshed = await oidc.refresh(grant)
      if (refreshed) log.info('OIDC access token 已刷新')
      return refreshed
    } catch (err) {
      log.warn(`刷新 OIDC access token 失败: ${messageOf(err)}`)
      return null
    }
  }

  async function refreshGrantForTunnel(): Promise<Grant | null> {
    const state = await store.load()
    if (!state.grant) return null
    try {
      return await oidc.refresh(state.grant)
    } catch (err) {
      log.warn(`隧道 token 刷新失败: ${messageOf(err)}`)
      return null
    }
  }

  /** 宿主在小程序列表里的标题：用户自定义优先，否则用配置里的 nodeName。 */
  async function displayName(): Promise<string> {
    const custom = ((await store.load()).nodeName ?? '').trim()
    return custom || resolved.nodeName
  }

  // ---- 可选服务探测（webServer / connection / approval / questions / presets）

  const optionalServices = ['webServer', 'connection', 'approval', 'userQuestions', 'permissionPresets'].filter(
    (serviceName) => {
      try {
        return Boolean(ctx.get(serviceName))
      } catch {
        return false
      }
    },
  )
  log.debug(`可选服务：${optionalServices.length > 0 ? optionalServices.join(', ') : '无'}`)

  // ---- OIDC / 隧道 ------------------------------------------------------

  const oidc: OidcClient = createOidcClient({
    config: resolved,
    store,
    log,
    domain,
    nodeId: currentNodeId,
    rng,
  })

  const tunnel: Tunnel = createTunnel({
    config: resolved,
    store,
    log,
    refreshToken: refreshGrantForTunnel,
  })

  const quotaClient = createQuotaClient({
    config: resolved,
    store,
    refreshToken: refreshGrantForTunnel,
    log,
  })

  // ---- 状态帧 -----------------------------------------------------------

  function listSessions(): unknown[] {
    try {
      const service = ctx.get('sessions') as { list?: () => unknown[] } | undefined
      const sessions = service?.list?.()
      return Array.isArray(sessions) ? sessions : []
    } catch {
      return []
    }
  }

  function listSessionIds(): string[] {
    const out: string[] = []
    for (const session of listSessions()) {
      const id = (session as { id?: unknown } | undefined)?.id
      if (typeof id === 'string' && id.length > 0) out.push(id)
    }
    return out
  }

  function findSessionIn(sessions: unknown[], sessionId: string): unknown {
    return sessions.find((candidate) => {
      const record = candidate as { id?: unknown } | undefined
      return record?.id !== undefined && String(record.id) === sessionId
    })
  }

  function findSession(sessionId: string): unknown {
    return findSessionIn(listSessions(), sessionId)
  }

  /** 会话标题；标题服务不可用或没有标题时返回空串。 */
  function titleOfSession(session: unknown): string {
    try {
      const titles = ctx.get('sessionTitle') as
        | { get?: (session: unknown) => { title?: unknown } | undefined }
        | undefined
      const snapshot = titles?.get?.(session)
      if (typeof snapshot?.title === 'string') return snapshot.title.trim()
    } catch {
      // 标题服务不可用时由调用方决定回退值。
    }
    return ''
  }

  /**
   * 宿主当前会话摘要：与 WebUI `session.list` 返回的条目同形，供共享时补发
   * 最新的 `api-session/added`（创建时刻的旧摘要没有标题/运行状态）。
   */
  async function currentSessionSummary(sessionId: string): Promise<unknown | null> {
    try {
      const controller = ctx.get('sessionController') as
        | { list?: (request: unknown, signal?: AbortSignal) => Promise<{ items?: unknown[] }> }
        | undefined
      const result = await controller?.list?.({})
      const items = Array.isArray(result?.items) ? result.items : []
      return (
        items.find((item) => {
          const record = item as { sessionId?: unknown } | undefined
          return record?.sessionId === sessionId
        }) ?? null
      )
    } catch (err) {
      log.debug(`读取会话摘要失败: ${messageOf(err)}`)
      return null
    }
  }

  async function sessionSummaries(): Promise<SessionSummary[]> {
    if (!sessionBridge) return []
    const sessions = listSessions()
    let agents: { turnBoundaryOf?: (session: unknown) => { openTurnStartSeq?: unknown } | undefined } | undefined
    try {
      agents = ctx.get('agents') as typeof agents
    } catch {
      agents = undefined
    }
    const blankByController = new Map<string, boolean>()
    try {
      const controller = ctx.get('sessionController') as
        | { list?: (request: unknown, signal?: AbortSignal) => Promise<{ items?: unknown[] }> }
        | undefined
      const result = await controller?.list?.({})
      for (const item of Array.isArray(result?.items) ? result.items : []) {
        const record = item as { sessionId?: unknown; blank?: unknown } | undefined
        if (typeof record?.sessionId !== 'string') continue
        if (typeof record.blank === 'boolean') blankByController.set(record.sessionId, record.blank)
      }
    } catch (err) {
      log.debug(`读取会话空白状态失败: ${messageOf(err)}`)
    }

    return sessionBridge.shared.map((sessionId) => {
      const session = findSessionIn(sessions, sessionId) as { header?: { cwd?: unknown } } | undefined
      const title = titleOfSession(session) || sessionId
      let status: 'running' | 'idle' = 'idle'
      try {
        const boundary = agents?.turnBoundaryOf?.(session)
        if (boundary?.openTurnStartSeq !== null && boundary?.openTurnStartSeq !== undefined) status = 'running'
      } catch {
        // 会话不在 agent 注册表中时按 idle 处理。
      }
      const cwd = typeof session?.header?.cwd === 'string' ? session.header.cwd : process.cwd()
      const controllerBlank = blankByController.get(sessionId)
      if (controllerBlank === true && !startedSessions.has(sessionId)) blankSessions.add(sessionId)
      if (controllerBlank === false) {
        blankSessions.delete(sessionId)
        startedSessions.add(sessionId)
      }
      const blank = startedSessions.has(sessionId)
        ? false
        : blankSessions.has(sessionId) || controllerBlank === true
      return { sessionId, title, cwd, status, blank }
    })
  }

  /** 共享会话是否尚未开始使用；首发前据此决定是否校验配额。 */
  async function isBlankSession(sessionId: string): Promise<boolean> {
    const id = typeof sessionId === 'string' ? sessionId.trim() : ''
    if (!id) return false
    if (startedSessions.has(id)) return false
    if (blankSessions.has(id)) return true
    const summary = (await currentSessionSummary(id)) as { blank?: unknown } | null
    if (summary?.blank === true) {
      blankSessions.add(id)
      return true
    }
    if (summary) startedSessions.add(id)
    return false
  }

  async function sendHello(): Promise<void> {
    if (!sessionBridge) return
    const identity = await ensureIdentity()
    const state = await store.load()
    if (state.grant && state.grant.nodeId !== identity.bundle.keyId) {
      await store.saveGrant({ ...state.grant, nodeId: identity.bundle.keyId })
    }
    tunnel.sendText({
      t: 'hello',
      proto: 2,
      nodeId: identity.bundle.keyId,
      hostname: await displayName(),
      platform: process.platform,
      dshVersion: DSH_VERSION,
      pluginVersion: PLUGIN_VERSION,
      sessions: await sessionSummaries(),
      publicKey: identity.bundle,
      e2ee: resolved.webuiE2ee,
    })
  }

  async function sendStateSyncNow(): Promise<void> {
    if (!sessionBridge || tunnel.status !== 'online') return
    const identity = await ensureIdentity()
    const frame: StateSyncFrame = {
      t: 'state.sync',
      hostname: await displayName(),
      sessions: await sessionSummaries(),
      publicKey: identity.bundle,
      e2ee: resolved.webuiE2ee,
    }
    tunnel.sendText(frame)
  }

  function handleTunnelStatus(next: TunnelStatus): void {
    if (next === 'online') {
      helloAck = null
      const announce = (async () => {
        await sendHello()
        await sendStateSyncNow()
      })()
      announcePromise = announce
      void announce
        .catch((err: unknown) => log.warn(`发送隧道 hello 失败: ${messageOf(err)}`))
        .finally(() => {
          if (announcePromise === announce) announcePromise = null
        })
      return
    }
    announcePromise = null
    if (next === 'error' || next === 'offline') {
      helloAck = null
      log.debug(`tunnel 状态：${next}`)
    }
  }

  // ---- 隧道生命周期 -----------------------------------------------------

  async function syncTunnel(): Promise<void> {
    // 登录后隧道即保持在线，0 个共享会话也可被小程序发现并打开 WebUI。
    // 登录只由 enableSession / 登录恢复触发，这里不自动发起 OIDC 登录。
    if (disposed || loggingOut) {
      tunnel.disconnect()
      return
    }
    const grant = await validGrant()
    if (!grant) {
      tunnel.disconnect()
      return
    }
    if (tunnel.status === 'online') {
      if (announcePromise) {
        await announcePromise.catch(() => undefined)
        return
      }
      await sendStateSyncNow()
      return
    }
    try {
      await tunnel.connect()
    } catch (err) {
      log.warn(`连接远控隧道失败: ${messageOf(err)}`)
    }
  }

  function requestSync(): void {
    if (disposed) return
    void syncTunnel().catch((err: unknown) => log.warn(`同步远控状态失败: ${messageOf(err)}`))
  }

  // ---- 新会话自动共享 ---------------------------------------------------

  /** 新建会话自动加入共享集合；未登录或正在退出时不共享。 */
  async function autoShareSession(sessionId: string): Promise<void> {
    if (disposed || loggingOut) return
    if (!sessionBridge || sessionBridge.isShared(sessionId)) return
    const grant = await validGrant()
    if (!grant) return
    pendingAutoShare.add(sessionId)
    try {
      const result = await sessionBridge.toggle(sessionId, true)
      if (!result.ok) log.warn(`新会话自动共享失败: ${result.error ?? 'unknown error'}`)
    } catch (err) {
      log.warn(`新会话自动共享失败: ${messageOf(err)}`)
    } finally {
      pendingAutoShare.delete(sessionId)
    }
  }

  function onSessionCreated(session: unknown): void {
    try {
      const id = autoShareTarget(session as AutoShareSession | undefined, autoShareSince)
      if (!id) return
      blankSessions.add(id)
      void autoShareSession(id)
    } catch (err) {
      log.warn(`处理新会话自动共享失败: ${messageOf(err)}`)
    }
  }

  /** 首次 turn/start 后从空白变为已使用；同步给 BFF 以便计入配额。 */
  function onSessionStarted(session: unknown, event: unknown): void {
    try {
      const type = (event as { type?: unknown } | undefined)?.type
      if (type !== 'turn/start') return
      const id = (session as { id?: unknown } | undefined)?.id
      if (typeof id !== 'string' || !id.trim()) return
      const sessionId = id.trim()
      const wasBlank = blankSessions.has(sessionId)
      blankSessions.delete(sessionId)
      startedSessions.add(sessionId)
      if (wasBlank && sessionBridge?.isShared(sessionId)) void sendStateSyncNow()
    } catch (err) {
      log.warn(`处理会话开始使用失败: ${messageOf(err)}`)
    }
  }

  // ---- 登录状态机 -------------------------------------------------------

  async function resumeAction(action: ResumeAction | null): Promise<void> {
    if (!action) {
      await syncTunnel()
      return
    }
    if (action.kind === 'session') {
      if (sessionBridge) {
        const result = await enableSession(action.sessionId, true)
        if (result.kind !== 'success') log.warn(`登录后开启会话远控失败: ${result.text}`)
      }
    }
    await syncTunnel()
  }

  async function startLogin(action: ResumeAction | null): Promise<OidcLogin> {
    if (disposed) throw new Error('remote-control 已卸载')
    if (action) pendingAction = action
    if (pendingLogin) return pendingLogin
    if (loginStart) return loginStart

    const starting = oidc.start().then((login) => {
      pendingLogin = login
      if (!isHeadless()) openExternalUrl(login.authorizationUrl)
      const completion = login.wait().then(
        async (grant) => {
          pendingLogin = null
          loginCompletion = null
          const resume = pendingAction
          pendingAction = null
          log.info('OIDC 登录成功')
          try {
            await resumeAction(resume)
          } catch (err) {
            log.warn(`登录后恢复远控失败: ${messageOf(err)}`)
          }
          return grant
        },
        (err: unknown) => {
          pendingLogin = null
          loginCompletion = null
          pendingAction = null
          const code = (err as Partial<OidcError> | undefined)?.code
          if (code !== 'REMOTE_OIDC_CANCELLED' && code !== 'REMOTE_OIDC_TIMEOUT') {
            log.warn(`OIDC 登录失败: ${messageOf(err)}`)
          }
          throw err
        },
      )
      loginCompletion = completion
      void completion.catch(() => undefined)
      return login
    })
    loginStart = starting.finally(() => {
      loginStart = null
    })
    return loginStart
  }

  async function waitForLogin(login: OidcLogin): Promise<Grant> {
    if (loginCompletion) return loginCompletion
    return login.wait()
  }

  // ---- 命令控制器 -------------------------------------------------------

  async function enableSession(sessionId: string, enabled: boolean): Promise<RemoteCommandResult> {
    if (!sessionBridge) return failure('会话桥尚未初始化，请稍后重试。')
    if (!enabled) {
      const result = await sessionBridge.toggle(sessionId, false)
      await syncTunnel()
      return result.ok ? success('已关闭当前会话的远控。') : failure(`关闭会话远控失败：${result.error ?? 'unknown error'}`)
    }
    const grant = await validGrant()
    if (!grant) {
      const login = await startLogin({ kind: 'session', sessionId })
      return success(loginInstruction(login))
    }
    const result = await sessionBridge.toggle(sessionId, true)
    if (!result.ok) {
      if (result.code === 'REMOTE_QUOTA_EXCEEDED' && result.error) return failure(result.error)
      return failure(`开启会话远控失败：${result.error ?? 'unknown error'}`)
    }
    await syncTunnel()
    // E2EE 与安全码是宿主级概念：客户端首次连接时才进入待批准队列。
    return success('已开启会话远控。手机端首次连接会在宿主 WebUI 弹出配对确认，核对安全码后允许即可。')
  }

  async function approveClient(safetyNumber: string): Promise<RemoteCommandResult> {
    if (!e2eeBridge) return failure('E2EE 桥尚未初始化，请稍后重试。')
    const value = typeof safetyNumber === 'string' ? safetyNumber.trim() : ''
    if (!value) return failure('缺少安全码。')
    const result = await e2eeBridge.approve(value)
    if (!result.ok) return failure(`批准客户端失败：${result.error ?? 'unknown error'}`)
    return success(`已批准 ${result.approved} 个客户端。`)
  }

  async function resetClient(value: string): Promise<RemoteCommandResult> {
    if (!e2eeBridge) return failure('E2EE 桥尚未初始化，请稍后重试。')
    const target = typeof value === 'string' ? value.trim() : ''
    if (!target) return failure('缺少 clientId 或安全码。')
    const result = await e2eeBridge.reset(target)
    if (!result.ok) return failure(`重置客户端失败：${result.error ?? 'unknown error'}`)
    return success(`已清理 ${result.reset} 条客户端密钥/待批准记录。`)
  }

  /** 状态里的配额优先现取；查询失败回退到隧道 hello.ack。 */
  async function statusQuota(): Promise<SessionQuota | null> {
    try {
      return await quotaClient.load()
    } catch (err) {
      log.debug(`查询远控会话配额失败: ${messageOf(err)}`)
      return helloAck
        ? { tierCode: helloAck.tierCode, maxSessions: helloAck.maxSessions, usedSessions: helloAck.usedSessions }
        : null
    }
  }

  async function statusReport(): Promise<RemoteCommandResult> {
    const state = await store.load()
    const lines: string[] = []
    if (state.grant) {
      const expired = state.grant.expiresAt <= Date.now()
      lines.push(
        `登录：已登录（节点 ${state.grant.nodeId}，令牌${expired ? '已过期' : `至 ${formatExpiry(state.grant.expiresAt)}`}）`,
      )
    } else {
      lines.push('登录：未登录（在 /remote 菜单登录）')
    }
    lines.push(`隧道：${tunnel.status}`)
    lines.push(`宿主标题：${await displayName()}`)
    const quota = await statusQuota()
    if (quota) lines.push(`配额：档位 ${quota.tierCode}，共享会话 ${quota.usedSessions}/${quota.maxSessions}`)
    const shared = sessionBridge?.shared ?? []
    const summaries = await sessionSummaries()
    const started = summaries.filter((summary) => summary.blank !== true).length
    const blank = shared.length - started
    lines.push(`共享会话：${shared.length}${blank > 0 ? `（已开始 ${started}，空白 ${blank} 不计额度）` : ''}`)
    if (shared.length > 0) lines.push(`  ${shared.slice(0, 10).join(', ')}${shared.length > 10 ? ` 等 ${shared.length} 个` : ''}`)
    // 安全码按客户端列出，与会话无关：同一客户端访问该宿主的任何共享会话都只配对一次。
    const safety = e2eeBridge?.safetyNumbers() ?? []
    if (safety.length === 1) lines.push(`安全码：${safety[0].safetyNumber}（客户端 ${safety[0].clientId.slice(0, 12)}…）`)
    else {
      safety.forEach((entry, index) => {
        lines.push(`安全码（客户端 ${index + 1}）：${entry.safetyNumber} · ${entry.clientId.slice(0, 12)}…`)
      })
    }
    const pending = e2eeBridge?.pendingApprovals() ?? []
    if (pending.length > 0) {
      lines.push(`待批准客户端：${pending.length}（宿主 WebUI 弹窗确认；无头环境用 /remote approve <安全码>）`)
      for (const entry of pending.slice(0, 5)) {
        lines.push(`  安全码 ${entry.safetyNumber}（客户端 ${entry.clientId.slice(0, 12)}…）`)
      }
      if (pending.length > 5) lines.push(`  另有 ${pending.length - 5} 个待批准客户端`)
    }
    const clients = e2eeBridge?.clients() ?? []
    if (clients.length > 0) {
      lines.push(`远控客户端：${clients.length}（重新配对：/remote 菜单「重置客户端密钥」）`)
      for (const entry of clients.slice(0, 5)) {
        const label = entry.pending ? '待批准' : '已连接'
        lines.push(`  ${label} ${entry.clientId.slice(0, 12)}… 安全码 ${entry.safetyNumber}`)
      }
      if (clients.length > 5) lines.push(`  另有 ${clients.length - 5} 个客户端`)
    }
    if (pendingLogin) lines.push(`待完成登录：${pendingLogin.authorizationUrl}`)
    return success(lines.join('\n'))
  }

  async function loginCommand(callbackUrl?: string): Promise<RemoteCommandResult> {
    if (callbackUrl) {
      const login = pendingLogin
      if (!login) return failure('没有待完成的登录，请先在 /remote 菜单登录。')
      try {
        login.submit(callbackUrl)
      } catch (err) {
        return failure(`回调 URL 无效：${messageOf(err)}`)
      }
      try {
        await waitForLogin(login)
        return success('登录成功。')
      } catch (err) {
        return failure(`登录失败：${messageOf(err)}`)
      }
    }
    if (pendingLogin) return success(loginInstruction(pendingLogin))
    const login = await startLogin(null)
    return success(loginInstruction(login))
  }

  async function logoutCommand(): Promise<RemoteCommandResult> {
    // 退出过程中暂停隧道重连，避免清理凭据期间又被 state.sync 拉起。
    loggingOut = true
    const state = await store.load()
    pendingLogin?.cancel('logout')
    pendingLogin = null
    loginCompletion = null
    pendingAction = null
    if (state.grant) await oidc.revoke(state.grant)
    if (sessionBridge) await sessionBridge.stopAll()
    e2eeBridge?.dropAll()
    webuiBridge?.stopAll()
    tunnel.disconnect()
    await store.clear()
    loggingOut = false
    helloAck = null
    return success('已退出登录并清理本机远控凭据。')
  }

  /** `/remote name`：查看或自定义宿主在小程序列表里的标题。 */
  async function renameHost(value?: string): Promise<RemoteCommandResult> {
    if (value === undefined) {
      return success(
        [
          `当前宿主标题：「${await displayName()}」`,
          '修改：/remote name <标题>',
          '恢复默认：/remote name reset',
        ].join('\n'),
      )
    }
    const text = value.trim().replace(/\s+/g, ' ')
    if (!text) return failure('标题不能为空。')
    if ([...text].length > 32) return failure('标题最多 32 个字符。')
    if (text.toLowerCase() === 'reset') {
      await store.saveNodeName(undefined)
      requestSync()
      return success(`已恢复默认宿主标题「${resolved.nodeName}」。`)
    }
    await store.saveNodeName(text)
    requestSync()
    return success(`已更新宿主标题为「${text}」，手机端列表会立即同步。`)
  }

  const controller: RemoteCommandController = {
    session: enableSession,
    status: statusReport,
    approve: approveClient,
    reset: resetClient,
    name: renameHost,
    hostName: displayName,
    login: loginCommand,
    logout: logoutCommand,
  }

  // ---- 桥接与消息路由 ---------------------------------------------------

  sessionBridge = createQuotaGatedSessionBridge(
    createSessionBridge({
      log,
      onStateChanged: requestSync,
      // 已打开的远端 WebUI 只收到共享会话的增量事件：宿主切换共享后补一条。
      onSharedChanged: (sessionId, shared) => {
        try {
          webuiBridge?.notifySessionShared(sessionId, shared)
        } catch (err) {
          log.warn(`同步远端 WebUI 会话事件失败: ${messageOf(err)}`)
        }
        sharedEvents?.publish(sessionBridge?.shared ?? [])
      },
    }),
    { loadQuota: () => quotaClient.load(), log, isBlankSession },
  )
  e2eeBridge = createE2eeBridge({
    store,
    tunnel,
    rng,
    log,
    identity: ensureIdentity,
    webuiE2ee: resolved.webuiE2ee,
    sharedSessions: () => sessionBridge?.shared ?? [],
    keys: webuiKeys,
  })
  notifyBridge = createNotifyBridge(ctx, {
    config: resolved,
    log,
    tunnel,
    isShared: (sessionId) => sessionBridge?.isShared(sessionId) ?? false,
    sessionTitle: (sessionId) => titleOfSession(findSession(sessionId)),
  })
  webuiBridge = createWebUiBridge(ctx, {
    tunnel,
    log,
    keys: webuiKeys,
    // 自动共享在配额往返期间把会话视为共享，避免远端打开新会话时被 403。
    isSessionShared: (sessionId) =>
      sessionBridge!.isShared(sessionId) || pendingAutoShare.has(sessionId),
    allSessionIds: listSessionIds,
    sessionSummary: currentSessionSummary,
    sessionBlank: isBlankSession,
    // 远端空白会话首发前取一次账号配额：满额时拒绝首发，避免隧道被 BFF 关闭。
    sessionQuota: async () => {
      try {
        return await quotaClient.load()
      } catch (err) {
        log.warn(`首发前查询远控会话配额失败，按放行处理: ${messageOf(err)}`)
        return null
      }
    },
  })

  ctx.effect(() => {
    let off: (() => unknown) | undefined
    try {
      const on = (ctx as unknown as HostContextLike).on
      off = on?.call(ctx, 'session/created', onSessionCreated)
    } catch (err) {
      log.warn(`订阅 session/created 失败: ${messageOf(err)}`)
    }
    return () => {
      try {
        off?.()
      } catch {
        // 监听已随插件作用域移除时忽略。
      }
    }
  })

  ctx.effect(() => {
    let off: (() => unknown) | undefined
    try {
      const on = (ctx as unknown as HostContextLike).on
      off = on?.call(ctx, 'session/event', onSessionStarted)
    } catch (err) {
      log.warn(`订阅 session/event 失败: ${messageOf(err)}`)
    }
    return () => {
      try {
        off?.()
      } catch {
        // 监听已随插件作用域移除时忽略。
      }
    }
  })

  tunnel.onText((frame) => {
    try {
      if (frame.t === 'ping') {
        tunnel.sendText({ t: 'pong', ts: typeof frame.ts === 'number' ? frame.ts : Date.now() })
        return
      }
      if (frame.t === 'pong') return
      if (frame.t === 'hello.ack') {
        const ack = frame as HelloAckFrame
        helloAck = ack
        log.info(
          `隧道已就绪：档位 ${String(ack.tierCode ?? '?')}，共享会话 ${String(ack.usedSessions ?? '?')}/${String(ack.maxSessions ?? '?')}`,
        )
        return
      }
      e2eeBridge?.handleText(frame)
      webuiBridge?.handleText(frame)
    } catch (err) {
      log.error(`处理隧道文本帧失败: ${messageOf(err)}`)
    }
  })

  tunnel.onBinary((kind, streamId, payload, more) => {
    try {
      webuiBridge?.handleBinary(kind, streamId, payload, more)
    } catch (err) {
      log.error(`处理隧道二进制帧失败: ${messageOf(err)}`)
    }
  })

  tunnel.onStatus(handleTunnelStatus)

  ctx.effect(() => () => {
    if (disposed) return
    disposed = true
    pendingLogin?.cancel('remote-control 卸载')
    pendingLogin = null
    loginCompletion = null
    pendingAction = null
    try {
      oidc.dispose()
    } catch (err) {
      log.warn(`关闭 OIDC 客户端失败: ${messageOf(err)}`)
    }
    try {
      sessionBridge?.dispose()
    } catch (err) {
      log.warn(`关闭会话桥失败: ${messageOf(err)}`)
    }
    try {
      e2eeBridge?.dispose()
    } catch (err) {
      log.warn(`关闭 E2EE 桥失败: ${messageOf(err)}`)
    }
    try {
      notifyBridge?.dispose()
    } catch (err) {
      log.warn(`关闭通知桥失败: ${messageOf(err)}`)
    }
    try {
      webuiBridge?.stopAll()
    } catch (err) {
      log.warn(`关闭 WebUI 桥失败: ${messageOf(err)}`)
    }
    try {
      webuiKeys.dispose()
    } catch (err) {
      log.warn(`清理 WebUI E2EE 密钥失败: ${messageOf(err)}`)
    }
    try {
      tunnel.dispose()
    } catch (err) {
      log.warn(`关闭隧道失败: ${messageOf(err)}`)
    }
  })

  ctx.effect(() => {
    sharedEvents = registerSharedEvents(ctx, {
      shared: () => sessionBridge?.shared ?? [],
      log,
    })
    return () => {
      sharedEvents?.dispose()
      sharedEvents = null
    }
  })

  ctx.effect(() => {
    const off = registerPromptGate(ctx, {
      isSessionShared: (sessionId) => sessionBridge?.isShared(sessionId) ?? false,
      isSessionBlank: isBlankSession,
      loadQuota: async () => {
        try {
          return await quotaClient.load()
        } catch (err) {
          log.warn(`首发拦截查询远控配额失败，按放行处理: ${messageOf(err)}`)
          return null
        }
      },
      log,
    })
    return () => {
      try {
        off()
      } catch {
        // 已卸载的监听无需重复移除。
      }
    }
  })

  ctx.effect(() => {
    try {
      return registerControlRoute(ctx, {
        runtime: { session: sessionBridge!, e2ee: e2eeBridge! },
        controller,
        loggedIn: async () => Boolean((await store.load()).grant),
        log,
        onChanged: () => {
          void syncTunnel().catch((err: unknown) => log.warn(`控制路由同步隧道失败: ${messageOf(err)}`))
        },
      })
    } catch (err) {
      log.warn(`控制路由未注册: ${messageOf(err)}`)
      return () => undefined
    }
  })

  ctx.effect(() => registerRemoteCommand(ctx, controller, log))

  log.info(`remote-control 已加载：issuer=${resolved.issuerUrl} relay=${resolved.relayUrl}`)
  // 已有 grant 的宿主在插件加载后立即上线；0 个共享会话也保持隧道在线。
  void syncTunnel().catch((err: unknown) => log.warn(`启动后同步远控状态失败: ${messageOf(err)}`))
}
