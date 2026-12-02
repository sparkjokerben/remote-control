/**
 * 账号级共享会话配额（契约 §3）：GET {relay http(s)}/dsh-tunnel/quota，
 * 401 时刷新 access token 重试一次。配额按账号所有在线宿主的共享会话合计。
 * 同时提供会话桥的配额门面：开启共享前检查，查询失败放行（fail-open）。
 */
import type { Logger, ResolvedConfig } from './config.js'
import type { CredentialStore, Grant } from './credentials.js'
import type { SessionBridge } from './session-bridge.js'

const QUOTA_PATH = '/dsh-tunnel/quota'
const QUOTA_TIMEOUT_MS = 10_000

export interface SessionQuota {
  tierCode: string
  maxSessions: number
  usedSessions: number
}

export interface QuotaClient {
  load(): Promise<SessionQuota>
}

export interface QuotaClientDeps {
  config: ResolvedConfig
  store: CredentialStore
  refreshToken(): Promise<Grant | null>
  log: Logger
}

export type QuotaErrorCode =
  | 'REMOTE_QUOTA_NO_GRANT'
  | 'REMOTE_QUOTA_NETWORK'
  | 'REMOTE_QUOTA_HTTP'
  | 'REMOTE_QUOTA_RESPONSE'

export class QuotaError extends Error {
  readonly code: QuotaErrorCode
  readonly status?: number

  constructor(code: QuotaErrorCode, message: string, options: { status?: number; cause?: unknown } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause })
    this.name = 'QuotaError'
    this.code = code
    if (options.status !== undefined) this.status = options.status
  }
}

/** maxSessions<=0 表示不限；已用达到上限即拒绝。 */
export function quotaExceeded(quota: { maxSessions: number; usedSessions: number }): boolean {
  return quota.maxSessions > 0 && quota.usedSessions >= quota.maxSessions
}

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

function quotaUrl(relayUrl: string): string {
  const http = relayUrl
    .trim()
    .replace(/^ws(s?):\/\//i, 'http$1://')
    .replace(/\/+$/, '')
  return `${http}${QUOTA_PATH}`
}

function isSessionCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && Number.isInteger(value) && value >= 0
}

function reasonText(value: unknown, text: string): string {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const record = value as Record<string, unknown>
    for (const key of ['message', 'reason', 'error'] as const) {
      const candidate = record[key]
      if (typeof candidate === 'string' && candidate.trim()) return candidate.trim()
    }
  }
  return text.trim().replace(/\s+/g, ' ').slice(0, 200)
}

async function readBody(response: Response): Promise<{ value: unknown; text: string }> {
  let text = ''
  try {
    text = await response.text()
  } catch {
    // 空响应体按无内容处理。
  }
  let value: unknown
  if (text.trim()) {
    try {
      value = JSON.parse(text)
    } catch {
      value = undefined
    }
  }
  return { value, text }
}

async function parseQuota(response: Response): Promise<SessionQuota> {
  const { value, text } = await readBody(response)
  const reason = reasonText(value, text)
  const detail = reason ? `：${reason}` : ''
  const status = `HTTP ${response.status}`
  if (!response.ok) {
    throw new QuotaError('REMOTE_QUOTA_HTTP', `远控配额查询失败（${status}${detail}）`, {
      status: response.status,
    })
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new QuotaError('REMOTE_QUOTA_RESPONSE', `远控配额响应无效（${status}${detail}）`, {
      status: response.status,
    })
  }
  const body = value as { code?: unknown; data?: unknown }
  if (body.code !== 0) {
    throw new QuotaError(
      'REMOTE_QUOTA_RESPONSE',
      `远控配额查询失败（${status}，code=${String(body.code)}${detail}）`,
      { status: response.status },
    )
  }
  if (typeof body.data !== 'object' || body.data === null || Array.isArray(body.data)) {
    throw new QuotaError('REMOTE_QUOTA_RESPONSE', `远控配额响应缺少 data（${status}${detail}）`, {
      status: response.status,
    })
  }
  const data = body.data as Record<string, unknown>
  const tierCode = data.tier_code
  const maxSessions = data.max_sessions
  const usedSessions = data.used_sessions
  if (typeof tierCode !== 'string' || tierCode.length === 0) {
    throw new QuotaError('REMOTE_QUOTA_RESPONSE', '远控配额响应缺少 tier_code', { status: response.status })
  }
  if (!isSessionCount(maxSessions) || !isSessionCount(usedSessions)) {
    throw new QuotaError('REMOTE_QUOTA_RESPONSE', '远控配额响应的会话数无效', { status: response.status })
  }
  return { tierCode, maxSessions, usedSessions }
}

export function createQuotaClient(deps: QuotaClientDeps): QuotaClient {
  const url = quotaUrl(deps.config.relayUrl)

  async function send(accessToken: string): Promise<Response> {
    try {
      return await fetch(url, {
        method: 'GET',
        headers: {
          accept: 'application/json',
          authorization: `Bearer ${accessToken}`,
        },
        signal: AbortSignal.timeout(QUOTA_TIMEOUT_MS),
      })
    } catch (err) {
      throw new QuotaError('REMOTE_QUOTA_NETWORK', `远控配额查询失败：${messageOf(err)}`, { cause: err })
    }
  }

  return {
    async load() {
      const state = await deps.store.load()
      const grant = state.grant
      if (!grant?.accessToken) {
        throw new QuotaError('REMOTE_QUOTA_NO_GRANT', '尚未登录，无法查询远控配额')
      }
      let response = await send(grant.accessToken)
      if (response.status === 401) {
        deps.log.info('远控配额查询收到 401，刷新 OIDC access token 后重试')
        let refreshed: Grant | null = null
        try {
          refreshed = await deps.refreshToken()
        } catch (err) {
          deps.log.warn(`远控配额查询刷新 token 失败: ${messageOf(err)}`)
        }
        if (!refreshed?.accessToken) return parseQuota(response)
        await response.body?.cancel().catch(() => undefined)
        response = await send(refreshed.accessToken)
      }
      return parseQuota(response)
    },
  }
}

export interface QuotaGatedSessionBridgeDeps {
  loadQuota(): Promise<SessionQuota>
  log: Logger
  /** 空白会话尚未开始使用，不占配额；查询失败按已开始处理。 */
  isBlankSession?(sessionId: string): boolean | Promise<boolean>
}

/**
 * 会话桥配额门面：开启共享前检查账号额度；幂等开启与关闭直接委托，
 * 查询失败只告警并放行（fail-open）。
 */
export function createQuotaGatedSessionBridge(
  bridge: SessionBridge,
  deps: QuotaGatedSessionBridgeDeps,
): SessionBridge {
  return {
    get shared() {
      return bridge.shared
    },
    isShared: (sessionId) => bridge.isShared(sessionId),
    status: (sessionId) => bridge.status(sessionId),
    async toggle(sessionId, enabled) {
      if (!enabled || bridge.isShared(sessionId)) return bridge.toggle(sessionId, enabled)
      if (deps.isBlankSession) {
        try {
          if (await deps.isBlankSession(sessionId)) return bridge.toggle(sessionId, enabled)
        } catch (err) {
          deps.log.warn(`查询会话空白状态失败，按已开始处理: ${messageOf(err)}`)
        }
      }
      let quota: SessionQuota | null = null
      try {
        quota = await deps.loadQuota()
      } catch (err) {
        deps.log.warn(`查询远控会话配额失败，按放行处理: ${messageOf(err)}`)
      }
      if (quota && quotaExceeded(quota)) {
        return {
          ok: false,
          code: 'REMOTE_QUOTA_EXCEEDED',
          error: `远控会话已达档位上限（${quota.maxSessions} 个），请先在其它设备关闭一个共享会话，或升级档位后重试。`,
        }
      }
      return bridge.toggle(sessionId, enabled)
    },
    stopAll: () => bridge.stopAll(),
    dispose: () => bridge.dispose(),
  }
}
