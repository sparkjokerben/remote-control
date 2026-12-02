/**
 * WebUI 数据面 E2EE 的临时密钥登记表。E2EE 的作用域是整个宿主：
 * 小程序经宿主级棘轮申请，宿主只保存在内存；TTL 到期、退出登录/插件卸载
 * 或显式释放后，后续 HTTP/WS 请求立即失效。会话可见性由共享白名单
 * 在代理层单独约束，key 本身不绑定 session。
 */
import { randomBytes } from 'node:crypto'

export interface WebUiKeyEntry {
  /** 16 字节随机标识（base64url），随 `#gt=<id>.<key>` 片段传给页面。 */
  webuiId: string
  clientId: string
  /** 32 字节 AES-256-GCM 密钥（base64url）。 */
  key: string
  createdAt: number
  expiresAt: number
}

export interface WebUiKeyRegistryOptions {
  now?(): number
  ttlMs?: number
  maxKeys?: number
  maxPerClient?: number
}

export interface WebUiKeyRegistry {
  /** 达到容量上限时返回 null（E2EE 桥据此回复 KEY_STORE_FULL）。 */
  issue(clientId: string): WebUiKeyEntry | null
  /** 过期密钥按不存在处理。 */
  lookup(webuiId: string): WebUiKeyEntry | undefined
  revoke(webuiId: string): boolean
  /** 清理某个客户端的全部密钥，用于重置客户端或停止远控。 */
  revokeClient(clientId: string): number
  revokeAll(): void
  dispose(): void
}

export const WEBUI_KEY_TTL_MS = 2 * 60 * 60_000
export const WEBUI_KEY_MAX_KEYS = 16
export const WEBUI_KEY_MAX_PER_CLIENT = 4
export const WEBUI_ID_BYTES = 16
export const WEBUI_KEY_BYTES = 32

function randomToken(bytes: number): string {
  return randomBytes(bytes).toString('base64url')
}

export function createWebUiKeyRegistry(options: WebUiKeyRegistryOptions = {}): WebUiKeyRegistry {
  const now = options.now ?? Date.now
  const ttlMs = options.ttlMs ?? WEBUI_KEY_TTL_MS
  const maxKeys = options.maxKeys ?? WEBUI_KEY_MAX_KEYS
  const maxPerClient = options.maxPerClient ?? WEBUI_KEY_MAX_PER_CLIENT
  const entries = new Map<string, WebUiKeyEntry>()
  let disposed = false

  function prune(at: number): void {
    for (const [id, entry] of entries) {
      if (entry.expiresAt <= at) entries.delete(id)
    }
  }

  function countClient(clientId: string): number {
    let count = 0
    for (const entry of entries.values()) if (entry.clientId === clientId) count += 1
    return count
  }

  return {
    issue(clientId) {
      if (disposed) return null
      if (typeof clientId !== 'string' || !clientId) return null
      const at = now()
      prune(at)
      // 宿主级密钥对同一客户端幂等：重复打开 WebUI 复用同一把 key，
      // 避免小程序反复进入页面耗尽密钥表。
      for (const entry of entries.values()) {
        if (entry.clientId === clientId) return entry
      }
      if (entries.size >= maxKeys) return null
      if (countClient(clientId) >= maxPerClient) return null
      let webuiId = randomToken(WEBUI_ID_BYTES)
      while (entries.has(webuiId)) webuiId = randomToken(WEBUI_ID_BYTES)
      const entry: WebUiKeyEntry = {
        webuiId,
        clientId,
        key: randomToken(WEBUI_KEY_BYTES),
        createdAt: at,
        expiresAt: at + ttlMs,
      }
      entries.set(webuiId, entry)
      return entry
    },
    lookup(webuiId) {
      if (disposed || typeof webuiId !== 'string' || !webuiId) return undefined
      prune(now())
      return entries.get(webuiId)
    },
    revoke(webuiId) {
      if (disposed || typeof webuiId !== 'string' || !webuiId) return false
      prune(now())
      return entries.delete(webuiId)
    },
    revokeClient(clientId) {
      if (disposed || typeof clientId !== 'string' || !clientId) return 0
      prune(now())
      let removed = 0
      for (const [id, entry] of entries) {
        if (entry.clientId !== clientId) continue
        entries.delete(id)
        removed += 1
      }
      return removed
    },
    revokeAll() {
      entries.clear()
    },
    dispose() {
      disposed = true
      entries.clear()
    },
  }
}
