/**
 * 会话共享桥（契约 §2、§6）：按 session 显式开启/关闭远控。
 * 远控不再以共享会话为前提：宿主登录后隧道即保持在线，小程序可打开 WebUI
 * 并在其中新建会话；共享集合只决定 WebUI 里哪些会话可见可操作（新建的顶层
 * 会话会自动共享，恢复/打开的旧会话需手动开启）。E2EE 与安全码是宿主级概念，
 * 见 `e2ee-bridge.ts`，本桥不参与任何密钥或棘轮状态。
 */
import type { Logger } from './config.js'

export interface SessionBridgeDeps {
  log: Logger
  /** 共享集合变化后触发隧道建立/断开或 state.sync。 */
  onStateChanged(): void
  /** 单个会话的共享状态变化（用于给已打开的远端 WebUI 补发事件）。 */
  onSharedChanged?(sessionId: string, shared: boolean): void
}

export type SessionToggleErrorCode = 'REMOTE_QUOTA_EXCEEDED'

export interface SessionToggleResult {
  ok: boolean
  error?: string
  /** 配额门面拒绝时标记，便于命令层原样展示配额提示。 */
  code?: SessionToggleErrorCode
}

export interface SessionBridge {
  readonly shared: string[]
  isShared(sessionId: string): boolean
  status(sessionId?: string): { shared: boolean }
  toggle(sessionId: string, enabled: boolean): Promise<SessionToggleResult>
  stopAll(): Promise<void>
  dispose(): void
}

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

/** 创建会话共享桥；共享集合只保存在内存，dispose() 负责清理。 */
export function createSessionBridge(deps: SessionBridgeDeps): SessionBridge {
  const sharedIds: string[] = []
  let disposed = false

  function isShared(sessionId: string): boolean {
    return sharedIds.includes(sessionId)
  }

  function notifySharedChanged(sessionId: string, shared: boolean): void {
    try {
      deps.onSharedChanged?.(sessionId, shared)
    } catch (err) {
      deps.log.warn(`session-bridge: onSharedChanged 失败: ${messageOf(err)}`)
    }
  }

  function requestStateSync(): void {
    if (disposed) return
    try {
      deps.onStateChanged()
    } catch (err) {
      deps.log.warn(`session-bridge: onStateChanged 失败: ${messageOf(err)}`)
    }
  }

  return {
    get shared() {
      return [...sharedIds]
    },
    isShared,
    status(sessionId) {
      const id = typeof sessionId === 'string' ? sessionId.trim() : ''
      if (!id) return { shared: sharedIds.length > 0 }
      return { shared: isShared(id) }
    },
    async toggle(sessionId, enabled) {
      if (disposed) return { ok: false, error: 'session bridge is disposed' }
      const id = typeof sessionId === 'string' ? sessionId.trim() : ''
      if (!id) return { ok: false, error: 'REMOTE_SESSION_BAD_MESSAGE: sessionId is required' }
      if (enabled) {
        if (!sharedIds.includes(id)) {
          sharedIds.push(id)
          notifySharedChanged(id, true)
          requestStateSync()
        }
        return { ok: true }
      }
      const index = sharedIds.indexOf(id)
      if (index >= 0) {
        sharedIds.splice(index, 1)
        notifySharedChanged(id, false)
        requestStateSync()
      }
      return { ok: true }
    },
    async stopAll() {
      if (disposed) return
      if (sharedIds.length === 0) return
      const removed = sharedIds.splice(0, sharedIds.length)
      for (const id of removed) notifySharedChanged(id, false)
      requestStateSync()
    },
    dispose() {
      disposed = true
      sharedIds.length = 0
    },
  }
}
