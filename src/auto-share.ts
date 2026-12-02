/**
 * 新会话自动共享（契约 §2）：插件加载后新建的顶层会话自动加入共享集合。
 * 恢复/打开的历史会话与子代理会话不自动共享；配额仍由会话桥门面检查。
 */

export interface AutoShareSession {
  id?: unknown
  header?: { createdAt?: unknown; origin?: unknown; delegationDepth?: unknown }
}

/**
 * 返回可自动共享的会话 id；不满足条件时返回 null。
 * `since` 为插件加载时刻，确保只自动共享加载之后新建的会话。
 */
export function autoShareTarget(session: AutoShareSession | undefined, since: number): string | null {
  if (!session || typeof session !== 'object') return null
  const rawId = session.id
  if (typeof rawId !== 'string') return null
  const id = rawId.trim()
  if (!id) return null
  const header = session.header
  if (!header || typeof header !== 'object') return null
  if (header.origin === 'subagent') return null
  if (typeof header.delegationDepth === 'number' && header.delegationDepth > 0) return null
  const createdAt = header.createdAt
  if (typeof createdAt !== 'number' || !Number.isFinite(createdAt) || createdAt < 0 || createdAt < since) {
    return null
  }
  return id
}
