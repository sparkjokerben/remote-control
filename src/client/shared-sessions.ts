/**
 * 宿主侧栏「已开启远控」标记的数据源。
 *
 * 宿主通过 `/api/gooftoken-remote/events` 推送共享集合；首次连接即完整
 * 快照。集合不变时不通知订阅者，避免侧栏无谓重渲染。
 */

export interface SharedSessionStore {
  getSnapshot(): ReadonlySet<string>
  subscribe(listener: () => void): () => void
  set(ids: readonly string[]): void
}

/** 规范化控制路由的 `data.sessions`；不是数组时返回 null，保留上一份快照。 */
export function normalizeSharedSessionIds(value: unknown): string[] | null {
  if (!Array.isArray(value)) return null
  const seen = new Set<string>()
  const ids: string[] = []
  for (const item of value) {
    if (typeof item !== 'string') continue
    const id = item.trim()
    if (!id || seen.has(id)) continue
    seen.add(id)
    ids.push(id)
  }
  return ids
}

/** 创建共享会话快照存储；快照引用只在集合变化时替换。 */
export function createSharedSessionStore(): SharedSessionStore {
  let snapshot: ReadonlySet<string> = new Set()
  const listeners = new Set<() => void>()

  function same(ids: readonly string[]): boolean {
    if (ids.length !== snapshot.size) return false
    for (const id of ids) {
      if (!snapshot.has(id)) return false
    }
    return true
  }

  return {
    getSnapshot: () => snapshot,
    subscribe(listener) {
      listeners.add(listener)
      return () => {
        listeners.delete(listener)
      }
    },
    set(ids) {
      if (same(ids)) return
      snapshot = new Set(ids)
      for (const listener of [...listeners]) {
        try {
          listener()
        } catch {
          // 单个订阅者异常不阻塞其余订阅者。
        }
      }
    },
  }
}
