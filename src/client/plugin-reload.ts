/**
 * 宿主 WebUI 插件图变化后整页重载。
 *
 * 复用 dsh 的 `/plugins/events` SSE：首帧是连接时的完整图（跳过），
 * 后续 graph 帧的 rev 变化说明有插件被启用/禁用或重载，整页刷新才能
 * 重新执行垫片与插件入口。重载后新页面的首帧同样跳过，不会循环刷新。
 */

/** `/plugins/events` 的最小帧形状。 */
export interface PluginGraphFrame {
  type?: unknown
  graph?: { rev?: unknown }
}

export interface PluginEventSourceLike {
  addEventListener(type: 'message', listener: (event: { data?: unknown }) => void): void
  removeEventListener(type: 'message', listener: (event: { data?: unknown }) => void): void
  close(): void
}

export interface PluginReloadOptions {
  createEventSource(): PluginEventSourceLike
  reload(): void
}

/**
 * 订阅插件图变化；返回取消订阅函数。SSE 不可用时不产生副作用。
 */
export function watchPluginGraphReload(options: PluginReloadOptions): () => void {
  let source: PluginEventSourceLike
  try {
    source = options.createEventSource()
  } catch {
    return () => undefined
  }
  let firstGraph = true
  let lastRev: string | null = null
  let stopped = false

  const onMessage = (event: { data?: unknown }): void => {
    if (stopped) return
    try {
      const raw = typeof event.data === 'string' ? event.data : ''
      if (!raw) return
      const frame = JSON.parse(raw) as PluginGraphFrame
      if (!frame || frame.type !== 'graph') return
      const rev = frame.graph?.rev
      if (typeof rev !== 'string' || rev.length === 0) return
      if (firstGraph) {
        firstGraph = false
        lastRev = rev
        return
      }
      if (rev === lastRev) return
      lastRev = rev
      options.reload()
    } catch {
      // 非 JSON 或未知帧忽略，不影响宿主页面。
    }
  }

  try {
    source.addEventListener('message', onMessage)
  } catch {
    try {
      source.close()
    } catch {
      // 关闭失败时无需处理。
    }
    return () => undefined
  }

  return () => {
    stopped = true
    try {
      source.removeEventListener('message', onMessage)
    } catch {
      // 已关闭的事件源无需移除监听。
    }
    try {
      source.close()
    } catch {
      // 重复关闭时忽略。
    }
  }
}
