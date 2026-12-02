/**
 * 宿主共享会话的 SSE 推送（`/api/gooftoken-remote/events`）。
 *
 * 侧栏标记不再轮询控制路由：客户端连上后立即收到当前共享集合，之后
 * 每次共享/取消共享由宿主直接推送。鉴权与 control 路由一致，使用
 * `connection.admit` 的宿主浏览器会话。
 */
import type { IncomingMessage, ServerResponse } from 'node:http'

import type { Context } from '@deepseek-ai/cordis'

import type { Logger } from './config.js'

export const SHARED_EVENTS_PATH = '/api/gooftoken-remote/events'

interface WebRouteLike {
  kind: 'exact'
  path: string
  handler(req: IncomingMessage, res: ServerResponse): void | Promise<void>
}

interface WebServerLike {
  register?(route: WebRouteLike): () => void
}

interface AdmissionLike {
  rejection?: number
}

interface ConnectionLike {
  admit?(request: { headers: IncomingMessage['headers'] }): AdmissionLike
}

interface HostContextLike {
  get?(name: string): unknown
}

export interface SharedEventsDeps {
  /** 当前共享会话快照（每次连接与推送时读取）。 */
  shared(): readonly string[]
  log: Logger
}

export interface SharedEventsHub {
  /** 共享集合变化时推送给所有已连接客户端。 */
  publish(sessions: readonly string[]): void
  dispose(): void
}

function serviceOf<T>(ctx: Context, name: string): T | undefined {
  try {
    const read = (ctx as unknown as HostContextLike).get
    return typeof read === 'function' ? (read.call(ctx, name) as T | undefined) : undefined
  } catch {
    return undefined
  }
}

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

function frame(sessions: readonly string[]): string {
  return `data: ${JSON.stringify({ type: 'sessions', sessions })}\n\n`
}

function noopHub(log: Logger, reason: string): SharedEventsHub {
  log.debug(`shared-events: ${reason}`)
  return { publish() {}, dispose() {} }
}

/** 注册 SSE 路由；webServer 不可用时返回空实现。 */
export function registerSharedEvents(ctx: Context, deps: SharedEventsDeps): SharedEventsHub {
  const webServer = serviceOf<WebServerLike>(ctx, 'webServer')
  if (!webServer?.register) return noopHub(deps.log, 'webServer 不可用，跳过共享会话推送')

  const clients = new Set<ServerResponse>()
  let disposed = false

  const send = (res: ServerResponse, sessions: readonly string[]): void => {
    try {
      res.write(frame(sessions))
    } catch {
      clients.delete(res)
      try {
        res.destroy()
      } catch {
        // 已断开。
      }
    }
  }

  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    if (disposed) {
      res.writeHead(404)
      res.end()
      return
    }
    if (req.method !== 'GET') {
      res.writeHead(405, { allow: 'GET' })
      res.end()
      return
    }
    const connection = serviceOf<ConnectionLike>(ctx, 'connection')
    let admission: AdmissionLike
    try {
      admission = connection?.admit?.({ headers: req.headers }) ?? { rejection: 401 }
    } catch {
      admission = { rejection: 401 }
    }
    if (admission.rejection !== undefined) {
      res.writeHead(admission.rejection)
      res.end()
      return
    }

    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    })
    clients.add(res)
    const cleanup = (): void => {
      clients.delete(res)
    }
    req.on('close', cleanup)
    res.on('close', cleanup)
    res.on('error', cleanup)
    send(res, deps.shared())
  }

  let unregister: (() => void) | undefined
  try {
    unregister = webServer.register({ kind: 'exact', path: SHARED_EVENTS_PATH, handler })
  } catch (err) {
    deps.log.warn(`shared-events: 注册路由失败: ${messageOf(err)}`)
    return noopHub(deps.log, '路由注册失败')
  }

  return {
    publish(sessions) {
      if (disposed) return
      for (const res of [...clients]) send(res, sessions)
    },
    dispose() {
      if (disposed) return
      disposed = true
      for (const res of [...clients]) {
        try {
          res.end()
        } catch {
          // 已断开。
        }
      }
      clients.clear()
      try {
        unregister?.()
      } catch {
        // 已卸载的 webServer 无需重复注销。
      }
    },
  }
}
