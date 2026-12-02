/**
 * 订阅消息桥：仅对已共享的 session 触发审批/提问/回合结束提醒。
 * 正常放行本地 answerer（next()），交互结算或 abort 时立即撤销尚未投递的提醒。
 */
import { randomUUID } from 'node:crypto'

import type { Context } from '@deepseek-ai/cordis'

import type { Logger, ResolvedConfig } from './config.js'
import type { Tunnel } from './tunnel.js'
import type { NotifyKind } from './tunnel-protocol.js'

export interface NotifyBridgeDeps {
  config: ResolvedConfig
  log: Logger
  tunnel: Tunnel
  isShared(sessionId: string): boolean
  /** 会话标题，用作「事件名称」；取不到时回退为通用名称。 */
  sessionTitle?(sessionId: string): string
}

export interface NotifyBridge {
  dispose(): void
}

interface NotifyEvent {
  kind: NotifyKind
  sessionId?: string
  title: string
  summary: string
}

interface HostAgentLike {
  session?: { id?: unknown }
}

interface ApprovalRequestLike {
  agent?: HostAgentLike
  toolName?: unknown
  signal?: AbortSignal
}

interface QuestionRequestLike {
  agent?: HostAgentLike
  questions?: unknown
  signal?: AbortSignal
}

interface SessionEventLike {
  type?: unknown
  data?: { reason?: { kind?: unknown } }
}

interface HostContextLike {
  on?(
    name: string,
    listener: (...args: any[]) => unknown,
    options?: { prepend?: boolean; global?: boolean },
  ): () => unknown
}

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

function sessionIdOf(request: { agent?: HostAgentLike } | undefined): string | undefined {
  const id = request?.agent?.session?.id
  if (typeof id !== 'string') return undefined
  const value = id.trim()
  return value || undefined
}

export function createNotifyBridge(ctx: Context, deps: NotifyBridgeDeps): NotifyBridge {
  const disposers: Array<() => unknown> = []
  let disposed = false

  function sessionLabel(sessionId: string): string {
    try {
      // 订阅消息 thing 值不接受换行等控制字符。
      const title = deps.sessionTitle?.(sessionId)?.replace(/\s+/g, ' ').trim()
      if (title) return title
    } catch {
      // 标题解析失败按通用名称处理。
    }
    return '远控会话'
  }

  function onHostEvent(
    name: string,
    listener: (...args: any[]) => unknown,
    options?: { prepend?: boolean },
  ): void {
    try {
      const on = (ctx as unknown as HostContextLike).on
      const off = on?.call(ctx, name, listener, options)
      if (typeof off === 'function') disposers.push(off)
    } catch (err) {
      deps.log.warn(`notify-bridge: 订阅 ${name} 失败: ${messageOf(err)}`)
    }
  }

  function trigger(event: NotifyEvent): string | undefined {
    if (disposed) return undefined
    if (event.kind === 'turn_end' || event.kind === 'turn_error') {
      if (!deps.config.notifyOnTurnEnd) return undefined
    } else if (!deps.config.notifyOnApproval) {
      return undefined
    }
    if (deps.tunnel.status !== 'online') return undefined
    const eventId = randomUUID()
    deps.tunnel.sendText({
      t: 'notify.trigger',
      eventId,
      sessionId: event.sessionId,
      kind: event.kind,
      title: event.title,
      summary: event.summary,
      ts: Date.now(),
    })
    return eventId
  }

  /** 交互在宽限窗口内已结算：让中继撤销本次订阅消息投递。 */
  function cancel(eventId: string): void {
    if (disposed || !eventId) return
    if (deps.tunnel.status !== 'online') return
    deps.tunnel.sendText({ t: 'notify.cancel', eventId })
  }

  /** 放行本地 answerer，并在结算/中止时撤销订阅消息。 */
  function guard<T>(run: () => Promise<T> | T, eventId: string | undefined, signal?: AbortSignal): Promise<T> {
    let settled = false
    const settle = (): void => {
      if (settled) return
      settled = true
      if (eventId) cancel(eventId)
    }
    if (signal) {
      if (signal.aborted) settle()
      else signal.addEventListener('abort', settle, { once: true })
    }
    let result: Promise<T> | T
    try {
      result = run()
    } catch (err) {
      settle()
      throw err
    }
    return Promise.resolve(result).then(
      (value) => {
        settle()
        return value
      },
      (err: unknown) => {
        settle()
        throw err
      },
    )
  }

  function onApprovalRequest(
    request: ApprovalRequestLike,
    next: () => Promise<unknown>,
  ): Promise<unknown> {
    const sessionId = sessionIdOf(request)
    if (!sessionId || !deps.isShared(sessionId)) return next()
    const eventId = trigger({
      kind: 'approval',
      sessionId,
      title: sessionLabel(sessionId),
      summary:
        typeof request?.toolName === 'string' && request.toolName
          ? `工具 ${request.toolName} 等待审批`
          : '有工具调用等待审批',
    })
    return guard(next, eventId, request?.signal)
  }

  function onQuestionRequest(
    request: QuestionRequestLike,
    next: () => Promise<unknown>,
  ): Promise<unknown> {
    const sessionId = sessionIdOf(request)
    if (!sessionId || !deps.isShared(sessionId)) return next()
    const count = Array.isArray(request?.questions) ? request.questions.length : 0
    const eventId = trigger({
      kind: 'question',
      sessionId,
      title: sessionLabel(sessionId),
      summary: `有 ${count} 个问题等待回答`,
    })
    return guard(next, eventId, request?.signal)
  }

  function onSessionEvent(
    session: { id?: unknown } | undefined,
    event: SessionEventLike | undefined,
  ): void {
    try {
      if (!event || event.type !== 'turn/end') return
      const rawId = session?.id
      if (typeof rawId !== 'string' || !deps.isShared(rawId)) return
      const reason = event.data?.reason
      const kind = typeof reason?.kind === 'string' ? reason.kind : 'completed'
      if (kind === 'aborted') return
      if (kind === 'error') {
        trigger({
          kind: 'turn_error',
          sessionId: rawId,
          title: sessionLabel(rawId),
          summary: '回合出错，请查看',
        })
        return
      }
      trigger({
        kind: 'turn_end',
        sessionId: rawId,
        title: sessionLabel(rawId),
        summary: '回合已完成',
      })
    } catch (err) {
      deps.log.warn(`notify-bridge: 处理 session/event 失败: ${messageOf(err)}`)
    }
  }

  // 必须先于本地交互应答器执行：后者可能直接接管瀑布流而不调用 next()。
  onHostEvent('approval/request', onApprovalRequest, { prepend: true })
  onHostEvent('user-questions/request', onQuestionRequest, { prepend: true })
  onHostEvent('session/event', onSessionEvent)

  return {
    dispose() {
      if (disposed) return
      disposed = true
      for (const off of disposers.splice(0)) {
        try {
          off()
        } catch {
          // 监听已随插件卸载时忽略。
        }
      }
    },
  }
}
