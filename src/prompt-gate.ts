/**
 * 宿主 API 首发拦截（`connection/request` waterfall）。
 *
 * 远控 WebUI 的 prompt 会先被 WebUI 桥拦截；宿主本机 WebUI 直接走 `/api`，
 * 这里在请求进入 Session Controller 前读取 sessionId：若目标是共享的空白
 * 会话且配额已满，直接返回 RPC 错误，不提交消息，也不取消共享。
 *
 * 只读取 JSON 前缀中的 rpcId/sessionId，随后把已读字节 unshift 回请求流，
 * 不改变允许放行请求的 body。
 */
import type { IncomingMessage, ServerResponse } from 'node:http'

import type { Context } from '@deepseek-ai/cordis'

import type { Logger } from './config.js'
import { quotaExceeded, type SessionQuota } from './quota.js'

const PROMPT_PATH = '/api/session/prompt'
const MAX_PREFIX_BYTES = 256 * 1024

export interface PromptGateDeps {
  isSessionShared(sessionId: string): boolean
  isSessionBlank(sessionId: string): Promise<boolean>
  loadQuota(): Promise<SessionQuota | null>
  log: Logger
}

interface HostContextLike {
  on?(name: string, listener: ConnectionRequestListener): () => unknown
}

type ConnectionRequestListener = (
  req: IncomingMessage,
  res: ServerResponse,
  next: () => Promise<void>,
) => Promise<void>

interface PromptPrefix {
  rpcId: string
  sessionId: string
}

type PrefixRead =
  | { kind: 'prompt'; value: PromptPrefix }
  | { kind: 'passthrough' }
  | { kind: 'invalid' }

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

function promptPath(url: string | undefined): boolean {
  try {
    return new URL(url ?? '/', 'http://dsh.invalid').pathname === PROMPT_PATH
  } catch {
    return false
  }
}

/** 从 JSON 前缀提取 prompt 的 rpcId 与 sessionId；sessionId 必须出现在 content 之前。 */
function parsePrefix(buffer: Buffer): PromptPrefix | null {
  const text = buffer.toString('utf8')
  const method = /"method"\s*:\s*"session\/prompt"/.exec(text)
  if (!method) return null
  const contentAt = text.indexOf('"content"')
  const sessionAt = text.search(/"sessionId"\s*:\s*"/)
  if (sessionAt < 0 || (contentAt >= 0 && sessionAt > contentAt)) return null
  const rpc = /"rpcId"\s*:\s*"([^"]+)"/.exec(text)
  const session = /"sessionId"\s*:\s*"([^"]+)"/.exec(text)
  if (!rpc || !session) return null
  return { rpcId: rpc[1]!, sessionId: session[1]! }
}

/**
 * 读取请求体前缀并尝试解析 prompt；找到后把已读字节放回流中。
 * 未找到且流已结束时返回 invalid（body 已耗尽，不能安全转发）。
 */
function readPrefix(req: IncomingMessage): Promise<PrefixRead> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = []
    let size = 0
    let settled = false
    req.pause()

    const cleanup = (): void => {
      req.off('readable', onReadable)
      req.off('end', onEnd)
      req.off('error', onError)
    }
    const replay = (): void => {
      if (chunks.length === 0) return
      req.unshift(Buffer.concat(chunks))
    }
    const finish = (result: PrefixRead, replayBody: boolean): void => {
      if (settled) return
      settled = true
      cleanup()
      if (replayBody) {
        try {
          replay()
        } catch {
          resolve({ kind: 'invalid' })
          return
        }
      }
      resolve(result)
    }
    const onReadable = (): void => {
      if (settled) return
      let chunk: Buffer | null
      while ((chunk = req.read() as Buffer | null) !== null) {
        chunks.push(chunk)
        size += chunk.byteLength
        const value = parsePrefix(Buffer.concat(chunks))
        if (value) {
          finish({ kind: 'prompt', value }, true)
          return
        }
        if (size >= MAX_PREFIX_BYTES) {
          finish({ kind: 'passthrough' }, true)
          return
        }
      }
    }
    const onEnd = (): void => {
      const value = parsePrefix(Buffer.concat(chunks))
      finish(value ? { kind: 'prompt', value } : { kind: 'invalid' }, false)
    }
    const onError = (): void => {
      finish({ kind: 'invalid' }, false)
    }

    req.on('readable', onReadable)
    req.on('end', onEnd)
    req.on('error', onError)
    onReadable()
  })
}

function writeRpcError(
  res: ServerResponse,
  rpcId: string,
  code: string,
  message: string,
  details: Record<string, unknown> = {},
): void {
  const body = JSON.stringify({
    type: 'server-response',
    rpcId,
    result: { ok: false, error: { code, message, details } },
  })
  res.writeHead(200, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': String(Buffer.byteLength(body)),
  })
  res.end(body)
}

/** 注册宿主 API 首发拦截；无 `connection/request` 事件时静默跳过。 */
export function registerPromptGate(ctx: Context, deps: PromptGateDeps): () => void {
  const on = (ctx as unknown as HostContextLike).on
  if (typeof on !== 'function') return () => undefined

  const listener: ConnectionRequestListener = async (req, res, next) => {
    if (req.method !== 'POST' || !promptPath(req.url)) {
      await next()
      return
    }
    const read = await readPrefix(req)
    if (read.kind === 'invalid') {
      writeRpcError(res, '', 'gateway/bad-request', 'invalid prompt request')
      return
    }
    if (read.kind === 'passthrough') {
      await next()
      return
    }
    const { rpcId, sessionId } = read.value
    if (!deps.isSessionShared(sessionId)) {
      await next()
      return
    }
    let blank = false
    try {
      blank = await deps.isSessionBlank(sessionId)
    } catch (err) {
      deps.log.warn(`prompt-gate: 查询会话空白状态失败，按已开始处理: ${messageOf(err)}`)
    }
    if (!blank) {
      await next()
      return
    }
    let quota: SessionQuota | null = null
    try {
      quota = await deps.loadQuota()
    } catch (err) {
      deps.log.warn(`prompt-gate: 查询远控配额失败，按放行处理: ${messageOf(err)}`)
    }
    if (!quota || !quotaExceeded(quota)) {
      await next()
      return
    }
    const message = `远控共享会话已达档位上限（${quota.maxSessions} 个），请先在其它设备关闭一个共享会话，或升级档位后重试。`
    deps.log.warn(`prompt-gate: 拒绝空白会话首发 ${sessionId}（${quota.usedSessions}/${quota.maxSessions}）`)
    writeRpcError(res, rpcId, 'REMOTE_QUOTA_EXCEEDED', message, {
      maxSessions: quota.maxSessions,
      usedSessions: quota.usedSessions,
    })
  }

  try {
    const off = on.call(ctx, 'connection/request', listener)
    return typeof off === 'function' ? () => off() : () => undefined
  } catch (err) {
    deps.log.warn(`prompt-gate: 注册首发拦截失败: ${messageOf(err)}`)
    return () => undefined
  }
}
