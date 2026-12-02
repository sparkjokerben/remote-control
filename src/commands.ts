/**
 * `/remote` host 命令：开启/关闭当前会话远控，以及 status/approve/reset/
 * login/logout。`/remote` 的裸调用等价于对当前 session 执行 `on`。
 */
import type { Context } from '@deepseek-ai/cordis'

import type { Logger } from './config.js'
import type { RemoteCommandController, RemoteCommandResult } from './controller.js'

export type { RemoteCommandController, RemoteCommandResult } from './controller.js'

interface CommandInvocationLike {
  readonly agent?: { readonly id: unknown }
  readonly rawInput: string
  readonly signal?: AbortSignal
}

interface CommandDefinitionLike {
  name: string
  description: string
  input?: { hint: string }
  handler(invocation: CommandInvocationLike): RemoteCommandResult | Promise<RemoteCommandResult>
}

interface CommandsLike {
  register(definition: CommandDefinitionLike): () => void
}

const USAGE = [
  '用法：',
  '/remote [on|off]              开启或关闭当前会话的远控',
  '/remote status                查看登录、隧道、共享会话与安全码',
  '/remote name [标题|reset]      查看或自定义宿主在小程序列表里的标题',
  '/remote approve <安全码>      批准首次连接的远控客户端',
  '/remote reset <clientId|安全码> 清理客户端密钥记录（小程序重装后重新配对）',
  '/remote login [callback-url]  OIDC 登录；无头环境粘贴回调 URL',
  '/remote logout                吊销令牌并清理凭据',
].join('\n')

function error(text: string): RemoteCommandResult {
  return { kind: 'error', text }
}

function parse(rawInput: string): { command: string; rest: string } {
  const text = rawInput.trim()
  if (!text) return { command: '', rest: '' }
  const match = /^(\S+)(?:\s+([\s\S]*))?$/.exec(text)
  return {
    command: (match?.[1] ?? '').toLowerCase(),
    rest: (match?.[2] ?? '').trim(),
  }
}

function sessionIdOf(invocation: CommandInvocationLike): string | undefined {
  const id = invocation.agent?.id
  if (id === undefined || id === null) return undefined
  const text = String(id).trim()
  return text || undefined
}

export function registerRemoteCommand(
  ctx: Context,
  controller: RemoteCommandController,
  log: Logger,
): () => void {
  let commands: CommandsLike | undefined
  try {
    commands = ctx.get('commands') as CommandsLike | undefined
  } catch {
    commands = undefined
  }
  if (!commands?.register) {
    log.warn('commands 服务不可用，/remote 未注册')
    return () => undefined
  }

  async function toggleCurrent(invocation: CommandInvocationLike, enabled: boolean): Promise<RemoteCommandResult> {
    const sessionId = sessionIdOf(invocation)
    if (!sessionId) return error('当前没有活动会话，无法开启会话远控。')
    return controller.session(sessionId, enabled)
  }

  return commands.register({
    name: 'remote',
    description: '远程控制：共享当前会话、登录与配对',
    // 声明 input 后客户端才会在空格处认领参数并交给 handler；缺省则整行按普通消息发送。
    input: { hint: 'on | off | status | name | approve | reset | login | logout' },
    async handler(invocation) {
      const { command, rest } = parse(invocation.rawInput)
      try {
        switch (command) {
          case '':
            return await toggleCurrent(invocation, true)
          case 'on':
          case 'off': {
            if (rest) return error(`未知的 ${command} 参数：${rest}\n${USAGE}`)
            return await toggleCurrent(invocation, command === 'on')
          }
          case 'status':
            return await controller.status()
          case 'name':
            return await controller.name(rest || undefined)
          case 'approve': {
            if (!rest) return error(`用法：/remote approve <安全码>\n${USAGE}`)
            return await controller.approve(rest)
          }
          case 'reset': {
            if (!rest) return error(`用法：/remote reset <clientId|安全码>\n${USAGE}`)
            return await controller.reset(rest)
          }
          case 'login':
            return await controller.login(rest || undefined)
          case 'logout':
            return await controller.logout()
          default:
            return error(`未知的 /remote 子命令：${command}\n${USAGE}`)
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        log.warn(`/remote ${command} 失败: ${message}`)
        return error(`/remote 失败：${message}`)
      }
    },
  })
}
