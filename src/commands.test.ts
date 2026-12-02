import type { Context } from '@deepseek-ai/cordis'
import { describe, expect, it, vi } from 'vitest'

import type { Logger } from './config'
import { registerRemoteCommand, type RemoteCommandController, type RemoteCommandResult } from './commands'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

const OK: RemoteCommandResult = { kind: 'success', text: 'ok' }

function harness(overrides: Partial<RemoteCommandController> = {}) {
  const controller: RemoteCommandController = {
    session: vi.fn(async () => OK),
    status: vi.fn(async () => OK),
    approve: vi.fn(async () => OK),
    reset: vi.fn(async () => OK),
    name: vi.fn(async () => OK),
    hostName: vi.fn(async () => 'DeepSeek Harness'),
    login: vi.fn(async () => OK),
    logout: vi.fn(async () => OK),
    ...overrides,
  }
  let handler:
    | ((invocation: { agent?: { id: unknown }; rawInput: string }) => Promise<RemoteCommandResult>)
    | undefined
  let definition:
    | {
        name: string
        description: string
        input?: { hint: string }
        handler: (invocation: { agent?: { id: unknown }; rawInput: string }) => Promise<RemoteCommandResult>
      }
    | undefined
  const unregister = vi.fn()
  const commands = {
    register(registered: {
      name: string
      description: string
      input?: { hint: string }
      handler: (invocation: { agent?: { id: unknown }; rawInput: string }) => Promise<RemoteCommandResult>
    }) {
      definition = registered
      handler = registered.handler
      return unregister
    },
  }
  const ctx = {
    get: (serviceName: string) => (serviceName === 'commands' ? commands : undefined),
  } as unknown as Context
  const dispose = registerRemoteCommand(ctx, controller, LOG)
  return {
    controller,
    definition: () => definition,
    dispose,
    unregister,
    run: (rawInput: string, id: unknown = 'session-1') =>
      handler!({ rawInput, ...(id === null ? {} : { agent: { id } }) }),
  }
}

describe('/remote command', () => {
  it('advertises the single-form arguments so the client claims input', () => {
    const harnessed = harness()
    expect(harnessed.definition()?.name).toBe('remote')
    expect(harnessed.definition()?.input?.hint).toContain('on')
    expect(harnessed.definition()?.input?.hint).toContain('off')
    expect(harnessed.definition()?.input?.hint).toContain('approve')
    expect(harnessed.definition()?.input?.hint).toContain('name')
    expect(harnessed.definition()?.input?.hint).not.toContain('stop')
    expect(harnessed.definition()?.input?.hint).not.toContain('webui')
  })

  it('toggles the current session by default and with on/off', async () => {
    const harnessed = harness()
    expect((await harnessed.run('')).kind).toBe('success')
    expect(harnessed.controller.session).toHaveBeenCalledWith('session-1', true)

    await harnessed.run(' on ')
    expect(harnessed.controller.session).toHaveBeenLastCalledWith('session-1', true)

    await harnessed.run('off')
    expect(harnessed.controller.session).toHaveBeenLastCalledWith('session-1', false)
  })

  it('routes status, approve, reset, login and logout', async () => {
    const harnessed = harness()
    await harnessed.run('status')
    expect(harnessed.controller.status).toHaveBeenCalledTimes(1)

    await harnessed.run('approve 12345 67890 12345 67890')
    expect(harnessed.controller.approve).toHaveBeenLastCalledWith('12345 67890 12345 67890')
    expect((await harnessed.run('approve')).kind).toBe('error')
    expect(harnessed.controller.approve).toHaveBeenCalledTimes(1)

    await harnessed.run('reset mp-key')
    expect(harnessed.controller.reset).toHaveBeenLastCalledWith('mp-key')
    expect((await harnessed.run('reset')).kind).toBe('error')

    await harnessed.run('login')
    expect(harnessed.controller.login).toHaveBeenLastCalledWith(undefined)
    await harnessed.run('login http://127.0.0.1:9/callback?code=x&state=y')
    expect(harnessed.controller.login).toHaveBeenLastCalledWith('http://127.0.0.1:9/callback?code=x&state=y')

    await harnessed.run('logout')
    expect(harnessed.controller.logout).toHaveBeenCalledTimes(1)
  })

  it('routes the host name command with and without a value', async () => {
    const harnessed = harness()
    await harnessed.run('name 我的 Mac')
    expect(harnessed.controller.name).toHaveBeenLastCalledWith('我的 Mac')
    await harnessed.run('name')
    expect(harnessed.controller.name).toHaveBeenLastCalledWith(undefined)
    await harnessed.run('name reset')
    expect(harnessed.controller.name).toHaveBeenLastCalledWith('reset')
  })

  it('rejects unknown arguments and missing sessions', async () => {
    const harnessed = harness()
    expect((await harnessed.run('maybe')).kind).toBe('error')
    expect((await harnessed.run('stop')).kind).toBe('error')
    expect((await harnessed.run('on extra')).kind).toBe('error')
    expect((await harnessed.run('off extra')).kind).toBe('error')
    expect((await harnessed.run('', null)).kind).toBe('error')
    expect(harnessed.controller.session).not.toHaveBeenCalled()
  })

  it('turns controller exceptions into error results and unregisters', async () => {
    const harnessed = harness({
      status: async () => {
        throw new Error('boom')
      },
    })
    const result = await harnessed.run('status')
    expect(result).toEqual({ kind: 'error', text: '/remote 失败：boom' })
    harnessed.dispose()
    expect(harnessed.unregister).toHaveBeenCalledTimes(1)
  })
})
