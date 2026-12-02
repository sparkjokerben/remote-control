import type { Context } from '@deepseek-ai/cordis'
import { describe, expect, it } from 'vitest'

import type { Logger, ResolvedConfig } from './config'
import { createNotifyBridge, type NotifyBridge } from './notify-bridge'
import type { Tunnel } from './tunnel'
import type { TunnelFrame } from './tunnel-protocol'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

const CONFIG: ResolvedConfig = {
  issuerUrl: 'https://www.example.com',
  relayUrl: 'wss://mp.example.com',
  clientId: 'dsh-remote',
  nodeName: 'test-node',
  notifyOnTurnEnd: true,
  notifyOnApproval: true,
  webuiE2ee: false,
}

const SHARED = 'session-1'
const OTHER = 'session-2'

interface Harness {
  bridge: NotifyBridge
  listeners: Map<string, (...args: any[]) => any>
  options: Map<string, unknown>
  text: TunnelFrame[]
  setOnline(online: boolean): void
}

function createHarness(
  options: {
    shared?: string[]
    online?: boolean
    config?: Partial<ResolvedConfig>
    sessionTitle?: (sessionId: string) => string
  } = {},
): Harness {
  const shared = options.shared ?? [SHARED]
  const listeners = new Map<string, (...args: any[]) => any>()
  const listenerOptions = new Map<string, unknown>()
  const ctx = {
    on(name: string, listener: (...args: any[]) => any, opts?: unknown) {
      listeners.set(name, listener)
      listenerOptions.set(name, opts)
      return () => {
        if (listeners.get(name) === listener) listeners.delete(name)
      }
    },
  } as unknown as Context
  const text: TunnelFrame[] = []
  const state = { online: options.online ?? true }
  const tunnel = {
    get status() {
      return state.online ? 'online' : 'offline'
    },
    sendText(frame: TunnelFrame) {
      text.push(frame)
    },
    onStatus() {
      return () => true
    },
  } as unknown as Tunnel
  const bridge = createNotifyBridge(ctx, {
    config: { ...CONFIG, ...options.config },
    log: LOG,
    tunnel,
    isShared: (sessionId) => shared.includes(sessionId),
    sessionTitle: options.sessionTitle,
  })
  return {
    bridge,
    listeners,
    options: listenerOptions,
    text,
    setOnline(online: boolean) {
      state.online = online
    },
  }
}

function triggers(harness: Harness): Array<Record<string, unknown>> {
  return harness.text.filter((frame) => frame.t === 'notify.trigger') as Array<Record<string, unknown>>
}

function cancels(harness: Harness): Array<Record<string, unknown>> {
  return harness.text.filter((frame) => frame.t === 'notify.cancel') as Array<Record<string, unknown>>
}

describe('notify bridge', () => {
  it('subscribes approval/question before the local answerer', () => {
    const harness = createHarness()
    expect(harness.options.get('approval/request')).toMatchObject({ prepend: true })
    expect(harness.options.get('user-questions/request')).toMatchObject({ prepend: true })
    expect(harness.listeners.get('session/event')).toBeTypeOf('function')
    harness.bridge.dispose()
  })

  it('triggers approval notifications only for shared sessions and lets next() pass', async () => {
    const harness = createHarness()
    const listener = harness.listeners.get('approval/request')!
    const sharedResult = await listener(
      { agent: { session: { id: SHARED } }, toolName: 'bash' },
      async () => 'allowed-once',
    )
    expect(sharedResult).toBe('allowed-once')
    expect(triggers(harness)).toHaveLength(1)
    expect(triggers(harness)[0]).toMatchObject({
      kind: 'approval',
      sessionId: SHARED,
      title: '远控会话',
      summary: '工具 bash 等待审批',
    })
    // next() 已经结算：立即撤销投递。
    expect(cancels(harness)).toHaveLength(1)
    expect(cancels(harness)[0]?.eventId).toBe(triggers(harness)[0]?.eventId)

    harness.text.length = 0
    const otherResult = await listener(
      { agent: { session: { id: OTHER } }, toolName: 'bash' },
      async () => 'rejected',
    )
    expect(otherResult).toBe('rejected')
    expect(harness.text).toHaveLength(0)

    harness.bridge.dispose()
  })

  it('uses the session title as the event name', async () => {
    const harness = createHarness({
      sessionTitle: (sessionId) => (sessionId === SHARED ? '修复登录问题' : ''),
    })
    await harness.listeners.get('approval/request')!(
      { agent: { session: { id: SHARED } }, toolName: 'bash' },
      async () => 'allowed-once',
    )
    expect(triggers(harness)[0]).toMatchObject({
      kind: 'approval',
      title: '修复登录问题',
      summary: '工具 bash 等待审批',
    })

    harness.listeners.get('session/event')!(
      { id: SHARED },
      { type: 'turn/end', data: { reason: { kind: 'completed' } } },
    )
    expect(triggers(harness).at(-1)).toMatchObject({ kind: 'turn_end', title: '修复登录问题' })

    harness.bridge.dispose()
  })

  it('cancels the notification when the request aborts before settling', async () => {
    const harness = createHarness()
    const controller = new AbortController()
    const listener = harness.listeners.get('approval/request')!
    const pending = listener(
      { agent: { session: { id: SHARED } }, toolName: 'bash', signal: controller.signal },
      () => new Promise(() => undefined),
    )
    expect(triggers(harness)).toHaveLength(1)
    expect(cancels(harness)).toHaveLength(0)

    controller.abort()
    expect(cancels(harness)).toHaveLength(1)
    expect(cancels(harness)[0]?.eventId).toBe(triggers(harness)[0]?.eventId)
    void pending

    harness.bridge.dispose()
  })

  it('triggers question notifications with the question count', async () => {
    const harness = createHarness()
    const listener = harness.listeners.get('user-questions/request')!
    await listener(
      {
        agent: { session: { id: SHARED } },
        questions: [{ id: 'q1' }, { id: 'q2' }],
      },
      async () => ({ answers: [] }),
    )
    expect(triggers(harness)[0]).toMatchObject({
      kind: 'question',
      sessionId: SHARED,
      summary: '有 2 个问题等待回答',
    })
    expect(cancels(harness)).toHaveLength(1)

    harness.bridge.dispose()
  })

  it('notifies shared turn endings and skips aborted or unshared turns', () => {
    const harness = createHarness()
    const onSessionEvent = harness.listeners.get('session/event')!

    onSessionEvent({ id: SHARED }, { type: 'turn/end', data: { reason: { kind: 'completed' } } })
    expect(triggers(harness).at(-1)).toMatchObject({ kind: 'turn_end', sessionId: SHARED })

    onSessionEvent({ id: SHARED }, { type: 'turn/end', data: { reason: { kind: 'error' } } })
    expect(triggers(harness).at(-1)).toMatchObject({ kind: 'turn_error', sessionId: SHARED })

    onSessionEvent({ id: SHARED }, { type: 'turn/end', data: { reason: { kind: 'aborted' } } })
    expect(triggers(harness)).toHaveLength(2)

    onSessionEvent({ id: OTHER }, { type: 'turn/end', data: { reason: { kind: 'completed' } } })
    expect(triggers(harness)).toHaveLength(2)

    harness.bridge.dispose()
  })

  it('respects the notifyOnApproval and notifyOnTurnEnd flags', async () => {
    const noApproval = createHarness({ config: { notifyOnApproval: false } })
    await noApproval.listeners.get('approval/request')!(
      { agent: { session: { id: SHARED } }, toolName: 'bash' },
      async () => 'allowed-once',
    )
    expect(triggers(noApproval)).toHaveLength(0)
    noApproval.bridge.dispose()

    const noTurn = createHarness({ config: { notifyOnTurnEnd: false } })
    noTurn.listeners.get('session/event')!(
      { id: SHARED },
      { type: 'turn/end', data: { reason: { kind: 'completed' } } },
    )
    expect(triggers(noTurn)).toHaveLength(0)
    noTurn.bridge.dispose()
  })

  it('skips notifications while the tunnel is offline and removes listeners on dispose', async () => {
    const harness = createHarness({ online: false })
    await harness.listeners.get('approval/request')!(
      { agent: { session: { id: SHARED } }, toolName: 'bash' },
      async () => 'rejected',
    )
    expect(harness.text).toHaveLength(0)

    harness.bridge.dispose()
    expect(harness.listeners.size).toBe(0)
  })
})
