import { describe, expect, it, vi } from 'vitest'

import type { Logger } from './config'
import { createSessionBridge, type SessionBridge, type SessionBridgeDeps } from './session-bridge'

const LOG: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
}

const SESSION_ID = 'session-1'
const OTHER_SESSION_ID = 'session-2'

function createHarness(): {
  bridge: SessionBridge
  deps: SessionBridgeDeps
  onStateChanged: ReturnType<typeof vi.fn>
  onSharedChanged: ReturnType<typeof vi.fn>
} {
  const onStateChanged = vi.fn()
  const onSharedChanged = vi.fn()
  const deps: SessionBridgeDeps = { log: LOG, onStateChanged, onSharedChanged }
  return { bridge: createSessionBridge(deps), deps, onStateChanged, onSharedChanged }
}

describe('session sharing bridge', () => {
  it('marks sessions shared and requests a state sync on toggle', async () => {
    const harness = createHarness()
    expect(harness.bridge.shared).toEqual([])
    expect(harness.bridge.status()).toEqual({ shared: false })

    const enabled = await harness.bridge.toggle(SESSION_ID, true)
    expect(enabled).toEqual({ ok: true })
    expect(harness.bridge.shared).toEqual([SESSION_ID])
    expect(harness.bridge.isShared(SESSION_ID)).toBe(true)
    expect(harness.bridge.status(SESSION_ID)).toEqual({ shared: true })
    expect(harness.bridge.status()).toEqual({ shared: true })
    expect(harness.onStateChanged).toHaveBeenCalledTimes(1)

    // 重复开启不重复触发同步。
    await harness.bridge.toggle(SESSION_ID, true)
    expect(harness.onStateChanged).toHaveBeenCalledTimes(1)

    const disabled = await harness.bridge.toggle(SESSION_ID, false)
    expect(disabled).toEqual({ ok: true })
    expect(harness.bridge.shared).toEqual([])
    expect(harness.bridge.status(SESSION_ID)).toEqual({ shared: false })
    expect(harness.onStateChanged).toHaveBeenCalledTimes(2)
    // 每次真实变化都要通知远端 WebUI 补发/撤销会话事件。
    expect(harness.onSharedChanged.mock.calls).toEqual([
      [SESSION_ID, true],
      [SESSION_ID, false],
    ])
    harness.bridge.dispose()
  })

  it('tracks several shared sessions and keeps the host online until the last one closes', async () => {
    const harness = createHarness()
    await harness.bridge.toggle(SESSION_ID, true)
    await harness.bridge.toggle(OTHER_SESSION_ID, true)
    expect(harness.bridge.shared).toEqual([SESSION_ID, OTHER_SESSION_ID])
    expect(harness.onStateChanged).toHaveBeenCalledTimes(2)

    await harness.bridge.toggle(SESSION_ID, false)
    expect(harness.bridge.shared).toEqual([OTHER_SESSION_ID])
    expect(harness.bridge.status()).toEqual({ shared: true })

    await harness.bridge.toggle(OTHER_SESSION_ID, false)
    expect(harness.bridge.status()).toEqual({ shared: false })
    harness.bridge.dispose()
  })

  it('validates the session id and ignores calls after dispose', async () => {
    const harness = createHarness()
    const empty = await harness.bridge.toggle('   ', true)
    expect(empty.ok).toBe(false)
    expect(empty.error).toContain('sessionId')

    await harness.bridge.toggle(SESSION_ID, true)
    harness.bridge.dispose()
    expect(harness.bridge.shared).toEqual([])
    const afterDispose = await harness.bridge.toggle(OTHER_SESSION_ID, true)
    expect(afterDispose.ok).toBe(false)
  })

  it('clears every shared session for logout cleanup', async () => {
    const harness = createHarness()
    await harness.bridge.toggle(SESSION_ID, true)
    await harness.bridge.toggle(OTHER_SESSION_ID, true)
    const calls = harness.onStateChanged.mock.calls.length

    await harness.bridge.stopAll()
    expect(harness.bridge.shared).toEqual([])
    expect(harness.onStateChanged.mock.calls.length).toBe(calls + 1)

    // 已经清空时不再触发额外的 state.sync。
    await harness.bridge.stopAll()
    expect(harness.onStateChanged.mock.calls.length).toBe(calls + 1)
    harness.bridge.dispose()
  })
})
