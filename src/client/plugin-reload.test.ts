import { describe, expect, it } from 'vitest'

import { watchPluginGraphReload, type PluginEventSourceLike } from './plugin-reload'

class FakeEventSource implements PluginEventSourceLike {
  readonly listeners = new Set<(event: { data?: unknown }) => void>()
  closed = false

  addEventListener(_type: 'message', listener: (event: { data?: unknown }) => void): void {
    this.listeners.add(listener)
  }

  removeEventListener(_type: 'message', listener: (event: { data?: unknown }) => void): void {
    this.listeners.delete(listener)
  }

  close(): void {
    this.closed = true
  }

  emit(data: unknown): void {
    for (const listener of this.listeners) listener({ data })
  }
}

describe('watchPluginGraphReload', () => {
  it('skips the initial graph and reloads when the rev changes', () => {
    const source = new FakeEventSource()
    let reloads = 0
    const stop = watchPluginGraphReload({
      createEventSource: () => source,
      reload: () => {
        reloads += 1
      },
    })

    source.emit(JSON.stringify({ type: 'graph', graph: { rev: 'a' } }))
    source.emit(JSON.stringify({ type: 'graph', graph: { rev: 'a' } }))
    expect(reloads).toBe(0)

    source.emit(JSON.stringify({ type: 'graph', graph: { rev: 'b' } }))
    expect(reloads).toBe(1)
    source.emit(JSON.stringify({ type: 'graph', graph: { rev: 'b' } }))
    expect(reloads).toBe(1)

    stop()
    expect(source.closed).toBe(true)
    expect(source.listeners.size).toBe(0)
  })

  it('ignores rebuilt, malformed and unknown frames', () => {
    const source = new FakeEventSource()
    let reloads = 0
    watchPluginGraphReload({
      createEventSource: () => source,
      reload: () => {
        reloads += 1
      },
    })

    source.emit(JSON.stringify({ type: 'graph', graph: { rev: 'a' } }))
    source.emit('not-json')
    source.emit(JSON.stringify({ type: 'rebuilt', id: 'x', rev: 'b' }))
    source.emit(JSON.stringify({ type: 'graph' }))
    source.emit(JSON.stringify({ type: 'graph', graph: { rev: 1 } }))
    expect(reloads).toBe(0)
  })

  it('does not throw when EventSource construction is unavailable', () => {
    expect(() =>
      watchPluginGraphReload({
        createEventSource: () => {
          throw new Error('no EventSource')
        },
        reload: () => undefined,
      }),
    ).not.toThrow()
  })
})
