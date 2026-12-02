import { describe, expect, it, vi } from 'vitest'

import { createSharedSessionStore, normalizeSharedSessionIds } from './shared-sessions'

describe('normalizeSharedSessionIds', () => {
  it('keeps unique non-empty string ids', () => {
    expect(normalizeSharedSessionIds([' a ', 'b', 'a', '', 3, null])).toEqual(['a', 'b'])
    expect(normalizeSharedSessionIds([])).toEqual([])
  })

  it('returns null for a non-array payload so a snapshot is not cleared by malformed data', () => {
    expect(normalizeSharedSessionIds(undefined)).toBeNull()
    expect(normalizeSharedSessionIds('a')).toBeNull()
  })
})

describe('shared session store', () => {
  it('notifies subscribers only when the set changes', () => {
    const store = createSharedSessionStore()
    const listener = vi.fn()
    const stop = store.subscribe(listener)

    expect(store.getSnapshot().size).toBe(0)
    store.set(['a', 'b'])
    expect(listener).toHaveBeenCalledTimes(1)
    expect([...store.getSnapshot()]).toEqual(['a', 'b'])

    store.set(['b', 'a'])
    expect(listener).toHaveBeenCalledTimes(1)

    store.set(['a'])
    expect(listener).toHaveBeenCalledTimes(2)
    expect([...store.getSnapshot()]).toEqual(['a'])

    stop()
    store.set([])
    expect(listener).toHaveBeenCalledTimes(2)
  })

  it('keeps a stable snapshot reference until a change', () => {
    const store = createSharedSessionStore()
    const first = store.getSnapshot()
    store.set([])
    expect(store.getSnapshot()).toBe(first)
    store.set(['x'])
    expect(store.getSnapshot()).not.toBe(first)
  })
})
