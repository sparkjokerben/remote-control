import { describe, expect, it } from 'vitest'

import { createWebUiKeyRegistry } from './webui-keys'

describe('webui key registry', () => {
  it('issues 16-byte ids and 32-byte keys bound to the client only', () => {
    const registry = createWebUiKeyRegistry()
    const entry = registry.issue('mp-client')
    expect(entry).not.toBeNull()
    if (!entry) return
    expect(Buffer.from(entry.webuiId, 'base64url')).toHaveLength(16)
    expect(Buffer.from(entry.key, 'base64url')).toHaveLength(32)
    expect(entry.clientId).toBe('mp-client')
    expect(entry).not.toHaveProperty('sessionId')
    expect(entry.expiresAt).toBeGreaterThan(entry.createdAt)
    expect(registry.lookup(entry.webuiId)).toEqual(entry)
  })

  it('expires keys after the TTL and prunes them on lookup/issue', () => {
    let now = 1_000
    const registry = createWebUiKeyRegistry({ now: () => now, ttlMs: 100 })
    const entry = registry.issue('mp-client')
    if (!entry) throw new Error('issue failed')
    expect(registry.lookup(entry.webuiId)).toBeDefined()
    now += 101
    expect(registry.lookup(entry.webuiId)).toBeUndefined()
    expect(registry.issue('mp-client')).not.toBeNull()
  })

  it('revokes single keys, clients and everything', () => {
    const registry = createWebUiKeyRegistry()
    const first = registry.issue('a')
    const second = registry.issue('b')
    const other = registry.issue('c')
    if (!first || !second || !other) throw new Error('issue failed')

    expect(registry.revoke(first.webuiId)).toBe(true)
    expect(registry.revoke(first.webuiId)).toBe(false)
    expect(registry.lookup(first.webuiId)).toBeUndefined()

    expect(registry.revokeClient('b')).toBe(1)
    expect(registry.lookup(second.webuiId)).toBeUndefined()
    expect(registry.lookup(other.webuiId)).toBeDefined()

    registry.revokeAll()
    expect(registry.lookup(other.webuiId)).toBeUndefined()
  })

  it('reuses one key per client so opening the WebUI again does not exhaust the registry', () => {
    const registry = createWebUiKeyRegistry({ maxKeys: 5 })
    const first = registry.issue('a')
    if (!first) throw new Error('issue failed')
    const again = registry.issue('a')
    expect(again?.webuiId).toBe(first.webuiId)

    expect(registry.issue('b')).not.toBeNull()
    expect(registry.issue('c')).not.toBeNull()
    expect(registry.issue('d')).not.toBeNull()
    expect(registry.issue('e')).not.toBeNull()
    expect(registry.issue('f')).toBeNull()

    // 撤销后可以重新签发一把新 key。
    expect(registry.revoke(first.webuiId)).toBe(true)
    const renewed = registry.issue('a')
    expect(renewed).not.toBeNull()
    expect(renewed?.webuiId).not.toBe(first.webuiId)
  })

  it('ignores empty inputs and rejects issue after dispose', () => {
    const registry = createWebUiKeyRegistry()
    expect(registry.issue('')).toBeNull()
    expect(registry.lookup('')).toBeUndefined()
    const entry = registry.issue('client')
    if (!entry) throw new Error('issue failed')
    registry.dispose()
    expect(registry.issue('client')).toBeNull()
    expect(registry.lookup(entry.webuiId)).toBeUndefined()
  })
})
