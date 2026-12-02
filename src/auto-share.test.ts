import { describe, expect, it } from 'vitest'

import { autoShareTarget, type AutoShareSession } from './auto-share'

const SINCE = 1_700_000_000_000

function newSession(overrides: Partial<AutoShareSession> & { header?: AutoShareSession['header'] } = {}): AutoShareSession {
  return {
    id: 'session-new',
    header: { createdAt: SINCE + 1_000, origin: undefined, delegationDepth: 0 },
    ...overrides,
  }
}

describe('autoShareTarget', () => {
  it('shares a top-level session created after the plugin loaded', () => {
    expect(autoShareTarget(newSession(), SINCE)).toBe('session-new')
  })

  it('shares a session created exactly at the load boundary', () => {
    expect(autoShareTarget(newSession({ header: { createdAt: SINCE } }), SINCE)).toBe('session-new')
  })

  it('skips subagent sessions', () => {
    expect(autoShareTarget(newSession({ header: { createdAt: SINCE + 1_000, origin: 'subagent' } }), SINCE)).toBeNull()
  })

  it('skips sessions with a positive delegation depth', () => {
    expect(autoShareTarget(newSession({ header: { createdAt: SINCE + 1_000, delegationDepth: 1 } }), SINCE)).toBeNull()
  })

  it('skips sessions created before the plugin loaded', () => {
    expect(autoShareTarget(newSession({ header: { createdAt: SINCE - 1 } }), SINCE)).toBeNull()
  })

  it('skips sessions without an id or header', () => {
    expect(autoShareTarget({ header: { createdAt: SINCE + 1_000 } }, SINCE)).toBeNull()
    expect(autoShareTarget({ id: 'session-new' }, SINCE)).toBeNull()
    expect(autoShareTarget(undefined, SINCE)).toBeNull()
  })

  it('skips missing, non-numeric or negative creation times', () => {
    expect(autoShareTarget(newSession({ header: {} }), SINCE)).toBeNull()
    expect(autoShareTarget(newSession({ header: { createdAt: '1700000000000' } }), SINCE)).toBeNull()
    expect(autoShareTarget(newSession({ header: { createdAt: -1 } }), SINCE)).toBeNull()
  })

  it('skips empty or non-string ids', () => {
    expect(autoShareTarget(newSession({ id: '   ' }), SINCE)).toBeNull()
    expect(autoShareTarget(newSession({ id: 42 }), SINCE)).toBeNull()
  })
})
