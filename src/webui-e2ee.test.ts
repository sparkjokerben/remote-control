import { describe, expect, it } from 'vitest'

import {
  E2EE_IV_BYTES,
  E2EE_TAG_BYTES,
  E2EE_WS_OVERHEAD_BYTES,
  MAX_E2EE_RESPONSE_BYTES,
  open,
  openWsMessage,
  seal,
  sealWsMessage,
} from './webui-e2ee'

const KEY = Buffer.alloc(32, 7).toString('base64url')

describe('webui-e2ee', () => {
  it('round-trips HTTP payloads with iv|ct|tag', () => {
    const plaintext = new TextEncoder().encode('hello webui')
    const sealed = seal(KEY, plaintext)
    expect(sealed.byteLength).toBe(E2EE_IV_BYTES + plaintext.byteLength + E2EE_TAG_BYTES)
    expect(Buffer.from(open(KEY, sealed)).toString('utf8')).toBe('hello webui')
    // 每次加密使用新 IV。
    expect(Buffer.from(seal(KEY, plaintext)).equals(Buffer.from(sealed))).toBe(false)
  })

  it('round-trips empty payloads', () => {
    const sealed = seal(KEY, new Uint8Array(0))
    expect(sealed.byteLength).toBe(E2EE_IV_BYTES + E2EE_TAG_BYTES)
    expect(open(KEY, sealed).byteLength).toBe(0)
  })

  it('rejects tampered, short and malformed payloads', () => {
    const sealed = seal(KEY, new TextEncoder().encode('payload'))
    const tampered = new Uint8Array(sealed)
    tampered[tampered.byteLength - 1] ^= 0xff
    expect(() => open(KEY, tampered)).toThrow()
    expect(() => open(KEY, sealed.subarray(0, 10))).toThrow()
    expect(() => open('not-a-key', sealed)).toThrow()
    expect(() => open(Buffer.alloc(31, 1).toString('base64url'), sealed)).toThrow()
  })

  it('round-trips WS messages with the type byte first', () => {
    const text = new TextEncoder().encode('{"t":"ping"}')
    const sealed = sealWsMessage(KEY, 0, text)
    expect(sealed.byteLength).toBe(text.byteLength + E2EE_WS_OVERHEAD_BYTES)
    const opened = openWsMessage(KEY, sealed)
    expect(opened.type).toBe(0)
    expect(Buffer.from(opened.payload).toString('utf8')).toBe('{"t":"ping"}')

    const binary = Uint8Array.from([1, 2, 3])
    const openedBinary = openWsMessage(KEY, sealWsMessage(KEY, 1, binary))
    expect(openedBinary.type).toBe(1)
    expect(Array.from(openedBinary.payload)).toEqual([1, 2, 3])
  })

  it('rejects invalid WS types and truncated messages', () => {
    expect(() => sealWsMessage(KEY, 2, new Uint8Array(1))).toThrow()
    expect(() => openWsMessage(KEY, new Uint8Array(5))).toThrow()
    const badType = sealWsMessage(KEY, 0, new Uint8Array(1))
    badType[0] = 9
    expect(() => openWsMessage(KEY, badType)).toThrow()
  })

  it('caps encrypted response buffering at 16 MiB', () => {
    expect(MAX_E2EE_RESPONSE_BYTES).toBe(16 * 1024 * 1024)
  })
})
