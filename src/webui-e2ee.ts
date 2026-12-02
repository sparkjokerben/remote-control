/**
 * WebUI 数据面 E2EE 的 Node 侧实现：AES-256-GCM，载荷格式
 * `iv(12B) | ciphertext | tag(16B)`；页面 shim 用 WebCrypto 按同一格式加解密。
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'

export const E2EE_IV_BYTES = 12
export const E2EE_TAG_BYTES = 16
/** WS 密文比明文多出的字节：type(1) + iv(12) + tag(16)。 */
export const E2EE_WS_OVERHEAD_BYTES = 1 + E2EE_IV_BYTES + E2EE_TAG_BYTES
export const MAX_E2EE_RESPONSE_BYTES = 16 * 1024 * 1024
export const E2EE_WS_TEXT = 0
export const E2EE_WS_BINARY = 1

const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/

function keyBytes(keyB64: string): Buffer {
  if (typeof keyB64 !== 'string' || !KEY_PATTERN.test(keyB64)) {
    throw new Error('invalid WebUI E2EE key encoding')
  }
  const bytes = Buffer.from(keyB64, 'base64url')
  if (bytes.byteLength !== 32) throw new Error('invalid WebUI E2EE key length')
  return bytes
}

export function seal(keyB64: string, plaintext: Uint8Array): Uint8Array {
  if (!(plaintext instanceof Uint8Array)) throw new TypeError('WebUI E2EE plaintext must be a Uint8Array')
  const key = keyBytes(keyB64)
  const iv = randomBytes(E2EE_IV_BYTES)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return Buffer.concat([iv, ciphertext, cipher.getAuthTag()])
}

export function open(keyB64: string, payload: Uint8Array): Uint8Array {
  if (!(payload instanceof Uint8Array)) throw new TypeError('WebUI E2EE payload must be a Uint8Array')
  if (payload.byteLength < E2EE_IV_BYTES + E2EE_TAG_BYTES) {
    throw new Error('WebUI E2EE payload is too short')
  }
  const key = keyBytes(keyB64)
  const iv = payload.subarray(0, E2EE_IV_BYTES)
  const tag = payload.subarray(payload.byteLength - E2EE_TAG_BYTES)
  const ciphertext = payload.subarray(E2EE_IV_BYTES, payload.byteLength - E2EE_TAG_BYTES)
  const decipher = createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

/** WS 消息：`type:u8(0=text,1=binary) | iv | ciphertext | tag`。 */
export function sealWsMessage(keyB64: string, type: number, plaintext: Uint8Array): Uint8Array {
  if (type !== E2EE_WS_TEXT && type !== E2EE_WS_BINARY) throw new Error('invalid WebUI E2EE message type')
  const sealed = seal(keyB64, plaintext)
  const out = new Uint8Array(1 + sealed.byteLength)
  out[0] = type
  out.set(sealed, 1)
  return out
}

export function openWsMessage(keyB64: string, payload: Uint8Array): { type: number; payload: Uint8Array } {
  if (!(payload instanceof Uint8Array) || payload.byteLength < E2EE_WS_OVERHEAD_BYTES) {
    throw new Error('WebUI E2EE message is too short')
  }
  const type = payload[0]
  if (type !== E2EE_WS_TEXT && type !== E2EE_WS_BINARY) throw new Error('invalid WebUI E2EE message type')
  return { type, payload: open(keyB64, payload.subarray(1)) }
}
