/**
 * 20 位分组安全码：双方用同一对密钥包哈希计算，结果必须一致。
 *
 * 这里刻意不用 BigInt：小程序要覆盖 iOS 14 以下的 JSC 与老 Android 内核，它们没有
 * BigInt，模块顶部的 `10n ** 20n` 会让整个 bundle 在解析阶段就抛错（白屏）。而
 * `@babel/preset-env` 没有 BigInt 字面量的降级方案，微信开发者工具「ES6 转 ES5」
 * （targets chrome53/ios8）处理后字面量依旧会留在产物里。
 * 12 字节大端整数最多 29 位十进制，用数组做十进制乘加就能精确算出 N mod 10^20。
 */
import { sha256 } from '@noble/hashes/sha2.js'

import { utf8Encode } from './encoding'

const SAFETY_CONTEXT = 'gt-remote-safety-v1'
const SAFETY_DIGITS = 20
const SAFETY_BYTES = 12

/** 大端字节串转十进制字符串，等价于把 SAFETY_BYTES 个字节当作一个无符号大整数。 */
function toDecimal(bytes: Uint8Array): string {
  // digits[0] 是最低位；每轮乘 256 再进位，中间值不超过 9 * 256 + 255，不会丢精度。
  const digits: number[] = []
  for (let i = 0; i < SAFETY_BYTES; i += 1) {
    let carry = bytes[i]
    for (let d = 0; d < digits.length; d += 1) {
      const value = digits[d] * 256 + carry
      digits[d] = value % 10
      carry = (value - digits[d]) / 10
    }
    while (carry > 0) {
      digits.push(carry % 10)
      carry = (carry - (carry % 10)) / 10
    }
  }
  let decimal = ''
  for (let i = digits.length - 1; i >= 0; i -= 1) decimal += String(digits[i])
  return decimal.length === 0 ? '0' : decimal
}

export function safetyNumber(first: string, second: string): string {
  if (typeof first !== 'string' || typeof second !== 'string' || first.length === 0 || second.length === 0) {
    throw new TypeError('safetyNumber: expected two non-empty strings')
  }
  const ordered = first <= second ? [first, second] : [second, first]
  const digest = sha256(utf8Encode(`${SAFETY_CONTEXT}|${ordered[0]}|${ordered[1]}`))
  // N mod 10^20 就是十进制表示的后 20 位。
  const decimal = toDecimal(digest).slice(-SAFETY_DIGITS).padStart(SAFETY_DIGITS, '0')
  return [decimal.slice(0, 5), decimal.slice(5, 10), decimal.slice(10, 15), decimal.slice(15, 20)].join(' ')
}
