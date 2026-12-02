/**
 * E2EE 载荷信封类型。自定义会话聊天协议（snapshot/delta/message/tool/
 * interaction/prompt/cancel/approval.resolve/question.answer/model.set/preset.set）
 * 已移除；信封只约束 `t` 判别字段，具体载荷由使用方定义。
 */

export interface EncryptedClientMessage {
  t: string
  [key: string]: unknown
}

export interface EncryptedNodeMessage {
  t: string
  [key: string]: unknown
}
