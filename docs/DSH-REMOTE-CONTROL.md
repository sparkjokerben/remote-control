# DSH Remote Control 跨模块契约

本文件是 `remote-control` 插件、主站 `apps/api`、主站 `apps/web`、中继 `apps/miniprogram-bff` 与小程序 `apps/miniprogram` 的**唯一对齐依据**。改动协议必须同步修改本文件与全部消费方。

## 1. 模块边界

| 模块 | 职责 |
| --- | --- |
| `packages/remote-control` | 开源 `dsh` 插件（MIT，零私有依赖）。Host 端负责 OIDC、隧道、按 session 共享、宿主级 E2EE、WebUI 全量反向代理与可选的数据面 E2EE；`src/crypto/**` 为纯 TS E2EE，供插件与小程序共享；`src/client/**` 只注册 `/remote` 的弹出式命令菜单与结果弹层 |
| `apps/api` | 订阅配额、OIDC 客户端种子、E2EE 公钥库、BFF 签名接口、插件目录 API |
| `apps/web` | `/plugins` 公开下载页、`/admin/plugin-catalog` 管理页、档位与运行时配置表单 |
| `apps/miniprogram-bff` | 单实例隧道中继、E2EE 控制消息盲转、WebUI 全量反向代理、微信订阅消息、微信业务域名校验文件 |
| `apps/miniprogram` | 底部「远控」tab（`pages/remote`）列出已登录宿主与其共享 session；`subpackages/remote/pages/webui` 用 `web-view` 直接加载宿主 dsh WebUI |

约束：插件必须可脱离本仓库独立开源发布——不导入任何 `@gooftoken/*` 包，依赖只用已发布的 npm 包，域名/中继地址全部来自插件配置。

**只有一种远控形态**：小程序加载宿主 dsh WebUI 前端，该前端连接后端的全部 HTTP/WS 流量经 BFF 代理。远控的单位始终是会话——`/remote on|off` 按当前 session 开启/关闭共享；不再有「宿主全局开启远控」开关。插件登录（持有有效 OIDC grant）后隧道保持在线，宿主即出现在小程序；没有共享会话也能打开 WebUI 并在其中新建会话，新建会话自动共享；尚未发送首条消息的空白会话不占配额，开始使用后才计入。隧道不再以 `shared.length > 0` 为前提；WebUI 内部只展示/允许访问共享会话（新建会话共享后即可见）。

**E2EE 的单位是宿主**：X3DH 握手、对称棘轮、20 位安全码与 TOFU 审批都对应一对「节点身份 × 客户端身份」，与会话无关；同一客户端访问该宿主的所有共享会话只配对一次。

**远控配额分节点与会话两个维度**：宿主节点数按账号内全部在线宿主计数（包括 0 个共享会话的宿主），共享会话数只统计**已开始使用**的非空白会话；两者都是档位 feature，任一项超限都由 BFF 强制。校验以 BFF 为准，客户端插件无法绕过。会话配额已满时，远端可创建/保留空白会话，但首次发送消息会被宿主侧拒绝并提示，避免 `state.sync` 被 BFF 以 4403 关闭。

## 2. E2EE 规格（`@gooftoken/remote-control/crypto`）

### 2.1 原语与编码

- Ed25519 签名、X25519 密钥交换、HKDF-SHA256、ChaCha20-Poly1305（`@noble/curves/ed25519.js`、`@noble/hashes/{hkdf,sha2}.js`、`@noble/ciphers/chacha.js`）。
- 全部二进制在 JSON 中用 **base64url（无 padding）**。
- `crypto` 子入口必须在小程序运行：禁止 `Buffer`、`atob`/`btoa`、`TextEncoder`/`TextDecoder`、`crypto`/`wx` 全局；UTF-8 与 base64url 自行实现。
- 随机源显式注入：`type Rng = (length: number) => Uint8Array`。导出 `systemRng`（`globalThis.crypto.getRandomValues`）与 `createSeededRng(seed: Uint8Array)`（ChaCha20 派生，供小程序用 `wx.getRandomValues` 取一次 32B 种子后使用）。

### 2.2 设备公钥包

```ts
interface DeviceKeyBundle {
  keyId: string      // base64url(SHA-256(ikSignPub))
  ikSignPub: string  // Ed25519 公钥 32B
  ikDhPub: string    // X25519 公钥 32B
  spkPub: string     // X25519 signed prekey 公钥 32B
  spkSig: string     // Ed25519(ikSign) over utf8("gt-remote-spk-v1|" + keyId + "|" + spkPub)
}
interface DevicePrivateKeys { ikSignPriv: string; ikDhPriv: string; spkPriv: string }
```

`bundleHash = base64url(SHA-256(JSON.stringify({keyId,ikSignPub,ikDhPub,spkPub,spkSig})))`（字段顺序固定）。

身份绑定：节点 `nodeId` 必须等于其 `bundle.keyId`。BFF 校验 `hello.publicKey` 自洽且 `keyId === nodeId`，小程序的 `beginHandshake`/`createHandshakeInit` 强制同一约束，TOFU pin 以 `{nodeId, bundleHash}` 记录两者；任一不匹配即阻断，不得换用新 nodeId 绕过 pin。pin 与安全码都以宿主为单位，不按会话重复记录。

### 2.3 握手（X3DH，1-RTT，宿主级）

客户端 = 小程序；节点 = `dsh`。双方各持长期身份密钥与 SPK。**协议 v2 起 transcript 不再包含 `sessionId`**：一次握手覆盖该宿主上的全部共享会话。

```ts
interface HandshakeInit {
  t: 'handshake.init'; v: 2
  nodeId: string; clientId: string
  clientKey: DeviceKeyBundle
  ephemeralPub: string
  signature: string   // Ed25519(client ikSign) over
                      // utf8("gt-remote-x3dh-init-v2|"+nodeId+"|"+clientId+"|"+clientBundleHash+"|"+nodeBundleHash+"|"+ephemeralPub)
}
interface HandshakeAck {
  t: 'handshake.ack'; v: 2
  nodeId: string; clientId: string
  nodeKey: DeviceKeyBundle
  ephemeralPub: string
  signature: string   // Ed25519(node ikSign) over
                      // utf8("gt-remote-x3dh-ack-v2|"+nodeId+"|"+clientId+"|"+nodeBundleHash+"|"+clientBundleHash+"|"+nodeEphemeralPub+"|"+clientEphemeralPub)
  safetyNumber: string
}
interface HandshakeErr {
  t: 'handshake.err'; v: 2
  nodeId: string; clientId?: string
  code: 'IDENTITY_KEY_CHANGED' | 'INVALID_SIGNATURE' | 'UNSUPPORTED_VERSION'
  message?: string
  peerKey?: DeviceKeyBundle
}
```

DH 输入（客户端为发起方，`C` = 客户端，`N` = 节点）：

```
dh1 = X25519(C.ikDhPriv, N.spkPub)
dh2 = X25519(C.ephPriv,  N.ikDhPub)
dh3 = X25519(C.ephPriv,  N.spkPub)
dh4 = X25519(C.ephPriv,  N.ephPub)
ikm = dh1 | dh2 | dh3 | dh4
salt = SHA-256(sort([clientBundleHash, nodeBundleHash]).join('|'))
root = HKDF-SHA256(ikm, salt, "gt-remote-x3dh-v2|" + nodeId, 32)
```

方向链：`ck_n2c = HKDF(root, "gt-remote-chain-v1|n2c", 32)`，`ck_c2n = HKDF(root, "gt-remote-chain-v1|c2n", 32)`。节点发送用 `ck_n2c`，小程序发送用 `ck_c2n`。

### 2.4 对称棘轮（宿主级）

一对「节点 × 客户端」只维护一条棘轮，与会话无关。每发一条消息：

```
okm  = HKDF-SHA256(ck, "gt-remote-ratchet-v1", 64)
ck'  = okm[0..32]; mk = okm[32..64]
nonce = HKDF-SHA256(ck, "gt-remote-nonce-v1", 12)
ct = ChaCha20-Poly1305(mk, nonce, plaintext, aad)
aad = utf8("gt-remote-aad-v2|" + nodeId + "|" + senderId + "|" + seq)
```

帧格式：`{ v: 1, seq: number, nonce: string, ct: string }`，`senderId` 为 `clientId` 或 `nodeId`。

接收端维护 `recvSeq` 与最多 256 个跳过的消息密钥；`seq < recvSeq` 直接拒绝（重放）；`seq - recvSeq > 256` 拒绝（窗口越界）。所有失败抛 `RatchetError`（含 `code`）。

### 2.5 TOFU 与安全码（宿主级）

- 首次连接的客户端不自动 TOFU。节点先校验 `clientId` 与 `clientKey.keyId` 的确定性绑定（`mp-<keyId>` 或 `<keyId>`），把已验签的握手放入**宿主级**待批准队列（上限 8 个、5 分钟过期）；批准前不回 `handshake.ack`、不下发 WebUI key，也不写入 pin。
- 宿主 WebUI 检测到待批准请求时自动弹出配对确认（设备 + 20 位安全码），与小程序显示的安全码核对后点「允许」，节点才发送 ack 并写入 pin；「拒绝」会回传 `handshake.err/REJECTED`。无头环境可用 `/remote` 菜单「批准客户端」或 `/remote approve <安全码>`。安全码比较对空格不敏感。同一客户端此后访问该宿主的任意共享会话都不再需要批准。
- 双方本地持久化对端 `peerId -> bundleHash`（按 nodeId，与会话无关）；与已钉死值不一致时节点返回 `handshake.err/IDENTITY_KEY_CHANGED` 并阻断握手。小程序只展示告警，不自行改写信任：用户在主机核对后用 `/remote` 菜单「重置客户端密钥」清理钉死，客户端重新握手并再次批准信任。
- `safetyNumber(nodeBundleHash, clientBundleHash)`：`SHA-256("gt-remote-safety-v1|" + sort([a,b]).join("|"))` 取前 12 字节转十进制，`BigInt` 对 `10^20` 取模，左侧补零到 20 位，输出 `"12345 67890 12345 67890"`。两端结果必须一致。

### 2.6 加密控制消息

自制会话聊天协议已删除。宿主级棘轮只承载 WebUI 数据密钥控制消息：

```ts
type EncryptedClientMessage =
  | { t: 'webui.prepare'; v: 1; requestId: string }
  | { t: 'webui.release'; v: 1; webuiId: string }
  | { t: 'ping'; ts: number }

type EncryptedNodeMessage =
  | { t: 'webui.prepare.ok'; v: 1; requestId: string
      webuiId: string; key: string; expiresAt: number; sessions: string[] }
  | { t: 'webui.prepare.err'; v: 1; requestId: string
      code: 'E2EE_DISABLED' | 'KEY_STORE_FULL'; message?: string }
  | { t: 'pong'; ts: number }
  | { t: 'error'; code: string; message: string }
```

`webui.prepare` 不要求共享会话：返回的 key 是**宿主级**凭据，可访问该宿主的 WebUI（含在其中新建会话），会话可见性仍由代理层的共享白名单约束；`sessions` 是当前共享集合快照，可能为空数组。`key` 为 32B base64url 随机密钥，`webuiId` 为 16B base64url 随机 id；宿主按 `{webuiId, clientId, expiresAt}` 登记，供 WebUI 数据面使用（§6.2）。同一客户端重复 `webui.prepare` 复用未过期的 key（幂等），避免反复打开 WebUI 耗尽密钥表。`webui.release`、`logout`、插件卸载都会撤销 key。

## 3. 隧道协议（`dsh` ⇄ `miniprogram-bff`）

单条出站 WSS：`GET /dsh-tunnel/connect`，头 `Authorization: Bearer at_...`，子协议 **`gt-remote-tunnel.v2`**，hello `proto: 2`。旧版本不兼容。

### 3.1 文本帧（JSON，`t` 为判别字段）

- `hello`：`{ t:'hello', proto:2, nodeId, hostname, platform, dshVersion, pluginVersion, sessions, publicKey, e2ee }`
- `hello.ack`：`{ t:'hello.ack', proto:2, nodeId, userId, tierCode, maxSessions, usedSessions }`
- `state.sync`：`{ t:'state.sync', sessions, publicKey, e2ee, hostname? }`；`hostname` 是宿主显示名，改名后随帧推送，空或缺省时 BFF 保留旧标题
- `ping` / `pong`：`{ t, ts }`
- `notify.trigger` / `notify.cancel`：审批/提问/回合结束提醒
- `e2ee.msg` / `e2ee.env`：E2EE 握手与密文控制消息（BFF 盲转）
- `http.req` / `http.res` / `http.abort`：WebUI HTTP 数据面
- `ws.open` / `ws.ack` / `ws.close`：WebUI WebSocket 数据面

`SessionSummary = { sessionId, title, cwd, status: 'running'|'idle', blank?: boolean }`，**只包含已共享 session**；`blank: true` 表示尚未发送首条消息，不计配额。登录后隧道即在线，`sessions` 可为空数组（表示暂无共享会话）。`e2ee` 表示宿主是否启用 WebUI 数据面 E2EE；小程序据此决定打开 WebUI 前是否握手取 key。删除 `webUiEnabled`；`sessions`/`publicKey` 保留。`e2ee.msg` / `e2ee.env` 的 `sessionId` 变为可选提示字段（不再参与路由与密钥作用域）。

**服务端配额校验**：BFF 在 `hello` 时按账号校验节点数 `已用节点（排除同 nodeId 旧连接）+ 1 > maxNodes`，超限直接以 WS close `4403`（reason `node quota exceeded`）拒绝连接；会话数在 `hello` 与 `state.sync` 时校验 `已用会话（排除本节点旧值） + 本次非空白 sessions > maxSessions`，超限拒绝该次连接或该次更新（`state.sync` 整体不生效），reason 含 `session quota exceeded`。空白会话不计会话数，但宿主始终占节点数。订阅复核降档时按 nodeId 顺序贪心保留并关闭多余节点。校验在 Hub 锁内完成，旧版或改版插件都无法让账号超出配额；插件侧的配额接口只是预检查。

### 3.2 二进制帧（仅 WebUI 数据面）

6 字节头 `kind:u8 | flags:u8 | streamId:u32be`：`0x01` HTTP body、`0x02` HTTP end、`0x11` WS text、`0x12` WS binary。单帧 ≤64 KiB；WS 消息用 `flags bit0` 分片，重组上限 16 MiB。

## 4. BFF 接口（`https://mp.<DOMAIN>`）

| 接口 | 鉴权 | 说明 |
| --- | --- | --- |
| `GET /mp/dsh/overview` | 小程序 JWT | 返回 `nodes[]`、档位 `max_nodes`/`used_nodes`、`max_sessions`/`used_sessions`、配额、提醒模板、安装命令；节点为 `{nodeId,hostname,platform,publicKey,sessions,e2ee}`，**无 `webUiEnabled`** |
| `POST /mp/dsh/e2ee-keys` | JWT + 远控档位 | 上报小程序设备公钥包（E2EE 保留） |
| `POST /mp/dsh/subscribe-quota` | JWT + 远控档位 | 订阅消息配额 +1 |
| `POST /mp/dsh/ws-ticket` | JWT + 远控档位 | 30 秒一次性小程序 WS 票据 |
| `GET /mp/dsh/ws`（WSS） | ticket 或 JWT | 只接受 `e2ee.msg`/`e2ee.env`；用于握手与 `webui.prepare` |
| `POST /mp/dsh/nodes/:nodeId/webui/launch` | JWT + 远控档位 | body `{sessionId?}`；不要求共享会话；`sessionId` 可选，显式传入时必须是共享会话；省略时初始会话取第一个共享会话，无共享会话时不带 `&session=` |
| `GET /dsh/:nodeId/*`（含 WSS） | `goof_dsh_sess` Cookie 或 `?ticket=` | WebUI 全量反向代理：HTML/JS/CSS、REST、WS、二进制 |
| `GET /dsh-tunnel/connect` | 插件 `at_` + 子协议 v2 | 插件隧道 |
| `GET /dsh-tunnel/quota` | 插件 `at_` | 返回 `tier_code`、`max_nodes`/`used_nodes`、`max_sessions`/`used_sessions`；插件在 `/remote on` 前调用，仅作预检查（服务端在隧道 hello/state.sync 强制） |
| `GET /<微信校验文件名>` | 无 | 微信业务域名校验文件；按完整文件名匹配 |

Cookie：`goof_dsh_sess`，`Path=/dsh/<nodeId>/; HttpOnly; Secure; SameSite=Lax; Max-Age=7200`。launch ticket 60 秒一次性；WS ticket 30 秒一次性。BFF 为单实例内存 Hub/Ticket。

## 5. 主站签名接口（`apps/api`，`mpsign` 保护）

- `POST /api/v1/miniprogram/dsh/verify-tunnel`：校验 OIDC `at_`、client、token version；可带 `device_key` 顺带 upsert 节点公钥。
- `POST /api/v1/miniprogram/dsh/authorize-user`：小程序 JWT 换同一份授权信息。
- `GET/POST /api/v1/miniprogram/dsh/e2ee-keys`：设备公钥包 upsert/读取（保留）。
- `GET /api/v1/miniprogram/webview-verify`：微信业务域名校验文件回退。

## 6. 插件行为

- 单一 `/remote` 命令：`/remote on|off` 开启/关闭**当前 session** 的远控；`status`、`name [标题|reset]`、`approve <安全码>`、`reset <clientId|安全码>`、`login [callback-url]`、`logout`。带参数调用走宿主命令生命周期；裸 `/remote` 打开命令弹出菜单。
- 共享会话推送路由：`GET /api/gooftoken-remote/events`（SSE，宿主 `connection.admit` 鉴权）；连接先发当前 `sessions` 快照，之后由会话桥的共享状态变化主动推送。
- 宿主本机首发拦截：注册 `connection/request` waterfall，在 `/api/session/prompt` 进入 Session Controller 前读取 JSON 前缀的 `sessionId`；共享且空白、账号配额已满时返回 `REMOTE_QUOTA_EXCEEDED`，请求 body 已被读取的前缀会 `unshift` 回请求流，放行的请求不受影响。远端首发仍由 WebUI 桥先拦截。
- 客户端只注册 `/remote` 的 `commandUi.decorate` 弹出式菜单 + `shell.overlay` 结果/配对弹层 + 侧栏 `sidebar.session.row.trailing` / `sidebar.session.row.hover` 的非交互远控标记：菜单项由控制路由的实时状态生成（开启/关闭远控、查看状态、自定义宿主标题、批准/重置客户端、登录/退出），「自定义宿主标题」在弹层里输入并保存到控制路由 `host.name`（`title=reset` 恢复默认，与 `/remote name` 等价）；菜单结果（toast/modal）不写入会话，会话头部按钮已移除。宿主页通过 `/api/gooftoken-remote/events` SSE 获取共享集合（连接首帧为完整快照，之后宿主主动推送），已开启远控的会话行显示小图标；宿主悬停/选中行时会隐藏行尾，悬停卡片补一条「已开启远控」。空白会话行由宿主渲染，没有 leading/trailing 插槽，只在悬停卡片里显示标记。中继页的列表本就只含共享会话，不重复标记。
- 登录决定隧道：持有有效 OIDC grant 时隧道保持在线（登录即在线），与会话共享状态无关；`/remote on|off` 只增删共享会话，不暂停隧道；只有退出登录会断开。共享集合决定 `state.sync.sessions`、小程序可见 session 与 WebUI 数据访问白名单。**没有**宿主级「开启远控」开关。
- 新建会话自动共享：从 WebUI 新建的 session 自动加入共享集合；空白会话不占配额，无需再次 `/remote on`。首次 `turn/start` 后宿主立即 `state.sync` 将其按已使用上报。宿主本机 WebUI 的 prompt 也经过 `connection/request` waterfall 的前置检查：配额已满时直接返回 RPC 错误，不会开始回合，也不会取消共享。
- 远端空白会话首发前查询账号配额：配额已满时拒绝 `/api/session/prompt`（RPC 返回 `REMOTE_QUOTA_EXCEEDED`），请求不会到达宿主，会话保持空白且不占额度；已开始会话继续发送不受影响。查询失败按放行处理，最终仍由 BFF 校验。
- 宿主 WebUI 插件图变化（启用/禁用或重载 UI 插件）时，客户端插件在 `/plugins/events` 收到新的 graph rev 后整页重载 WebUI，让新插件立即生效；首帧为连接时的当前图，不会循环刷新。
- 任一 session 开启时若无凭据自动发起 OIDC 登录；登录成功后恢复待开启的 session。
- 开启前调用 `GET /dsh-tunnel/quota`：账号已用共享会话（所有在线宿主合计）达到档位 `max_sessions` 时，`/remote on` 拒绝并提示；`status` 显示已用/上限。节点数超限不预检，由隧道连接阶段的 4403 拒绝。该预检查只为即时提示，配额以 BFF 在 `hello`/`state.sync` 的校验为准；超限的宿主/状态更新会被 4403 关闭。
- `notify-bridge` 监听 `approval/request`、`user-questions/request`（`prepend:true`）与 `session/event` 的 `turn/end`；仅共享 session 触发；`next()` 正常放行，settle/abort 时发送 `notify.cancel`。通知的「事件名称」取会话标题（取不到回退「远控会话」），「事件情况」取动作摘要。
- WebUI 代理按 §6.1；可选 E2EE 按 §6.2。

### 6.1 WebUI 全量代理

- BFF 把 `/dsh/<nodeId>/<path>` 去前缀后经隧道发给插件；插件把请求转发到本机 `ctx.webServer.getOrigin()`，并附上由 `connection.authenticatedUrl` 取得的 owner cookie。
- HTML 只注入移动端垫片，不改 dsh 类名/主题/插槽；BFF 注入 `<base data-gt-remote-base href="/dsh/<nodeId>/">` 并改写根绝对属性/CSS `url()`。小程序把解析后的主题放进 WebView URL 查询串（`theme=light|dark`；fragment `gt-theme` 仍兼容），主题垫片在 DSH 启动前把 `prefers-color-scheme` 解析成小程序主题：DSH 外观「跟随系统」跟小程序走，显式浅色/深色不受影响；主题变更需重进 WebView。查询串是刻意的——ticket 换 Cookie 的 302 会保留 query，WebView 未必保留 fragment。
- **URL 归一化 shim**（插件注入到 `<head>` 最前）：读取 base 前缀，patch `fetch`、`XMLHttpRequest.open`、`WebSocket`、`EventSource`、`navigator.sendBeacon`，把同源根绝对 URL（以 `/` 开头、非 `//`、未带 base 前缀）改写为 `/dsh/<nodeId>/...`，确保 WebUI JS 动态请求也走 BFF。
- **共享 session 访问控制**：插件持有 `allSessionIds` 与 `sharedSessionIds`。HTTP path/query 或 WS 文本中出现已知非共享 sessionId 时返回 403/关闭连接；JSON 响应与 WS JSON 消息中，数组中 `id/sessionId` 属于非共享集合的元素、对象中以非共享 sessionId 为 key 的字段会被移除（会话列表过滤）。`DSH_REMOTE_DEBUG=1` 时只记录 path/JSON 键名用于发现接口。
- `text/html` 且未压缩时注入 shim；其他资源流式转发。WS 消息按 64 KiB 分片，单条消息上限 16 MiB。
- `POST /api/session/prompt` 单独缓冲请求体（E2EE 先解密）；目标会话为共享且空白、账号配额已满时返回宿主 RPC 响应格式的错误（200 + `result.ok=false`），不转发到宿主。非空白会话不额外查询配额。

### 6.2 WebUI 数据面 E2EE（默认开启，可关闭，失败回退明文）

目标：BFF 看不到 HTTP body 与 WS 消息内容；路径/查询/Header 仍可见。HTML/JS/CSS 首屏与 shim 为明文，**主动恶意 BFF 可篡改并窃取密钥**；E2EE 只防被动中继/日志/网络旁路。

1. 小程序完成 §2.3 的**宿主级**握手后发送 `webui.prepare`；宿主校验 `webuiE2ee` 后返回 `webuiId + key`（§2.6），不要求共享会话。`e2ee=false` 时回复 `E2EE_DISABLED`，小程序跳过握手直接打开明文 WebUI。
2. 小程序启动 WebUI 时在 URL 末尾追加 `#gt=<webuiId>.<key>`；fragment 不进 HTTP 请求。
3. shim 读取 fragment → `sessionStorage`（同一 origin 只保留最新 key）→ `history.replaceState` 移除；用 WebCrypto AES-256-GCM 加解密。
4. 载荷格式：HTTP body 为 `iv(12B)|ciphertext|tag(16B)`；WS 消息为 `type(1B: 0 text/1 binary)|iv|ct|tag`。shim 只 patch 同源 `fetch` 与 `WebSocket`；XHR/EventSource/sendBeacon/FormData/ReadableStream 保持明文。
5. 插件按请求头 `x-gt-webui`、`x-gt-enc: 1`（HTTP）或 query `gt_webui`/`gt_enc=1`（WS）查 key：请求体解密后转发，响应体加密后返回；WS 双向逐消息加解密；剥离 `Content-Length`/`Content-Encoding`/`Digest` 等冲突头；BFF 对 `x-gt-enc: 1` 的响应跳过 `<base>` 注入。
6. 未启用、无 key、shim 不可用（如无 `crypto.subtle`）时走明文代理，核心功能不受影响。key 是宿主级凭据，不绑定会话；`logout`/插件卸载/重置客户端撤销 key，已打开 WebUI 的后续请求立即失效。

## 7. 小程序行为

- 底部导航「远控」tab 固定为 `pages/remote`；列表以**宿主**为卡片（`/mp/dsh/overview` 的 `nodes`），卡片内列出该宿主的共享 session。插件登录后隧道在线，宿主即出现，与会话是否共享无关。
- 宿主卡片标题取宿主上报的显示名（默认 `DeepSeek Harness`）。宿主执行 `/remote name <标题>`（≤ 32 字符）后随 `state.sync.hostname` 上报，BFF 更新节点标题并广播 `targets.sync`，列表即时刷新；`/remote name reset` 恢复默认。显示名保存在宿主凭据库，`logout` 清理。
- 宿主卡片在 `sessions.length === 0` 时副标题为「暂无共享会话，可打开 WebUI 新建」，仍可进入 WebUI 新建会话；新建后自动共享并出现在列表。
- 每个宿主卡片即「打开 WebUI」入口 → `subpackages/remote/pages/webui/index?nodeId=<id>`；`sessionId` 可选，显式传入时必须是共享会话，无共享会话时不带 `&session=`。
- 节点 `e2ee=false` 时直接 launch；`e2ee=true` 时先完成**宿主级** E2EE 握手/审批与 `webui.prepare`，再调用 launch 并交给 `<WebView>`。宿主弹窗允许后小程序自动继续；等待期间页面展示本地计算的安全码供比对。
- 宿主级状态按 `nodeId` 保存在 `hosts` 中（握手状态、安全码、pin 告警）；切换/新增共享会话不会重新握手或重新配对。
- 删除自制会话控制台：不再渲染消息/工具/审批/模型/preset 聊天 UI；不再发送聊天协议。
- 保留 E2EE 栈（`@gooftoken/remote-control/crypto`、`wx.getRandomValues`、`remote_identity_v1`、`remote_pins_v1`、`/mp/dsh/e2ee-keys`、`/mp/dsh/ws-ticket`）供宿主级握手与数据面密钥。
- 订阅消息「提醒 N 次 [+1]」胶囊保留；模板来自 overview；WebUI 活跃时 BFF 抑制该节点通知。
- `pages/webui/index.config.ts` 设置 `pageOrientation: 'auto'`，自定义导航铺满横竖屏并保留左上角返回。

## 8. 验证要求

```bash
pnpm --filter @gooftoken/remote-control typecheck
pnpm --filter @gooftoken/remote-control test:run
pnpm --filter @gooftoken/remote-control build
pnpm --filter @gooftoken/remote-control test:dist
pnpm --filter @gooftoken/remote-control pack:release
go test ./apps/miniprogram-bff/internal/dshrelay/... ./apps/miniprogram-bff/internal/httpapi/...
pnpm --dir apps/miniprogram test:run
TARO_APP_DOMAIN=example.com pnpm --dir apps/miniprogram build:weapp
```

发布门禁：CI 解包 `release/remote-control.tgz`，断言 `lib/index.js`、`lib/client.*`、`src/crypto/index.ts`、`LICENSE`、`assets/icon-180.png` 存在，并从解包目录做 require/import 冒烟；client 入口必须真实加载、`apply/default.apply` 可调用、只注册一个 `/remote` 命令菜单与一个 `shell.overlay` 弹层、React 未内嵌。小程序 `app.config.test.ts` 必须断言分包只含 `pages/webui/index`。

## 9. 公开仓库与自动同步

`tools/public-remote-control/sync.sh` 把 `packages/remote-control`（排除 `node_modules/lib/release/.release-check`）、`tools/public-remote-control`（排除 `sync.sh`）与本文件全量同步到公开仓；公开仓 `.git` 保留，其余覆盖。插件版本跟随主版本、不单独编号：发版前把 `packages/remote-control/package.json` 的 `version` 改成与生产 tag 一致（当前为 `1.2.0`），`sync.sh` 不一致会失败；公开包版本取生产 tag。公开仓 Release 资产名固定 `remote-control.tgz`，并同步 `awesome-entry.yml`。
