# @gooftoken/remote-control

DeepSeek Harness (`dsh`) 远程控制插件：把本机 `dsh` WebUI 经反向隧道映射到微信小程序 `<WebView>`，所有前端与后端流量都由中继代理；按 session 显式开启远控，兼容第三方 UI 美化插件。

- **按 session 共享**：登录后隧道即保持在线，即使 0 个共享会话，小程序也能看到该宿主并打开它的 WebUI（可在其中新建会话）；新建的顶层会话会自动加入共享集合；尚未发送首条消息的空白会话不占配额，开始使用后才计入。打开/恢复的旧会话需手动 `/remote on`。宿主的 WebUI 里只展示/允许访问共享会话。
- **账号级节点配额**：在线宿主数（含 0 个共享会话的宿主）不得超过档位上限；超出时新隧道会以 WS close `4403`（`node quota exceeded`）被中继拒绝，降档复核会按 nodeId 保留并关闭多余宿主。配额以中继强制为准，插件侧不做节点预检。
- **账号级会话配额**：已开始使用的共享会话按账号跨所有在线宿主合计计数，空白会话不计；达到档位上限后，第 N+1 个已开始会话的 `/remote on` 或首次发送会被拒绝，`/remote status` 显示当前用量。中继在隧道 `hello`/`state.sync` 做服务端强制（旧版插件也无法绕过），插件预检查只为即时提示，查询失败时放行。配额已满时仍可创建/保留空白会话；远端与宿主本机的首条消息都会在进入回合前被拒绝并提示，不会取消共享。
- **插件变化重载**：宿主 WebUI 的插件图变化（启用/禁用或重载 UI 插件）后，客户端会整页重载 WebUI，让新插件立即生效。
- **侧栏标记**：宿主 WebUI 的会话列表中，已开启远控的会话行尾显示小图标，随共享状态推送更新；悬停行被宿主隐藏行尾时，悬停卡片显示「已开启远控」。空白会话行没有行内插槽，只在悬停卡片显示。
- **全量代理**：HTML/JS/CSS、REST、WebSocket 全部经 `/dsh/<nodeId>/`；插件注入 URL 归一化垫片，避免前端动态绝对 URL 绕过代理。DSH 外观「跟随系统」在小程序 WebView 里跟小程序主题（非手机系统），显式浅色/深色不受影响。
- **宿主级 E2EE 数据面**：X3DH 握手、对称棘轮、20 位安全码与 TOFU 审批都对应「宿主 × 客户端」，与会话无关；同一客户端只配对一次。启用后宿主与 WebView 内 shim 对 HTTP body/WS 消息做端到端加密，中继只盲转密文。首屏 HTML/JS/CSS 仍为明文。

## 安装

推荐使用 GitHub Release 的预构建离线包：

```sh
dsh plugin --profile web add ./remote-control.tgz
```

从 git 源安装时会在安装阶段执行 `prepare` 构建，需要在 profile 的 `pnpm-workspace.yaml` 中允许该包运行构建脚本：

```yaml
allowBuilds:
  '@gooftoken/remote-control': true
```

发布到 npm 后也可直接 `dsh plugin --profile web add @gooftoken/remote-control`。

## 使用

在 `dsh` 中输入 `/remote on` 开启当前会话的远控，`/remote off` 关闭；`/remote status` 查看登录、共享会话、隧道与宿主级安全码/待批准客户端；首次连接时宿主 WebUI 会弹窗显示设备与 20 位安全码，与手机端显示的安全码核对后点「允许」即可；无头环境仍可用 `/remote approve <安全码>`。`/remote reset <clientId|安全码>` 用于小程序重装后重新配对。

裸 `/remote` 会打开弹出式动作菜单（开启/关闭当前会话、状态、自定义宿主标题、批准/重置客户端、登录/退出），结果只以 toast/弹层展示，不写入对话。登录会直接在宿主机打开默认浏览器；无头环境可用 `/remote login <URL>`。宿主标题也可用 `/remote name <标题>` 修改（`/remote name reset` 恢复默认），手机上远控列表的宿主卡片即显示该名字。

> 注意：在 dsh 插件管理器中停用本插件会立即卸载隧道并断开手机远控（宿主先卸载再执行，插件无法再弹确认）。需要断开当前会话时请优先用 `/remote off`。

## 配置

插件通过 Schemastery 配置（`dsh` 设置面板或 `cordis.patch.yml`）：

| 键 | 说明 |
| --- | --- |
| `enabled` | 插件总开关 |
| `domain` | GoofToken 部署域名（派生 `https://www.<domain>` 与 `wss://mp.<domain>`） |
| `issuerUrl` / `relayUrl` | 本地开发时显式覆盖 OIDC 与中继地址 |
| `clientId` | OIDC 原生客户端 ID，默认 `dsh-remote` |
| `nodeName` | 设备显示名，默认 `DeepSeek Harness`；用户可用 `/remote name` 覆盖 |
| `notifyOnTurnEnd` / `notifyOnApproval` | 是否触发小程序订阅消息 |
| `webuiE2ee` | 是否启用 WebUI 数据面 E2EE（默认开启；失败回退明文代理） |

凭据、E2EE 私钥与 TOFU 公钥钉死均存于 `$DSH_HOME/.credentials.yaml`，不使用 `.env`。

首次对接真实 dsh WebUI 时，可设置环境变量 `DSH_REMOTE_DEBUG=1`，插件只记录 WebUI 请求的 path 与 JSON 键名（不记录内容），用于确认会话列表接口/字段并收紧「只显示已共享 session」的过滤规则。

## 安全模型

- 长期身份密钥（Ed25519 + X25519）、签名预共享密钥与会话临时密钥全部在本地生成，私钥不出设备。
- 每个客户端对宿主只执行一次 4-DH X3DH 协商（transcript 不含 sessionId），之后每条控制消息推进对称 HKDF 棘轮；ChaCha20-Poly1305 的 AAD 绑定 `nodeId|senderId|seq`，拒绝重放与乱序越界。宿主上新增/切换共享会话不会触发重新握手。
- 首次连接不做自动 TOFU：未登记客户端先进入宿主级待批准队列，宿主 WebUI 自动弹窗，用户核对 20 位安全码并允许后才发送 ack 与 WebUI 数据密钥；批准后钉死对端身份公钥，公钥变更时立即阻断握手并告警。
- 启用 `webuiE2ee` 后，WebView 内的 shim 与宿主对 HTTP body/WS 消息做 AES-256-GCM；中继只看到路径、Header 与密文。首屏 HTML/JS/CSS 与 shim 由中继提供，主动恶意中继可篡改代码并窃取密钥，因此 E2EE 只用于防被动中继/日志/网络旁路。
- 小程序按宿主展示已共享 session；插件代理层拒绝非共享 session 的数据，并过滤会话列表。
- 订阅消息只发送脱敏事件类型，不包含代码、路径或对话正文。

## 开发

```sh
pnpm install
pnpm --filter @gooftoken/remote-control run typecheck
pnpm --filter @gooftoken/remote-control run test:run
pnpm --filter @gooftoken/remote-control run build
pnpm --filter @gooftoken/remote-control run test:dist
pnpm --filter @gooftoken/remote-control run pack:release
```

协议细节见仓库 `docs/DSH-REMOTE-CONTROL.md`。

## 开源发布

本包不依赖任何私有 workspace 包，可整体复制到独立公开仓库发布。插件版本**跟随主版本**，不单独编号：发版前把本包 `package.json` 的 `version` 改成与生产 tag 一致（如 `v1.2.0` → `1.2.0`），`tools/public-remote-control/sync.sh` 会校验，不一致直接失败。GoofToken 的发布由生产 tag 驱动：`vX.Y.Z` 会同步本包并写入 `version = X.Y.Z`，公开仓随后创建同名 Release。

1. 公开仓库根目录放置本包内容（或 `packages/remote-control` 子目录），添加 GitHub topic `dsh-plugin`，仓库需满 1 天。
2. `pnpm install && pnpm run build && pnpm run pack:release`，把 `release/remote-control.tgz` 上传到 GitHub Release（资产名不带版本号）。
3. 截图放在 `package.json` 同级并在 `screenshots.json` 声明；图标使用 `assets/icon-180.png`。
4. 参考 `scripts/awesome-entry.yml` 向 `awesome-dsh-plugin` 提交 `data/plugins/<owner>__<repo>.yml`（每 PR 最多 3 条，先改 YAML 不手改 README）。

## License

MIT
