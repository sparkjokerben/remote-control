/**
 * Web 客户端入口。
 *
 * 三件事：
 * 1. 用 `commandUi.decorate` 给宿主 `/remote` 命令挂一个 **popupSelect 菜单**
 *    （菜单项来自 `api/gooftoken-remote/control` 的实时状态）。
 * 2. 菜单选中的动作直接打控制路由，结果只进 `shell.overlay` 弹层（短结果 toast、
 *    状态/登录说明 modal），不派发宿主命令、也不往会话里写任何记录。
 * 3. 会话头部的「远控」按钮已按需求暂时摘除；`RemoteAction` 组件与请求逻辑保留在这里，
 *    需要恢复按钮时在 `apply` 里重新注册槽位即可。
 * 4. 宿主侧栏用 `sidebar.session.row.trailing` 与 `sidebar.session.row.hover` 标记共享会话；
 *    行尾在悬停时会被宿主整块隐藏，悬停卡片负责补上标记。
 * 5. 宿主插件图变化时整页重载，让启停的 UI 插件立即生效。
 *
 * 数据面走同源 `api/gooftoken-remote/control`；不注入全局 CSS，也不注册 overlay。
 */
import * as React from 'react'

import type { Context } from '@deepseek-ai/cordis'

import { watchPluginGraphReload, type PluginEventSourceLike } from './plugin-reload'
import { createSharedSessionStore, normalizeSharedSessionIds } from './shared-sessions'

export const name = 'remote-control-client'
export const inject: string[] = []

export const CONTROL_ENDPOINT = 'api/gooftoken-remote/control'

const CONTROL_CHANGED_EVENT = 'gooftoken-remote-control-changed'

/** 宿主侧栏远控标记的数据源；由宿主 SSE 推送刷新。 */
const sharedSessionStore = createSharedSessionStore()

interface ControlStatusData {
  session?: { shared?: boolean }
  sessions?: string[]
  /** 宿主级 E2EE：安全码按客户端列出，与会话无关。 */
  safetyNumbers?: Array<{ clientId?: string; safetyNumber?: string }>
  pendingApprovals?: Array<{ clientId?: string; safetyNumber?: string }>
  clients?: Array<{ clientId?: string; safetyNumber?: string; pending?: boolean }>
  approved?: number
  loggedIn?: boolean
  /** 宿主在小程序远控列表里的显示名。 */
  hostName?: string
  text?: string
  kind?: 'success' | 'error'
}

interface ControlResponse {
  ok?: boolean
  data?: ControlStatusData
  error?: { code?: string; message?: string }
}

interface SessionHeaderProps {
  sessionId?: string
}

interface EventTargetLike {
  CustomEvent?: new (type: string) => unknown
  dispatchEvent?: (event: unknown) => boolean
  addEventListener?: (type: string, listener: () => void) => void
  removeEventListener?: (type: string, listener: () => void) => void
}

type Tone = 'plain' | 'success' | 'error'
interface Notice {
  text: string
  tone: Tone
}
type Mode = 'menu' | 'status' | 'approve' | 'reset' | 'login'

const BUTTON_STYLE: React.CSSProperties = {
  appearance: 'none',
  border: 'none',
  borderRadius: 6,
  background: 'transparent',
  color: 'inherit',
  cursor: 'pointer',
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: 6,
  font: 'inherit',
  lineHeight: 1,
  padding: 4,
  whiteSpace: 'nowrap',
}

const ACTIVE_COLOR = '#4176e6'
const DANGER_COLOR = '#c0392b'
const SUCCESS_COLOR = '#2e7d32'

const POPOVER_STYLE: React.CSSProperties = {
  position: 'absolute',
  top: 'calc(100% + 6px)',
  right: 0,
  zIndex: 2147483000,
  width: 264,
  maxWidth: 'calc(100vw - 32px)',
  boxSizing: 'border-box',
  padding: 8,
  borderRadius: 10,
  border: '1px solid var(--dsw-alias-border-l4, #d9dee7)',
  background: 'var(--dsw-alias-bg-layer-1, #fff)',
  color: 'var(--dsw-alias-label-primary, #1c1e21)',
  boxShadow: '0 12px 32px rgba(0, 0, 0, 0.16)',
  font: 'inherit',
  fontSize: 13,
  lineHeight: '18px',
  textAlign: 'left',
}

const SUMMARY_STYLE: React.CSSProperties = {
  padding: '2px 8px 6px',
  color: 'var(--dsw-alias-label-secondary, #5b6573)',
  fontSize: 11,
  lineHeight: '16px',
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-word',
}

const ITEM_STYLE: React.CSSProperties = {
  display: 'flex',
  flexDirection: 'column',
  alignItems: 'flex-start',
  gap: 2,
  width: '100%',
  padding: '7px 8px',
  border: 'none',
  borderRadius: 6,
  background: 'transparent',
  color: 'inherit',
  cursor: 'pointer',
  font: 'inherit',
  textAlign: 'left',
}

const ITEM_DETAIL_STYLE: React.CSSProperties = {
  fontSize: 11,
  lineHeight: '15px',
  opacity: 0.65,
}

const INPUT_STYLE: React.CSSProperties = {
  width: '100%',
  boxSizing: 'border-box',
  height: 32,
  padding: '0 8px',
  borderRadius: 6,
  border: '1px solid var(--dsw-alias-border-l4, #d9dee7)',
  background: 'var(--dsw-alias-bg-layer-2, #fff)',
  color: 'inherit',
  font: 'inherit',
}

const ROW_STYLE: React.CSSProperties = {
  display: 'flex',
  gap: 8,
  marginTop: 8,
}

const ACTION_STYLE: React.CSSProperties = {
  flex: 1,
  height: 30,
  padding: '0 10px',
  borderRadius: 6,
  border: '1px solid var(--dsw-alias-border-l4, #d9dee7)',
  background: 'transparent',
  color: 'inherit',
  font: 'inherit',
  cursor: 'pointer',
}

const PRIMARY_STYLE: React.CSSProperties = {
  ...ACTION_STYLE,
  border: 'none',
  background: 'var(--dsw-alias-button-primary-fill, #4176e6)',
  color: 'var(--dsw-alias-label-primary-foreground, #fff)',
}

const STATUS_TEXT_STYLE: React.CSSProperties = {
  margin: 0,
  maxHeight: 240,
  overflow: 'auto',
  padding: '4px 8px',
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-word',
  font: 'inherit',
  fontSize: 12,
  lineHeight: '18px',
}

/** 与 dsh 头部图标一致的线性图标：手机 + 信号波。 */
function RemoteGlyph(): React.ReactElement {
  return React.createElement(
    'svg',
    {
      width: 16,
      height: 16,
      viewBox: '0 0 16 16',
      fill: 'none',
      stroke: 'currentColor',
      strokeWidth: 1.4,
      strokeLinecap: 'round',
      strokeLinejoin: 'round',
      'aria-hidden': true,
      focusable: false,
    },
    React.createElement('rect', { x: 2.8, y: 1.6, width: 7.2, height: 12.8, rx: 1.8 }),
    React.createElement('path', { d: 'M6.4 12.4h0' }),
    React.createElement('path', { d: 'M11.8 5.4a3.9 3.9 0 0 1 0 5.2' }),
    React.createElement('path', { d: 'M13.5 3.6a6.4 6.4 0 0 1 0 8.8' }),
  )
}

async function requestControl(body: Record<string, unknown>): Promise<ControlResponse> {
  const response = await fetch(CONTROL_ENDPOINT, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
  return (await response.json()) as ControlResponse
}

async function requestStatus(sessionId?: string, signal?: AbortSignal): Promise<ControlResponse> {
  const query = sessionId ? `?sessionId=${encodeURIComponent(sessionId)}` : ''
  const response = await fetch(`${CONTROL_ENDPOINT}${query}`, { method: 'GET', signal })
  return (await response.json()) as ControlResponse
}

async function postAction(body: Record<string, unknown>): Promise<ControlResponse> {
  const response = await requestControl(body)
  if (response.ok === false) throw new Error(response.error?.message ?? '操作失败')
  return response
}

/** 通知同页的按钮重新读取状态（popover 与命令路由共享控制路由）。 */
function emitControlChanged(): void {
  const target = globalThis as unknown as EventTargetLike
  const EventCtor = target.CustomEvent
  const dispatch = target.dispatchEvent
  if (typeof EventCtor !== 'function' || typeof dispatch !== 'function') return
  try {
    dispatch.call(globalThis, new EventCtor(CONTROL_CHANGED_EVENT))
  } catch {
    // 非浏览器环境忽略。
  }
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

function resultText(response: ControlResponse, fallback: string): string {
  return typeof response.data?.text === 'string' && response.data.text.trim() ? response.data.text : fallback
}

function openExternal(url: string): void {
  const target = globalThis as unknown as {
    open?: (url: string, name?: string, features?: string) => unknown
  }
  try {
    target.open?.(url, '_blank', 'noopener,noreferrer')
  } catch {
    // 小程序 WebView 可能禁止 window.open；此时只展示文本说明。
  }
}

/** 当前页面是否经由 BFF 的 /dsh/<nodeId>/ 前缀打开（即手机远控页面）。 */
function servedThroughRelay(): boolean {
  const location = (globalThis as { location?: { pathname?: string } }).location
  return typeof location?.pathname === 'string' && location.pathname.startsWith('/dsh/')
}

function MenuItem(props: {
  label: string
  detail?: string
  danger?: boolean
  disabled?: boolean
  onClick: () => void
}): React.ReactElement {
  return React.createElement(
    'button',
    {
      type: 'button',
      role: 'menuitem',
      disabled: props.disabled,
      onClick: props.onClick,
      style: {
        ...ITEM_STYLE,
        color: props.danger ? DANGER_COLOR : 'inherit',
        opacity: props.disabled ? 0.5 : 1,
      },
    },
    React.createElement('span', null, props.label),
    props.detail ? React.createElement('span', { style: ITEM_DETAIL_STYLE }, props.detail) : null,
  )
}

function NoticeRow(props: { notice: Notice }): React.ReactElement {
  return React.createElement(
    'div',
    {
      role: 'status',
      style: {
        ...SUMMARY_STYLE,
        color:
          props.notice.tone === 'error'
            ? DANGER_COLOR
            : props.notice.tone === 'success'
              ? SUCCESS_COLOR
              : undefined,
      },
    },
    props.notice.text,
  )
}

/** 会话头部远控按钮：开启/关闭当前会话、登录/退出、状态、批准/重置。 */
export function RemoteAction(props: SessionHeaderProps): React.ReactElement {
  const sessionId = typeof props.sessionId === 'string' ? props.sessionId : ''
  const [open, setOpen] = React.useState(false)
  const [data, setData] = React.useState<ControlStatusData>({})
  const [mode, setMode] = React.useState<Mode>('menu')
  const [input, setInput] = React.useState('')
  const [busy, setBusy] = React.useState(false)
  const [notice, setNotice] = React.useState<Notice | undefined>(undefined)
  const [statusText, setStatusText] = React.useState('')
  const [loginUrl, setLoginUrl] = React.useState<string | undefined>(undefined)
  const [confirmClose, setConfirmClose] = React.useState(false)
  // 宿主只提供 React，客户端产物不引入 DOM lib；这里用最小结构断言。
  const rootRef = React.useRef<any>(null)

  const shared = data.session?.shared === true
  // 宿主级 E2EE：安全码对应「宿主 × 客户端」，与会话无关。
  const safetyNumber = data.clients?.find((entry) => entry.pending !== true)?.safetyNumber
  const sharedSessions = data.sessions ?? []
  const pending = data.pendingApprovals?.length ?? 0
  const clients = data.clients?.length ?? 0
  const loggedIn = data.loggedIn === true

  const refresh = React.useCallback(
    async (signal?: AbortSignal): Promise<void> => {
      if (!sessionId) return
      const response = await requestStatus(sessionId, signal)
      if (response.ok === false) throw new Error(response.error?.message ?? '读取远控状态失败')
      if (!signal?.aborted) setData(response.data ?? {})
    },
    [sessionId],
  )

  // 打开时读取状态，并跟随同页其它入口的状态变更。
  React.useEffect(() => {
    if (!open || !sessionId) return
    let alive = true
    void refresh().catch((err: unknown) => {
      if (alive) setNotice({ text: errorText(err), tone: 'error' })
    })
    const target = globalThis as unknown as EventTargetLike
    if (typeof target.addEventListener !== 'function') return () => {
      alive = false
    }
    const onChanged = (): void => {
      void requestStatus(sessionId)
        .then((response) => {
          if (alive && response.ok !== false) setData(response.data ?? {})
        })
        .catch(() => undefined)
    }
    target.addEventListener(CONTROL_CHANGED_EVENT, onChanged)
    return () => {
      alive = false
      target.removeEventListener?.(CONTROL_CHANGED_EVENT, onChanged)
    }
  }, [open, sessionId, refresh])

  // 点击浮层外部时收起。
  React.useEffect(() => {
    if (!open) return
    const doc = (globalThis as {
      document?: {
        addEventListener?: (type: string, listener: (event: unknown) => void, capture?: boolean) => void
        removeEventListener?: (type: string, listener: (event: unknown) => void, capture?: boolean) => void
      }
    }).document
    if (!doc?.addEventListener || !doc.removeEventListener) return
    const onPointer = (event: unknown): void => {
      const target = (event as { target?: unknown }).target
      const root = rootRef.current as { contains?: (node: unknown) => boolean } | null
      if (root && typeof root.contains === 'function' && target && !root.contains(target)) setOpen(false)
    }
    doc.addEventListener('mousedown', onPointer, true)
    return () => doc.removeEventListener?.('mousedown', onPointer, true)
  }, [open])

  // 登录后自动收起登录态。
  React.useEffect(() => {
    if (!open || mode !== 'login') return
    let alive = true
    const deadline = Date.now() + 10 * 60_000
    const timer = setInterval(() => {
      if (Date.now() > deadline) {
        clearInterval(timer)
        return
      }
      void requestStatus()
        .then((response) => {
          if (!alive || response.data?.loggedIn !== true) return
          clearInterval(timer)
          setData(response.data ?? {})
          setMode('menu')
          setNotice({ text: '已登录 GoofToken。', tone: 'success' })
        })
        .catch(() => undefined)
    }, 1500)
    return () => {
      alive = false
      clearInterval(timer)
    }
  }, [mode, open])

  const run = (task: () => Promise<void>): void => {
    if (busy) return
    setBusy(true)
    setNotice(undefined)
    void task()
      .catch((err: unknown) => setNotice({ text: errorText(err), tone: 'error' }))
      .finally(() => setBusy(false))
  }

  const toggle = (): void =>
    run(async () => {
      if (!sessionId) return
      if (shared && servedThroughRelay() && !confirmClose) {
        setConfirmClose(true)
        setNotice({ text: '再次点击确认关闭当前会话远控。', tone: 'plain' })
        return
      }
      setConfirmClose(false)
      // 关闭最后一个共享会话会立即断开隧道，响应可能回不来：经远控页操作时乐观收起。
      if (shared && sharedSessions.length <= 1 && servedThroughRelay()) {
        void requestControl({ action: 'session.toggle', sessionId, enabled: false }).catch(() => undefined)
        emitControlChanged()
        setNotice({ text: '已关闭当前会话远控。', tone: 'success' })
        setOpen(false)
        return
      }
      const response = await postAction({ action: 'session.toggle', sessionId, enabled: !shared })
      emitControlChanged()
      setNotice({ text: shared ? '已关闭当前会话远控。' : '已开启当前会话远控。', tone: 'success' })
      if (response.data?.session) {
        setData((previous) => ({ ...previous, session: response.data?.session }))
      }
      await refresh()
    })

  const showStatus = (): void =>
    run(async () => {
      const response = await postAction({ action: 'status', sessionId })
      setData((previous) => ({ ...previous, ...response.data }))
      setStatusText(resultText(response, '暂无状态'))
      setMode('status')
    })

  const submitApprove = (): void =>
    run(async () => {
      const code = input.trim()
      if (!code) throw new Error('请输入安全码')
      const response = await postAction({ action: 'e2ee.approve', safetyNumber: code })
      setInput('')
      setMode('menu')
      setNotice({ text: `已批准 ${response.data?.approved ?? 0} 个客户端。`, tone: 'success' })
      emitControlChanged()
      await refresh()
    })

  const submitReset = (): void =>
    run(async () => {
      const value = input.trim()
      if (!value) throw new Error('请输入 clientId 或安全码')
      const response = await postAction({ action: 'e2ee.reset', value })
      setInput('')
      setMode('menu')
      setNotice({ text: resultText(response, '已重置客户端密钥。'), tone: 'success' })
      emitControlChanged()
      await refresh()
    })

  const login = (): void =>
    run(async () => {
      const response = await postAction({ action: 'login' })
      const text = resultText(response, '登录请求已发起。')
      setLoginUrl(/https?:\/\/\S+/.exec(text)?.[0])
      setStatusText(
        servedThroughRelay()
          ? '已发起登录。请在那台电脑的浏览器完成授权；完成后这里会自动关闭。'
          : text,
      )
      setMode('login')
      emitControlChanged()
    })

  const logout = (): void =>
    run(async () => {
      if (servedThroughRelay()) {
        void requestControl({ action: 'logout' }).catch(() => undefined)
        emitControlChanged()
        setMode('menu')
        setNotice({ text: '已退出登录。', tone: 'success' })
        return
      }
      const response = await postAction({ action: 'logout' })
      emitControlChanged()
      setMode('menu')
      setNotice({ text: resultText(response, '已退出登录。'), tone: 'success' })
      await refresh()
    })

  const back = (): void => {
    setMode('menu')
    setInput('')
    setNotice(undefined)
  }

  const renderBody = (): React.ReactNode => {
    if (mode === 'status') {
      return React.createElement(
        React.Fragment,
        null,
        React.createElement('pre', { style: STATUS_TEXT_STYLE }, statusText),
        React.createElement('div', { style: ROW_STYLE }, React.createElement('button', {
          type: 'button',
          style: ACTION_STYLE,
          onClick: back,
        }, '返回')),
      )
    }
    if (mode === 'login') {
      return React.createElement(
        React.Fragment,
        null,
        React.createElement('div', { style: SUMMARY_STYLE }, statusText),
        React.createElement(
          'div',
          { style: ROW_STYLE },
          loginUrl && !servedThroughRelay()
            ? React.createElement('button', {
                type: 'button',
                style: PRIMARY_STYLE,
                onClick: () => openExternal(loginUrl),
              }, '打开登录页')
            : null,
          React.createElement('button', { type: 'button', style: ACTION_STYLE, onClick: back }, '返回'),
        ),
      )
    }
    if (mode === 'approve' || mode === 'reset') {
      const approving = mode === 'approve'
      return React.createElement(
        React.Fragment,
        null,
        React.createElement(
          'div',
          { style: SUMMARY_STYLE },
          approving
            ? '输入小程序显示的安全码；批准后该客户端才能建立 E2EE。'
            : '输入 clientId 或安全码，清理待批准/已钉死的客户端。',
        ),
        React.createElement('input', {
          value: input,
          onChange: (event: { target: { value: string } }) => setInput(event.target.value),
          onKeyDown: (event: { key?: string; preventDefault?: () => void }) => {
            if (event.key !== 'Enter') return
            event.preventDefault?.()
            if (approving) submitApprove()
            else submitReset()
          },
          placeholder: approving ? '20 位安全码' : 'clientId 或安全码',
          autoFocus: true,
          disabled: busy,
          style: INPUT_STYLE,
        }),
        React.createElement(
          'div',
          { style: ROW_STYLE },
          React.createElement('button', { type: 'button', style: ACTION_STYLE, disabled: busy, onClick: back }, '返回'),
          React.createElement(
            'button',
            {
              type: 'button',
              style: approving
                ? PRIMARY_STYLE
                : { ...PRIMARY_STYLE, background: 'var(--dsw-alias-state-error-primary, #c0392b)' },
              disabled: busy,
              onClick: approving ? submitApprove : submitReset,
            },
            busy ? '处理中…' : approving ? '批准' : '重置',
          ),
        ),
      )
    }
    return React.createElement(
      React.Fragment,
      null,
      React.createElement(
        'div',
        { style: SUMMARY_STYLE },
        shared
          ? `当前会话：已共享${safetyNumber ? ` · 安全码 ${safetyNumber}` : ''}`
          : '当前会话：未共享',
        sharedSessions.length > 0
          ? `\n共享会话：${sharedSessions.length} 个${pending > 0 ? ` · 待批准 ${pending}` : ''}${clients > 0 ? ` · 客户端 ${clients}` : ''}`
          : '',
      ),
      React.createElement(MenuItem, {
        label: shared
          ? confirmClose
            ? '确认关闭当前会话远控'
            : '关闭当前会话远控'
          : '开启当前会话远控',
        detail: shared
          ? '手机将无法再打开这个会话的 WebUI'
          : '小程序只显示已开启远控的会话',
        danger: shared,
        disabled: busy || !sessionId,
        onClick: toggle,
      }),
      pending > 0
        ? React.createElement(MenuItem, {
            label: '批准客户端',
            detail: `${pending} 个待批准，输入安全码`,
            disabled: busy,
            onClick: () => {
              setInput('')
              setNotice(undefined)
              setMode('approve')
            },
          })
        : null,
      clients > 0
        ? React.createElement(MenuItem, {
            label: '重置客户端密钥',
            detail: '输入 clientId 或安全码，重新配对',
            disabled: busy,
            onClick: () => {
              setInput('')
              setNotice(undefined)
              setMode('reset')
            },
          })
        : null,
      React.createElement(MenuItem, {
        label: '查看状态',
        detail: '登录、隧道、共享会话与安全码',
        disabled: busy,
        onClick: showStatus,
      }),
      loggedIn
        ? React.createElement(MenuItem, {
            label: '退出登录',
            detail: '吊销令牌并清理本机远控凭据',
            disabled: busy,
            onClick: logout,
          })
        : React.createElement(MenuItem, {
            label: '登录 GoofToken',
            detail: '在宿主机浏览器完成 OIDC 授权',
            disabled: busy,
            onClick: login,
          }),
      notice ? React.createElement(NoticeRow, { notice }) : null,
    )
  }

  return React.createElement(
    'span',
    { ref: rootRef, style: { position: 'relative', display: 'inline-flex' } },
    React.createElement(
      'button',
      {
        type: 'button',
        onClick: () => setOpen((value) => !value),
        disabled: !sessionId,
        'aria-pressed': shared,
        'aria-expanded': open,
        'aria-haspopup': 'menu',
        'aria-label': shared ? '会话远控已开启' : '会话远控',
        'data-gooftoken-remote': 'session',
        title: shared
          ? safetyNumber
            ? `GoofToken 会话远控（安全码 ${safetyNumber}）`
            : 'GoofToken 会话远控已开启'
          : 'GoofToken 会话远控',
        style: {
          ...BUTTON_STYLE,
          color: confirmClose ? DANGER_COLOR : shared ? ACTIVE_COLOR : 'inherit',
          opacity: !sessionId ? 0.5 : 1,
        },
      },
      React.createElement(RemoteGlyph),
    ),
    open
      ? React.createElement(
          'div',
          { role: 'dialog', 'aria-label': '远控', style: POPOVER_STYLE },
          renderBody(),
        )
      : null,
  )
}

/* -------------------------------------------------------------------------- */
/* 结果弹层（shell.overlay）：命令结果不写进会话，只用弹层/轻提示展示            */
/* -------------------------------------------------------------------------- */

type OverlayTone = 'plain' | 'success' | 'error'

interface OverlayToastState {
  kind: 'toast'
  seq: number
  text: string
  tone: OverlayTone
}

interface OverlayDialogState {
  kind: 'dialog'
  title: string
  body?: string
  link?: { label: string; url: string }
}

interface OverlayRenameState {
  kind: 'rename'
  /** 当前标题；输入框初始值。 */
  current: string
}

type OverlayState = OverlayToastState | OverlayDialogState | OverlayRenameState | null

let overlayState: OverlayState = null
let overlaySeq = 0
const overlayListeners = new Set<() => void>()

function setOverlay(state: OverlayState): void {
  overlayState = state
  for (const listener of overlayListeners) {
    try {
      listener()
    } catch {
      // 单个订阅者异常不影响其它渲染。
    }
  }
}

function subscribeOverlay(listener: () => void): () => void {
  overlayListeners.add(listener)
  return () => {
    overlayListeners.delete(listener)
  }
}

function overlaySnapshot(): OverlayState {
  return overlayState
}

function showToast(text: string, tone: OverlayTone = 'plain'): void {
  overlaySeq += 1
  setOverlay({ kind: 'toast', seq: overlaySeq, text, tone })
}

function showDialog(dialog: Omit<OverlayDialogState, 'kind'>): void {
  setOverlay({ kind: 'dialog', ...dialog })
}

/** 自定义宿主标题：输入框替换默认值，保存走控制路由的 host.name。 */
function showRenameDialog(current: string): void {
  setOverlay({ kind: 'rename', current })
}

function closeOverlay(): void {
  setOverlay(null)
}

const OVERLAY_Z = 2147483000
const OVERLAY_BACKDROP: React.CSSProperties = {
  position: 'fixed',
  top: 0,
  right: 0,
  bottom: 0,
  left: 0,
  zIndex: OVERLAY_Z,
  background: 'rgba(0, 0, 0, 0.32)',
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  padding: 24,
  boxSizing: 'border-box',
  pointerEvents: 'auto',
}
const OVERLAY_CARD: React.CSSProperties = {
  width: 'min(420px, 100%)',
  maxHeight: 'min(70vh, 560px)',
  overflow: 'auto',
  background: 'var(--dsw-alias-bg-layer-1, #fff)',
  color: 'var(--dsw-alias-label-primary, #1c1e21)',
  border: '1px solid var(--dsw-alias-border-l4, #d9dee7)',
  borderRadius: 12,
  padding: 20,
  boxSizing: 'border-box',
  boxShadow: '0 12px 40px rgba(0, 0, 0, 0.18)',
  font: 'inherit',
  pointerEvents: 'auto',
}
const OVERLAY_TITLE: React.CSSProperties = { fontSize: 16, fontWeight: 600, lineHeight: '24px' }
const OVERLAY_BODY: React.CSSProperties = {
  marginTop: 10,
  color: 'var(--dsw-alias-label-secondary, #5b6573)',
  fontSize: 13,
  lineHeight: '20px',
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-word',
}
const OVERLAY_ACTIONS: React.CSSProperties = {
  display: 'flex',
  justifyContent: 'flex-end',
  gap: 8,
  marginTop: 16,
}
const OVERLAY_BUTTON: React.CSSProperties = {
  height: 34,
  padding: '0 14px',
  borderRadius: 8,
  border: '1px solid var(--dsw-alias-border-l4, #d9dee7)',
  background: 'transparent',
  color: 'inherit',
  font: 'inherit',
  cursor: 'pointer',
}
const OVERLAY_PRIMARY: React.CSSProperties = {
  ...OVERLAY_BUTTON,
  border: 'none',
  background: 'var(--dsw-alias-button-primary-fill, #4176e6)',
  color: 'var(--dsw-alias-label-primary-foreground, #fff)',
}
const OVERLAY_ERROR: React.CSSProperties = {
  marginTop: 8,
  color: 'var(--dsw-alias-state-error-primary, #c0392b)',
  fontSize: 12,
  lineHeight: '18px',
}
const OVERLAY_HINT: React.CSSProperties = { ...OVERLAY_BODY, fontSize: 12, lineHeight: '18px' }

function toastStyle(tone: OverlayTone): React.CSSProperties {
  return {
    position: 'fixed',
    left: '50%',
    bottom: 'calc(env(safe-area-inset-bottom, 0px) + 88px)',
    transform: 'translateX(-50%)',
    zIndex: OVERLAY_Z,
    maxWidth: 'calc(100vw - 48px)',
    padding: '10px 14px',
    borderRadius: 10,
    background:
      tone === 'error'
        ? 'var(--dsw-alias-state-error-primary, #c0392b)'
        : tone === 'success'
          ? 'var(--dsw-alias-state-success-primary, #2e7d32)'
          : 'var(--dsw-alias-bg-layer-1, #fff)',
    color: tone === 'plain' ? 'var(--dsw-alias-label-primary, #1c1e21)' : '#fff',
    border: tone === 'plain' ? '1px solid var(--dsw-alias-border-l4, #d9dee7)' : 'none',
    boxShadow: '0 8px 24px rgba(0, 0, 0, 0.16)',
    fontSize: 13,
    lineHeight: '20px',
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
    pointerEvents: 'auto',
  }
}

/** 自定义宿主标题弹窗：直接打控制路由，成功进 toast、失败留在弹窗里。 */
function RenameDialog({ current }: { current: string }): React.ReactElement {
  const [value, setValue] = React.useState(current)
  const [busy, setBusy] = React.useState(false)
  const [error, setError] = React.useState<string | null>(null)
  const inputRef = React.useRef<{ focus?(): void; select?(): void } | null>(null)

  React.useEffect(() => {
    const input = inputRef.current
    if (!input) return
    input.focus?.()
    input.select?.()
  }, [])

  async function submit(title: string): Promise<void> {
    if (busy) return
    const text = title.trim().replace(/\s+/g, ' ')
    if (!text) {
      setError('标题不能为空。')
      return
    }
    setBusy(true)
    setError(null)
    try {
      const response = await postAction({ action: 'host.name', title: text })
      if (response.ok === false) {
        setBusy(false)
        setError(response.error?.message ?? '保存失败。')
        return
      }
      closeOverlay()
      showToast(resultText(response, `已更新宿主标题为「${text}」。`), 'success')
    } catch (err) {
      setBusy(false)
      setError(errorText(err))
    }
  }

  async function reset(): Promise<void> {
    if (busy) return
    setBusy(true)
    setError(null)
    try {
      const response = await postAction({ action: 'host.name', title: 'reset' })
      if (response.ok === false) {
        setBusy(false)
        setError(response.error?.message ?? '恢复默认失败。')
        return
      }
      closeOverlay()
      showToast(resultText(response, '已恢复默认宿主标题。'), 'success')
    } catch (err) {
      setBusy(false)
      setError(errorText(err))
    }
  }

  return React.createElement(
    'div',
    { style: OVERLAY_BACKDROP },
    React.createElement(
      'form',
      {
        role: 'dialog',
        'aria-modal': true,
        'aria-label': '自定义宿主标题',
        style: OVERLAY_CARD,
        onSubmit: (event: React.FormEvent) => {
          event.preventDefault()
          void submit(value)
        },
      },
      React.createElement('div', { style: OVERLAY_TITLE }, '自定义宿主标题'),
      React.createElement(
        'div',
        { style: OVERLAY_HINT },
        '手机远控列表的宿主卡片显示这个名字，最长 32 个字符。',
      ),
      React.createElement('input', {
        ref: inputRef,
        value,
        type: 'text',
        maxLength: 32,
        disabled: busy,
        placeholder: '例如：我的 Mac',
        'aria-label': '宿主标题',
        onChange: (event: React.ChangeEvent<{ value?: string }>) => {
          setValue(event.target.value ?? '')
          if (error) setError(null)
        },
        style: { ...INPUT_STYLE, marginTop: 12 },
      }),
      error ? React.createElement('div', { style: OVERLAY_ERROR }, error) : null,
      React.createElement(
        'div',
        { style: OVERLAY_ACTIONS },
        React.createElement(
          'button',
          { type: 'button', style: OVERLAY_BUTTON, disabled: busy, onClick: () => closeOverlay() },
          '取消',
        ),
        React.createElement(
          'button',
          { type: 'button', style: OVERLAY_BUTTON, disabled: busy, onClick: () => void reset() },
          '恢复默认',
        ),
        React.createElement(
          'button',
          { type: 'submit', style: OVERLAY_PRIMARY, disabled: busy },
          busy ? '保存中…' : '保存',
        ),
      ),
    ),
  )
}

/** shell.overlay 里的结果层：短结果 toast，长结果（状态/登录说明）modal。 */
function RemoteOverlay(): React.ReactElement | null {
  const state = React.useSyncExternalStore(subscribeOverlay, overlaySnapshot)

  React.useEffect(() => {
    if (state?.kind !== 'toast') return
    const timer = setTimeout(
      () => {
        if (overlayState === state) setOverlay(null)
      },
      state.tone === 'error' ? 6000 : 3200,
    )
    return () => clearTimeout(timer)
  }, [state])

  if (state === null) return null
  if (state.kind === 'rename') return React.createElement(RenameDialog, { current: state.current })
  if (state.kind === 'toast') {
    return React.createElement('div', { role: 'status', style: toastStyle(state.tone) }, state.text)
  }

  return React.createElement(
    'div',
    { style: OVERLAY_BACKDROP },
    React.createElement(
      'div',
      { role: 'dialog', 'aria-modal': true, 'aria-label': state.title, style: OVERLAY_CARD },
      React.createElement('div', { style: OVERLAY_TITLE }, state.title),
      state.body ? React.createElement('div', { style: OVERLAY_BODY }, state.body) : null,
      React.createElement(
        'div',
        { style: OVERLAY_ACTIONS },
        state.link
          ? React.createElement(
              'button',
              {
                type: 'button',
                style: OVERLAY_PRIMARY,
                onClick: () => {
                  if (state.link) openExternal(state.link.url)
                },
              },
              state.link.label,
            )
          : null,
        React.createElement(
          'button',
          { type: 'button', style: OVERLAY_BUTTON, onClick: () => closeOverlay() },
          '关闭',
        ),
      ),
    ),
  )
}

/* -------------------------------------------------------------------------- */
/* 首次配对请求：宿主页自动弹窗；远端 WebUI 内不弹，避免手机端自我批准             */
/* -------------------------------------------------------------------------- */

interface PairingRequestState {
  clientId: string
  safetyNumber: string
}

let pairingRequest: PairingRequestState | null = null
let pairingDeciding = false
const pairingListeners = new Set<() => void>()

function setPairingRequest(state: PairingRequestState | null): void {
  pairingRequest = state
  for (const listener of pairingListeners) {
    try {
      listener()
    } catch {
      // 单个订阅者异常不影响其它渲染。
    }
  }
}

function subscribePairing(listener: () => void): () => void {
  pairingListeners.add(listener)
  return () => {
    pairingListeners.delete(listener)
  }
}

function pairingSnapshot(): PairingRequestState | null {
  return pairingRequest
}

function documentHidden(): boolean {
  const doc = (globalThis as { document?: { visibilityState?: string } }).document
  return doc?.visibilityState === 'hidden'
}

const SHARED_EVENTS_ENDPOINT = 'api/gooftoken-remote/events'

/** 订阅宿主推送的共享集合；EventSource 自带重连，重连首帧即完整快照。 */
function startSharedEvents(): () => void {
  const scope = globalThis as unknown as {
    EventSource?: new (url: string) => PluginEventSourceLike
  }
  const Ctor = scope.EventSource
  if (typeof Ctor !== 'function') return () => undefined
  let source: PluginEventSourceLike
  try {
    source = new Ctor(SHARED_EVENTS_ENDPOINT)
  } catch {
    return () => undefined
  }
  const onMessage = (event: { data?: unknown }): void => {
    try {
      const raw = typeof event.data === 'string' ? event.data : ''
      if (!raw) return
      const frame = JSON.parse(raw) as { type?: unknown; sessions?: unknown }
      if (!frame || frame.type !== 'sessions') return
      const ids = normalizeSharedSessionIds(frame.sessions)
      if (ids) sharedSessionStore.set(ids)
    } catch {
      // 非 JSON 或未知帧忽略。
    }
  }
  try {
    source.addEventListener('message', onMessage)
  } catch {
    try {
      source.close()
    } catch {
      // 关闭失败无需处理。
    }
    return () => undefined
  }
  return () => {
    try {
      source.removeEventListener('message', onMessage)
    } catch {
      // 已关闭的事件源无需移除监听。
    }
    try {
      source.close()
    } catch {
      // 重复关闭忽略。
    }
  }
}

const SHARED_BADGE_STYLE: React.CSSProperties = {
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  flex: '0 0 auto',
  pointerEvents: 'none',
  lineHeight: 0,
}

/** 行尾图标尺寸；比 PR / worktree 等宿主图标略大，便于辨认。 */
const SHARED_ROW_ICON_SIZE = 16

const SHARED_HOVER_STYLE: React.CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  gap: 8,
  fontSize: 12,
  lineHeight: '20px',
  color: 'var(--dsw-alias-hovercard-label-tertiary)',
}

const SHARED_HOVER_ICON_STYLE: React.CSSProperties = {
  display: 'inline-flex',
  lineHeight: 0,
  transform: 'translateY(0.5px)',
}

function RemoteSharedIcon({ size = 12 }: { size?: number }): React.ReactElement {
  return React.createElement(
    'svg',
    { width: size, height: size, viewBox: '0 0 16 16', fill: 'none', 'aria-hidden': 'true', focusable: 'false' },
    React.createElement('rect', {
      x: 2,
      y: 3,
      width: 8.5,
      height: 6.5,
      rx: 1.5,
      stroke: 'currentColor',
      strokeWidth: 1.2,
    }),
    React.createElement('path', {
      d: 'M4.2 12.3h4.2',
      stroke: 'currentColor',
      strokeWidth: 1.2,
      strokeLinecap: 'round',
    }),
    React.createElement('circle', {
      cx: 11.4,
      cy: 11.6,
      r: 1.8,
      fill: 'var(--dsw-alias-state-success-primary)',
    }),
  )
}

/** 当前会话是否共享；订阅宿主推送的集合。 */
function useRemoteShared(sessionId?: string): boolean {
  const shared = React.useSyncExternalStore(
    sharedSessionStore.subscribe,
    sharedSessionStore.getSnapshot,
    sharedSessionStore.getSnapshot,
  )
  const id = typeof sessionId === 'string' ? sessionId : ''
  return id !== '' && shared.has(id)
}

/** 会话行尾的远控标记：非交互，仅提示当前会话已共享到手机。 */
function RemoteSharedBadge({ sessionId }: SessionHeaderProps): React.ReactElement | null {
  if (!useRemoteShared(sessionId)) return null
  return React.createElement(
    'span',
    {
      'data-gt-remote-shared': '1',
      role: 'img',
      title: '已开启远控',
      'aria-label': '已开启远控',
      style: SHARED_BADGE_STYLE,
    },
    React.createElement(RemoteSharedIcon, { size: SHARED_ROW_ICON_SIZE }),
  )
}

/** 悬停卡片里的远控标记；宿主悬停时会隐藏行尾，空白会话行也不渲染行内插槽。 */
function RemoteSharedHoverBadge({ sessionId }: SessionHeaderProps): React.ReactElement | null {
  if (!useRemoteShared(sessionId)) return null
  return React.createElement(
    'div',
    { 'data-gt-remote-shared-hover': '1', style: SHARED_HOVER_STYLE },
    React.createElement(
      'span',
      { style: SHARED_HOVER_ICON_STYLE },
      React.createElement(RemoteSharedIcon, { size: SHARED_ROW_ICON_SIZE }),
    ),
    React.createElement('span', null, '已开启远控'),
  )
}

function registerSharedBadge(ctx: Context): void {
  // 中继页的会话列表本来就只含共享会话，标记没有区分度。
  if (servedThroughRelay()) return
  const host = ctx as unknown as InjectableContextLike & {
    effect?(run: () => unknown, label?: string): unknown
  }
  if (typeof host.inject !== 'function') return
  try {
    if (typeof host.effect === 'function') {
      host.effect(startSharedEvents, 'remote-control: shared session events')
    } else {
      startSharedEvents()
    }
  } catch {
    // SSE 不可用时标记不更新，不影响其余功能。
  }
  try {
    host.inject(['slots'], (scope) => {
      const slots = scope.slots
      if (!slots?.inject || !slots.register) return
      slots.inject('sidebar.session.row.trailing', () =>
        slots.register(
          { name: 'sidebar.session.row.trailing', id: 'gooftoken-remote-shared', order: 40 },
          RemoteSharedBadge as unknown,
        ),
      )
      slots.inject('sidebar.session.row.hover', () =>
        slots.register(
          { name: 'sidebar.session.row.hover', id: 'gooftoken-remote-shared-hover', order: 40 },
          RemoteSharedHoverBadge as unknown,
        ),
      )
    })
  } catch {
    // 侧栏插槽不可用时只影响标记本身。
  }
}

/** 宿主页自动弹出配对确认；中继代理页（/dsh/…）只看不弹，防止手机端自行批准。 */
function PairingPrompt(): React.ReactElement | null {
  const request = React.useSyncExternalStore(subscribePairing, pairingSnapshot)
  const [busy, setBusy] = React.useState(false)

  React.useEffect(() => {
    if (servedThroughRelay()) return
    let alive = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const tick = async (): Promise<void> => {
      if (!alive || documentHidden() || pairingDeciding) return
      try {
        const response = await requestStatus()
        if (!alive || pairingDeciding) return
        const pending = response.data?.pendingApprovals ?? []
        const first = pending.find((entry) => entry.clientId && entry.safetyNumber)
        if (first?.safetyNumber) {
          if (pairingRequest === null) {
            setPairingRequest({ clientId: first.clientId ?? '', safetyNumber: first.safetyNumber })
          }
          return
        }
        if (pairingRequest !== null) setPairingRequest(null)
      } catch {
        // 网络抖动忽略，下一轮重试。
      }
    }
    const loop = (): void => {
      void tick().finally(() => {
        if (alive) timer = setTimeout(loop, 3000)
      })
    }
    loop()
    return () => {
      alive = false
      if (timer) clearTimeout(timer)
    }
  }, [])

  if (request === null) return null

  const decide = (allow: boolean): void => {
    if (busy || pairingDeciding) return
    setBusy(true)
    pairingDeciding = true
    void postAction({ action: allow ? 'e2ee.approve' : 'e2ee.reject', safetyNumber: request.safetyNumber })
      .then(() => {
        showToast(allow ? '已允许该设备连接远控。' : '已拒绝该设备连接远控。', allow ? 'success' : 'plain')
      })
      .catch((err: unknown) => {
        showToast(`配对操作失败：${errorText(err)}`, 'error')
      })
      .finally(() => {
        pairingDeciding = false
        setBusy(false)
        if (pairingRequest?.safetyNumber === request.safetyNumber) setPairingRequest(null)
        emitControlChanged()
      })
  }

  return React.createElement(
    'div',
    { style: { ...OVERLAY_BACKDROP, zIndex: OVERLAY_Z + 10 } },
    React.createElement(
      'div',
      { role: 'dialog', 'aria-modal': true, 'aria-label': '设备请求连接远控', style: OVERLAY_CARD },
      React.createElement('div', { style: OVERLAY_TITLE }, '设备请求连接远控'),
      React.createElement(
        'div',
        { style: OVERLAY_BODY },
        `设备：${shortId(request.clientId)}\n安全码：${request.safetyNumber}\n\n请与手机端显示的安全码核对，确认是你本人发起的连接后再允许。`,
      ),
      React.createElement(
        'div',
        { style: OVERLAY_ACTIONS },
        React.createElement(
          'button',
          {
            type: 'button',
            disabled: busy,
            style: { ...OVERLAY_BUTTON, color: DANGER_COLOR, borderColor: DANGER_COLOR },
            onClick: () => decide(false),
          },
          '拒绝',
        ),
        React.createElement(
          'button',
          { type: 'button', disabled: busy, style: OVERLAY_PRIMARY, onClick: () => decide(true) },
          busy ? '处理中…' : '允许',
        ),
      ),
    ),
  )
}

/** 宿主 `/plugins/events` 首帧是当前图，后续 rev 变化才需要整页重载。 */
function registerPluginReload(ctx: Context): void {
  const host = ctx as unknown as { effect?(run: () => unknown, label?: string): unknown }
  const start = (): (() => void) => {
    const scope = globalThis as unknown as {
      EventSource?: new (url: string) => PluginEventSourceLike
      location?: { reload?: () => void }
    }
    const Ctor = scope.EventSource
    if (typeof Ctor !== 'function') return () => undefined
    return watchPluginGraphReload({
      createEventSource: () => new Ctor('plugins/events'),
      reload: () => {
        try {
          scope.location?.reload?.()
        } catch {
          // 某些 WebView 禁止 reload 时保持当前页面。
        }
      },
    })
  }
  try {
    if (typeof host.effect === 'function') host.effect(start, 'remote-control: reload on plugin changes')
    else start()
  } catch {
    // 没有 effect 能力时仍打开订阅，卸载清理交给页面生命周期。
  }
}

function registerPairingPrompt(ctx: Context): void {
  const host = ctx as unknown as InjectableContextLike
  if (typeof host.inject !== 'function') return
  try {
    host.inject(['slots'], (scope) => {
      const slots = scope.slots
      if (!slots?.inject || !slots.register) return
      slots.inject('shell.overlay', () =>
        slots.register(
          { name: 'shell.overlay', id: 'gooftoken-remote-pairing', order: 90 },
          PairingPrompt as unknown,
        ),
      )
    })
  } catch {
    // 没有 shell.overlay 时不影响命令菜单与远控本身。
  }
}

/* -------------------------------------------------------------------------- */
/* /remote 命令的弹出式菜单（commandUi popupSelect 装饰）                        */
/* -------------------------------------------------------------------------- */

interface SelectOptionLike {
  id: string
  label: string
  detail?: string
  active?: boolean
  group?: { name: string; label: string }
  confirmation?: {
    title: string
    description: string
    acknowledgeLabel: string
    cancelLabel: string
    confirmLabel: string
  }
}

interface ClientSessionLike {
  readonly sessionId: string
}

interface CommandDecorationLike {
  name: string
  available(session: ClientSessionLike): boolean
  ui: {
    kind: 'popupSelect'
    searchLabels?(): { placeholder: string; empty: string; noResults: string }
    options(session: ClientSessionLike, signal: AbortSignal): Promise<readonly SelectOptionLike[]>
    onSelect(option: SelectOptionLike, session: ClientSessionLike): void | Promise<void>
  }
}

interface SlotsLike {
  inject(key: string, callback: () => unknown): unknown
  register(options: Record<string, unknown>, component: unknown): unknown
}

interface ServiceScopeLike {
  readonly commandUi?: { decorate?(decoration: CommandDecorationLike): () => void }
  readonly slots?: SlotsLike
  effect?(run: () => unknown, label?: string): unknown
}

interface InjectableContextLike {
  inject?(deps: string[], callback: (scope: ServiceScopeLike) => void): unknown
}

function shortId(value: string): string {
  return value.length > 14 ? `${value.slice(0, 8)}…${value.slice(-4)}` : value
}

/**
 * 菜单项由控制路由的实时状态生成：共享会话、待批准客户端与已配对客户端都直接
 * 展开成可选项，避免再弹输入框要用户手抄安全码 / clientId。
 */
async function buildRemoteOptions(
  session: ClientSessionLike,
  signal: AbortSignal,
): Promise<readonly SelectOptionLike[]> {
  const response = await requestStatus(session.sessionId, signal)
  if (response.ok === false) throw new Error(response.error?.message ?? '读取远控状态失败')
  const data = response.data ?? {}
  const shared = data.session?.shared === true
  const pending = data.pendingApprovals ?? []
  const clients = data.clients ?? []
  const loggedIn = data.loggedIn === true
  const hostName = typeof data.hostName === 'string' ? data.hostName.trim() : ''

  const options: SelectOptionLike[] = [
    shared
      ? {
          id: 'session.off',
          label: '关闭会话远控',
          detail: '当前已共享到手机',
          active: true,
        }
      : { id: 'session.on', label: '开启会话远控', detail: '只共享当前会话；宿主级 E2EE 统一配对' },
    { id: 'status', label: '查看状态', detail: '登录、隧道、共享会话与宿主安全码' },
    {
      id: 'host.name',
      label: '自定义宿主标题',
      detail: hostName ? `手机列表显示「${hostName}」` : '手机列表显示的宿主名字',
    },
  ]

  for (const entry of pending) {
    const code = entry.safetyNumber?.trim()
    if (!code) continue
    options.push({
      id: `approve:${code}`,
      label: `批准 ${code}`,
      detail: '与手机端显示的安全码一致时才批准',
      group: { name: 'pending', label: '待批准客户端' },
    })
  }

  for (const entry of clients) {
    const clientId = entry.clientId?.trim()
    if (!clientId) continue
    options.push({
      id: `reset:${clientId}`,
      label: `重置 ${shortId(clientId)}`,
      detail: entry.safetyNumber ? `安全码 ${entry.safetyNumber} · 重置后需要重新配对` : '重置后需要重新配对',
      group: { name: 'clients', label: '已配对客户端' },
    })
  }

  options.push(
    loggedIn
      ? { id: 'logout', label: '退出登录 GoofToken', detail: '吊销令牌并清理本机远控凭据' }
      : { id: 'login', label: '登录 GoofToken', detail: '在宿主机浏览器完成 OIDC 授权' },
  )

  return options
}

function firstUrl(text: string): string | undefined {
  return /https?:\/\/[^\s"'<>]+/.exec(text)?.[0]
}

/**
 * 菜单项直接打控制路由（不派发宿主命令），结果只进弹层：
 * 短结果 toast，状态/登录说明用 modal，避免往会话里写 command 事件。
 */
async function runRemoteOption(session: ClientSessionLike, option: SelectOptionLike): Promise<void> {
  const sessionId = session.sessionId
  try {
    if (option.id === 'session.on' || option.id === 'session.off') {
      const enabled = option.id === 'session.on'
      await postAction({ action: 'session.toggle', sessionId, enabled })
      showToast(
        enabled
          ? '已开启会话远控。手机端首次连接后，在 /remote 菜单核对安全码并批准。'
          : '已关闭会话远控。',
        'success',
      )
    } else if (option.id === 'status') {
      const response = await postAction({ action: 'status', sessionId })
      showDialog({ title: '远控状态', body: resultText(response, '已读取远控状态。') })
    } else if (option.id === 'host.name') {
      let current = ''
      try {
        const response = await requestStatus(sessionId)
        if (response.ok !== false && typeof response.data?.hostName === 'string') current = response.data.hostName
      } catch {
        // 读不到当前标题时仍允许输入新标题。
      }
      showRenameDialog(current)
    } else if (option.id === 'login') {
      const response = await postAction({ action: 'login' })
      const text = resultText(response, '已发起登录。')
      const url = firstUrl(text)
      showDialog({
        title: '登录 GoofToken',
        body: text,
        link: url ? { label: '打开登录页', url } : undefined,
      })
    } else if (option.id === 'logout') {
      const response = await postAction({ action: 'logout' })
      showToast(resultText(response, '已退出登录。'), 'success')
    } else if (option.id.startsWith('approve:')) {
      const response = await postAction({
        action: 'e2ee.approve',
        safetyNumber: option.id.slice('approve:'.length),
      })
      const approved = typeof response.data?.approved === 'number' ? response.data.approved : 0
      showToast(`已批准 ${approved} 个客户端。`, 'success')
    } else if (option.id.startsWith('reset:')) {
      const response = await postAction({ action: 'e2ee.reset', value: option.id.slice('reset:'.length) })
      showToast(resultText(response, '已重置客户端密钥。'), 'success')
    }
    emitControlChanged()
  } catch (err) {
    showToast(errorText(err), 'error')
  }
}

/** 把 `/remote` 的弹出式菜单挂到宿主命令上；命令本身与参数式调用不受影响。 */
function registerCommandMenu(ctx: Context): void {
  const host = ctx as unknown as InjectableContextLike
  if (typeof host.inject !== 'function') return
  try {
    host.inject(['commandUi'], (scope) => {
      const commandUi = scope.commandUi
      if (!commandUi?.decorate) return
      const decorate = (): (() => void) | void =>
        commandUi.decorate?.({
          name: 'remote',
          available: (session) => typeof session.sessionId === 'string' && session.sessionId.length > 0,
          ui: {
            kind: 'popupSelect',
            searchLabels: () => ({
              placeholder: '搜索远控操作',
              empty: '没有可用的远控操作',
              noResults: '没有匹配的操作',
            }),
            options: (session, signal) => buildRemoteOptions(session, signal),
            onSelect: (option, session) => runRemoteOption(session, option),
          },
        })
      if (typeof scope.effect === 'function') {
        scope.effect(decorate, 'remote-control: /remote menu')
      } else {
        decorate()
      }
    })
  } catch {
    // 宿主没有命令 UI 时，/remote 命令本身仍然可用。
  }
}

/** 结果弹层挂在 frame 级 shell.overlay 上，不占用会话渲染区。 */
function registerResultOverlay(ctx: Context): void {
  const host = ctx as unknown as InjectableContextLike
  if (typeof host.inject !== 'function') return
  try {
    host.inject(['slots'], (scope) => {
      const slots = scope.slots
      if (!slots?.inject || !slots.register) return
      slots.inject('shell.overlay', () =>
        slots.register(
          { name: 'shell.overlay', id: 'gooftoken-remote-result', order: 80 },
          RemoteOverlay as unknown,
        ),
      )
    })
  } catch {
    // 没有 shell.overlay 时只影响结果展示，菜单本身仍可用。
  }
}

export function apply(ctx: Context): void {
  registerSharedBadge(ctx)
  registerPluginReload(ctx)
  registerResultOverlay(ctx)
  registerPairingPrompt(ctx)
  registerCommandMenu(ctx)
}

export default { name, inject, apply }
