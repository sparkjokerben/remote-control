/**
 * WebUI 远控桥（契约 §3.2、§6）：HTTP/WS 转发到本机 `127.0.0.1:<port>`，
 * 改写 Host/Origin 并附上本机 owner cookie。HTML 注入视口/安全区/URL 归一化
 * 垫片；HTTP path/query、WS 消息与会话列表按共享白名单过滤。
 */
import { request as httpRequest, type IncomingHttpHeaders, type IncomingMessage, type ClientRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'

import WebSocket from 'ws'

import type { Context } from '@deepseek-ai/cordis'

import type { Logger } from './config.js'
import type { Tunnel } from './tunnel.js'
import {
  BINARY_KIND_HTTP_BODY,
  BINARY_KIND_HTTP_END,
  BINARY_KIND_WS_BINARY,
  BINARY_KIND_WS_TEXT,
  MAX_BINARY_PAYLOAD_BYTES,
  MAX_WS_MESSAGE_BYTES,
  type HttpReqFrame,
  type TunnelFrame,
  type WsOpenFrame,
} from './tunnel-protocol.js'
import {
  E2EE_WS_BINARY,
  E2EE_WS_TEXT,
  MAX_E2EE_RESPONSE_BYTES,
  open,
  openWsMessage,
  seal,
  sealWsMessage,
} from './webui-e2ee.js'
import type { WebUiKeyRegistry } from './webui-keys.js'
import { quotaExceeded, type SessionQuota } from './quota.js'
import { WEBUI_E2EE_SHIM_JS } from './webui-shim.js'

export interface WebUiBridge {
  handleText(frame: TunnelFrame): void
  handleBinary(kind: number, streamId: number, payload: Uint8Array, more?: boolean): void
  /**
   * 共享集变化时通知已打开的 WebUI：补发 `api-session/added` / `removed` 事件。
   * 远端 WebUI 只收到共享会话的增量事件，切换共享后必须由宿主补一条，
   * 否则列表要等用户操作触发整表刷新才会更新。
   */
  notifySessionShared(sessionId: string, shared: boolean): void
  stopAll(): void
}

export interface WebUiBridgeDeps {
  tunnel: Tunnel
  log: Logger
  keys: WebUiKeyRegistry
  isSessionShared(sessionId: string): boolean
  allSessionIds(): string[]
  /**
   * 宿主当前的会话摘要（与 WebUI `session.list` 同形）。共享会话时用它补发
   * `api-session/added`，避免使用创建时刻的旧摘要（缺标题/运行状态）。
   * 服务不可用时返回 null，桥会退回创建时缓存的事件参数。
   */
  sessionSummary?(sessionId: string): Promise<unknown | null>
  /**
   * 远端首发消息前查询账号级共享会话配额。查询失败或未提供时放行，
   * 由会话桥与会话桥门面继续做最终校验。
   */
  sessionQuota?(): Promise<SessionQuota | null>
  /** 会话是否尚未开始使用（空白）。空白会话不计配额，首发时才校验。 */
  sessionBlank?(sessionId: string): Promise<boolean>
}

export const WEBUI_VIEWPORT_CONTENT = 'width=device-width, initial-scale=1, maximum-scale=1, viewport-fit=cover'
/** JSON 响应缓冲上限；超过后回退为原样流式转发。 */
export const MAX_JSON_RESPONSE_BYTES = 8 * 1024 * 1024

const SHIM_MARKER = 'data-gt-remote-webui'
/**
 * 小程序主题跟随垫片：小程序把解析后的主题放进 WebView URL 片段
 * （`#…&gt-theme=light|dark`），这里在 DSH 启动脚本之前把页面的
 * `prefers-color-scheme` 解析成小程序主题。DSH 外观设为「跟随系统」时
 * 解析到小程序主题而非手机系统；用户在 DSH 里显式选浅色/深色不受影响。
 * 无参数或非法值时完全不 patch。异常全部内部吞掉。
 */
const THEME_SHIM_JS =
  '(function(){' +
  "if(window.__gtMpThemeDone)return;window.__gtMpThemeDone=1;" +
  'var theme=null;' +
  // 查询串优先：ticket 换 Cookie 的 302 会保留 query，但 WebView 未必保留 fragment。
  'try{var q=String(location.search||"");var parts=(q.charAt(0)==="?"?q.slice(1):q).split("&");var kept=[];' +
  'for(var i=0;i<parts.length;i++){var p=parts[i];if(p==="theme=dark"||p==="theme=light"){theme=p.slice(6);}else if(p){kept.push(p);}}' +
  'if(theme){var nq=kept.length?"?"+kept.join("&"):"";if(nq!==q)history.replaceState(null,"",location.pathname+nq+String(location.hash||""));}}catch(e){}' +
  // 兼容片段写法：gt-theme 与 E2EE 的 gt= 并列。
  'try{if(!theme){var h=String(location.hash||"");if(h.charAt(0)==="#")h=h.slice(1);var kh=[];var found=null;' +
  'if(h){var hp=h.split("&");for(var j=0;j<hp.length;j++){var e=hp[j];if(e==="gt-theme=dark"||e==="gt-theme=light"){found=e.slice(9);}else if(e){kh.push(e);}}}' +
  'if(found){theme=found;var nh=kh.length?"#"+kh.join("&"):"";if(nh!==String(location.hash||""))history.replaceState(null,"",location.pathname+location.search+nh);}}}catch(e){}' +
  "if(theme!=='dark'&&theme!=='light')return;" +
  'try{window.__gtMpTheme=theme;}catch(e){}' +
  'var dark=theme==="dark";' +
  'try{var st=document.createElement("style");st.setAttribute("' + 'data-gt-remote-webui' + '","theme");st.appendChild(document.createTextNode("html body{background-color:"+(dark?"#151517":"#ffffff")+"}"));document.head.appendChild(st);}catch(e){}' +
  'try{var nativeMb=window.matchMedia?window.matchMedia.bind(window):null;if(!nativeMb)return;' +
  'function wrap(q,matches){return{matches:matches,media:q,onchange:null,addListener:function(){},removeListener:function(){},addEventListener:function(){},removeEventListener:function(){},dispatchEvent:function(){return false;}};}' +
  'window.matchMedia=function(q){try{if(typeof q==="string"){var l=q.toLowerCase();if(l.indexOf("prefers-color-scheme")>=0){if(l.indexOf("dark")>=0)return wrap(q,dark);if(l.indexOf("light")>=0)return wrap(q,!dark);}}}catch(e){}return nativeMb(q);};' +
  '}catch(e){}' +
  '})();'
const SHIM_CSS = [
  ':where(html,body,#root){height:100dvh;min-height:100%;-webkit-text-size-adjust:100%;box-sizing:border-box}',
  // composer 在对话滚动容器内；触摸抖动会被判成滚动而吞掉按钮点击。
  ':where([data-composer-seat]){touch-action:none}',
  ':where(body){padding-top:env(safe-area-inset-top);padding-bottom:env(safe-area-inset-bottom)}',
  '@media (orientation:landscape) and (max-height:520px){:where(body){padding-top:0;padding-bottom:0;padding-left:env(safe-area-inset-left);padding-right:env(safe-area-inset-right)}}',
].join('')
const SHIM_JS =
  "(function(){var d=document.documentElement,v=window.visualViewport;function s(){if(v){d.style.setProperty('--gt-vvh',v.height+'px')}}if(v){s();v.addEventListener('resize',s);v.addEventListener('scroll',s)}window.addEventListener('resize',s)})();" +
  "(function(){var entries=[];function nameOf(el){try{return getComputedStyle(el).anchorName||''}catch(e){return ''}}function restore(entry){try{if(entry.prev)entry.el.style.setProperty('anchor-name',entry.prev,entry.prevPriority);else entry.el.style.removeProperty('anchor-name')}catch(e){}try{entry.clone.remove()}catch(e){}}function restoreAll(){for(var i=0;i<entries.length;i++)restore(entries[i]);entries=[]}function watch(){setTimeout(function(){var open=false;var list=document.querySelectorAll('[role=\"dialog\"],[role=\"menu\"]');for(var i=0;i<list.length;i++){var el=list[i];if(el.getAttribute('aria-label')==='导航')continue;var r=el.getBoundingClientRect();if(r.width>0&&r.height>0&&r.bottom>0&&r.top<innerHeight){open=true;break}}if(open)watch();else restoreAll()},300)}function arm(event){var target=event.target;if(!target||target.nodeType!==1)return;var seat=document.querySelector('[data-composer-seat]');if(!seat||!seat.contains(target))return;var node=target;var created=false;while(node&&node!==seat.parentElement){var name=nameOf(node);if(name&&name!=='none'){var exists=false;for(var i=0;i<entries.length;i++){if(entries[i].name===name){exists=true;break}}if(!exists){var r=node.getBoundingClientRect();var clone=document.createElement('div');clone.setAttribute('data-gt-anchor-clone','1');clone.style.cssText='position:fixed;left:'+r.left+'px;top:'+r.top+'px;width:'+r.width+'px;height:'+r.height+'px;pointer-events:none;visibility:hidden;anchor-name:'+name;document.body.appendChild(clone);entries.push({el:node,clone:clone,name:name,prev:node.style.getPropertyValue('anchor-name'),prevPriority:node.style.getPropertyPriority('anchor-name')});node.style.setProperty('anchor-name','none','important');created=true}}node=node.parentElement}if(created)watch()}document.addEventListener('pointerdown',arm,true);document.addEventListener('click',arm,true)})()"

/**
 * URL 归一化垫片：读取 BFF 注入的 `<base data-gt-remote-base>`（或从
 * `/dsh/<nodeId>/` 路径推导），把 WebUI 动态拼出的根绝对 URL 改写为 BFF 前缀，
 * 保证 fetch/XHR/WebSocket/EventSource/sendBeacon 等流量都经 BFF 代理。
 */
const BASE_SHIM_JS =
  "(function(){" +
  "var base=document.querySelector('base[data-gt-remote-base]'),prefix=null;" +
  "try{if(base&&base.getAttribute('href'))prefix=new URL(base.getAttribute('href'),location.href).pathname}catch(e){}" +
  "if(!prefix){var m=/^\\/dsh\\/[^\\/]+\\//.exec(location.pathname);if(m)prefix=m[0]}" +
  "if(!prefix)return;if(prefix.charAt(prefix.length-1)!=='/')prefix+='/';" +
  "function rewrite(u){" +
  "if(typeof u!=='string')return u;" +
  "if(u.charAt(0)==='/'&&u.charAt(1)!=='/'&&u.slice(0,prefix.length)!==prefix)return prefix+u.slice(1);" +
  "try{var p=new URL(u);if((p.protocol==='http:'||p.protocol==='https:'||p.protocol==='ws:'||p.protocol==='wss:')&&p.host===location.host&&p.pathname.charAt(0)==='/'&&p.pathname.slice(0,prefix.length)!==prefix){p.pathname=prefix+p.pathname.slice(1);return p.href}}catch(e){}" +
  "return u}" +
  "function wrap(u){if(typeof u==='string')return rewrite(u);try{if(u&&typeof u.href==='string'){var n=rewrite(u.href);if(n!==u.href)return typeof URL==='function'?new URL(n):n}}catch(e){}return u}" +
  "if(window.fetch){var of=window.fetch;window.fetch=function(input,init){try{if(typeof input==='string'){input=rewrite(input)}else if(input&&typeof Request==='function'&&input instanceof Request){var next=rewrite(input.url);if(next!==input.url)input=new Request(next,input)}}catch(e){}return of.call(this,input,init)}}" +
  "if(window.XMLHttpRequest&&XMLHttpRequest.prototype&&XMLHttpRequest.prototype.open){var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(method,url){var args=Array.prototype.slice.call(arguments);if(typeof url==='string')args[1]=rewrite(url);return xo.apply(this,args)}}" +
  "if(window.WebSocket){var OW=window.WebSocket;var W=function(url,protocols){return protocols===undefined?new OW(wrap(url)):new OW(wrap(url),protocols)};W.prototype=OW.prototype;try{W.CONNECTING=OW.CONNECTING;W.OPEN=OW.OPEN;W.CLOSING=OW.CLOSING;W.CLOSED=OW.CLOSED}catch(e){}window.WebSocket=W}" +
  "if(window.EventSource){var OE=window.EventSource;var E=function(url,options){return new OE(wrap(url),options)};E.prototype=OE.prototype;window.EventSource=E}" +
  "if(navigator.sendBeacon){var ob=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(url,data){return ob(wrap(url),data)}}" +
  "})();"

const SKIP_REQUEST_HEADERS = new Set([
  'host',
  'origin',
  'cookie',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'accept-encoding',
  // WebUI 数据面 E2EE 的标记头只在本机消费，不能泄漏给 dsh。
  'x-gt-webui',
  'x-gt-enc',
])

/** 数据面 E2EE：请求头由页面 shim 设置，响应头由本桥设置。 */
const E2EE_WEBUI_HEADER = 'x-gt-webui'
const E2EE_FLAG_HEADER = 'x-gt-enc'

const COOKIE_TTL_MS = 24 * 60 * 60 * 1000

interface WebServerLike {
  getOrigin(): string
  readonly protocol?: 'http:' | 'https:'
}

interface ConnectionLike {
  authenticatedUrl(baseUrl: string): string
}

interface HostContextLike {
  get?(name: string): unknown
}

interface HttpStreamState {
  readonly frame: HttpReqFrame
  readonly chunks: Uint8Array[]
  ended: boolean
  aborted: boolean
  retried: boolean
  request?: ClientRequest
  response?: IncomingMessage
  /** 数据面 E2EE：请求带 x-gt-webui 且 key 有效。 */
  enc: boolean
  webuiId?: string
  key?: string
  /** 解密后的请求体；加密请求必须等 HTTP_END 后才连上游。 */
  plainBody?: Uint8Array
  /** 远端首发消息：先缓冲请求体做配额校验，再决定是否转发。 */
  sessionPrompt?: boolean
}

interface WsStreamState {
  readonly streamId: number
  readonly socket: WebSocket
  /** 上游路径，用于识别 `/api/remote.mux` 等长连接。 */
  path?: string
  /** 浏览器在该 WS 上打开 `$events` 流的 streamId，用于向客户端补发事件。 */
  eventsStreamId?: string
  /** 浏览器在该 WS 上打开 `workspace/follow` 流的 streamId，用于补发工作区分组。 */
  workspaceStreamId?: string
  opened: boolean
  silentClose: boolean
  /** 数据面 E2EE：WS URL 带 gt_webui 且 key 有效。 */
  enc: boolean
  webuiId?: string
  key?: string
  /** 浏览器→dsh 方向的 WS 消息分片（单帧 ≤64 KiB）。 */
  pending: Uint8Array[]
  pendingBytes: number
}

interface CookieState {
  value: string
  expiresAt: number
}

function serviceOf<T>(ctx: Context, name: string): T | undefined {
  try {
    const read = (ctx as unknown as HostContextLike).get
    return typeof read === 'function' ? (read.call(ctx, name) as T | undefined) : undefined
  } catch {
    return undefined
  }
}

function messageOf(value: unknown): string {
  return value instanceof Error ? value.message : String(value)
}

function toBytes(data: Buffer | ArrayBuffer | Buffer[]): Uint8Array {
  if (Array.isArray(data)) return Buffer.concat(data)
  if (data instanceof ArrayBuffer) return new Uint8Array(data)
  return data
}

function headerRecord(headers: IncomingHttpHeaders): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined) continue
    out[name] = Array.isArray(value) ? value.map(String) : [String(value)]
  }
  return out
}

const HOP_BY_HOP_RESPONSE = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

function responseHeaderRecord(headers: IncomingHttpHeaders): Record<string, string[]> {
  const out = headerRecord(headers)
  for (const name of HOP_BY_HOP_RESPONSE) delete out[name]
  return out
}

function isStreamId(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 0xffffffff
}

/** 只接受 dsh 会话 id 的安全字符集，避免把任意查询串拼进内联脚本。 */
function safeSessionId(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const id = value.trim()
  return /^[A-Za-z0-9._:-]{1,128}$/.test(id) ? id : undefined
}

function sessionFromQuery(query: unknown): string | undefined {
  if (typeof query !== 'string' || query.length === 0) return undefined
  try {
    return safeSessionId(new URLSearchParams(query).get('session'))
  } catch {
    return undefined
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isJsonContentType(value: string): boolean {
  const type = value.split(';', 1)[0]?.trim().toLowerCase() ?? ''
  return type === 'application/json' || type === 'text/json' || type.endsWith('+json')
}

/**
 * Node http 只接受 Latin-1 头值；web-view UA 可能含中文（如“微信开发者工具”），
 * 直接透传会抛 ERR_INVALID_CHAR 并让整次代理 502。丢弃非法值。
 */
const HEADER_VALUE_UNSAFE = /[^\t\x20-\x7e\x80-\xff]/

export function sanitizeHeaderValue(
  values: string | string[],
): string | string[] | undefined {
  const list = (Array.isArray(values) ? values : [values]).map(String)
  const kept = list.filter((value) => !HEADER_VALUE_UNSAFE.test(value))
  if (kept.length === 0) return undefined
  return Array.isArray(values) ? kept : kept[0]
}

/** 大小写无关地读取隧道帧里的首个请求头值。 */
function frameHeaderValue(headers: Record<string, string[]> | undefined, name: string): string | undefined {
  if (!headers || typeof headers !== 'object') return undefined
  for (const [key, values] of Object.entries(headers)) {
    if (key.toLowerCase() !== name) continue
    const first = Array.isArray(values) ? values[0] : values
    return typeof first === 'string' && first.trim() ? first.trim() : undefined
  }
  return undefined
}

interface WsE2eeTarget {
  webuiId: string
  key: string
}

/** 从 WS 查询串取出 gt_webui/gt_enc，并返回剥离后的上游查询串。 */
function stripWsE2eeQuery(query: unknown): { webuiId?: string; rest: string } {
  if (typeof query !== 'string' || query.length === 0) return { rest: '' }
  let params: URLSearchParams
  try {
    params = new URLSearchParams(query)
  } catch {
    return { rest: query }
  }
  const webuiId = params.get('gt_webui')?.trim() || undefined
  if (!webuiId) return { rest: query }
  params.delete('gt_webui')
  params.delete('gt_enc')
  return { webuiId, rest: params.toString() }
}

export interface SessionFilterResult {
  value: unknown
  changed: boolean
}

/** 工作区视图的原始快照；共享会话时按当前共享集合重新过滤后补发。 */
interface WorkspaceViewSnapshot {
  workspaceId: string
  /** 原始 sessionIds（含未共享的会话），用于判断补发是否与该会话有关。 */
  sessionIds: string[]
  /** 原始工作区视图（含 workspaceId / path / title / sessionIds 等）。 */
  workspace: unknown
}

/** dsh WebUI 的 session id 形态（`session-<...>`）；用于识别按 sessionId 索引的对象键。 */
const SESSION_ID_KEY = /^session-[A-Za-z0-9._:-]{4,}$/

function sharedBy(
  isShared: ((sessionId: string) => boolean) | undefined,
  sessionId: string,
): boolean {
  if (!isShared) return true
  try {
    return isShared(sessionId)
  } catch {
    return false
  }
}

/**
 * 递归过滤会话数据：
 * - 数组元素带 `sessionId`/`id` 且未共享时删除；
 * - `sessionIds` 数组中的非共享字符串删除；
 * - 以非共享 sessionId 为键的对象字段删除；
 * - 不提供 `isShared` 时保留旧的 blocked 集合行为。
 */
export function filterSessionData(
  value: unknown,
  blocked: ReadonlySet<string>,
  isShared?: (sessionId: string) => boolean,
): SessionFilterResult {
  if (Array.isArray(value)) {
    let changed = false
    const out: unknown[] = []
    for (const item of value) {
      if (isRecord(item)) {
        const sessionId = typeof item.sessionId === 'string' ? item.sessionId : undefined
        if (sessionId && (blocked.has(sessionId) || !sharedBy(isShared, sessionId))) {
          changed = true
          continue
        }
        const id = typeof item.id === 'string' ? item.id : undefined
        if (id && blocked.has(id)) {
          changed = true
          continue
        }
      }
      const nested = filterSessionData(item, blocked, isShared)
      if (nested.changed) changed = true
      out.push(nested.value)
    }
    return changed ? { value: out, changed: true } : { value, changed: false }
  }
  if (isRecord(value)) {
    let changed = false
    const out: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value)) {
      if (blocked.has(key)) {
        changed = true
        continue
      }
      if (isShared && SESSION_ID_KEY.test(key) && !sharedBy(isShared, key)) {
        changed = true
        continue
      }
      if (isShared && /sessionIds$/i.test(key) && Array.isArray(item)) {
        const filtered = item.filter((entry) => typeof entry !== 'string' || sharedBy(isShared, entry))
        if (filtered.length !== item.length) changed = true
        const nested = filterSessionData(filtered, blocked, isShared)
        if (nested.changed) changed = true
        out[key] = nested.value
        continue
      }
      const nested = filterSessionData(item, blocked, isShared)
      if (nested.changed) changed = true
      out[key] = nested.value
    }
    return changed ? { value: out, changed: true } : { value, changed: false }
  }
  return { value, changed: false }
}

/** 注入视图垫片与 URL 归一化垫片（幂等）；不改动 dsh 的类名、主题变量或插槽。 */
export function injectWebUiShim(html: string, sessionId?: string): string {
  if (typeof html !== 'string' || html.length === 0 || html.includes(SHIM_MARKER)) return html
  const seed = safeSessionId(sessionId)
  const seedScript = seed
    ? `<script ${SHIM_MARKER}="session">try{localStorage.setItem("dsh.sessions.current",JSON.stringify({sessionId:${JSON.stringify(seed)}}))}catch(e){}</script>`
    : ''
  const viewport = `<meta name="viewport" content="${WEBUI_VIEWPORT_CONTENT}">`
  let output = html
  const metaPattern = /<meta\b[^>]*\bname\s*=\s*(?:"viewport"|'viewport'|viewport)[^>]*>/i
  if (metaPattern.test(output)) {
    output = output.replace(metaPattern, viewport)
  } else if (/<head\b[^>]*>/i.test(output)) {
    output = output.replace(/<head\b[^>]*>/i, (match) => `${match}\n${viewport}`)
  } else {
    output = `${viewport}\n${output}`
  }
  const shim = `${seedScript}<style ${SHIM_MARKER}="1">${SHIM_CSS}</style><script ${SHIM_MARKER}="1">${SHIM_JS}</script>`
  if (/<\/head>/i.test(output)) {
    output = output.replace(/<\/head>/i, `${shim}</head>`)
  } else {
    output = `${output}\n${shim}`
  }
  // 主题垫片必须最先执行：在 DSH 启动脚本读取 prefers-color-scheme 之前
  // 覆盖它，且在 E2EE 垫片清掉 URL 片段之前读到 gt-theme；
  // URL 归一化垫片紧随其后，数据面 E2EE 垫片再往后。
  const themeShim = `<script ${SHIM_MARKER}="theme">${THEME_SHIM_JS}</script>`
  const baseShim = `<script ${SHIM_MARKER}="base">${BASE_SHIM_JS}</script>`
  const e2eeShim = `<script ${SHIM_MARKER}="e2ee">${WEBUI_E2EE_SHIM_JS}</script>`
  const headScripts = `${themeShim}\n${baseShim}\n${e2eeShim}`
  if (/<head\b[^>]*>/i.test(output)) {
    output = output.replace(/<head\b[^>]*>/i, (match) => `${match}\n${headScripts}`)
  } else {
    output = `${headScripts}\n${output}`
  }
  return output
}

/**
 * 创建 WebUI 桥；隧道在线期间持续转发 HTTP/WS，并按共享白名单过滤数据面。
 */
export function createWebUiBridge(ctx: Context, deps: WebUiBridgeDeps): WebUiBridge {
  // webServer/connection 由宿主在插件加载之后挂载，必须按需解析而非捕获一次。
  const webServerNow = (): WebServerLike | undefined => serviceOf<WebServerLike>(ctx, 'webServer')
  const connectionNow = (): ConnectionLike | undefined => serviceOf<ConnectionLike>(ctx, 'connection')
  const httpStreams = new Map<number, HttpStreamState>()
  const wsStreams = new Map<number, WsStreamState>()
  /** 被过滤掉的 api-session/added 摘要：等该会话被共享时补发给远端 WebUI。 */
  const sessionSnapshots = new Map<string, unknown>()
  const MAX_SESSION_SNAPSHOTS = 128
  /**
   * 被过滤掉的工作区 upsert（workspace/follow）：会话共享后要把该会话补回
   * `workspace.sessionIds`，否则远端侧边栏会把它归到「未分组」。
   */
  const workspaceSnapshots = new Map<string, WorkspaceViewSnapshot>()
  const MAX_WORKSPACE_SNAPSHOTS = 64
  let cookieState: CookieState | null = null
  let cookiePromise: Promise<string> | null = null
  const debug = process.env.DSH_REMOTE_DEBUG === '1'
  function debugLog(...parts: string[]): void {
    if (debug) deps.log.info(`webui-bridge: ${parts.join(' ')}`)
  }

  /** 已知但未共享的 sessionId；只用于拒绝/过滤，空集合表示无需处理。 */
  function blockedSessionIds(): Set<string> {
    const blocked = new Set<string>()
    let ids: unknown
    try {
      ids = deps.allSessionIds()
    } catch {
      return blocked
    }
    if (!Array.isArray(ids)) return blocked
    for (const id of ids) {
      if (typeof id !== 'string' || id.length === 0) continue
      let shared = true
      try {
        shared = deps.isSessionShared(id)
      } catch {
        shared = true
      }
      if (!shared) blocked.add(id)
    }
    return blocked
  }

  /** 返回命中的非共享 sessionId（用于日志），未命中返回 undefined。 */
  function matchBlockedSession(value: string, blocked: Set<string>): string | undefined {
    if (blocked.size === 0 || !value) return undefined
    for (const id of blocked) if (value.includes(id)) return id
    let decoded: string
    try {
      decoded = decodeURIComponent(value)
    } catch {
      return undefined
    }
    if (decoded === value) return undefined
    for (const id of blocked) if (decoded.includes(id)) return id
    return undefined
  }

  /** 显式 `?session=` 参数必须指向共享 session（即使该 id 尚未进入 sessions.list()）。 */
  function sessionQueryBlocked(query: unknown): boolean {
    const sessionId = sessionFromQuery(query)
    if (!sessionId) return false
    try {
      return !deps.isSessionShared(sessionId)
    } catch {
      return true
    }
  }

  function jsonKeys(value: unknown): string {
    if (Array.isArray(value)) return `array(${value.length})`
    if (isRecord(value)) return Object.keys(value).slice(0, 24).join(',')
    return typeof value
  }

  function requireOrigin(): string {
    const webServer = webServerNow()
    if (!webServer?.getOrigin) throw new Error('webServer service is unavailable')
    return webServer.getOrigin()
  }

  function localTarget(frame: { path?: unknown; query?: unknown }): URL {
    const origin = requireOrigin()
    let path = typeof frame.path === 'string' && frame.path.length > 0 ? frame.path : '/'
    if (!path.startsWith('/')) path = `/${path}`
    path = path.replace(/^\/{2,}/, '/')
    const query = typeof frame.query === 'string' ? frame.query : ''
    const url = new URL(`${path}${query ? `?${query}` : ''}`, origin)
    if (url.origin !== new URL(origin).origin) throw new Error('path escapes the local web server')
    return url
  }

  function setCookieList(headers: Headers): string[] {
    const candidate = headers as Headers & { getSetCookie?: () => string[] }
    if (typeof candidate.getSetCookie === 'function') return candidate.getSetCookie()
    const raw = headers.get('set-cookie')
    if (!raw) return []
    return [raw.split(';', 1)[0]?.trim() ?? '']
  }

  function maxAgeOf(values: readonly string[]): number | undefined {
    let seconds: number | undefined
    for (const value of values) {
      const match = /max-age=(\d+)/i.exec(value)
      if (!match) continue
      const parsed = Number(match[1])
      if (Number.isFinite(parsed) && parsed > 0) seconds = Math.min(seconds ?? parsed, parsed)
    }
    return seconds
  }

  async function fetchOwnerCookie(): Promise<string> {
    const connection = connectionNow()
    if (!connection?.authenticatedUrl) throw new Error('connection service is unavailable')
    const base = new URL('/', requireOrigin()).href
    const url = connection.authenticatedUrl(base)
    const response = await fetch(url, { redirect: 'manual', headers: { accept: 'text/html' } })
    const raw = setCookieList(response.headers)
    await response.body?.cancel().catch(() => undefined)
    const pairs = raw.map((value) => value.split(';', 1)[0]?.trim() ?? '').filter(Boolean)
    if (pairs.length === 0) throw new Error('the local web server did not issue an owner cookie')
    const seconds = maxAgeOf(raw)
    cookieState = {
      value: pairs.join('; '),
      expiresAt: Date.now() + (seconds === undefined ? COOKIE_TTL_MS : seconds * 1000),
    }
    return cookieState.value
  }

  async function getOwnerCookie(force: boolean): Promise<string> {
    if (!force && cookieState && cookieState.expiresAt > Date.now()) return cookieState.value
    if (!cookiePromise) {
      cookiePromise = fetchOwnerCookie().finally(() => {
        cookiePromise = null
      })
    }
    return cookiePromise
  }

  function buildRequestHeaders(
    incoming: Record<string, string | string[]> | undefined,
    target: URL,
    cookie: string,
  ): Record<string, string | string[]> {
    const headers: Record<string, string | string[]> = {}
    for (const [name, values] of Object.entries(incoming ?? {})) {
      const key = name.toLowerCase()
      if (SKIP_REQUEST_HEADERS.has(key)) continue
      const safe = sanitizeHeaderValue(values)
      if (safe !== undefined) headers[key] = safe
    }
    headers.host = target.host
    headers.origin = target.origin
    headers.cookie = cookie
    headers['accept-encoding'] = 'identity'
    return headers
  }

  function dropHttp(streamId: number): HttpStreamState | undefined {
    const state = httpStreams.get(streamId)
    if (!state) return undefined
    httpStreams.delete(streamId)
    state.aborted = true
    try {
      state.response?.destroy()
    } catch {
      // 已结束的响应无需处理。
    }
    try {
      state.request?.destroy()
    } catch {
      // 已结束的请求无需处理。
    }
    return state
  }

  function finishHttp(streamId: number): void {
    const state = httpStreams.get(streamId)
    if (!state) return
    httpStreams.delete(streamId)
  }

  function abortHttp(streamId: number, reason: string): void {
    if (!httpStreams.has(streamId)) return
    deps.log.warn(`webui-bridge: ${reason}`)
    dropHttp(streamId)
    deps.tunnel.sendText({ t: 'http.abort', streamId })
  }

  function sendResponseHead(streamId: number, status: number, headers: Record<string, string[]>, hasBody: boolean): void {
    deps.tunnel.sendText({ t: 'http.res', streamId, status, headers, hasBody })
  }

  // 契约 §3.2：单帧负载 ≤ 64 KiB，超出必须切块，否则隧道会丢弃整帧。
  function sendBody(streamId: number, payload: Uint8Array): void {
    for (let offset = 0; offset < payload.byteLength; offset += MAX_BINARY_PAYLOAD_BYTES) {
      const end = Math.min(offset + MAX_BINARY_PAYLOAD_BYTES, payload.byteLength)
      deps.tunnel.sendBinary(BINARY_KIND_HTTP_BODY, streamId, payload.subarray(offset, end))
    }
  }

  function sendBodyEnd(streamId: number): void {
    deps.tunnel.sendBinary(BINARY_KIND_HTTP_END, streamId, new Uint8Array(0))
  }

  /** 非共享 session / 失效 WebUI key 的 HTTP 请求：直接回 403，不转发到本机。 */
  function rejectHttp(streamId: number, code = 'DSH_SESSION_NOT_SHARED', message = 'session is not shared'): void {
    const body = Buffer.from(JSON.stringify({ ok: false, error: { code, message } }), 'utf8')
    sendResponseHead(
      streamId,
      403,
      {
        'content-type': ['application/json; charset=utf-8'],
        'content-length': [String(body.byteLength)],
        'cache-control': ['no-store'],
      },
      true,
    )
    sendBody(streamId, body)
    sendBodyEnd(streamId)
  }

  /** 把加密请求体缓冲解密；失败返回 false，由调用方中止流。 */
  function decryptHttpBody(state: HttpStreamState): boolean {
    const key = state.key
    if (!key) return false
    const raw = Buffer.concat(state.chunks.splice(0).map((chunk) => Buffer.from(chunk)))
    if (raw.byteLength === 0) {
      state.plainBody = new Uint8Array(0)
      return true
    }
    try {
      state.plainBody = open(key, new Uint8Array(raw))
      return true
    } catch (err) {
      deps.log.warn(`webui-bridge: 解密请求体失败: ${messageOf(err)}`)
      return false
    }
  }

  async function openHttpStream(state: HttpStreamState, forceCookie = false): Promise<void> {
    const streamId = state.frame.streamId
    let cookie: string
    try {
      cookie = await getOwnerCookie(forceCookie)
    } catch (err) {
      abortHttp(streamId, `REMOTE_WEBUI_COOKIE_FAILED: ${messageOf(err)}`)
      return
    }
    if (state.aborted) return
    let target: URL
    try {
      target = localTarget(state.frame)
    } catch (err) {
      abortHttp(streamId, `REMOTE_WEBUI_BAD_FRAME: ${messageOf(err)}`)
      return
    }
    const headers = buildRequestHeaders(state.frame.headers, target, cookie)
    const method = typeof state.frame.method === 'string' ? state.frame.method.toUpperCase() : 'GET'
    let request: ClientRequest
    try {
      request =
        target.protocol === 'https:'
          ? httpsRequest(target, { method, headers, rejectUnauthorized: false })
          : httpRequest(target, { method, headers })
    } catch (err) {
      abortHttp(streamId, `REMOTE_WEBUI_UPSTREAM_FAILED: ${messageOf(err)}`)
      return
    }
    state.request = request
    request.on('response', (response) => {
      onHttpResponse(state, response)
    })
    request.on('error', (err) => {
      if (!state.aborted) abortHttp(streamId, `REMOTE_WEBUI_UPSTREAM_FAILED: ${err.message}`)
    })
    if (state.plainBody) request.write(state.plainBody)
    for (const chunk of state.chunks.splice(0)) request.write(chunk)
    if (state.ended) request.end()
  }

  /** JSON 响应缓冲后按共享集合过滤；超过上限时回退为原样流式转发。 */
  function onJsonResponse(state: HttpStreamState, response: IncomingMessage, status: number): void {
    const streamId = state.frame.streamId
    const chunks: Buffer[] = []
    let size = 0
    let headersSent = false
    let passthrough = false

    const sendHeadOnce = (headers: Record<string, string[]>): void => {
      if (headersSent) return
      headersSent = true
      sendResponseHead(streamId, status, headers, true)
    }

    response.on('data', (chunk: Buffer) => {
      if (state.aborted) return
      if (passthrough) {
        sendBody(streamId, toBytes(chunk))
        return
      }
      chunks.push(chunk)
      size += chunk.byteLength
      if (size <= MAX_JSON_RESPONSE_BYTES) return
      passthrough = true
      debugLog(`http json passthrough ${state.frame.path} bytes=${size}`)
      sendHeadOnce(responseHeaderRecord(response.headers))
      for (const part of chunks.splice(0)) sendBody(streamId, toBytes(part))
    })
    response.on('end', () => {
      if (state.aborted) return
      if (passthrough) {
        sendBodyEnd(streamId)
        finishHttp(streamId)
        return
      }
      const raw = Buffer.concat(chunks)
      let body = raw
      const headers = responseHeaderRecord(response.headers)
      try {
        const parsed: unknown = JSON.parse(raw.toString('utf8'))
        debugLog(`http json ${state.frame.path} keys=${jsonKeys(parsed)}`)
        const filtered = filterSessionData(parsed, blockedSessionIds(), (id) => deps.isSessionShared(id))
        if (filtered.changed) {
          body = Buffer.from(JSON.stringify(filtered.value), 'utf8')
          headers['content-length'] = [String(body.byteLength)]
          delete headers['content-encoding']
          delete headers['transfer-encoding']
          debugLog(`http json filtered ${state.frame.path}`)
        }
      } catch {
        // 非 JSON 或无法解析：原样返回。
      }
      sendHeadOnce(headers)
      sendBody(streamId, body)
      sendBodyEnd(streamId)
      finishHttp(streamId)
    })
    response.on('error', (err) => {
      if (!state.aborted) abortHttp(streamId, `REMOTE_WEBUI_UPSTREAM_FAILED: ${err.message}`)
    })
  }

  /** 数据面 E2EE 响应：缓冲（≤16 MiB）后过滤 JSON、加密并附 x-gt-enc。 */
  function onEncryptedResponse(state: HttpStreamState, response: IncomingMessage, status: number): void {
    const streamId = state.frame.streamId
    const key = state.key
    if (!key) {
      onPlainResponse(state, response, status)
      return
    }
    const chunks: Buffer[] = []
    let size = 0
    let headersSent = false
    let passthrough = false

    const sendHeadOnce = (headers: Record<string, string[]>): void => {
      if (headersSent) return
      headersSent = true
      sendResponseHead(streamId, status, headers, true)
    }

    response.on('data', (chunk: Buffer) => {
      if (state.aborted) return
      if (passthrough) {
        sendBody(streamId, toBytes(chunk))
        return
      }
      chunks.push(chunk)
      size += chunk.byteLength
      if (size <= MAX_E2EE_RESPONSE_BYTES) return
      // 超过加密缓冲上限：回退明文流式转发（不带 x-gt-enc）。
      passthrough = true
      debugLog(`http e2ee passthrough ${state.frame.path} bytes=${size}`)
      sendHeadOnce(responseHeaderRecord(response.headers))
      for (const part of chunks.splice(0)) sendBody(streamId, toBytes(part))
    })
    response.on('end', () => {
      if (state.aborted) return
      if (passthrough) {
        sendBodyEnd(streamId)
        finishHttp(streamId)
        return
      }
      let body = Buffer.concat(chunks)
      // 加密不等于放弃会话白名单：JSON 仍先过滤再加密。
      if (isJsonContentType(String(response.headers['content-type'] ?? ''))) {
        try {
          const parsed: unknown = JSON.parse(body.toString('utf8'))
          const filtered = filterSessionData(parsed, blockedSessionIds(), (id) => deps.isSessionShared(id))
          if (filtered.changed) body = Buffer.from(JSON.stringify(filtered.value), 'utf8')
        } catch {
          // 非 JSON 或无法解析：原样加密。
        }
      }
      let sealed: Uint8Array
      try {
        sealed = seal(key, body)
      } catch (err) {
        deps.log.warn(`webui-bridge: 加密响应失败，回退明文: ${messageOf(err)}`)
        const headers = responseHeaderRecord(response.headers)
        headers['content-length'] = [String(body.byteLength)]
        delete headers['content-encoding']
        delete headers['transfer-encoding']
        sendHeadOnce(headers)
        sendBody(streamId, body)
        sendBodyEnd(streamId)
        finishHttp(streamId)
        return
      }
      const headers = responseHeaderRecord(response.headers)
      headers[E2EE_FLAG_HEADER] = ['1']
      delete headers['content-length']
      delete headers['content-encoding']
      delete headers['content-md5']
      delete headers['digest']
      delete headers['transfer-encoding']
      sendHeadOnce(headers)
      sendBody(streamId, sealed)
      sendBodyEnd(streamId)
      finishHttp(streamId)
    })
    response.on('error', (err) => {
      if (!state.aborted) abortHttp(streamId, `REMOTE_WEBUI_UPSTREAM_FAILED: ${err.message}`)
    })
  }

  /** 明文响应（原有路径），供加密响应在极端情况下回退。 */
  function onPlainResponse(state: HttpStreamState, response: IncomingMessage, status: number): void {
    const streamId = state.frame.streamId
    sendResponseHead(streamId, status, responseHeaderRecord(response.headers), true)
    response.on('data', (chunk: Buffer) => {
      if (!state.aborted) sendBody(streamId, toBytes(chunk))
    })
    response.on('end', () => {
      if (state.aborted) return
      sendBodyEnd(streamId)
      finishHttp(streamId)
    })
    response.on('error', (err) => {
      if (!state.aborted) abortHttp(streamId, `REMOTE_WEBUI_UPSTREAM_FAILED: ${err.message}`)
    })
  }

  function onHttpResponse(state: HttpStreamState, response: IncomingMessage): void {
    state.response = response
    const streamId = state.frame.streamId
    const status = response.statusCode ?? 502
    const method = typeof state.frame.method === 'string' ? state.frame.method.toUpperCase() : 'GET'
    if (status === 401 && !state.retried && !state.frame.hasBody) {
      state.retried = true
      response.resume()
      response.on('end', () => {
        void openHttpStream(state, true)
      })
      return
    }
    // key 在请求期间被撤销/过期：回退明文，不附 x-gt-enc。
    if (state.enc && state.webuiId && !deps.keys.lookup(state.webuiId)) {
      state.enc = false
      debugLog(`http e2ee key revoked ${state.frame.path}`)
    }
    if (state.enc) {
      const hasBody = method !== 'HEAD' && status !== 204 && status !== 304
      if (hasBody) {
        onEncryptedResponse(state, response, status)
        return
      }
    }
    const contentType = String(response.headers['content-type'] ?? '').toLowerCase()
    if (contentType.startsWith('text/html') && method !== 'HEAD') {
      const parts: Buffer[] = []
      response.on('data', (chunk: Buffer) => {
        parts.push(chunk)
      })
      response.on('end', () => {
        if (state.aborted) return
        const body = Buffer.from(
          injectWebUiShim(
            Buffer.concat(parts).toString('utf8'),
            sessionFromQuery(state.frame.query),
          ),
          'utf8',
        )
        const headers = responseHeaderRecord(response.headers)
        headers['content-type'] = ['text/html; charset=utf-8']
        headers['content-length'] = [String(body.byteLength)]
        delete headers['content-encoding']
        delete headers['transfer-encoding']
        sendResponseHead(streamId, status, headers, true)
        sendBody(streamId, body)
        sendBodyEnd(streamId)
        finishHttp(streamId)
      })
      response.on('error', (err) => {
        if (!state.aborted) abortHttp(streamId, `REMOTE_WEBUI_UPSTREAM_FAILED: ${err.message}`)
      })
      return
    }
    const hasBody = method !== 'HEAD' && status !== 204 && status !== 304
    if (!hasBody) {
      sendResponseHead(streamId, status, responseHeaderRecord(response.headers), false)
      response.resume()
      finishHttp(streamId)
      return
    }
    if (isJsonContentType(contentType)) {
      onJsonResponse(state, response, status)
      return
    }
    sendResponseHead(streamId, status, responseHeaderRecord(response.headers), true)
    response.on('data', (chunk: Buffer) => {
      if (!state.aborted) sendBody(streamId, toBytes(chunk))
    })
    response.on('end', () => {
      if (state.aborted) return
      sendBodyEnd(streamId)
      finishHttp(streamId)
    })
    response.on('error', (err) => {
      if (!state.aborted) abortHttp(streamId, `REMOTE_WEBUI_UPSTREAM_FAILED: ${err.message}`)
    })
  }

  const SESSION_PROMPT_PATH = '/api/session/prompt'

  interface SessionPromptInfo {
    rpcId: string
    sessionId?: string
  }

  /** 从首发消息 RPC 的请求体取出 rpcId 与会话 id；格式不符时返回 null，交给宿主处理。 */
  function sessionPromptInfo(state: HttpStreamState): SessionPromptInfo | null {
    let raw: Buffer
    if (state.enc) {
      if (!state.plainBody) return null
      raw = Buffer.from(state.plainBody)
    } else {
      if (state.chunks.length === 0) return null
      raw = Buffer.concat(state.chunks.map((chunk) => Buffer.from(chunk)))
    }
    try {
      const parsed: unknown = JSON.parse(raw.toString('utf8'))
      if (!isRecord(parsed) || parsed.method !== 'session/prompt') return null
      if (typeof parsed.rpcId !== 'string' || !parsed.rpcId) return null
      const payload = isRecord(parsed.payload) ? parsed.payload : {}
      const args = isRecord(payload.args) ? payload.args : {}
      const request = isRecord(args.request) ? args.request : args
      const sessionId = typeof request.sessionId === 'string' ? request.sessionId.trim() : ''
      return { rpcId: parsed.rpcId, ...(sessionId ? { sessionId } : {}) }
    } catch {
      return null
    }
  }

  /** 用宿主 WebUI 的 RPC 响应格式拒绝一次远端操作。 */
  function rejectRpc(
    state: HttpStreamState,
    rpcId: string,
    code: string,
    message: string,
    details: Record<string, unknown> = {},
  ): void {
    const envelope = {
      type: 'server-response',
      rpcId,
      result: { ok: false, error: { code, message, details } },
    }
    let body = Buffer.from(JSON.stringify(envelope), 'utf8')
    const headers: Record<string, string[]> = {
      'content-type': ['application/json; charset=utf-8'],
      'cache-control': ['no-store'],
    }
    if (state.enc && state.key) {
      try {
        body = Buffer.from(seal(state.key, body))
        headers[E2EE_FLAG_HEADER] = ['1']
      } catch (err) {
        deps.log.warn(`webui-bridge: 加密拒绝响应失败，回退明文: ${messageOf(err)}`)
      }
    }
    headers['content-length'] = [String(body.byteLength)]
    sendResponseHead(state.frame.streamId, 200, headers, true)
    sendBody(state.frame.streamId, body)
    sendBodyEnd(state.frame.streamId)
    finishHttp(state.frame.streamId)
  }

  /**
   * 首次发送前检查配额：空白会话不计入额度，但一旦开始使用就必须放得下。
   * 配额已满时拒绝首发，避免 state.sync 被 BFF 以 4403 关闭隧道。
   */
  async function guardSessionPrompt(state: HttpStreamState): Promise<void> {
    const info = sessionPromptInfo(state)
    if (!info?.sessionId) {
      void openHttpStream(state)
      return
    }
    // 非共享会话的请求不在这里改变原有行为，交由宿主处理。
    if (!deps.isSessionShared(info.sessionId)) {
      void openHttpStream(state)
      return
    }
    let blank = false
    if (deps.sessionBlank) {
      try {
        blank = await deps.sessionBlank(info.sessionId)
      } catch (err) {
        deps.log.warn(`webui-bridge: 查询会话空白状态失败，按已开始处理: ${messageOf(err)}`)
      }
    }
    if (!blank || !deps.sessionQuota) {
      void openHttpStream(state)
      return
    }
    let quota: SessionQuota | null = null
    try {
      quota = await deps.sessionQuota()
    } catch (err) {
      deps.log.warn(`webui-bridge: 查询远控会话配额失败，按放行处理: ${messageOf(err)}`)
    }
    if (state.aborted) return
    if (!quota || !quotaExceeded(quota)) {
      void openHttpStream(state)
      return
    }
    const message = `远控共享会话已达档位上限（${quota.maxSessions} 个），请先在其它设备关闭一个共享会话，或升级档位后重试。`
    debugLog(`http session/prompt rejected quota=${quota.usedSessions}/${quota.maxSessions}`)
    rejectRpc(state, info.rpcId, 'REMOTE_QUOTA_EXCEEDED', message, {
      maxSessions: quota.maxSessions,
      usedSessions: quota.usedSessions,
    })
  }

  function handleHttpRequest(frame: HttpReqFrame): void {
    const streamId = frame.streamId
    if (!isStreamId(streamId)) {
      deps.log.warn('webui-bridge: 丢弃 streamId 非法的 http.req')
      return
    }
    const blocked = blockedSessionIds()
    const hit = matchBlockedSession(`${frame.path ?? ''} ${frame.query ?? ''}`, blocked)
    if (hit || sessionQueryBlocked(frame.query)) {
      debugLog(`http rejected ${String(frame.method ?? 'GET')} ${String(frame.path ?? '/')}`)
      dropHttp(streamId)
      rejectHttp(streamId)
      return
    }
    debugLog(`http ${String(frame.method ?? 'GET')} ${String(frame.path ?? '/')}`)
    dropHttp(streamId)
    // 数据面 E2EE：带 x-gt-webui 的请求必须命中有效 key，否则 403。
    const webuiId = frameHeaderValue(frame.headers, E2EE_WEBUI_HEADER)
    let enc = false
    let key: string | undefined
    if (webuiId) {
      const entry = deps.keys.lookup(webuiId)
      if (!entry) {
        debugLog(`http rejected stale webui key ${String(frame.path ?? '/')}`)
        rejectHttp(streamId, 'REMOTE_WEBUI_KEY_INVALID', 'webui key is missing or expired')
        return
      }
      enc = true
      key = entry.key
    }
    const state: HttpStreamState = {
      frame,
      chunks: [],
      ended: frame.hasBody !== true,
      aborted: false,
      retried: false,
      enc,
      ...(webuiId ? { webuiId } : {}),
      ...(key ? { key } : {}),
      ...(frame.method?.toUpperCase() === 'POST' && frame.path === SESSION_PROMPT_PATH
        ? { sessionPrompt: true }
        : {}),
    }
    httpStreams.set(streamId, state)
    // 加密请求体必须等 HTTP_END 收集完整密文后才能解密转发；
    // 远端首发消息还要等请求体到齐后判断配额。
    if (enc && frame.hasBody) return
    if (state.sessionPrompt && frame.hasBody) return
    void openHttpStream(state)
  }

  function sendWsAck(streamId: number, ok: boolean, protocol?: string, error?: string): void {
    deps.tunnel.sendText({
      t: 'ws.ack',
      streamId,
      ok,
      ...(protocol ? { protocol } : {}),
      ...(error ? { error } : {}),
    })
  }

  function dropWs(streamId: number): WsStreamState | undefined {
    const state = wsStreams.get(streamId)
    if (!state) return undefined
    wsStreams.delete(streamId)
    try {
      state.socket.terminate()
    } catch {
      // 已关闭的套接字无需处理。
    }
    return state
  }

  /** 单条消息超过重组上限：通知对端并以 1009 关闭，避免分片无限累积。 */
  function closeWsTooLarge(state: WsStreamState): void {
    state.silentClose = true
    wsStreams.delete(state.streamId)
    deps.tunnel.sendText({ t: 'ws.close', streamId: state.streamId, code: 1009, reason: 'message too large' })
    try {
      state.socket.close(1009, 'message too large')
    } catch {
      // 已关闭的套接字无需处理。
    }
  }

  /** 非共享 session 的 WS 流量：以 1008 关闭并通知浏览器。 */
  function rejectWs(state: WsStreamState, reason: string): void {
    state.silentClose = true
    wsStreams.delete(state.streamId)
    deps.tunnel.sendText({ t: 'ws.close', streamId: state.streamId, code: 1008, reason })
    try {
      state.socket.close(1008, reason)
    } catch {
      // 已关闭的套接字无需处理。
    }
  }

  /**
   * 上游 JSON 文本消息按共享集合过滤。
   *
   * 返回 `undefined` 原样转发，`string` 为替换文本，`null` 表示整帧丢弃。
   * 事件帧（`{"type":"emit","args":[...]}`）的参数被整体过滤掉时必须整帧丢弃：
   * 若只把 `args` 清空转发，DSH 客户端会以 `undefined` 参数回调监听器并抛
   * `TypeError`（例如 `api-session/added`），进而拖慢会话列表刷新。
   */
  function filterWsText(text: string): string | null | undefined {
    const trimmed = text.trim()
    if (!trimmed || (trimmed.charAt(0) !== '{' && trimmed.charAt(0) !== '[')) return undefined
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      return undefined
    }
    debugLog(`ws json keys=${jsonKeys(parsed)}`)
    const blocked = blockedSessionIds()
    const filtered = filterSessionData(parsed, blocked, (id) => deps.isSessionShared(id))
    if (!filtered.changed) return undefined
    // 工作区 upsert 里的 sessionIds 被过滤后，远端侧边栏会丢会话归属；
    // 缓存原始帧，等会话共享时把该会话补回所属工作区。
    rememberWorkspaceViews(parsed)
    // 事件帧形如 {type:"item", value:{type:"emit", event, args}}；
    // 参数被过滤空时整帧丢弃，并把摘要缓存起来等共享后补发。
    const original = wsEventOf(parsed)
    const kept = wsEventOf(filtered.value)
    if (original && kept && original.args.length > 0 && kept.args.length === 0) {
      if (original.event === 'api-session/added') rememberSessionSnapshot(original.args[0])
      return null
    }
    return JSON.stringify(filtered.value)
  }

  /** 缓存被过滤的会话摘要（上限 128，旧条目先淘汰）。 */
  function rememberSessionSnapshot(summary: unknown): void {
    if (!isRecordLike(summary)) return
    const sessionId = typeof summary.sessionId === 'string' ? summary.sessionId : ''
    if (!sessionId) return
    if (sessionSnapshots.size >= MAX_SESSION_SNAPSHOTS && !sessionSnapshots.has(sessionId)) {
      const oldest = sessionSnapshots.keys().next()
      if (!oldest.done) sessionSnapshots.delete(oldest.value)
    }
    sessionSnapshots.set(sessionId, summary)
  }

  function isRecordLike(value: unknown): value is { sessionId?: unknown } {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
  }

  /** 从 workspace/follow 的 baseline / upsert item 帧里缓存原始工作区视图。 */
  function rememberWorkspaceViews(value: unknown): void {
    if (!isRecordLike(value)) return
    const frame = value as { type?: unknown; value?: unknown }
    if (frame.type !== 'item' || !isRecordLike(frame.value)) return
    const item = frame.value as { type?: unknown; workspace?: unknown; value?: unknown }
    const workspaces: unknown[] = []
    if (item.type === 'upsert' && isRecordLike(item.workspace)) workspaces.push(item.workspace)
    if (item.type === 'baseline' && isRecordLike(item.value)) {
      const baseline = item.value as { items?: unknown }
      if (Array.isArray(baseline.items)) workspaces.push(...baseline.items)
    }
    if (workspaces.length === 0) return
    for (const workspace of workspaces) {
      if (!isRecordLike(workspace)) continue
      const record = workspace as { workspaceId?: unknown; sessionIds?: unknown }
      if (typeof record.workspaceId !== 'string' || !record.workspaceId) continue
      const sessionIds = Array.isArray(record.sessionIds)
        ? record.sessionIds.filter((id): id is string => typeof id === 'string' && id.length > 0)
        : []
      const snapshot: WorkspaceViewSnapshot = {
        workspaceId: record.workspaceId,
        sessionIds,
        workspace,
      }
      if (workspaceSnapshots.size >= MAX_WORKSPACE_SNAPSHOTS && !workspaceSnapshots.has(snapshot.workspaceId)) {
        const oldest = workspaceSnapshots.keys().next()
        if (!oldest.done) workspaceSnapshots.delete(oldest.value)
      }
      workspaceSnapshots.set(snapshot.workspaceId, snapshot)
    }
  }

  /** 会话共享后把它补回所属工作区（补一条 upsert；原视图按当前共享集合重新过滤）。 */
  function replayWorkspaceShared(sessionId: string): void {
    const blocked = blockedSessionIds()
    for (const snapshot of workspaceSnapshots.values()) {
      if (!snapshot.sessionIds.includes(sessionId)) continue
      const filtered = filterSessionData(snapshot.workspace, blocked, (id) => deps.isSessionShared(id))
      for (const state of wsStreams.values()) {
        if (!state.workspaceStreamId) continue
        debugLog(`ws replay workspace ${snapshot.workspaceId} for ${sessionId}`)
        sendStreamItem(state, state.workspaceStreamId, { type: 'upsert', workspace: filtered.value })
      }
    }
  }

  /** 共享时的最新摘要：优先问宿主，取不到再退回事件过滤时缓存的创建摘要。 */
  async function sharedSessionSummary(sessionId: string): Promise<unknown | null> {
    try {
      const summary = await deps.sessionSummary?.(sessionId)
      if (isRecordLike(summary) && summary.sessionId === sessionId) return summary
    } catch (err) {
      debugLog(`session summary failed ${sessionId}: ${messageOf(err)}`)
    }
    return sessionSnapshots.get(sessionId) ?? null
  }

  function isSharedNow(sessionId: string): boolean {
    try {
      return deps.isSessionShared(sessionId)
    } catch {
      return false
    }
  }

  /** 记录浏览器在 WS 上打开的客户端流 id（`$events` / `workspace/follow`）。 */
  function rememberClientStreams(state: WsStreamState, text: string): void {
    const trimmed = text.trim()
    if (trimmed.charAt(0) !== '{') return
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      return
    }
    if (typeof parsed !== 'object' || parsed === null) return
    const frame = parsed as { type?: unknown; streamId?: unknown; endpoint?: unknown }
    if (frame.type !== 'open' || typeof frame.streamId !== 'string') return
    if (frame.endpoint === '$events') {
      state.eventsStreamId = frame.streamId
      debugLog(`ws events stream=${frame.streamId} on ${String(state.streamId)}`)
    } else if (frame.endpoint === 'workspace/follow') {
      state.workspaceStreamId = frame.streamId
      debugLog(`ws workspace stream=${frame.streamId} on ${String(state.streamId)}`)
    }
  }

  /** 以客户端某条流的一条 item 帧把数据补发给远端 WebUI。 */
  function sendStreamItem(state: WsStreamState, streamId: string, value: unknown): void {
    if (state.silentClose) return
    const text = JSON.stringify({ type: 'item', streamId, value })
    const payload = new Uint8Array(Buffer.from(text, 'utf8'))
    if (state.enc && state.key) {
      let sealed: Uint8Array
      try {
        sealed = sealWsMessage(state.key, E2EE_WS_TEXT, payload)
      } catch (err) {
        deps.log.warn(`webui-bridge: 补发事件加密失败: ${messageOf(err)}`)
        return
      }
      sendWsPayload(state.streamId, BINARY_KIND_WS_BINARY, sealed)
      return
    }
    sendWsPayload(state.streamId, BINARY_KIND_WS_TEXT, payload)
  }

  /** 以客户端 `$events` 流的一条 item 帧把事件补发给远端 WebUI。 */
  function sendClientEvent(state: WsStreamState, value: unknown): void {
    if (!state.eventsStreamId) return
    sendStreamItem(state, state.eventsStreamId, value)
  }

  function wsEventOf(value: unknown): { event?: unknown; args: unknown[] } | undefined {
    if (!isRecordLike(value)) return undefined
    const record = value as { type?: unknown; value?: unknown }
    if (record.type !== 'item') return undefined
    return isEmitFrame(record.value) ? record.value : undefined
  }

  function isEmitFrame(value: unknown): value is { type: 'emit'; event?: unknown; args: unknown[] } {
    return (
      typeof value === 'object' &&
      value !== null &&
      (value as { type?: unknown }).type === 'emit' &&
      Array.isArray((value as { args?: unknown }).args)
    )
  }

  /** 把一条完整的 WS 消息按隧道单帧上限分片下发。 */
  function sendWsPayload(streamId: number, kind: number, payload: Uint8Array): void {
    for (let offset = 0; offset < payload.byteLength; offset += MAX_BINARY_PAYLOAD_BYTES) {
      const end = Math.min(offset + MAX_BINARY_PAYLOAD_BYTES, payload.byteLength)
      deps.tunnel.sendBinary(kind, streamId, payload.subarray(offset, end), end < payload.byteLength)
    }
  }

  async function openWsStream(
    streamId: number,
    frame: WsOpenFrame,
    retried: boolean,
    e2ee?: WsE2eeTarget,
  ): Promise<void> {
    let cookie: string
    try {
      cookie = await getOwnerCookie(retried)
    } catch (err) {
      sendWsAck(streamId, false, undefined, `REMOTE_WEBUI_COOKIE_FAILED: ${messageOf(err)}`)
      return
    }
    let target: URL
    try {
      target = localTarget(frame)
    } catch (err) {
      sendWsAck(streamId, false, undefined, `REMOTE_WEBUI_BAD_FRAME: ${messageOf(err)}`)
      return
    }
    const secure = target.protocol === 'https:'
    target.protocol = secure ? 'wss:' : 'ws:'
    const socket = new WebSocket(target.href, {
      headers: {
        host: target.host,
        origin: `${secure ? 'https:' : 'http:'}//${target.host}`,
        cookie,
        'accept-encoding': 'identity',
      },
      handshakeTimeout: 15_000,
      ...(secure ? { rejectUnauthorized: false } : {}),
    })
    const state: WsStreamState = {
      streamId,
      socket,
      path: frame.path,
      opened: false,
      silentClose: false,
      enc: Boolean(e2ee),
      ...(e2ee ? { webuiId: e2ee.webuiId, key: e2ee.key } : {}),
      pending: [],
      pendingBytes: 0,
    }
    wsStreams.set(streamId, state)
    socket.on('open', () => {
      state.opened = true
      sendWsAck(streamId, true, socket.protocol || undefined)
    })
    socket.on('message', (data, isBinary) => {
      if (state.silentClose) return
      if (state.enc) {
        if (!state.webuiId || !state.key || !deps.keys.lookup(state.webuiId)) {
          rejectWs(state, 'REMOTE_WEBUI_KEY_INVALID')
          return
        }
      }
      let payload = toBytes(data)
      if (!isBinary) {
        const text = Buffer.from(payload).toString('utf8')
        const filtered = filterWsText(text)
        // null 表示事件参数被过滤空：整帧丢弃，避免客户端以空参数回调崩溃。
        if (filtered === null) {
          debugLog(`ws frame dropped stream=${streamId}`)
          return
        }
        if (filtered !== undefined) payload = new Uint8Array(Buffer.from(filtered, 'utf8'))
      }
      if (state.enc && state.key) {
        let sealed: Uint8Array
        try {
          sealed = sealWsMessage(state.key, isBinary ? E2EE_WS_BINARY : E2EE_WS_TEXT, payload)
        } catch (err) {
          deps.log.warn(`webui-bridge: 加密 WS 消息失败: ${messageOf(err)}`)
          return
        }
        if (sealed.byteLength > MAX_WS_MESSAGE_BYTES) {
          closeWsTooLarge(state)
          return
        }
        sendWsPayload(streamId, BINARY_KIND_WS_BINARY, sealed)
        return
      }
      // WS 帧即完整消息，隧道单帧 ≤64 KiB：大消息按 flags 分片，接收端重组。
      if (payload.byteLength > MAX_WS_MESSAGE_BYTES) {
        closeWsTooLarge(state)
        return
      }
      sendWsPayload(streamId, isBinary ? BINARY_KIND_WS_BINARY : BINARY_KIND_WS_TEXT, payload)
    })
    socket.on('unexpected-response', (_request, response) => {
      response.resume()
      if (response.statusCode === 401 && !retried) {
        wsStreams.delete(streamId)
        try {
          socket.terminate()
        } catch {
          // 握手阶段套接字已结束。
        }
        void openWsStream(streamId, frame, true, e2ee)
        return
      }
      sendWsAck(streamId, false, undefined, `REMOTE_WEBUI_UPSTREAM_FAILED: HTTP ${response.statusCode ?? 0}`)
      dropWs(streamId)
    })
    socket.on('error', (err) => {
      if (!state.opened) sendWsAck(streamId, false, undefined, `REMOTE_WEBUI_UPSTREAM_FAILED: ${err.message}`)
      else if (!state.silentClose) {
        deps.tunnel.sendText({ t: 'ws.close', streamId, code: 1011, reason: `upstream error: ${err.message}` })
      }
      dropWs(streamId)
    })
    socket.on('close', (code, reason) => {
      wsStreams.delete(streamId)
      if (state.opened && !state.silentClose) {
        deps.tunnel.sendText({ t: 'ws.close', streamId, code, reason: reason.toString() })
      }
    })
  }

  function handleWsOpen(frame: WsOpenFrame): void {
    if (!isStreamId(frame.streamId)) {
      deps.log.warn('webui-bridge: 丢弃 streamId 非法的 ws.open')
      return
    }
    const blocked = blockedSessionIds()
    const hit = matchBlockedSession(`${frame.path ?? ''} ${frame.query ?? ''}`, blocked)
    if (hit || sessionQueryBlocked(frame.query)) {
      debugLog(`ws rejected ${String(frame.path ?? '/')}`)
      dropWs(frame.streamId)
      sendWsAck(frame.streamId, false, undefined, 'DSH_SESSION_NOT_SHARED')
      return
    }
    const parsed = stripWsE2eeQuery(frame.query)
    let e2ee: WsE2eeTarget | undefined
    if (parsed.webuiId) {
      const entry = deps.keys.lookup(parsed.webuiId)
      if (!entry) {
        debugLog(`ws rejected stale webui key ${String(frame.path ?? '/')}`)
        dropWs(frame.streamId)
        sendWsAck(frame.streamId, false, undefined, 'REMOTE_WEBUI_KEY_INVALID')
        deps.tunnel.sendText({
          t: 'ws.close',
          streamId: frame.streamId,
          code: 1008,
          reason: 'REMOTE_WEBUI_KEY_INVALID',
        })
        return
      }
      e2ee = { webuiId: parsed.webuiId, key: entry.key }
    }
    debugLog(`ws open ${String(frame.path ?? '/')}`)
    dropWs(frame.streamId)
    const upstreamFrame: WsOpenFrame =
      parsed.rest === frame.query ? frame : { ...frame, query: parsed.rest }
    void openWsStream(frame.streamId, upstreamFrame, false, e2ee)
  }

  function closeWs(streamId: number, code: number, reason: string): void {
    const state = wsStreams.get(streamId)
    if (!state) return
    state.silentClose = true
    wsStreams.delete(streamId)
    try {
      state.socket.close(Number.isInteger(code) ? code : 1000, reason)
    } catch {
      try {
        state.socket.terminate()
      } catch {
        // 套接字已结束。
      }
    }
  }

  function cleanupStreams(): void {
    for (const streamId of [...httpStreams.keys()]) dropHttp(streamId)
    for (const streamId of [...wsStreams.keys()]) dropWs(streamId)
  }

  function subscribeStatus(): void {
    try {
      deps.tunnel.onStatus((status) => {
        if (status !== 'online') cleanupStreams()
      })
    } catch (err) {
      deps.log.debug(`webui-bridge: 订阅隧道状态失败: ${messageOf(err)}`)
    }
  }

  subscribeStatus()

  return {
    notifySessionShared(sessionId, shared) {
      const id = typeof sessionId === 'string' ? sessionId.trim() : ''
      if (!id) return
      if (!shared) {
        for (const state of wsStreams.values()) {
          if (!state.eventsStreamId) continue
          debugLog(`ws replay api-session/removed ${id}`)
          sendClientEvent(state, { type: 'emit', event: 'api-session/removed', args: [id] })
        }
        return
      }
      // 先把会话补回所属工作区，再补 added；侧边栏才不会落到「未分组」。
      replayWorkspaceShared(id)
      // 共享时刻的标题/运行状态可能已变化：异步取宿主最新摘要后再下发。
      void sharedSessionSummary(id)
        .then((summary) => {
          // 取摘要期间可能又被取消共享，此时不再补发 added。
          if (!summary || !isSharedNow(id)) return
          for (const state of wsStreams.values()) {
            if (!state.eventsStreamId) continue
            debugLog(`ws replay api-session/added ${id}`)
            sendClientEvent(state, { type: 'emit', event: 'api-session/added', args: [summary] })
          }
        })
        .catch((err) => deps.log.warn(`webui-bridge: 补发 api-session/added 失败: ${messageOf(err)}`))
    },
    handleText(frame) {
      if (!frame || typeof frame.t !== 'string') return
      try {
        if (frame.t === 'http.req') handleHttpRequest(frame as HttpReqFrame)
        else if (frame.t === 'http.abort') {
          if (isStreamId(frame.streamId)) dropHttp(frame.streamId)
        } else if (frame.t === 'ws.open') handleWsOpen(frame as WsOpenFrame)
        else if (frame.t === 'ws.close') {
          if (isStreamId(frame.streamId)) {
            closeWs(frame.streamId, typeof frame.code === 'number' ? frame.code : 1000, typeof frame.reason === 'string' ? frame.reason : '')
          }
        }
      } catch (err) {
        deps.log.warn(`webui-bridge: 处理文本帧失败: ${messageOf(err)}`)
      }
    },
    handleBinary(kind, streamId, payload, more = false) {
      if (!isStreamId(streamId) || !(payload instanceof Uint8Array)) return
      if (kind === BINARY_KIND_HTTP_BODY) {
        const state = httpStreams.get(streamId)
        if (!state || state.aborted || state.ended) return
        if (state.request) {
          state.request.write(payload)
        } else {
          state.chunks.push(payload.slice())
        }
        return
      }
      if (kind === BINARY_KIND_HTTP_END) {
        const state = httpStreams.get(streamId)
        if (!state || state.aborted || state.ended) return
        state.ended = true
        if (state.sessionPrompt) {
          if (state.enc && !state.request) {
            if (!decryptHttpBody(state)) {
              abortHttp(streamId, 'REMOTE_WEBUI_DECRYPT_FAILED')
              return
            }
          }
          void guardSessionPrompt(state)
          return
        }
        if (state.enc && !state.request) {
          // 加密请求：先解密完整请求体，再连上游。
          if (!decryptHttpBody(state)) {
            abortHttp(streamId, 'REMOTE_WEBUI_DECRYPT_FAILED')
            return
          }
          void openHttpStream(state)
          return
        }
        state.request?.end()
        return
      }
      if (kind === BINARY_KIND_WS_TEXT || kind === BINARY_KIND_WS_BINARY) {
        const state = wsStreams.get(streamId)
        if (!state || state.socket.readyState !== WebSocket.OPEN) return
        if (more) {
          if (state.pendingBytes + payload.byteLength > MAX_WS_MESSAGE_BYTES) {
            closeWsTooLarge(state)
            return
          }
          state.pending.push(payload.slice())
          state.pendingBytes += payload.byteLength
          return
        }
        let message: Uint8Array = payload
        if (state.pending.length > 0) {
          message = new Uint8Array(state.pendingBytes + payload.byteLength)
          let offset = 0
          for (const chunk of state.pending) {
            message.set(chunk, offset)
            offset += chunk.byteLength
          }
          message.set(payload, offset)
          state.pending = []
          state.pendingBytes = 0
        }
        if (message.byteLength > MAX_WS_MESSAGE_BYTES) {
          closeWsTooLarge(state)
          return
        }
        if (state.enc) {
          if (!state.webuiId || !state.key || !deps.keys.lookup(state.webuiId)) {
            rejectWs(state, 'REMOTE_WEBUI_KEY_INVALID')
            return
          }
          let opened: { type: number; payload: Uint8Array }
          try {
            opened = openWsMessage(state.key, message)
          } catch (err) {
            deps.log.warn(`webui-bridge: 解密 WS 消息失败: ${messageOf(err)}`)
            rejectWs(state, 'REMOTE_WEBUI_DECRYPT_FAILED')
            return
          }
          if (opened.type === E2EE_WS_TEXT) {
            const text = Buffer.from(opened.payload).toString('utf8')
            const hit = matchBlockedSession(text, blockedSessionIds())
            if (hit) {
              rejectWs(state, 'DSH_SESSION_NOT_SHARED')
              return
            }
            rememberClientStreams(state, text)
          }
          try {
            state.socket.send(Buffer.from(opened.payload), { binary: opened.type === E2EE_WS_BINARY })
          } catch (err) {
            deps.log.warn(`webui-bridge: 转发 WS 消息失败: ${messageOf(err)}`)
          }
          return
        }
        if (kind === BINARY_KIND_WS_TEXT) {
          const text = Buffer.from(message).toString('utf8')
          const hit = matchBlockedSession(text, blockedSessionIds())
          if (hit) {
            rejectWs(state, 'DSH_SESSION_NOT_SHARED')
            return
          }
          rememberClientStreams(state, text)
        }
        try {
          state.socket.send(Buffer.from(message), { binary: kind === BINARY_KIND_WS_BINARY })
        } catch (err) {
          deps.log.warn(`webui-bridge: 转发 WS 消息失败: ${messageOf(err)}`)
        }
      }
    },
    stopAll() {
      cleanupStreams()
    },
  }
}
