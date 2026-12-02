/** dsh 本地 OIDC 回调页：沿用主站 AuthLayout 的色板、版式与主题。 */
export interface CallbackPageOptions {
  ok: boolean
  /** 失败时的说明；成功时省略。 */
  message?: string
  logoUrl?: string
}

const CHECK_ICON =
  '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>'
const CROSS_ICON =
  '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>'

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => {
    switch (char) {
      case '&':
        return '&amp;'
      case '<':
        return '&lt;'
      case '>':
        return '&gt;'
      case '"':
        return '&quot;'
      default:
        return '&#39;'
    }
  })
}

export function renderCallbackPage({ ok, message, logoUrl }: CallbackPageOptions): string {
  const title = ok ? '登录成功' : '授权失败'
  const description =
    message?.trim() ||
    (ok ? 'dsh 已连接到 GoofToken，可以关闭此页面继续操作。' : '授权信息无效或已过期，请返回 dsh 重新发起登录。')
  const hint = ok ? '窗口将在 2 秒后自动关闭…' : '此页面由本机 dsh 提供，请返回 dsh 重试。'
  const progress = ok ? '<div class="progress" aria-hidden="true"></div>' : ''
  const icon = ok ? CHECK_ICON : CROSS_ICON
  const logo = logoUrl ? `<img id="logo" src="${escapeHtml(logoUrl)}" alt="">` : ''
  const autoClose = ok
    ? `
    var left = 2;
    var timer = setInterval(function () {
      left -= 1;
      if (left > 0) { hint.textContent = '窗口将在 ' + left + ' 秒后自动关闭…'; return; }
      clearInterval(timer);
      attempt();
      setTimeout(function () { hint.textContent = '如果页面没有自动关闭，请点击「关闭页面」。'; }, 400);
    }, 1000);`
    : ''

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%23006dcc'/%3E%3Ctext x='16' y='23' font-family='sans-serif' font-size='20' font-weight='700' fill='white' text-anchor='middle'%3EG%3C/text%3E%3C/svg%3E">
<title>${title} · GoofToken</title>
<style>
  :root {
    color-scheme: light dark;
    --bg: #eef3fa;
    --bg-2: #f5f8fd;
    --panel: #ffffff;
    --line: #d3dfee;
    --ink: #0b1626;
    --muted: #546a87;
    --blue: #1f5fe0;
    --on-accent: #ffffff;
    --green: #0a7f57;
    --green-soft: rgb(10 127 87 / 12%);
    --red: #b93636;
    --red-soft: rgb(185 54 54 / 12%);
    --shadow: 0 8px 24px rgb(11 22 38 / 16%);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #060b14;
      --bg-2: #08101c;
      --panel: #0b1422;
      --line: #1d3350;
      --ink: #eaf2ff;
      --muted: #8aa2c2;
      --blue: #6ea8ff;
      --on-accent: #060b14;
      --green: #4ade80;
      --green-soft: rgb(74 222 128 / 14%);
      --red: #ff6b6b;
      --red-soft: rgb(255 107 107 / 14%);
      --shadow: 0 8px 24px rgb(0 0 0 / 48%);
    }
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: "IBM Plex Sans", "IBM Plex Sans SC", "PingFang SC", "Noto Sans SC", sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  header { border-bottom: 1px solid var(--line); background: var(--bg-2); }
  .brand {
    display: flex; align-items: center; gap: 10px;
    max-width: 1440px; min-height: 58px; margin: 0 auto; padding: 0 20px;
  }
  .logo {
    position: relative; display: grid; place-items: center;
    width: 32px; height: 32px; overflow: hidden; border-radius: 4px;
    background: linear-gradient(135deg, #006dcc, #00c0ff);
    color: #fff; font-size: 18px; font-weight: 700;
  }
  .logo img { position: absolute; inset: 0; width: 100%; height: 100%; }
  .brand-name { font-size: 14px; font-weight: 600; }
  main {
    display: flex; align-items: center; justify-content: center;
    min-height: calc(100% - 59px); padding: 40px 16px;
  }
  .card {
    position: relative; overflow: hidden; width: 100%; max-width: 420px;
    padding: 24px 16px; border: 1px solid var(--line); border-radius: 8px;
    background: var(--panel); box-shadow: var(--shadow);
    animation: card-in 240ms cubic-bezier(0.2, 0, 0, 1);
  }
  .progress {
    position: absolute; inset: 0 0 auto; height: 2px; background: var(--green);
    transform-origin: left; animation: progress 2s linear forwards;
  }
  .icon {
    display: grid; place-items: center; width: 44px; height: 44px;
    margin-bottom: 18px; border-radius: 50%; color: var(--green);
    background: var(--green-soft);
  }
  .icon.bad { color: var(--red); background: var(--red-soft); }
  h1 { margin: 0 0 6px; font-size: 22px; line-height: 1.3; font-weight: 600; }
  p { margin: 0; color: var(--muted); font-size: 14px; line-height: 1.6; }
  .hint { margin-top: 14px; font-size: 12px; line-height: 1.5; }
  .actions { margin-top: 22px; }
  button {
    appearance: none; width: 100%; height: 40px; padding: 0 16px;
    border: 0; border-radius: 5px; background: var(--blue); color: var(--on-accent);
    font: inherit; font-size: 14px; font-weight: 500; cursor: pointer;
  }
  button:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
  @keyframes card-in { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: none; } }
  @keyframes progress { to { transform: scaleX(0); } }
  @media (prefers-reduced-motion: reduce) { .card, .progress { animation: none; } }
</style>
</head>
<body>
<header><div class="brand"><span class="logo" aria-hidden="true">G${logo}</span><span class="brand-name">GoofToken</span></div></header>
<main>
  <section class="card" role="${ok ? 'status' : 'alert'}" aria-live="polite">
    ${progress}
    <div class="icon${ok ? '' : ' bad'}" aria-hidden="true">${icon}</div>
    <h1>${title}</h1>
    <p>${escapeHtml(description)}</p>
    <div class="actions"><button id="close" type="button">关闭页面</button></div>
    <p class="hint" id="hint">${hint}</p>
  </section>
</main>
<script>
  (function () {
    var logo = document.getElementById('logo');
    if (logo) {
      var hideLogo = function () { logo.remove() };
      if (logo.complete && logo.naturalWidth === 0) hideLogo();
      else logo.addEventListener('error', hideLogo);
    }
    var hint = document.getElementById('hint');
    var button = document.getElementById('close');
    function attempt() { try { window.close() } catch (e) {} }
    button.addEventListener('click', attempt);
    ${autoClose}
  })();
</script>
</body>
</html>`
}
