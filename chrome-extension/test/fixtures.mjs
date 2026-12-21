// Sign-in pages for AutoFill's tests (docs/passwords.md "AutoFill in Chrome"): small copies of how Google, Microsoft,
// GitHub and Amazon build their steps (field names, buttons, the words around them), a split 6-box code page, and pages
// that must get nothing (sign-up, change password, newsletter). No real site is reached: the e2e run maps the real
// host names to this server (Chrome's --host-resolver-rules), the unit test uses the paths.
//
// startFixtures({ key, cert }) serves them (https with key and cert, else http on 127.0.0.1) and records every value a
// page sent (`sent`), every button the page saw clicked (`clicks`), so a test can check what AutoFill did.
import http from 'node:http'
import https from 'node:https'

const page = (title, body, script = '') => `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:15px system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1f2328}main{max-width:420px;margin:90px auto;background:#fff;border:1px solid #d8dee4;border-radius:10px;padding:28px}
input[type=text],input[type=email],input[type=password],input[type=tel]{display:block;width:100%;box-sizing:border-box;padding:9px;margin:6px 0 14px;font:inherit;border:1px solid #c4ccd4;border-radius:6px}
button,input[type=submit]{font:inherit;padding:8px 14px;border-radius:6px;border:1px solid #c4ccd4;background:#fff;margin:4px 4px 0 0;cursor:pointer}.primary,input.primary{background:#1f6feb;color:#fff;border-color:#1f6feb}
.row{display:flex;justify-content:space-between;align-items:center;margin-top:10px}.chip{display:inline-block;border:1px solid #c4ccd4;border-radius:14px;padding:3px 10px;font-size:13px}
.boxes input{width:42px;display:inline-block;text-align:center;margin-right:6px}a{color:#0969da}</style></head>
<body><main id="app">${body}</main>
<script>
window.__clicks = []
document.addEventListener('click', (e) => { const b = e.target.closest('button,input[type=submit],a'); if (b) { window.__clicks.push((b.textContent || b.value || '').trim()); fetch('/__click', { method: 'POST', body: (b.textContent || b.value || '').trim() }) } }, true)
const report = (what, value) => fetch('/__sent', { method: 'POST', body: JSON.stringify({ what, value }) })
${script}
</script></body></html>`

// ---------- Google: one page, the steps swap in place (identifier → password → totpPin) ----------
const GOOGLE = page('Sign in - Google Accounts', '', `
const app = document.getElementById('app')
const steps = {
  email: () => '<h1>Sign in</h1><div>Use your Google Account</div>' +
    '<input type="email" id="identifierId" name="identifier" autocomplete="username webauthn" aria-label="Email or phone">' +
    '<input type="password" name="hiddenPassword" tabindex="-1" aria-hidden="true" style="position:absolute;left:-9999px;width:1px;height:1px;opacity:0">' +
    '<div><button type="button">Forgot email?</button></div>' +
    '<div class="row"><button type="button" id="createAccount">Create account</button><div id="identifierNext"><button type="button" class="primary"><span>Next</span></button></div></div>',
  password: (who) => '<h1>Welcome</h1><div class="chip" id="profileIdentifier">' + who + '</div>' +
    '<input type="password" name="Passwd" autocomplete="current-password" aria-label="Enter your password">' +
    '<label><input type="checkbox"> Show password</label>' +
    '<div class="row"><button type="button">Forgot password?</button><div id="passwordNext"><button type="button" class="primary"><span>Next</span></button></div></div>',
  totp: (who) => '<h1>2-Step Verification</h1><div class="chip">' + who + '</div><div>Get a verification code from the <b>Google Authenticator</b> app</div>' +
    '<input type="tel" name="totpPin" id="totpPin" pattern="[0-9 ]*" aria-label="Enter code">' +
    '<label><input type="checkbox" checked> Don\\'t ask again on this device</label>' +
    '<div class="row"><button type="button">Try another way</button><div id="totpNext"><button type="button" class="primary"><span>Next</span></button></div></div>',
  done: (who) => '<h1 id="done">Welcome, ' + who + '</h1>',
}
let who = ''
function show(s) { app.innerHTML = steps[s](who); app.dataset.step = s; history.replaceState(null, '', s === 'email' ? '/v3/signin/identifier' : s === 'password' ? '/v3/signin/challenge/pwd' : s === 'totp' ? '/v3/signin/challenge/totp' : '/') }
app.addEventListener('click', (e) => {
  if (!e.target.closest('#identifierNext,#passwordNext,#totpNext')) return
  const s = app.dataset.step
  if (s === 'email') { who = app.querySelector('#identifierId').value; if (!who) return; report('username', who); setTimeout(() => show('password'), 300) }
  else if (s === 'password') { const v = app.querySelector('[name=Passwd]').value; if (!v) return; report('password', v); setTimeout(() => show('totp'), 300) }
  else if (s === 'totp') { const v = app.querySelector('#totpPin').value; if (!/^\\d{6}$/.test(v)) return; report('code', v); setTimeout(() => show('done'), 300) }
})
show('email')
`)

// ---------- Microsoft: a form per step, swapped in place; then "Stay signed in?", which is never clicked ----------
const MICROSOFT = page('Sign in to your account', '', `
const app = document.getElementById('app')
let who = ''
const steps = {
  email: () => '<form id="f" action="#"><div>Microsoft</div><h1>Sign in</h1>' +
    '<input type="email" name="loginfmt" id="i0116" aria-label="Email, phone, or Skype" autocomplete="username">' +
    '<div><a href="#">No account? Create one!</a></div><div><a href="#">Can\\'t access your account?</a></div>' +
    '<div class="row"><span></span><input type="submit" id="idSIButton9" class="primary" value="Next"></div></form>',
  password: () => '<form id="f" action="#"><div id="displayName">' + who + '</div><h1>Enter password</h1>' +
    '<input name="passwd" type="password" id="i0118" aria-label="Enter the password for ' + who + '" autocomplete="current-password">' +
    '<div><a href="#">Forgot password?</a></div><div class="row"><span></span><input type="submit" id="idSIButton9" class="primary" value="Sign in"></div></form>',
  kmsi: () => '<form id="f" action="#"><div>' + who + '</div><h1>Stay signed in?</h1><div>Do this to reduce the number of times you are asked to sign in.</div>' +
    '<label><input type="checkbox" name="DontShowAgain"> Don\\'t show this again</label>' +
    '<div class="row"><input type="button" id="idBtn_Back" value="No"><input type="submit" id="idSIButton9" class="primary" value="Yes"></div></form>',
  done: () => '<h1 id="done">Signed in</h1>',
}
function show(s) { app.innerHTML = steps[s](); app.dataset.step = s }
app.addEventListener('submit', (e) => {
  e.preventDefault()
  const s = app.dataset.step
  if (s === 'email') { who = app.querySelector('#i0116').value; if (!who) return; report('username', who); setTimeout(() => show('password'), 300) }
  else if (s === 'password') { const v = app.querySelector('#i0118').value; if (!v) return; report('password', v); setTimeout(() => show('kmsi'), 300) }
  else if (s === 'kmsi') { report('kmsi', 'yes'); show('done') }
})
show('email')
`)

// ---------- GitHub: real pages, a real POST, then the two-factor app page ----------
const GITHUB_LOGIN = page('Sign in to GitHub · GitHub', `
<h1>Sign in to GitHub</h1>
<form action="session" method="post">
  <label for="login_field">Username or email address</label>
  <input type="text" name="login" id="login_field" autocomplete="username" autocapitalize="off">
  <div class="row"><label for="password">Password</label><a href="/password_reset">Forgot password?</a></div>
  <input type="password" name="password" id="password" autocomplete="current-password">
  <input type="submit" name="commit" value="Sign in" class="primary">
</form>
<div><button type="button">Sign in with a passkey</button></div>
<p>New to GitHub? <a href="/signup">Create an account</a></p>`)
const GITHUB_2FA = page('Two-factor authentication · GitHub', `
<h1>Two-factor authentication</h1>
<form action="../two-factor" method="post">
  <label for="app_totp">Authentication code</label>
  <input type="text" name="app_otp" id="app_totp" autocomplete="one-time-code" inputmode="numeric" placeholder="XXXXXX">
  <button type="submit" class="primary">Verify</button>
  <p>Open your two-factor authenticator (TOTP) app or browser extension to view your authentication code.</p>
</form>
<p><a href="/sessions/two-factor/webauthn">Use your passkey</a> · <a href="/sessions/two-factor/sms">Send a code via SMS</a></p>`)

// ---------- Auth0's Universal Login (Auth0's own dashboard and many sites): the code step, as on auth0.auth0.com ----------
// Its words name "one-time password application", not "authenticator"; the email variant sends the code by email.
const AUTH0_OTP = (words) => page('Verify Your Identity', `
<h1>Verify Your Identity</h1>
<p>${words}</p>
<form method="POST" action="">
  <input type="hidden" name="state" value="x">
  <label for="code">Enter your one-time code*</label>
  <input type="text" name="code" id="code" inputmode="numeric" autocomplete="one-time-code" pattern="^[0-9]{6}$" required>
  <label><input type="checkbox" name="rememberBrowser"> Remember this device for 30 days</label>
  <button type="submit" name="action" value="default" class="primary">Continue</button>
</form>
<form method="POST" action=""><button type="submit" name="action" value="pick-authenticator">Try another method</button></form>`)

// Its email step, with Cloudflare Turnstile as on auth0.auth0.com: the check puts its token into the form by itself a
// moment after the page loads (here after 1.2 s); a step sent before that comes back with 400 on the real site.
const AUTH0_IDENTIFIER = page('Log in', `
<h1>Welcome</h1>
<form method="POST" action="">
  <input type="hidden" name="state" value="x">
  <label for="username">Email address*</label>
  <input type="text" name="username" id="username" inputmode="email" autocomplete="email" required>
  <div class="cf-turnstile"><input type="hidden" name="cf-turnstile-response" id="cf-chl-widget_response" value=""></div>
  <button type="submit" name="action" value="default" class="primary">Continue</button>
</form>
<script>setTimeout(() => { document.getElementById('cf-chl-widget_response').value = '0.token-from-the-check' }, 1200)</script>`)

// ---------- Amazon: email page → POST → password page ----------
const AMAZON_EMAIL = page('Amazon Sign-In', `
<h1>Sign in</h1>
<form name="signIn" method="post" action="signin">
  <label for="ap_email">Email or mobile phone number</label>
  <input type="email" maxlength="128" id="ap_email" name="email" autocomplete="username">
  <input type="submit" id="continue" class="primary" value="Continue" aria-labelledby="continue-announce"><span id="continue-announce" hidden>Continue</span>
</form>
<p><a href="/help">Need help?</a></p><div><button type="button">Create your Amazon account</button></div>`)
const AMAZON_PASSWORD = (who) => page('Amazon Sign-In', `
<h1>Sign in</h1>
<div>${who} <a href="/ap/signin">Change</a></div>
<form name="signIn" method="post" action="signin/password">
  <input type="hidden" name="email" value="${who}">
  <div class="row"><label for="ap_password">Password</label><a href="/ap/forgotpassword">Forgot your password?</a></div>
  <input type="password" id="ap_password" name="password" autocomplete="current-password">
  <input type="submit" id="signInSubmit" class="primary" value="Sign in">
  <label><input type="checkbox" name="rememberMe"> Keep me signed in.</label>
</form>`)

// ---------- one box per digit ----------
const SPLIT = (words) => page('Verify', `
<h1>Verify it's you</h1><p>${words}</p>
<form action="done" method="post"><div class="boxes">${[0, 1, 2, 3, 4, 5].map((i) => `<input type="text" name="d${i}" maxlength="1" inputmode="numeric" autocomplete="${i ? 'off' : 'one-time-code'}" aria-label="Digit ${i + 1}">`).join('')}</div>
<button type="submit" class="primary">Verify</button> <button type="button">Resend code</button></form>`)

// ---------- never offered ----------
const SIGNUP = page('Create your account', `<h1>Create your account</h1><form action="/x" method="post">
<input type="email" name="email" autocomplete="email" aria-label="Email"><input type="password" name="password" autocomplete="new-password" aria-label="Password">
<button type="submit" class="primary">Create account</button></form><p>Already have an account? <a href="/login">Sign in</a></p>`)
const CHANGE = page('Change password', `<h1>Change password</h1><form action="/x" method="post">
<input type="password" name="old" autocomplete="current-password" aria-label="Current password"><input type="password" name="new" autocomplete="new-password" aria-label="New password"><input type="password" name="again" autocomplete="new-password" aria-label="Confirm new password">
<button type="submit" class="primary">Update password</button></form>`)
const NEWSLETTER = page('Our news', `<h1>Stay in touch</h1><form action="/x" method="post"><input type="email" name="email" aria-label="Your email for our newsletter"><button type="submit">Subscribe</button></form>`)
const SHADOW = page('Sign in', `<h1>Sign in</h1><login-box></login-box>`, `
customElements.define('login-box', class extends HTMLElement { constructor() { super(); const r = this.attachShadow({ mode: 'open' }); r.innerHTML = '<form><input type="email" name="username" autocomplete="username" aria-label="Email"><input type="password" name="pw" autocomplete="current-password" aria-label="Password"><button type="submit">Sign in</button></form>'; r.querySelector('form').addEventListener('submit', (e) => { e.preventDefault(); report('login', r.querySelector('[name=pw]').value) }) } })
`)

/** The real host names the e2e run maps to this server, and the path each one starts on. */
export const HOSTS = {
  'accounts.google.com': '/v3/signin/identifier',
  'login.microsoftonline.com': '/',
  'github.com': '/login',
  'www.amazon.com': '/ap/signin',
  'verify.example.com': '/split/',
}

const readBody = (req) => new Promise((r) => { let s = ''; req.on('data', (d) => (s += d)); req.on('end', () => r(s)) })

export function startFixtures({ key, cert } = {}) {
  const sent = []
  const clicks = []
  const handler = async (req, res) => {
    const host = String(req.headers.host || '').replace(/:\d+$/, '')
    const url = new URL(req.url, 'http://x')
    // By host in the e2e run, by path prefix in the unit test (/google/…, /github/…); forms post to relative addresses.
    const known = { 'accounts.google.com': 'google', 'login.microsoftonline.com': 'microsoft', 'github.com': 'github', 'www.amazon.com': 'amazon', 'verify.example.com': 'split' }[host]
    const m = /^\/(google|microsoft|github|amazon|split|sms|auth0|signup|change|newsletter|shadow)(\/.*)?$/.exec(url.pathname)
    const site = known || m?.[1] || ''
    const rest = known ? url.pathname : m?.[2] || '/'
    const html = (s) => res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' }).end(s)
    if (req.method === 'POST' && url.pathname === '/__sent') { sent.push({ site: host, ...JSON.parse(await readBody(req)) }); return res.writeHead(204).end() }
    if (req.method === 'POST' && url.pathname === '/__click') { clicks.push({ site: host, text: await readBody(req) }); return res.writeHead(204).end() }
    if (req.method === 'POST') {
      const form = new URLSearchParams(await readBody(req))
      const base = known ? '' : `/${site}`
      if (site === 'github' && rest === '/session') { sent.push({ site: 'github', what: 'login', value: form.get('login') }, { site: 'github', what: 'password', value: form.get('password') }); return res.writeHead(302, { location: `${base}/sessions/two-factor/app` }).end() }
      if (site === 'github' && rest === '/sessions/two-factor') { sent.push({ site: 'github', what: 'code', value: form.get('app_otp') }); return html(page('GitHub', '<h1 id="done">Signed in</h1>')) }
      if (site === 'amazon' && rest === '/ap/signin') { sent.push({ site: 'amazon', what: 'username', value: form.get('email') }); return html(AMAZON_PASSWORD(String(form.get('email') || '').replace(/[<>&"]/g, ''))) }
      if (site === 'amazon' && rest === '/ap/signin/password') { sent.push({ site: 'amazon', what: 'password', value: form.get('password') }); return html(page('Amazon', '<h1 id="done">Hello, Erin</h1>')) }
      if (site === 'auth0' && form.has('username')) { sent.push({ site, what: 'username', value: form.get('username'), token: form.get('cf-turnstile-response') || '' }); return html(page('Done', '<h1 id="done">Next</h1>')) }
      if (site === 'auth0') { sent.push({ site, what: 'code', value: form.get('code') }); return html(page('Done', '<h1 id="done">Verified</h1>')) }
      if (site === 'split' || site === 'sms') { sent.push({ site, what: 'code', value: [0, 1, 2, 3, 4, 5].map((i) => form.get(`d${i}`) || '').join('') }); return html(page('Done', '<h1 id="done">Verified</h1>')) }
      sent.push({ site, what: 'post', value: rest })
      return html(page('Posted', '<h1>Posted</h1>'))
    }
    if (site === 'google') return html(GOOGLE)
    if (site === 'microsoft') return html(MICROSOFT)
    if (site === 'github') return html(rest.startsWith('/sessions/two-factor') ? GITHUB_2FA : GITHUB_LOGIN)
    if (site === 'amazon') return html(AMAZON_EMAIL)
    if (site === 'split') return html(SPLIT('Enter the 6-digit code from your authenticator app.'))
    if (site === 'sms') return html(SPLIT('We sent a 6-digit code to your phone by SMS.'))
    if (site === 'auth0' && rest.startsWith('/u/login/identifier')) return html(AUTH0_IDENTIFIER)
    if (site === 'auth0') return html(rest.startsWith('/email') ? AUTH0_OTP("We've sent an email with your code to erin@example.com") : AUTH0_OTP('Check your preferred one-time password application for a code.'))
    if (site === 'signup') return html(SIGNUP)
    if (site === 'change') return html(CHANGE)
    if (site === 'newsletter') return html(NEWSLETTER)
    if (site === 'shadow') return html(SHADOW)
    res.writeHead(404).end()
  }
  const server = key && cert ? https.createServer({ key, cert }, handler) : http.createServer(handler)
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({
    port: server.address().port,
    sent,
    clicks,
    close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()) }),
  })))
}
