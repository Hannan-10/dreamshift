#!/usr/bin/env node
// AutoFill in Chrome, live end to end (docs/passwords.md "AutoFill in Chrome"): the real pieces, nothing stood in for
// but the biometric hardware (Touch ID, Windows Hello).
//
//   - a Dreamshift test instance of this checkout (its own data folder and port, server mode, never the person's own),
//     with a free vault ("Personal") and a protected one ("Work", level never) and example logins;
//   - the Dreamshift network on this machine (autofill-net.go: DERP, the pinned Headscale, the server's node);
//   - the real desktop app of this checkout (Electron), joined with an invite link as a person does, its computer
//     channel allowed, this computer set up as a device for the vaults;
//   - real Google Chrome, headed under Xvfb, with the repo's extension installed by the app's developer install and
//     loaded unpacked, connected over the app's Chrome relay (bridge v2);
//   - https copies of the Google, Microsoft, GitHub and Amazon sign-ins, a 6-box code page, and pages that must get no
//     prompt (fixtures.mjs), reached under their real names (--host-resolver-rules);
//   - the app's unlock dialog answered with xdotool (Linux: the app's own dialog stands where Touch ID or Windows Hello
//     would be).
//
// Run on Linux with Xvfb, xfwm4 (optional), xdotool, ImageMagick (import, convert), openssl, google-chrome and the pinned
// Headscale (HEADSCALE_BIN, default /usr/local/bin/headscale):
//
//   pnpm install && pnpm build        # the web UI in dist/
//   node chrome-extension/test/autofill-live.mjs [--shots <dir>] [--keep] [--real]
//
//   --shots <dir>  2x screenshots with red markers (live-chrome-*.png); default ~/ui-walkthroughs/pw-autofill-build
//   --keep         leave everything running (prints the PIDs and the folder) instead of stopping it at the end;
//                  `--stop <folder>` stops it later and deletes the folder
//   --real         also the real sites: each one's login is read at run time with `taskdesk secret get` (names in
//                  REAL_SITES below: <KEY>_USER, <KEY>_PASSWORD, <KEY>_TOTP); a site without them is skipped. Nothing of
//                  them is ever written to the repo, a log or the output.
//
// The app runs from a copy of electron/ in the run's folder (the other top-level folders linked), so the network helper
// it needs next to main.cjs (taskdesk-net, built here) never lands in the repo tree. Exit code 0 only when every check
// passed.
import { spawn, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { startFixtures } from './fixtures.mjs'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '../..')
const argv = process.argv.slice(2)
const flag = (n) => argv.includes(n)
const opt = (n, d) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : d)
const SHOTS = opt('--shots', path.join(os.homedir(), 'ui-walkthroughs/pw-autofill-build'))
const KEEP = flag('--keep')
const REAL = flag('--real')

/** Every process of a run, found by its folder: in its command line (the app, Chrome, the network) or as its HOME (a
 *  helper the app or the window manager started, e.g. the accessibility bus). Electron rewrites its own environment,
 *  so both are needed. Never by a name pattern. */
function leftovers(dir) {
  const out = []
  // Never this script or the shell that started it (its command line names the folder too).
  const mine = new Set()
  for (let p = process.pid; p > 1 && !mine.has(p);) {
    mine.add(p)
    try { p = Number(fs.readFileSync(`/proc/${p}/stat`, 'utf8').replace(/^.*\) /, '').split(' ')[1]) } catch { break }
  }
  for (const d of fs.readdirSync('/proc')) {
    if (!/^\d+$/.test(d) || mine.has(Number(d))) continue
    let cmd = '', env = ''
    try { cmd = fs.readFileSync(`/proc/${d}/cmdline`, 'utf8') } catch { continue }
    try { env = fs.readFileSync(`/proc/${d}/environ`, 'utf8') } catch {}
    if (cmd.includes(dir) || env.split('\0').includes(`HOME=${path.join(dir, 'home')}`)) out.push(Number(d))
  }
  return out
}
async function killAll(pids) {
  for (const p of pids) { try { process.kill(p, 'SIGTERM') } catch {} }
  const end = Date.now() + 8000
  const alive = (p) => { try { process.kill(p, 0); return true } catch { return false } }
  while (pids.some(alive) && Date.now() < end) await new Promise((r) => setTimeout(r, 200))
  for (const p of pids.filter(alive)) { try { process.kill(p, 'SIGKILL') } catch {} }
}
// --stop <folder>: stops what a --keep run left and deletes its folder.
if (flag('--stop')) {
  const dir = path.resolve(opt('--stop'))
  if (!/afl-live-/.test(path.basename(dir))) throw new Error('--stop takes the folder of a --keep run (afl-live-…)')
  const pids = leftovers(dir)
  await killAll(pids)
  fs.rmSync(dir, { recursive: true, force: true })
  console.log(`stopped ${pids.length} process(es): ${pids.join(' ') || 'none'}; removed ${dir}`)
  process.exit(0)
}
const W = fs.mkdtempSync(path.join(os.tmpdir(), 'afl-live-'))
const LOGS = path.join(W, 'logs')
fs.mkdirSync(LOGS)
fs.mkdirSync(SHOTS, { recursive: true })

const t0 = Date.now()
const say = (...a) => console.log(`[${((Date.now() - t0) / 1000).toFixed(1).padStart(6)}s]`, ...a)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
async function until(what, fn, ms = 60_000, every = 300) {
  const end = Date.now() + ms
  let last
  while (Date.now() < end) {
    try { const v = await fn(); if (v) return v } catch (e) { last = e }
    await sleep(every)
  }
  throw new Error(`timed out: ${what}${last ? ` (${last.message})` : ''}`)
}
const freePort = () => new Promise((r) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)) }) })

// ---------- processes: each in a process group of its own, stopped by its PID at the end ----------
const procs = []
function run(name, cmd, args, { env, cwd = ROOT, stdin = 'ignore' } = {}) {
  const out = fs.openSync(path.join(LOGS, `${name}.log`), 'a')
  const child = spawn(cmd, args, { env, cwd, stdio: [stdin, out, out], detached: true })
  procs.push({ name, pid: child.pid, child })
  child.on('exit', (code, sig) => { const p = procs.find((x) => x.child === child); if (p) p.exited = `${code ?? sig}` })
  return child
}
async function stopAll() {
  for (const p of [...procs].reverse()) {
    if (p.exited) continue
    try { process.kill(-p.pid, 'SIGTERM') } catch {}
    const end = Date.now() + 8000
    while (!p.exited && Date.now() < end) await sleep(100)
    if (!p.exited) { try { process.kill(-p.pid, 'SIGKILL') } catch {} await sleep(300) }
    say(`stopped ${p.name} (pid ${p.pid})`)
  }
}
const logTail = (name, n = 30) => { try { return fs.readFileSync(path.join(LOGS, `${name}.log`), 'utf8').split('\n').slice(-n).join('\n') } catch { return '' } }

// ---------- checks ----------
const results = []
const skipped = []
/** A real site that walled this server off (a captcha, a "verify you are human"): reported, not counted (never solved). */
function skip(name, why) {
  skipped.push(name)
  say(`SKIP  ${name}  (${why})`)
}
function check(name, ok, detail = '') {
  results.push({ name, ok: !!ok, detail })
  say(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`)
  return !!ok
}

// ---------- one-time codes (RFC 6238, the same as electron/autofill.cjs) ----------
function totp(secret, at = Date.now(), step = 0) {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = 0, val = 0
  const bytes = []
  for (const ch of secret.toUpperCase().replace(/[\s=-]/g, '')) { val = (val << 5) | abc.indexOf(ch); bits += 5; if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8 } }
  const msg = Buffer.alloc(8)
  msg.writeBigUInt64BE(BigInt(Math.floor(at / 30000) + step))
  const h = crypto.createHmac('sha1', Buffer.from(bytes)).update(msg).digest()
  const o = h[h.length - 1] & 15
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0')
}
const codeFits = (secret, code) => [-1, 0, 1].some((s) => totp(secret, Date.now(), s) === code)
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const newSecret = () => [...crypto.randomBytes(20)].map((x) => B32[x & 31]).join('')
const newPassword = () => crypto.randomBytes(12).toString('base64url')

// ---------- the test instance's API ----------
let BASE = ''
async function api(p, body, { method = body ? 'POST' : 'GET', headers = {}, base = BASE } = {}) {
  const r = await fetch(base + p, { method, headers: { 'x-taskdesk': '1', 'content-type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : undefined })
  const j = await r.json().catch(() => ({}))
  if (!r.ok) throw Object.assign(new Error(`${p}: ${r.status} ${j.error || ''}`), { status: r.status })
  return j
}

// ---------- the X display ----------
let DISPLAY = ''
const xdo = (...a) => spawnSync('xdotool', a, { env: { ...process.env, DISPLAY }, encoding: 'utf8' })
const windowsNamed = (name) => (xdo('search', '--name', name).stdout || '').split('\n').filter(Boolean)
function geometry(id) {
  const o = xdo('getwindowgeometry', '--shell', id).stdout || ''
  const g = Object.fromEntries(o.split('\n').filter(Boolean).map((l) => l.split('=')))
  return { w: Number(g.WIDTH), h: Number(g.HEIGHT) }
}
/** Clicks the first of a message box's buttons (Electron's dialog on Linux: the buttons share the bottom row). */
function pressFirstButton(id, count = 2) {
  const { w, h } = geometry(id)
  xdo('mousemove', '--window', id, String(Math.round(w / count / 2)), String(h - 18 * SCALE_X), 'click', '1')
}
let SCALE_X = 1
function shotWindow(id, file, mark) {
  const raw = path.join(W, 'win.png')
  spawnSync('import', ['-window', id, raw], { env: { ...process.env, DISPLAY } })
  const args = [raw]
  if (mark) args.push('-fill', 'none', '-stroke', 'red', '-strokewidth', '6', '-draw', `rectangle ${mark.join(',')}`)
  args.push(path.join(SHOTS, file))
  spawnSync('convert', args)
  return path.join(SHOTS, file)
}

/** Watches for the app's unlock dialog ("Dreamshift asks") and answers it yes; counts each one it saw. */
function unlockWatcher() {
  const seen = new Set()
  let stop = false
  let shot = null
  const loop = (async () => {
    while (!stop) {
      for (const id of windowsNamed('^Dreamshift asks$')) {
        if (seen.has(id)) continue
        seen.add(id)
        await sleep(600)
        if (shot) {
          const { w, h } = geometry(id)
          shotWindow(id, shot, [6, h - 34 * SCALE_X, Math.round(w / 2) - 6, h - 4])
          say(`screenshot ${shot}`)
          shot = null
        }
        pressFirstButton(id)
      }
      await sleep(250)
    }
  })()
  return { count: () => seen.size, shotNext: (f) => { shot = f }, stop: async () => { stop = true; await loop } }
}

// ---------- Chrome over CDP ----------
let CDP_PORT = 0
async function cdpConnect(wsUrl) {
  const ws = new WebSocket(wsUrl)
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = () => j(new Error('CDP connect failed')) })
  let id = 0
  const pending = new Map()
  const handlers = new Set()
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data)
    if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.j(new Error(m.error.message)) : p.r(m.result) }
    else for (const h of handlers) h(m)
  }
  const send = (method, params = {}) => new Promise((r, j) => { const i = ++id; pending.set(i, { r, j }); ws.send(JSON.stringify({ id: i, method, params })) })
  return { send, on: (h) => handlers.add(h), close: () => ws.close() }
}
const browserCdp = async () => cdpConnect((await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).json()).webSocketDebuggerUrl)

/** A new tab on `url`, driven over CDP. */
async function openTab(url) {
  const b = await browserCdp()
  const { targetId } = await b.send('Target.createTarget', { url })
  b.close()
  const p = await cdpConnect(`ws://127.0.0.1:${CDP_PORT}/devtools/page/${targetId}`)
  await p.send('Page.enable')
  await p.send('DOM.enable')
  const evaluate = async (expr) => {
    const r = await p.send('Runtime.evaluate', { expression: `(async () => { return (${expr}) })()`, awaitPromise: true, returnByValue: true })
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text)
    return r.result.value
  }
  const tab = { ...p, evaluate, targetId }
  tab.goto = async (u) => { await p.send('Page.navigate', { url: u }); await sleep(300); await until(`load ${u}`, () => evaluate('document.readyState === "complete"'), 20000) }
  tab.closeTab = async () => { const b2 = await browserCdp(); await b2.send('Target.closeTarget', { targetId }).catch(() => {}); b2.close(); p.close() }
  await sleep(300)
  await until(`load ${url}`, () => evaluate('document.readyState === "complete"'), 20000)
  return tab
}
async function click(tab, x, y) {
  await tab.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y })
  await tab.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1 })
  await tab.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1 })
}

/**
 * The AutoFill prompt as the person sees it: CDP reads the extension's closed shadow root (pierce), so the test needs
 * nothing from the extension. {shown, mode: 'prompt'|'busy'|'notice', texts: [...], buttons: [{text, cls, x, y}],
 * rows: [{title, user, meta}], box: {x, y, w, h}}.
 */
async function prompt(tab) {
  const { root } = await tab.send('DOM.getDocument', { depth: -1, pierce: true })
  let host = null
  const find = (n) => { if (host) return; if (n.nodeName === 'DREAMSHIFT-AUTOFILL') { host = n; return } for (const c of [...(n.children || []), ...(n.shadowRoots || []), ...(n.contentDocument ? [n.contentDocument] : [])]) find(c) }
  find(root)
  if (!host || !host.shadowRoots?.length) return { shown: false, texts: [], buttons: [], rows: [] }
  const attrs = (n) => { const a = {}; for (let i = 0; i + 1 < (n.attributes || []).length; i += 2) a[n.attributes[i]] = n.attributes[i + 1]; return a }
  const text = (n) => (n.nodeType === 3 ? n.nodeValue : (n.children || []).map(text).join(''))
  const all = []
  const walk = (n) => { if (n.nodeType === 1) all.push(n); for (const c of n.children || []) walk(c) }
  walk(host.shadowRoots[0])
  const cls = (n) => attrs(n).class || ''
  const out = { shown: true, texts: [], buttons: [], rows: [], userBoxes: [], mode: 'prompt' }
  const w = all.find((n) => cls(n) === 'w')
  if (w && attrs(w).role === 'status') out.mode = 'busy'
  if (w && attrs(w).role === 'alert') out.mode = 'notice'
  for (const n of all) {
    if (['l1', 'l2', 'l3', 'sec', 'empty'].includes(cls(n)) || cls(n).startsWith('l3')) out.texts.push(text(n).trim())
    if (n.nodeName === 'BUTTON') {
      let box = null
      try { const q = (await tab.send('DOM.getBoxModel', { backendNodeId: n.backendNodeId })).model.content; box = { x: (q[0] + q[2]) / 2, y: (q[1] + q[5]) / 2 } } catch {}
      out.buttons.push({ text: text(n).trim(), cls: cls(n), ...(box || {}) })
      if (cls(n).startsWith('r')) {
        const l = (c) => { const m = []; const f = (x) => { if (x.nodeType === 1 && cls(x).startsWith(c)) m.push(text(x).trim()); for (const k of x.children || []) f(k) }; f(n); return m[0] || '' }
        out.rows.push({ title: l('l1'), user: l('l2'), meta: l('l3') })
      }
    }
    if (cls(n).startsWith('l2')) {
      try { const q = (await tab.send('DOM.getBoxModel', { backendNodeId: n.backendNodeId })).model.border; out.userBoxes.push({ x: q[0], y: q[1], w: q[2] - q[0], h: q[5] - q[1] }) } catch {}
    }
  }
  try { const q = (await tab.send('DOM.getBoxModel', { backendNodeId: w.backendNodeId })).model.border; out.box = { x: q[0], y: q[1], w: q[2] - q[0], h: q[5] - q[1] } } catch {}
  return out
}
const button = (pr, re) => pr.buttons.find((b) => re.test(b.text) && b.x !== undefined)

/** A 2x screenshot of the tab with red frames around `marks` ({x, y, w, h} in CSS pixels). */
async function shot(tab, file, marks = [], { masks = [], hide = '' } = {}) {
  // `masks`: boxes painted over (a real account's address on a real site: only example data in a screenshot); `hide`:
  // a text whose elements in the page get the same. The masks also cover the prompt's address line (it is a popover in
  // the top layer: the masks' layer opens there after it).
  await tab.evaluate(`(() => {
    document.querySelectorAll('.__afl_mark').forEach(e => e.remove())
    const masks = ${JSON.stringify(masks.filter(Boolean))}
    const hide = ${JSON.stringify(hide)}
    if (hide) {
      // The innermost elements that show it (also split over several text nodes or a line break).
      const has = (e) => (e.innerText || '').replace(/\s+/g, '').includes(hide)
      for (const e of document.body.querySelectorAll('*')) if (has(e) && ![...e.children].some(has)) { const r = e.getBoundingClientRect(); masks.push({ x: r.x, y: r.y, w: r.width, h: r.height }) }
      for (const i of document.querySelectorAll('input')) if (i.value.includes(hide)) { const r = i.getBoundingClientRect(); masks.push({ x: r.x, y: r.y, w: r.width, h: r.height }) }
    }
    // One layer for the masks in the top layer, shown after the prompt (a popover there too), so it lies above it.
    const layer = document.createElement('div'); layer.className = '__afl_mark'; layer.setAttribute('popover', 'manual')
    Object.assign(layer.style, { position: 'fixed', inset: '0', width: '100vw', height: '100vh', margin: '0', padding: '0', border: '0', background: 'transparent', pointerEvents: 'none', overflow: 'visible' })
    document.documentElement.append(layer)
    for (const m of masks) { const d = document.createElement('div'); d.textContent = 'test account'; Object.assign(d.style, { position: 'fixed', left: (m.x - 2) + 'px', top: (m.y - 2) + 'px', width: (m.w + 4) + 'px', height: (m.h + 4) + 'px', background: '#c9ced6', color: '#4a5260', font: '12px system-ui', display: 'flex', alignItems: 'center', paddingLeft: '6px', boxSizing: 'border-box', borderRadius: '4px', pointerEvents: 'none', overflow: 'hidden' }); layer.append(d) }
    if (masks.length) { try { layer.showPopover() } catch {} } else layer.remove()
    for (const m of ${JSON.stringify(marks.filter(Boolean))}) { const d = document.createElement('div'); d.className = '__afl_mark'; Object.assign(d.style, { position: 'fixed', left: (m.x - 5) + 'px', top: (m.y - 5) + 'px', width: (m.w + 10) + 'px', height: (m.h + 10) + 'px', border: '3px solid #e00', borderRadius: '8px', zIndex: 2147483647, pointerEvents: 'none' }); document.body.append(d) }
    return true
  })()`)
  await sleep(500) // the prompt's 160 ms fade-in, also on a slow display
  const r = await tab.send('Page.captureScreenshot', { format: 'png' })
  await tab.evaluate(`(() => { document.querySelectorAll('.__afl_mark').forEach(e => e.remove()); return true })()`)
  fs.writeFileSync(path.join(SHOTS, file), Buffer.from(r.data, 'base64'))
  say(`screenshot ${path.join(SHOTS, file)}`)
}
const rectOf = (tab, sel) => tab.evaluate(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null; const r = e.getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height } })()`)

// =====================================================================================================================
let fixtures = null
/** The app of this checkout as it runs here: electron/ copied, everything else linked, the helper built next to it. */
const APP = path.join(W, 'app')
const HELPER = path.join(APP, 'electron', 'taskdesk-net')
function stageApp() {
  fs.mkdirSync(APP)
  for (const e of fs.readdirSync(ROOT)) if (e !== 'electron' && e !== '.git') fs.symlinkSync(path.join(ROOT, e), path.join(APP, e))
  fs.cpSync(path.join(ROOT, 'electron'), path.join(APP, 'electron'), { recursive: true, verbatimSymlinks: true, filter: (src) => path.basename(src) !== 'taskdesk-net' })
}

async function main() {
  // ---------- Go, the network helper, the network harness ----------
  const goOut = spawnSync('sh', ['-c', '. scripts/mesh-go.sh && mesh_go_bin && echo "$GO"'], { cwd: ROOT, env: { ...process.env, ROOT }, encoding: 'utf8' })
  const GO = process.env.GO || goOut.stdout.trim().split('\n').pop()
  if (!GO || !fs.existsSync(GO)) throw new Error(`No Go (scripts/mesh-go.sh): ${goOut.stderr}`)
  const goEnv = { ...process.env, PATH: `${path.dirname(GO)}:${process.env.PATH}`, GOTOOLCHAIN: 'local', CGO_ENABLED: '0' }
  stageApp()
  say('building the network helper (taskdesk-net, next to the app\'s copy)')
  const tags = fs.readFileSync(path.join(ROOT, 'mesh/cmd/taskdesk-net/build-tags'), 'utf8').trim()
  const r = spawnSync(GO, ['build', '-trimpath', '-tags', tags, '-ldflags=-s -w', '-o', HELPER, './cmd/taskdesk-net'], { cwd: path.join(ROOT, 'mesh'), env: goEnv, stdio: 'inherit' })
  if (r.status !== 0) throw new Error('building taskdesk-net failed')
  say('building the network harness (autofill-net.go)')
  const netSrc = path.join(W, 'netsrc')
  fs.mkdirSync(netSrc)
  for (const f of ['go.mod', 'go.sum']) fs.copyFileSync(path.join(ROOT, 'mesh', f), path.join(netSrc, f))
  fs.writeFileSync(path.join(netSrc, 'main.go'), fs.readFileSync(path.join(HERE, 'autofill-net.go'), 'utf8').replace('//go:build ignore\n', ''))
  const netBin = path.join(W, 'autofill-net')
  const nb = spawnSync(GO, ['build', '-o', netBin, '.'], { cwd: netSrc, env: { ...goEnv, GOFLAGS: '-mod=mod' }, stdio: 'inherit' })
  if (nb.status !== 0) throw new Error('building autofill-net failed')

  // ---------- the test instance ----------
  const port = await freePort()
  BASE = `http://127.0.0.1:${port}`
  const home = path.join(W, 'home')
  fs.mkdirSync(home)
  const base = { HOME: home, PATH: '/usr/local/bin:/usr/bin:/bin', LANG: 'C.UTF-8', USER: 'erin', TASKDESK_REPORT_URL: 'off' }
  const off = Object.fromEntries(['TASKDESK_BROWSER', 'TASKDESK_PUSH_RELAY', 'TASKDESK_RETRO', 'TASKDESK_CARE_REPAIR', 'TASKDESK_RELOGIN', 'TASKDESK_WHATSAPP', 'TASKDESK_TELEGRAM', 'TASKDESK_SLACK', 'TASKDESK_DISCORD', 'TASKDESK_EMAIL', 'TASKDESK_INBOX_SYNC', 'TASKDESK_VERSION_CHECK', 'TASKDESK_HEAVY_SLOTS', 'TASKDESK_RELAY'].map((k) => [k, 'off']))
  say(`starting the test instance on ${BASE} (data ${W}/data)`)
  run('instance', process.execPath, ['server/index.ts'], {
    env: {
      ...base, ...off, TASKDESK_DATA: path.join(W, 'data'), TASKDESK_SECRETS_DIR: path.join(W, 'data/secrets'), TASKDESK_PORT: String(port),
      // Server mode (the Chrome bridge and the computer channel need it); the network's name is the harness's.
      TASKDESK_MODE: 'server', TASKDESK_DEMO: '1', TASKDESK_MESH_CONTROL: 'https://control.invalid', TASKDESK_MESH_NAME: 'taskdesk.mesh.internal',
      TASKDESK_PUBLIC_HOSTS: 'taskdesk.mesh.internal', TASKDESK_HEADSCALE_BIN: '/bin/false', TASKDESK_MOBILE: '0', TASKDESK_CLAUDE: path.join(W, 'no-claude'),
    },
  })
  await until('the instance answers', () => api('/api/passwords'), 90_000, 500).catch((e) => { throw new Error(`${e.message}\n${logTail('instance')}`) })
  await api('/api/onboarding', { action: 'finish', then: 'none' }).catch((e) => say(`onboarding: ${e.message}`))

  // ---------- the network and its invite link ----------
  say('starting the Dreamshift network (harness)')
  const harness = run('net', netBin, ['-target', String(port), ...(KEEP ? ['-keep'] : [])], { env: { ...process.env, TMPDIR: W, HEADSCALE_BIN: process.env.HEADSCALE_BIN || '/usr/local/bin/headscale' }, stdin: KEEP ? 'ignore' : 'pipe' })
  const invite = await until('the invite link', () => (logTail('net', 200).match(/taskdesk:\/\/join\?\S+/) || [])[0], 120_000, 500)
  void harness

  // ---------- the X display ----------
  let n = 91
  while (fs.existsSync(`/tmp/.X${n}-lock`)) n++
  DISPLAY = `:${n}`
  run('xvfb', 'Xvfb', [DISPLAY, '-screen', '0', '2880x1800x24', '-nolisten', 'tcp'], { env: base }) // HOME of the run: --stop finds it
  await until('Xvfb', () => fs.existsSync(`/tmp/.X11-unix/X${n}`), 10_000)
  if (spawnSync('sh', ['-c', 'command -v xfwm4']).status === 0) run('xfwm4', 'xfwm4', ['--compositor=off'], { env: { ...base, DISPLAY } })
  SCALE_X = 2

  // ---------- the desktop app, joined with the invite link ----------
  const electronBin = findElectron()
  say(`starting the desktop app (${path.relative(ROOT, electronBin) || electronBin}) and joining the network`)
  const xdgBin = path.join(W, 'bin')
  fs.mkdirSync(xdgBin)
  // The developer install opens the folder: a no-op here (no file manager window over the test).
  fs.writeFileSync(path.join(xdgBin, 'xdg-open'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
  run('app', electronBin, ['--no-sandbox', '--force-device-scale-factor=2', path.join(APP, 'electron/main.cjs')], {
    env: { ...base, PATH: `${xdgBin}:${base.PATH}`, DISPLAY, GDK_SCALE: '2', XDG_CONFIG_HOME: path.join(home, '.config'), TASKDESK_JOIN: invite, TASKDESK_LOCAL_SERVICE: '0' },
  })
  const userData = path.join(home, '.config/Taskdesk')
  const mesh = await until('the app joined (server.json with the relay port)', () => { const s = JSON.parse(fs.readFileSync(path.join(userData, 'server.json'), 'utf8')); return s.mesh?.chromePort && s.mesh?.port ? s.mesh : null }, 120_000, 500)
    .catch((e) => { throw new Error(`${e.message}\n${logTail('app')}`) })
  say(`joined: proxy 127.0.0.1:${mesh.port}, Chrome relay 127.0.0.1:${mesh.chromePort}`)
  check('The desktop app joins the server with an invite link (Dreamshift network)', true, `relay port ${mesh.chromePort}`)

  // The computer channel: the person's Allow (Settings › Your computer).
  await until('the computer channel', async () => {
    await api('/api/mac/pairing', { allow: true }).catch(() => {})
    const s = await api('/api/chromebridge')
    return s.macOnline || s.computer?.online
  }, 120_000, 1000)
  say('computer channel connected')
  // This computer as a device for the vaults (Settings › Passwords and keys › Your devices › Set up).
  await until('this computer set up as a device', () => api('/api/site-logins/computer', {}), 60_000, 2000)

  // ---------- vaults and example logins ----------
  const personal = (await api('/api/passwords/vault', { name: 'Personal', level: 'free' })).vault
  const work = (await api('/api/passwords/vault', { name: 'Work', level: 'never' })).vault
  const slugOf = (v) => v.slug
  const ITEMS = {
    google1: { vault: slugOf(personal), title: 'Google', urls: ['https://accounts.google.com'], username: 'erin@example.com', password: newPassword(), otp: newSecret() },
    google2: { vault: slugOf(work), title: 'Google (work)', urls: ['https://accounts.google.com'], username: 'erin.work@example.org', password: newPassword() },
    microsoft: { vault: slugOf(personal), title: 'Microsoft', urls: ['https://login.microsoftonline.com'], username: 'erin@example.com', password: newPassword() },
    github: { vault: slugOf(work), title: 'GitHub', urls: ['https://github.com/login'], username: 'erin-example', password: newPassword(), otp: newSecret() },
    amazon: { vault: slugOf(personal), title: 'Amazon', urls: ['https://www.amazon.com'], username: 'erin@example.com', password: newPassword() },
    verify: { vault: slugOf(personal), title: 'Example Verify', urls: ['https://verify.example.com'], username: 'erin@example.com', password: newPassword(), otp: newSecret() },
    pages: { vault: slugOf(personal), title: 'Example Pages', urls: ['https://pages.example.com'], username: 'erin@example.com', password: newPassword() },
  }
  for (const it of Object.values(ITEMS)) {
    const { vault, ...rest } = it
    it.id = (await api('/api/passwords/item', { slug: vault, kind: 'login', ...rest })).item.id
  }
  say(`vaults ${slugOf(personal)} (free) and ${slugOf(work)} (never), ${Object.keys(ITEMS).length} example logins`)

  // ---------- the extension: the app's developer install, then Load unpacked ----------
  const relayUrl = `ws://127.0.0.1:${mesh.chromePort}/chromebridge/v2`
  const confirm = (async () => {
    // The app asks before it runs the install on this computer: its own dialog, answered like a person.
    const id = await until('the app asks to run the install', () => windowsNamed('^Run on this computer\\?$')[0], 60_000, 300)
    await sleep(500)
    pressFirstButton(id)
  })()
  // As the app's own page does it: through the app's network proxy (its secret, the server's name on the network), with
  // the relay's address the app adds to that call (chromerelay.cjs withRelay).
  const live = JSON.parse(fs.readFileSync(path.join(userData, 'mesh-live.json'), 'utf8'))
  await api('/api/chromebridge/install', {}, { base: `http://127.0.0.1:${mesh.port}`, headers: { 'X-Taskdesk-Chrome-Relay': relayUrl, 'X-Taskdesk-Net': live.secret } })
  await confirm.catch((e) => say(`install dialog: ${e.message}`))
  const extDir = await until('the extension folder', () => ['.dreamshift', '.taskdesk'].map((d) => path.join(home, d, 'chrome-extension')).find((d) => fs.existsSync(path.join(d, 'config.js')) && fs.existsSync(path.join(d, 'autofill/worker.js'))), 60_000, 500)
  check('Developer install writes the extension with its AutoFill files and the relay address', fs.readFileSync(path.join(extDir, 'config.js'), 'utf8').includes(relayUrl), path.relative(home, extDir))

  // ---------- the sign-in pages over https under their real names ----------
  const cert = makeCert()
  fixtures = await startFixtures(cert)
  const FP = fixtures.port
  const HOSTS = ['accounts.google.com', 'login.microsoftonline.com', 'github.com', 'www.amazon.com', 'verify.example.com', 'pages.example.com']
  // Under their real names and the default port (Chrome maps the name and port to the fixtures, so the pages and
  // their logins' addresses look exactly like the real ones).
  const at = (host, p) => `https://${host}${p}`

  // ---------- Chrome ----------
  CDP_PORT = await freePort()
  say('starting Google Chrome with the extension')
  run('chrome', '/usr/bin/google-chrome', [
    `--user-data-dir=${path.join(W, 'chrome')}`, `--remote-debugging-port=${CDP_PORT}`, '--enable-unsafe-extension-debugging',
    '--force-device-scale-factor=2', '--no-first-run', '--no-default-browser-check', '--disable-features=Translate', '--password-store=basic',
    '--window-position=0,0', '--window-size=1440,900', '--ignore-certificate-errors',
    `--host-resolver-rules=${HOSTS.map((h) => `MAP ${h} 127.0.0.1:${FP}`).join(', ')}`, 'about:blank',
  ], { env: { ...base, DISPLAY } })
  await until('Chrome DevTools', async () => (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).ok, 30_000, 500)
  {
    const b = await browserCdp()
    const r = await b.send('Extensions.loadUnpacked', { path: extDir })
    b.close()
    say(`extension loaded: ${r.id}`)
  }
  const bridge = await until('the extension connected over the relay (bridge v2)', async () => { const s = await api('/api/chromebridge'); return s.connected ? s : null }, 60_000, 1000)
  check('The extension connects through the app\'s relay and the network (bridge v2)', bridge.connected, `extension ${bridge.extensionVersion}`)

  // ---------- the checks ----------
  const watch = unlockWatcher()
  const sentOf = (site, what) => fixtures.sent.filter((s) => s.site === site && s.what === what).map((s) => s.value)
  const clicksOn = (site) => fixtures.clicks.filter((c) => c.site === site).map((c) => c.text)
  const lastUsed = async (it) => ((await api(`/api/passwords/${it.vault}/items`)).items || []).find((x) => x.id === it.id)?.lastUsedAt || 0
  const settings = (body) => api('/api/settings/personal', body)
  await settings({ autoSignIn: true }).catch(() => {})

  async function waitPrompt(tab, what, pred = (p) => p.shown && p.mode === 'prompt' && p.buttons.length, ms = 20_000) {
    return until(what, async () => { const p = await prompt(tab); return pred(p) ? p : null }, ms, 300)
  }

  // 1. GitHub (protected vault, TOTP): login page → POST → two-factor page. One unlock.
  {
    say('— GitHub: username and password, then the authenticator code (protected vault)')
    const before = watch.count()
    const usedBefore = await lastUsed(ITEMS.github)
    const tab = await openTab(at('github.com', '/login'))
    const p = await waitPrompt(tab, 'the GitHub prompt')
    check('GitHub: the prompt offers the protected vault\'s login (no username before an unlock)', p.texts.includes('GitHub') && p.texts.some((t) => /Work/.test(t)), p.texts.join(' | '))
    await shot(tab, 'live-chrome-1-github-prompt.png', [p.box])
    watch.shotNext('live-chrome-2-unlock-dialog.png')
    await click(tab, button(p, /^Sign in$/).x, button(p, /^Sign in$/).y)
    await until('GitHub signed in', () => tab.evaluate('!!document.getElementById("done")'), 45_000, 300)
    check('GitHub: username and password sent', sentOf('github', 'login')[0] === ITEMS.github.username && sentOf('github', 'password')[0] === ITEMS.github.password)
    check('GitHub: the authenticator code filled and sent on the two-factor page', codeFits(ITEMS.github.otp, sentOf('github', 'code')[0] || ''))
    check('GitHub: one unlock for the whole sign-in', watch.count() - before === 1, `${watch.count() - before} dialog(s)`)
    await until('lastUsedAt', async () => (await lastUsed(ITEMS.github)) > usedBefore, 10_000)
      .then(() => check('GitHub: lastUsedAt reaches the server', true), () => check('GitHub: lastUsedAt reaches the server', false))
    await tab.closeTab()
  }

  // 2. Google, first account (free vault, TOTP): identifier → password → totpPin in one page. Other options lists both
  //    accounts with their emails, the protected vault's too (learned at the GitHub unlock).
  {
    say('— Google: "Other options", then email → password → code')
    const before = watch.count()
    const usedBefore = await lastUsed(ITEMS.google1)
    const tab = await openTab(at('accounts.google.com', '/v3/signin/identifier'))
    let p = await waitPrompt(tab, 'the Google prompt')
    const other = button(p, /Other options/)
    await click(tab, other.x, other.y)
    p = await waitPrompt(tab, 'the list of logins', (x) => x.rows.length >= 2)
    const users = p.rows.map((r) => r.user)
    check('Google: "Other options" lists each account with its email', users.includes(ITEMS.google1.username), p.rows.map((r) => `${r.title}: ${r.user || '(none)'}`).join(' | '))
    check('Google: the protected vault\'s account shows its email too', users.includes(ITEMS.google2.username))
    await shot(tab, 'live-chrome-3-google-other-options.png', [(await prompt(tab)).box])
    const row = p.buttons.find((b) => b.cls.startsWith('r') && b.text.includes(ITEMS.google1.username))
    await click(tab, row.x, row.y)
    await until('Google: the password step', () => tab.evaluate('document.getElementById("app").dataset.step === "password"'), 30_000, 200)
    await sleep(300)
    await shot(tab, 'live-chrome-4-google-busy.png', [(await prompt(tab)).box])
    await until('Google signed in', () => tab.evaluate('!!document.getElementById("done")'), 45_000, 300)
    check('Google: email, password and code sent, each step by itself', sentOf('accounts.google.com', 'username')[0] === ITEMS.google1.username && sentOf('accounts.google.com', 'password')[0] === ITEMS.google1.password && codeFits(ITEMS.google1.otp, sentOf('accounts.google.com', 'code')[0] || ''))
    check('Google: one unlock for the whole sign-in', watch.count() - before === 1, `${watch.count() - before} dialog(s)`)
    await sleep(1500)
    check('Google: the status line goes after the last step', !(await prompt(tab)).shown, 'prompt gone on the signed-in page')
    check('Google: no "Create account" or "Try another way" pressed', !clicksOn('accounts.google.com').some((t) => /create|another|forgot/i.test(t)), clicksOn('accounts.google.com').join(', '))
    await until('lastUsedAt', async () => (await lastUsed(ITEMS.google1)) > usedBefore, 10_000)
      .then(() => check('Google: lastUsedAt reaches the server', true), () => check('Google: lastUsedAt reaches the server', false))
    await tab.closeTab()
  }

  // 3. Microsoft: email → password, then "Stay signed in?" is left alone.
  {
    say('— Microsoft: email → password, "Stay signed in?" never clicked')
    const before = watch.count()
    const tab = await openTab(at('login.microsoftonline.com', '/'))
    const p = await waitPrompt(tab, 'the Microsoft prompt')
    await click(tab, button(p, /^Sign in$/).x, button(p, /^Sign in$/).y)
    await until('Microsoft: "Stay signed in?"', () => tab.evaluate('document.getElementById("app").dataset.step === "kmsi"'), 45_000, 300)
    await sleep(4000)
    const step = await tab.evaluate('document.getElementById("app").dataset.step')
    check('Microsoft: email and password sent', sentOf('login.microsoftonline.com', 'username')[0] === ITEMS.microsoft.username && sentOf('login.microsoftonline.com', 'password')[0] === ITEMS.microsoft.password)
    check('Microsoft: "Stay signed in?" never clicked (neither Yes nor No)', step === 'kmsi' && !sentOf('login.microsoftonline.com', 'kmsi').length && !clicksOn('login.microsoftonline.com').some((t) => /^(Yes|No)$/.test(t)), `clicks: ${clicksOn('login.microsoftonline.com').join(', ')}`)
    check('Microsoft: one unlock for the whole sign-in', watch.count() - before === 1, `${watch.count() - before} dialog(s)`)
    const pr = await prompt(tab)
    check('Microsoft: no "Signing in…" left over "Stay signed in?"', !pr.shown, pr.texts.join(' | '))
    await shot(tab, 'live-chrome-5-microsoft-stay-signed-in.png', [await rectOf(tab, '.row')])
    await tab.closeTab()
  }

  // 4. Amazon: email page → POST → password page (a new page load). One unlock.
  {
    say('— Amazon: email → (new page) password')
    const before = watch.count()
    const tab = await openTab(at('www.amazon.com', '/ap/signin'))
    const p = await waitPrompt(tab, 'the Amazon prompt')
    await click(tab, button(p, /^Sign in$/).x, button(p, /^Sign in$/).y)
    await until('Amazon signed in', () => tab.evaluate('!!document.getElementById("done")'), 45_000, 300)
    check('Amazon: email and password sent across two page loads', sentOf('amazon', 'username')[0] === ITEMS.amazon.username && sentOf('amazon', 'password')[0] === ITEMS.amazon.password)
    check('Amazon: one unlock for the whole sign-in', watch.count() - before === 1, `${watch.count() - before} dialog(s)`)
    await tab.closeTab()
  }

  // 5. A code in six boxes.
  {
    say('— six boxes: one digit each')
    const before = watch.count()
    const tab = await openTab(at('verify.example.com', '/split/'))
    const p = await waitPrompt(tab, 'the code prompt')
    check('Six boxes: the prompt offers "Fill code"', !!button(p, /^Fill code$/), p.buttons.map((b) => b.text).join(', '))
    await click(tab, button(p, /^Fill code$/).x, button(p, /^Fill code$/).y)
    await until('the code sent', () => fixtures.sent.some((s) => s.site === 'split'), 45_000, 300)
    const code = sentOf('split', 'code')[0] || ''
    check('Six boxes: one digit per box, the code sent', /^\d{6}$/.test(code) && codeFits(ITEMS.verify.otp, code))
    check('Six boxes: one unlock', watch.count() - before === 1, `${watch.count() - before} dialog(s)`)
    await tab.closeTab()
  }

  // 6. Pages that get nothing, and a sign-in in a shadow root on the same site (it does get the prompt).
  {
    say('— sign-up, change password, newsletter: no prompt')
    for (const [p, name] of [['/signup', 'sign-up'], ['/change', 'change-password'], ['/newsletter', 'newsletter']]) {
      const tab = await openTab(at('pages.example.com', p))
      await sleep(3500)
      const pr = await prompt(tab)
      check(`No prompt on the ${name} page`, !pr.shown, pr.texts.join(' | '))
      if (name === 'sign-up') await shot(tab, 'live-chrome-6-signup-no-prompt.png', [await rectOf(tab, 'form')])
      await tab.closeTab()
    }
    const tab = await openTab(at('pages.example.com', '/shadow'))
    const pr = await waitPrompt(tab, 'the prompt on the shadow-root sign-in').catch(() => ({ shown: false, texts: [] }))
    check('The same site\'s sign-in (in a shadow root) does get the prompt', pr.shown && pr.texts.includes('Example Pages'), pr.texts.join(' | '))
    await tab.closeTab()
  }

  // 7. The switches, set in the web UI (Settings › Passwords and keys): off, the fields are filled and nothing is sent.
  {
    say('— the switches in the web UI')
    const ui = await openTab(`${BASE}/#/settings/passwords`)
    const sw = await until('the AutoFill switch', () => switchState(ui, 'Sign in automatically after filling'), 30_000, 500)
    check('Settings › Passwords and keys › AutoFill shows "Sign in automatically after filling", on', sw.on === true)
    await click(ui, sw.x, sw.y)
    await until('the switch off on the server', async () => (await api('/api/settings')).autoSignIn === false, 10_000, 300)
      .then(() => check('Switching it off in the web UI reaches the server', true), () => check('Switching it off in the web UI reaches the server', false))
    const swOff = await switchState(ui, 'Sign in automatically after filling')
    await shotClip(ui, 'live-chrome-7-settings-autofill-off.png', swOff.group, swOff)

    const n0 = fixtures.sent.length, c0 = fixtures.clicks.length
    const before = watch.count()
    const tab = await openTab(at('accounts.google.com', '/v3/signin/identifier'))
    const p = await waitPrompt(tab, 'the Google prompt (switch off)')
    await click(tab, button(p, /^Sign in$/).x, button(p, /^Sign in$/).y)
    await until('the email filled', () => tab.evaluate('document.getElementById("identifierId").value.length > 0'), 30_000, 300)
    await sleep(3000)
    const filled = await tab.evaluate('document.getElementById("identifierId").value')
    const newSent = fixtures.sent.slice(n0).filter((s) => s.site === 'accounts.google.com')
    const newClicks = fixtures.clicks.slice(c0).filter((c) => c.site === 'accounts.google.com')
    check('Switch off: the email is filled', filled === ITEMS.google1.username || filled === ITEMS.google2.username, filled ? 'filled' : 'empty')
    check('Switch off: nothing is sent, no button pressed', newSent.length === 0 && newClicks.length === 0 && (await tab.evaluate('document.getElementById("app").dataset.step')) === 'email', `${newSent.length} sent, clicks: ${newClicks.map((c) => c.text).join(', ')}`)
    // The same login on the same site within 90 s of its last yes (the Google sign-in above): no new question.
    check('Switch off: the same login within 90 s of its yes fills without a new unlock', watch.count() - before === 0, `${watch.count() - before} dialog(s)`)
    const after = await prompt(tab)
    check('Switch off: the prompt does not come back over the filled email', !after.shown, after.texts.join(' | '))
    await shot(tab, 'live-chrome-8-google-filled-not-sent.png', [await rectOf(tab, '#identifierId')])
    await tab.closeTab()
    // On again.
    const sw2 = await switchState(ui, 'Sign in automatically after filling')
    await click(ui, sw2.x, sw2.y)
    await until('the switch on again', async () => (await api('/api/settings')).autoSignIn !== false, 10_000, 300)

    // One login's "Don't sign in automatically" (the login's own view in the web UI): Amazon.
    await ui.evaluate(`(() => { location.hash = '#/settings/passwords'; return true })()`)
    await openItem(ui, 'Personal', 'Amazon')
    const own = await until('"Don\'t sign in automatically"', () => switchState(ui, "Don't sign in automatically"), 20_000, 500)
    await click(ui, own.x, own.y)
    await until('the login\'s switch on the server', async () => ((await api('/api/settings')).noAutoSignIn || []).includes(ITEMS.amazon.id), 10_000, 300)
      .then(() => check('"Don\'t sign in automatically" on one login (web UI) reaches the server', true), () => check('"Don\'t sign in automatically" on one login (web UI) reaches the server', false))
    const ownOn = await switchState(ui, "Don't sign in automatically")
    await shotClip(ui, 'live-chrome-9-login-dont-sign-in.png', ownOn.group, ownOn)
    const a0 = fixtures.sent.length, ac0 = fixtures.clicks.length
    const t2 = await openTab(at('www.amazon.com', '/ap/signin'))
    const p2 = await waitPrompt(t2, 'the Amazon prompt (login switch on)')
    await click(t2, button(p2, /^Sign in$/).x, button(p2, /^Sign in$/).y)
    await until('the Amazon email filled', () => t2.evaluate('document.getElementById("ap_email").value.length > 0'), 30_000, 300)
    await sleep(3000)
    check('"Don\'t sign in automatically": no prompt back over the filled email', !(await prompt(t2)).shown)
    check('"Don\'t sign in automatically": Amazon filled, nothing sent', (await t2.evaluate('document.getElementById("ap_email").value')) === ITEMS.amazon.username && fixtures.sent.slice(a0).filter((s) => s.site === 'amazon').length === 0 && fixtures.clicks.slice(ac0).filter((c) => c.site === 'www.amazon.com').length === 0)
    await t2.closeTab()
    const own2 = await switchState(ui, "Don't sign in automatically")
    await click(ui, own2.x, own2.y)
    await ui.closeTab()
  }

  // ---------- real sites ----------
  if (REAL) await realSites({ watch, vaults: { free: slugOf(personal), protected: slugOf(work) }, waitPrompt, lastUsed })
  else say('real sites skipped (--real)')
  await watch.stop()
}

/** The switch next to `label` in the web UI: {on, x, y, group: rect of its block}. */
async function switchState(tab, label) {
  return tab.evaluate(`(() => {
    const want = ${JSON.stringify(label)}
    const sw = [...document.querySelectorAll('[role=switch]')].find((s) => {
      if (s.getAttribute('aria-label') === want) return true
      const row = s.closest('.set-row, .pw-read, label, li, div')
      return row && row.textContent.includes(want)
    })
    if (!sw) return null
    sw.scrollIntoView({ block: 'center' })
    const r = sw.getBoundingClientRect()
    const g = (sw.closest('.set-group, section, .pw-read') || sw.parentElement).getBoundingClientRect()
    return { on: sw.getAttribute('aria-checked') === 'true' || sw.dataset.state === 'checked', x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width, h: r.height, group: { x: g.x, y: g.y, w: g.width, h: g.height } }
  })()`)
}
/** Opens a vault and one of its logins in Settings › Passwords and keys. */
async function openItem(tab, vault, title) {
  const clickText = async (text) => {
    const b = await until(`"${text}" in the web UI`, () => tab.evaluate(`(() => {
      const all = [...document.querySelectorAll('button, a, [role=button], li, .pw-row, div')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 2 && r.height > 2 && (e.innerText || '').split('\\n').map((x) => x.trim()).includes(${JSON.stringify(text)}) })
      all.sort((a, b) => a.getBoundingClientRect().width * a.getBoundingClientRect().height - b.getBoundingClientRect().width * b.getBoundingClientRect().height)
      const e = all[0]; if (!e) return null; e.scrollIntoView({ block: 'center' }); const r = e.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }
    })()`), 20_000, 500)
    await click(tab, b.x, b.y)
    await sleep(800)
  }
  await clickText(vault)
  await clickText(title)
}
/** A 2x screenshot of part of the web UI (`clip`, CSS pixels), with a red frame around `mark`. */
async function shotClip(tab, file, clip, mark) {
  // Room for the red frame, but not into the next block's text.
  const pad = 16, padY = 8
  const c = { x: Math.max(0, clip.x - pad), y: Math.max(0, clip.y - padY), width: clip.w + 2 * pad, height: clip.h + 2 * padY, scale: 1 }
  await tab.evaluate(`(() => { const d = document.createElement('div'); d.className = '__afl_mark'; Object.assign(d.style, { position: 'fixed', left: (${mark.x} - ${mark.w} / 2 - 6) + 'px', top: (${mark.y} - ${mark.h} / 2 - 6) + 'px', width: (${mark.w} + 12) + 'px', height: (${mark.h} + 12) + 'px', border: '3px solid #e00', borderRadius: '14px', zIndex: 2147483647, pointerEvents: 'none' }); document.body.append(d); return true })()`)
  const r = await tab.send('Page.captureScreenshot', { format: 'png', clip: c })
  await tab.evaluate(`(() => { document.querySelectorAll('.__afl_mark').forEach(e => e.remove()); return true })()`)
  fs.writeFileSync(path.join(SHOTS, file), Buffer.from(r.data, 'base64'))
  say(`screenshot ${path.join(SHOTS, file)}`)
}

/** The Electron of the repo's lockfile: node_modules/electron, else its zip in Electron's download cache, unpacked into W. */
function findElectron() {
  if (process.env.ELECTRON_BIN) return process.env.ELECTRON_BIN
  const d = path.join(ROOT, 'node_modules/electron')
  const dist = path.join(d, 'dist/electron')
  if (fs.existsSync(dist)) return dist
  const version = JSON.parse(fs.readFileSync(path.join(d, 'package.json'), 'utf8')).version
  const cache = path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), '.cache'), 'electron')
  const zip = fs.existsSync(cache) && fs.readdirSync(cache).map((h) => path.join(cache, h, `electron-v${version}-linux-x64.zip`)).find((z) => fs.existsSync(z))
  if (!zip) throw new Error(`No Electron ${version}: run pnpm install (or set ELECTRON_BIN).`)
  const out = path.join(W, 'electron')
  if (spawnSync('unzip', ['-q', zip, '-d', out]).status !== 0) throw new Error('unzip of Electron failed')
  return path.join(out, 'electron')
}

/** A self-signed certificate for the fixture hosts (Chrome runs with --ignore-certificate-errors). */
function makeCert() {
  const key = path.join(W, 'key.pem'), crt = path.join(W, 'cert.pem')
  const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=autofill-live', '-keyout', key, '-out', crt,
    '-addext', 'subjectAltName=DNS:accounts.google.com,DNS:login.microsoftonline.com,DNS:github.com,DNS:www.amazon.com,DNS:verify.example.com,DNS:pages.example.com'], { stdio: 'ignore' })
  if (r.status !== 0) throw new Error('openssl failed')
  return { key: fs.readFileSync(key), cert: fs.readFileSync(crt) }
}

// ---------- real sites (--real) ----------
// Free test accounts (one address per site, made for this test). Each one's login is read at run time
// from the key store: AFL_<KEY>_USER, AFL_<KEY>_PASSWORD and, with a code, AFL_<KEY>_TOTP. A site without them is
// skipped. `done`: the address once signed in. `vault`: which test vault the login goes into.
// Not here, and why (December 2026, from this server): GitHub (a captcha wall on every page from a server address),
// Atlassian, Dropbox, GitLab, TestPyPI, Docker (a captcha at sign-up).
const REAL_SITES = [
  // Calendly and Zapier ask a new computer (each run is a new Chrome profile) for a code they email: AutoFill sends the
  // email and the password by itself and leaves an emailed code to the person (only an authenticator's code is filled).
  // `trace`: the site's own sign-in requests, listed with their answers when a sign-in stops. `firstTryRefused`: Zapier
  // answers the first sign-in of a new computer with 401 and no message; a person presses Continue again, AutoFill sends
  // once (a second send of a refused password could lock the account), so here the check is that it sent.
  { name: 'Calendly', key: 'AFL_CALENDLY', vault: 'free', start: 'https://calendly.com/app/login', url: 'https://calendly.com/app/login', done: (u) => /^https:\/\/calendly\.com\/app\/(?!login)/.test(u), deviceCheck: /check your email for a verification code/i, trace: /\/api\/authentication\/lookup|\/users\/sessions/, steps: 'email → Continue → password → Continue' },
  { name: 'Zapier', key: 'AFL_ZAPIER', vault: 'free', start: 'https://zapier.com/app/login', url: 'https://zapier.com/app/login', done: (u) => /^https:\/\/zapier\.com\/(app|editor|webintent)\/(?!login)/.test(u), deviceCheck: /enter the code we emailed|confirm it's you/i, trace: /\/api\/v4\/account-discovery|\/api\/v3\/login/, firstTryRefused: /\/api\/v3\/login/, steps: 'email → Continue → password → Continue' },
  { name: 'Auth0', key: 'AFL_AUTH0', vault: 'protected', start: 'https://manage.auth0.com/', url: 'https://auth0.auth0.com/u/login', done: (u) => /^https:\/\/manage\.auth0\.com\/dashboard\//.test(u), steps: 'email → Continue → password → Continue → authenticator code → Continue' },
]
const CAPTCHA_RE = /verify (that )?you are (a )?human|i'?m not a robot|complete the captcha|solve the challenge/i
/** A bot check's widget the person would have to answer, shown in the page (its frame, also inside a shadow root, at
 *  least 40 px high): Cloudflare Turnstile ("Verify you are human"), a reCAPTCHA challenge, hCaptcha. An invisible
 *  check has no such frame. */
async function challengeShown(tab) {
  const { root } = await tab.send('DOM.getDocument', { depth: -1, pierce: true }).catch(() => ({ root: null }))
  const frames = []
  const walk = (n) => {
    if (!n) return
    if (n.nodeName === 'IFRAME') { const a = n.attributes || []; const src = a[a.indexOf('src') + 1] || ''; if (a.includes('src') && /challenges\.cloudflare\.com|recaptcha\/(api2|enterprise)\/bframe|hcaptcha\.com/.test(src)) frames.push(n) }
    for (const c of [...(n.children || []), ...(n.shadowRoots || []), ...(n.contentDocument ? [n.contentDocument] : [])]) walk(c)
  }
  walk(root)
  for (const f of frames) {
    const q = await tab.send('DOM.getBoxModel', { backendNodeId: f.backendNodeId }).catch(() => null)
    if (q && q.model.height >= 40) return true
  }
  return false
}
function secret(name) {
  // Two tries: the key store answers through the Dreamshift app on this computer, which can be busy for a moment.
  for (let i = 0; i < 2; i++) {
    const r = spawnSync('taskdesk', ['secret', 'get', name], { encoding: 'utf8', timeout: 60_000 })
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim()
    if (/^No key /m.test(r.stderr || '')) return '' // not stored: an optional one (_TOTP), or the site is skipped
    say(`key store: ${name} not read (${(r.stderr || r.error?.message || `exit ${r.status}`).trim().split('\n')[0].slice(0, 120)})`)
  }
  return ''
}
async function realSites({ watch, vaults, waitPrompt, lastUsed }) {
  let n = 10
  for (const s of REAL_SITES) {
    const user = secret(`${s.key}_USER`), password = secret(`${s.key}_PASSWORD`), otp = secret(`${s.key}_TOTP`)
    if (!user || !password) { say(`real site ${s.name}: skipped, no login in the key store (${s.key}_USER, ${s.key}_PASSWORD)`); continue }
    say(`— real site ${s.name}: ${s.steps}`)
    const it = { vault: vaults[s.vault] }
    it.id = (await api('/api/passwords/item', { slug: it.vault, kind: 'login', title: `${s.name} (test)`, urls: [s.url], username: user, password, ...(otp ? { otp } : {}) })).item.id
    const before = watch.count()
    const usedBefore = await lastUsed(it)
    const tab = await openTab(s.start).catch(async (e) => { check(`Real site ${s.name}: the sign-in page loads`, false, e.message); return null })
    if (!tab) continue
    try {
      const p = await waitPrompt(tab, `the ${s.name} prompt`, undefined, 30_000)
      check(`Real site ${s.name}: the prompt offers the login`, p.texts.some((t) => t.includes(`${s.name} (test)`)), p.texts.join(' | '))
      // The address line's place once the prompt's fade-in (it slides in) is over.
      await sleep(400)
      const still = await prompt(tab).catch(() => p)
      await shot(tab, `live-chrome-${n++}-real-${s.name.toLowerCase()}-prompt.png`, [still.box], { masks: still.userBoxes, hide: user.split('@')[0] })
      const b = button(still, /^Sign in$/)
      await click(tab, b.x, b.y)
      let url = '', device = false
      const ok = await until(`${s.name} signed in`, async () => {
        url = await tab.evaluate('location.href')
        device = !!s.deviceCheck && s.deviceCheck.test(await tab.evaluate('document.body.innerText'))
        return s.done(url) || device
      }, 90_000, 500).then(() => true, () => false)
      const pr = await prompt(tab).catch(() => ({ shown: false, texts: [] }))
      const reqs = s.trace ? await tab.evaluate(`JSON.stringify(performance.getEntriesByType('resource').filter((e) => ${s.trace}.test(e.name)).map((e) => new URL(e.name).pathname + ' ' + e.responseStatus))`).then(JSON.parse, () => []) : []
      const refused = !ok && s.firstTryRefused && reqs.some((r) => s.firstTryRefused.test(r) && / 401$/.test(r))
      // A captcha the site put up for this server (Auth0's Cloudflare check after a few runs from one address): skipped.
      const walled = !ok && !device && (CAPTCHA_RE.test(await tab.evaluate('document.body.innerText').catch(() => '')) || (await challengeShown(tab)))
      if (walled) {
        skip(`Real site ${s.name}: signed in by itself (${s.steps})`, `stopped on ${url.split('?')[0]}: the site asks to verify a human`)
      } else if (refused) {
        check(`Real site ${s.name}: email and password filled and sent by themselves (${s.steps}); the site refuses a new computer's first try`, true, reqs.join(', '))
      } else if (device) {
        check(`Real site ${s.name}: email and password sent by themselves (${s.steps}), up to the site's new-device email code`, ok)
        await sleep(2500)
        const codes = await tab.evaluate(`[...document.querySelectorAll('input')].filter((i) => i.offsetWidth && i.type !== 'hidden' && i.type !== 'checkbox').map((i) => i.value).join('')`)
        check(`Real site ${s.name}: the emailed code is left to the person (nothing filled, nothing sent)`, !codes, (await prompt(tab).catch(() => ({ texts: [] }))).texts.join(' | ') || 'no prompt')
      } else {
        check(`Real site ${s.name}: signed in by itself (${s.steps})`, ok, ok ? new URL(url).host + new URL(url).pathname.replace(/[0-9a-z]{12,}/gi, '…') : `stopped on ${url.split('?')[0]}${pr.shown ? `, the prompt says: ${pr.texts.join(' | ')}` : ''}${reqs.length ? `; the site's requests: ${reqs.join(', ')}` : ''}`)
      }
      check(`Real site ${s.name}: one unlock for the whole sign-in`, watch.count() - before === 1, `${watch.count() - before} dialog(s)`)
      await sleep(1500)
      const after = await prompt(tab).catch(() => ({ userBoxes: [] }))
      await shot(tab, `live-chrome-${n++}-real-${s.name.toLowerCase()}-${device ? 'email-code' : ok ? 'signed-in' : refused ? 'refused-first-try' : walled ? 'captcha' : 'stopped'}.png`, [after.box], { masks: after.userBoxes, hide: user.split('@')[0] })
      await until('lastUsedAt', async () => (await lastUsed(it)) > usedBefore, 10_000)
        .then(() => check(`Real site ${s.name}: lastUsedAt reaches the server`, true), () => check(`Real site ${s.name}: lastUsedAt reaches the server`, false))
    } catch (e) {
      check(`Real site ${s.name}`, false, e.message)
      await shot(tab, `live-chrome-${n++}-real-${s.name.toLowerCase()}-error.png`, [], { hide: user.split('@')[0] }).catch(() => {})
    }
    await tab.closeTab()
  }
}

// =====================================================================================================================
let failed = false
try {
  await main()
} catch (e) {
  failed = true
  say(`ERROR ${e.stack || e.message}`)
} finally {
  if (fixtures && KEEP) say(`fixtures on port ${fixtures.port}`)
  if (KEEP) {
    say(`--keep: left running in ${W}: ${leftovers(W).join(' ')}; stop with: node chrome-extension/test/autofill-live.mjs --stop ${W}`)
  } else {
    await fixtures?.close()
    await stopAll()
    // What the app started again by itself after the join, and helpers that outlive their parent.
    const rest = leftovers(W)
    if (rest.length) { await killAll(rest); say(`stopped ${rest.length} more process(es) of this run: ${rest.join(' ')}`) }
    fs.rmSync(W, { recursive: true, force: true })
  }
  const bad = results.filter((r) => !r.ok)
  console.log(`\n${results.length - bad.length}/${results.length} checks passed${bad.length ? `; failed: ${bad.map((r) => r.name).join('; ')}` : ''}${skipped.length ? `; skipped (the site's captcha): ${skipped.join('; ')}` : ''}`)
  process.exit(failed || bad.length || !results.length ? 1 : 0)
}
