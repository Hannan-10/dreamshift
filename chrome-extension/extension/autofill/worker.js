// AutoFill in the person's own Chrome, the service worker's end (docs/passwords.md "AutoFill in Chrome"). It keeps the
// sign-in of each tab (steps.js) and asks the unlocker for logins and values: the Dreamshift desktop app on this
// computer, on the same loopback port as its Chrome relay (electron/chromerelay.cjs, `/autofill/v1/<op>`, only for this
// extension's origin). The app opens the computer's own copy of the vault there, after Touch ID, Windows Hello or its
// confirmation (electron/autofill.cjs): the server never sees a value of this path, and a value goes only to the frame
// that asked for it.
//
// The app knows this Chrome by the bridge token it was connected with: `hello` gives a nonce, `session` takes
// HMAC(token, "taskdesk-autofill-v1|nonce|127.0.0.1:<port>") and the app has the server check it
// (POST /api/passwords/chrome-proof), so another program on this computer cannot ask the app for logins.
import { decide, justFilled, lastSent, onSite, rankRows, start, stepName, stepped, stepsOf, STUCK } from './steps.js'

const LABEL = 'taskdesk-autofill-v1'
// A page's rescans (the content script looks again as the page changes) share one list; a switch changed in Settings
// counts from the next page on.
const LIST_MS = 5_000

/** The answer to the app's nonce: HMAC-SHA256 with the bridge token, as hex (the server checks the same,
 *  server/routes/passwords.ts autofillProof). */
export async function autofillProof(token, nonce, hostPort) {
  const enc = new TextEncoder()
  const key = await crypto.subtle.importKey('raw', enc.encode(String(token)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(`${LABEL}|${nonce}|${hostPort}`))
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/** The app's address for AutoFill, from the relay address this Chrome was connected with; '' without a relay (a
 *  Dreamshift service on this computer only, without the desktop app: no unlocker here). */
export function unlockerBase(server) {
  const m = /^ws:\/\/127\.0\.0\.1:(\d{4,5})\/chromebridge\/v2$/.exec(String(server || '').trim())
  return m ? `http://127.0.0.1:${m[1]}/autofill/v1` : ''
}

export function createAutofill({ getCfg, now = () => Date.now(), fetchImpl = (...a) => fetch(...a), storage = chrome.storage.session }) {
  let sid = ''
  const lists = new Map() // tabId -> {url, at, list}
  const found = new Map() // tabId -> the rows of the last search (a pick from them)

  async function post(op, body) {
    const cfg = getCfg()
    const base = unlockerBase(cfg.server)
    if (!base || !cfg.token) throw Object.assign(new Error('No desktop app'), { code: 'none' })
    // text/plain: a simple request, so Chrome sends no preflight; the app reads JSON and checks the Origin.
    const r = await fetchImpl(`${base}/${op}`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: JSON.stringify({ ...body, ...(sid ? { sid } : {}) }) })
    const j = await r.json().catch(() => ({}))
    if (r.status === 401) throw Object.assign(new Error(j.error || 'session'), { code: 'session' })
    if (!r.ok) throw Object.assign(new Error(j.error || `The desktop app answered ${r.status}`), { code: 'app' })
    return j
  }
  async function session() {
    const cfg = getCfg()
    const port = /:(\d+)\//.exec(cfg.server)?.[1]
    const { nonce } = await post('hello', {})
    const proof = await autofillProof(cfg.token, nonce, `127.0.0.1:${port}`)
    const r = await post('session', { nonce, proof })
    sid = r.sid
    await storage.set({ afSid: sid })
  }
  async function call(op, body) {
    if (!sid) sid = (await storage.get('afSid')).afSid || ''
    if (!sid) await session()
    try {
      return await post(op, body)
    } catch (e) {
      if (e.code !== 'session') throw e
      sid = ''
      await session()
      return post(op, body)
    }
  }

  const flowsKey = 'afFlows'
  async function flows() { return (await storage.get(flowsKey))[flowsKey] || {} }
  async function setFlow(tab, f) {
    const all = await flows()
    if (f) all[tab] = f
    else delete all[tab]
    await storage.set({ [flowsKey]: all })
  }

  async function listFor(tab, url) {
    const c = lists.get(tab)
    if (c && c.url === url && now() - c.at < LIST_MS) return c.list
    const list = await call('list', { url })
    lists.set(tab, { url, at: now(), list })
    return list
  }

  const busyOf = (f, kind) => ({ row: f.row, text: kind === 'otp' ? 'Entering your verification code…' : 'Signing in…', steps: stepsOf(f.first, f.otp), now: stepName(kind) })
  const wantOf = (kind) => (kind === 'username' ? 'username' : kind === 'otp' ? 'code' : kind === 'password' ? 'password' : 'login')

  /** One message of a content script. `sender` is Chrome's (its tab, frame and URL), never the page's word. */
  async function onMessage(m, sender) {
    const tab = sender.tab?.id
    if (tab === undefined || !sender.url) return null
    let host = ''
    try { host = new URL(sender.url).hostname.toLowerCase() } catch { return null }
    const top = sender.frameId === 0
    const all = await flows()
    const f = all[tab] || null
    const t = now()

    if (m.op === 'page') {
      const d = decide(f, { kind: m.kind, host, account: m.account || '', authenticator: !!m.authenticator, top }, t)
      if (d.do === 'end') {
        await setFlow(tab, f ? { ...f, auto: false } : null)
        if (!m.kind) return { act: 'none' }
      }
      // A page with nothing to fill after the last step (Google's next page, Microsoft's "Stay signed in?"): `done`, so
      // the page drops the status line; the flow itself runs on until its time is up.
      if (d.do === 'wait') return { act: 'none', flow: true, ...(d.again ? { again: d.again } : {}), ...(!m.kind && lastSent(f) ? { done: true } : {}) }
      if (d.do === 'stuck') {
        await setFlow(tab, { ...f, auto: false })
        return { act: 'notice', title: STUCK, detail: d.detail }
      }
      if (d.do === 'fill') {
        try {
          const r = await call('fill', { url: sender.url, vault: f.vault, id: f.id, want: d.want })
          return { act: 'fill', values: r.values || {}, submit: true, site: f.site, busy: busyOf(f, m.kind), flow: true }
        } catch (e) {
          await setFlow(tab, { ...f, auto: false })
          return { act: 'notice', title: STUCK, detail: e.code === 'none' ? 'Open the Dreamshift desktop app on this computer.' : e.message }
        }
      }
      if (!m.kind || m.kind === 'signup' || m.kind === 'change') return { act: 'none' }
      // Filled but not sent (switched off): the content script looks again right after the fill; the prompt stays away.
      if (justFilled(f, m.kind, sender.url, t)) return { act: 'none' }
      let list
      try { list = await listFor(tab, sender.url) } catch { return { act: 'none' } }
      let rows = (list.rows || []).filter((r) => r.suggested)
      if (m.kind === 'otp') rows = rows.filter((r) => r.otp)
      rows = rankRows(rows, f, host, t)
      if (!rows.length) return { act: 'none' }
      return { act: 'prompt', rows, site: list.site, mode: m.kind === 'otp' ? 'code' : 'login' }
    }

    if (m.op === 'search') {
      try {
        const r = await call('list', { url: sender.url, q: String(m.q || '').slice(0, 100) })
        found.set(tab, r.rows || [])
        return { rows: r.rows || [] }
      } catch { return { rows: [] } }
    }

    if (m.op === 'pick') {
      if (typeof m.vault !== 'string' || typeof m.id !== 'string') return null
      let list
      try { list = await listFor(tab, sender.url) } catch (e) { return { act: 'notice', title: STUCK, detail: e.code === 'none' ? 'Open the Dreamshift desktop app on this computer.' : e.message } }
      let row = (list.rows || []).find((r) => r.vault === m.vault && r.id === m.id)
      if (!row) row = (found.get(tab) || []).find((r) => r.vault === m.vault && r.id === m.id)
      if (!row) return { act: 'hide' }
      const auto = list.autoSignIn !== false && !row.noAuto && top
      try {
        const r = await call('fill', { url: sender.url, vault: row.vault, id: row.id, want: wantOf(m.kind), picked: true })
        const flow = start({ ...row, siteKey: list.site || host, user: r.account || row.user }, { kind: m.kind, host, now: t, auto })
        await setFlow(tab, flow)
        return { act: 'fill', values: r.values || {}, submit: auto, site: flow.site, busy: auto ? busyOf(flow, m.kind) : null, flow: auto }
      } catch (e) {
        return { act: 'notice', title: e.code === 'app' ? 'Not signed in' : STUCK, detail: e.code === 'none' ? 'Open the Dreamshift desktop app on this computer.' : e.message }
      }
    }

    if (m.op === 'did') {
      if (f && onSite(host, f.site)) {
        const g = stepped(f, String(m.kind), String(m.sent), t)
        const sent = m.sent === 'clicked' || m.sent === 'requested'
        await setFlow(tab, sent ? { ...g, held: null } : { ...g, held: { kind: String(m.kind), url: sender.url, at: t } })
      }
      return { ok: true }
    }
    if (m.op === 'stop') {
      if (f) await setFlow(tab, { ...f, auto: false })
      return { ok: true }
    }
    if (m.op === 'closed') return { ok: true }
    return null
  }

  return {
    onMessage,
    /** The tab is gone: its sign-in too. */
    forgetTab: (tab) => { lists.delete(tab); found.delete(tab); void setFlow(tab, null) },
    /** Another server or token: the app's session belongs to the old one. */
    reset: () => { sid = ''; lists.clear(); found.clear(); void storage.remove(['afSid', flowsKey]) },
  }
}
