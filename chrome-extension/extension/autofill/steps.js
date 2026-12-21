// The sign-in of one tab (docs/passwords.md "AutoFill in Chrome"), pure so node:test runs it
// (chrome-extension/test/steps.test.mjs). Keyguard's model: after the person picked a login, the same tab goes on by
// itself for 2 minutes on the same site, one step at a time (email → Next → password → Sign in → code → Verify), and
// stops when the person types or clicks, the site changes, a step comes back (a wrong password, a refused code) or
// the time is up.

export const FLOW_MS = 2 * 60_000
/** The login picked on a site stays first in the list of that tab for this long, also after the flow ended. */
export const REMEMBER_MS = 2 * 60_000
/** How long a step may still show after it was sent before it counts as refused. */
export const SETTLE_MS = 6000
export const STUCK = 'Go to the sign-in page to continue'

/** `host` is on `site` (a registrable domain) or is it. */
export function onSite(host, site) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '')
  const s = String(site || '').toLowerCase()
  return !!h && !!s && (h === s || h.endsWith(`.${s}`))
}

/** The steps a person sees in the status line; Code only for a login with a verification code in Dreamshift. */
export function stepsOf(kind, otp = true) {
  const all = kind === 'login' ? ['Sign in', 'Code'] : ['Email', 'Password', 'Code']
  return otp ? all : all.filter((s) => s !== 'Code')
}
export const stepName = (kind) => (kind === 'username' ? 'Email' : kind === 'otp' ? 'Code' : kind === 'login' ? 'Sign in' : 'Password')

/** A new sign-in after the person picked `row` on a page of `kind`. `auto`: it may send the steps by itself. */
export function start(row, { kind, host, now, auto }) {
  return { vault: row.vault, id: row.id, site: row.siteKey || row.domain || '', host, row: { title: row.title, user: row.user, site: row.site, vaultName: row.vaultName, otp: !!row.otp }, otp: !!row.otp, auto, stage: kind, did: [kind], first: kind, at: now, until: now + FLOW_MS, picked: now, user: row.user || '' }
}

/**
 * What to do on a page of a tab whose sign-in is `f` (or null). `page`: {kind, host, account, authenticator, top}.
 * Returns {do: 'fill', want: 'password'|'login'|'code'} (the next step, values from the unlocker),
 * {do: 'stuck', detail} (a notice, the flow ends), {do: 'end'} (the flow ends quietly), {do: 'wait'} (nothing yet,
 * the flow goes on), or {do: 'prompt'} (no flow here: offer the logins).
 */
export function decide(f, page, now) {
  if (!f || !f.auto) return { do: 'prompt' }
  if (now > f.until) return { do: 'end' }
  if (!onSite(page.host, f.site)) return { do: 'end' }
  if (!page.kind) return { do: 'wait' }
  if (page.kind === 'signup' || page.kind === 'change') return { do: 'end' }
  // Only the top frame goes on by itself (a frame of the same origin gets the prompt, never an automatic step).
  if (page.top === false) return { do: 'prompt' }
  const after = f.stage
  // The same step again: the site refused what was sent (or waits for something the person must do).
  if (page.kind === after || (page.kind === 'login' && after === 'password') || (page.kind === 'password' && after === 'login')) {
    // A page that has not moved on yet right after the click: look again in a moment.
    if (now - (f.sentAt || 0) < SETTLE_MS) return { do: 'wait', again: 2500 }
    return { do: 'stuck', detail: page.kind === 'otp' ? 'The site did not take the code.' : 'The site asked again: check the page.' }
  }
  if (page.kind === 'username') return { do: 'stuck', detail: 'The site went back to the first step.' }
  if (page.kind === 'password' || page.kind === 'login') {
    if (after !== 'username') return { do: 'stuck', detail: 'The site asks for the password again.' }
    // The account the page shows must be the one picked (Google's account chip, Microsoft's identity line).
    if (page.account && f.user && f.user.includes('@') && page.account !== f.user.toLowerCase()) return { do: 'stuck', detail: `The page shows ${page.account}, not ${f.user}.` }
    return { do: 'fill', want: page.kind === 'login' ? 'login' : 'password' }
  }
  if (page.kind === 'otp') {
    if (!f.otp) return { do: 'stuck', detail: 'This login has no verification code in Dreamshift: enter the code yourself.' }
    if (!page.authenticator) return { do: 'stuck', detail: 'The site asks for a code that did not come from an authenticator app: enter it yourself.' }
    return { do: 'fill', want: 'code' }
  }
  return { do: 'wait' }
}

/** The flow after a step was filled (and sent, or not). */
export function stepped(f, kind, sent, now) {
  if (!f) return f
  const g = { ...f, stage: kind, did: [...f.did, kind], sentAt: now }
  // Not sent (no button, another site): the person goes on; the login stays first in the list.
  if (sent !== 'clicked' && sent !== 'requested') g.auto = false
  // The code was the last step.
  if (kind === 'otp' || (kind === 'login' && !f.otp) || (kind === 'password' && !f.otp)) g.until = Math.min(g.until, now + 20_000)
  return g
}

/** The sign-in's last step was sent (the code, or the password of a login without one): the status line can go. */
export function lastSent(f) {
  if (!f) return false
  return f.did.includes('otp') || (!f.otp && f.did.length > 1 && (f.stage === 'password' || f.stage === 'login'))
}

/**
 * The page right after a fill that was not sent (the switch off, the login's own switch, a form to another site): the
 * prompt does not come back over the fields just filled. The next step (another kind of page) or another address gets
 * it again, and after FLOW_MS this page does too. `held` is set by the worker when it hears the step was not sent.
 */
export function justFilled(f, kind, url, now) {
  return !!f?.held && !!kind && f.held.kind === kind && f.held.url === url && now - f.held.at < FLOW_MS
}

/** Ranks the rows of a page: the login picked in this tab on the same site in the last 2 minutes first. */
export function rankRows(rows, remembered, host, now) {
  if (!remembered || now - remembered.picked > REMEMBER_MS || !onSite(host, remembered.site)) return rows
  const i = rows.findIndex((r) => r.vault === remembered.vault && r.id === remembered.id)
  if (i <= 0) return rows
  return [rows[i], ...rows.slice(0, i), ...rows.slice(i + 1)]
}
