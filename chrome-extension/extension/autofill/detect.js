// AutoFill in the person's own Chrome (docs/passwords.md "AutoFill in Chrome"): what a page asks for, and how a field
// is filled and a step sent. Pure DOM code, no extension APIs, so the tests run it in a plain page
// (chrome-extension/test/detect.test.mjs). A content script (classic, not a module): it puts one object on the content
// script's own global, `__dsAf`, which prompt.js and content.js use. The rules follow server/loginfill.ts FILL_FN (the
// agents' fill over CDP: the same field words, the same "only to https on the same site" rule for sending), plus open
// and closed shadow roots, Google's `totpPin`, split code boxes, sign-up and change-password forms, and the button
// words of the open-source managers (docs/passwords.md lists the sources).
;(() => {
  if (globalThis.__dsAf) return

  // ---------- words ----------

  // One-time codes: also TANs and German words (loginfill.ts), Google's `totpPin`, and "PIN" as a word of its own.
  const OTP_RE = /one-?time|otp|totp|2fa|mfa|two.?(factor|step)|verification.?code|security.?code|auth.*code|passcode|(^|[^a-z])pin([^a-z]|$)|^code$|(^|[^a-z])(sms|m|push|i|chip|photo)?tan([^a-z]|$)|best(ä|ae|a)tigungs.?code|sicherheits.?code|einmal.?(code|kennwort|passwort)|freischalt.?code|pr(ü|ue|u)f.?code|(^|[^a-z])enter.{0,20}code|\d.?digit.?code|code.?eingeben|app.?code/i
  // Codes that are no one-time code.
  const NOT_OTP_RE = /promo|coupon|voucher|gift.?(card|code)|referral|discount|postal|zip|post.?code|(country|area|calling|sort|invit\w*|activation|customer|cost.?cent\w*).?code|captcha|image|gutschein|rabatt|postleitzahl|plz|search|suche/i
  const USER_RE = /user|e-?mail|login|account|identifier|benutzer|anmelde|signin|sign.?in|phone.?or.?email|email.?or.?phone|loginfmt|session\[login\]/i
  const NOT_USER_RE = /search|suche|newsletter|subscribe|coupon|promo|query|first.?name|last.?name|vorname|nachname|company|firma|address|adresse|city|zip/i
  // A form that makes an account, or changes a password: never offered (1Password 8.12.50 fixed the same).
  const SIGNUP_RE = /sign.?up|create.{0,12}account|register|registr|join now|konto erstellen|neues konto|new account|get started/i
  const CHANGE_RE = /change.{0,12}password|update.{0,12}password|new password|passwort .ndern|neues passwort|reset.{0,12}password/i
  const NEWSLETTER_RE = /newsletter|subscribe|abonnieren|stay in touch|updates per e-?mail/i
  // Only codes from an authenticator app are filled by themselves (Keyguard's rule): a code sent by SMS or email, a
  // backup code or a setup page gets nothing, because a wrong code there counts as a failed try.
  const AUTHENTICATOR_RE = /authenticator|authentication app|auth(enticator)?.?app|totp|google authenticator|two-factor app|2fa app|one.?time.?pass(word|code) app|(otp|mfa|2fa|verification|authentication) application|authentifizierungs-?app|authenticator-app|code generator|codegenerator|app de autenticaci|application d.authentification/i
  const OTHER_CODE_RE = /\bsms\b|text message|texted|we sent|sent to|gesendet|per e-?mail|e-?mail(ed)? (you|to)|by e-?mail|by phone|phone call|anruf|backup|recovery|wiederherstell|set ?up|einrichten|scan (the |this )?qr|qr.?code|payment|zahlung|card|karte|cvc|cvv/i

  // Button words (Keyguard, KeePassXC, 1Password's release notes): a sign-in or next step, never one of these.
  const GO_WORDS = new Set(['signin', 'sign', 'login', 'log', 'logon', 'next', 'continue', 'submit', 'verify', 'confirm', 'done', 'ok', 'go', 'proceed', 'anmelden', 'einloggen', 'weiter', 'fortfahren', 'bestätigen', 'bestatigen', 'senden', 'suivant', 'connexion', 'continuer', 'siguiente', 'continuar', 'entrar', 'iniciar', 'avanti', 'accedi'])
  const NO_WORDS = new Set(['forgot', 'forgotten', 'reset', 'signup', 'register', 'create', 'cancel', 'back', 'close', 'show', 'hide', 'reveal', 'toggle', 'visibility', 'eye', 'clear', 'passkey', 'passkeys', 'security', 'google', 'apple', 'microsoft', 'facebook', 'github', 'sso', 'saml', 'delete', 'remove', 'deactivate', 'disable', 'change', 'update', 'save', 'pay', 'purchase', 'buy', 'order', 'transfer', 'send', 'sms', 'text', 'call', 'email', 'mail', 'resend', 'another', 'other', 'different', 'options', 'qr', 'fingerprint', 'face', 'stay', 'remember', 'trust', 'no', 'yes', 'skip', 'later', 'help', 'vergessen', 'zurück', 'zuruck', 'abbrechen', 'registrieren', 'ändern', 'andern', 'erneut', 'hilfe'])
  const NO_PHRASES = /sign.?up|create.?account|use.?(another|a different|your)|try.?another|other.?ways?|more.?ways|send.{0,12}code|code.{0,12}(by|via|per).{0,6}(sms|e-?mail|text|phone)|security.?key|with.?(google|apple|microsoft|facebook|github|passkey)/i

  // ---------- the page ----------

  /** Every element below `root`, also inside open shadow roots and closed ones the extension may see
   *  (chrome.dom.openOrClosedShadowRoot), in document order. */
  function walk(root, pick, out = [], depth = 0) {
    if (!root || depth > 30) return out
    const it = (root.ownerDocument || root).createTreeWalker(root, 1 /* NodeFilter.SHOW_ELEMENT */)
    let n = it.currentNode
    while (n) {
      if (n.nodeType === 1) {
        if (pick(n)) out.push(n)
        const sr = shadowOf(n)
        if (sr) walk(sr, pick, out, depth + 1)
      }
      n = it.nextNode()
    }
    return out
  }
  function shadowOf(el) {
    if (el.shadowRoot) return el.shadowRoot
    try { return globalThis.chrome?.dom?.openOrClosedShadowRoot?.(el) || null } catch { return null }
  }

  /** Seen by the person: has a size, not hidden, not see-through, not disabled or read-only. */
  function visible(el) {
    if (!el || !el.isConnected) return false
    const r = el.getBoundingClientRect()
    if (r.width < 2 || r.height < 2) return false
    for (let e = el, i = 0; e && e.nodeType === 1 && i < 25; e = e.parentElement || e.getRootNode?.().host, i++) {
      const s = getComputedStyle(e)
      if (s.display === 'none' || s.visibility === 'hidden' || s.visibility === 'collapse' || Number(s.opacity) < 0.1) return false
      if (e.getAttribute('aria-hidden') === 'true' && e === el) return false
    }
    return true
  }
  const typeable = (e) => visible(e) && !e.disabled && !e.readOnly
  const attr = (e, n) => e.getAttribute?.(n) || ''
  const auto = (e) => attr(e, 'autocomplete').toLowerCase().split(/\s+/)

  /** The words that describe a field: name, id, placeholder, aria, autocomplete, its labels. */
  function textOf(e) {
    const labels = [...(e.labels || [])].map((l) => l.textContent)
    const by = attr(e, 'aria-labelledby').split(/\s+/).filter(Boolean).map((id) => e.getRootNode?.().getElementById?.(id)?.textContent || '')
    return [e.name, e.id, attr(e, 'aria-label'), e.placeholder, attr(e, 'autocomplete'), attr(e, 'title'), attr(e, 'data-testid'), ...labels, ...by].join(' ').replace(/\s+/g, ' ')
  }
  const isOtpType = (e) => ['text', 'tel', 'number', ''].includes(e.type)
  function isOtp(e) {
    const a = auto(e)
    if (a.includes('one-time-code')) return true
    if (!isOtpType(e)) return false
    const t = textOf(e)
    return OTP_RE.test(t) && !NOT_OTP_RE.test(t)
  }
  function isUser(e) {
    if (!['email', 'text', 'tel', ''].includes(e.type)) return false
    const a = auto(e)
    if (a.includes('username') || a.includes('email') || a.includes('webauthn')) return !isOtp(e) || a.includes('username')
    if (isOtp(e)) return false
    const t = textOf(e)
    if (NOT_USER_RE.test(t)) return false
    return e.type === 'email' || USER_RE.test(t)
  }
  /** One box per character (a split code: 4 to 8 boxes side by side, one character each). */
  function splitBoxes(inputs) {
    const boxes = inputs.filter((e) => isOtpType(e) && (e.maxLength === 1 || (e.maxLength === -1 && /^\d$|\[0-9\]$/.test(attr(e, 'pattern')) && e.getBoundingClientRect().width < 70)))
    if (boxes.length < 4 || boxes.length > 8) return []
    // One group: the same parent chain within a few levels.
    const root = (e) => { let p = e; for (let i = 0; i < 3 && p.parentElement; i++) p = p.parentElement; return p }
    const r0 = root(boxes[0])
    return boxes.every((b) => r0.contains(b)) ? boxes : []
  }

  /** The block a field sits in: its form, else the nearest ancestor (across shadow hosts) that holds a button. */
  function blockOf(e) {
    if (e.form) return e.form
    let p = e
    for (let i = 0; i < 8; i++) {
      const up = p.parentElement || p.getRootNode?.().host
      if (!up) break
      p = up
      if (walk(p, (x) => x.matches?.('button, input[type=submit], [role=button]')).length) return p
    }
    return p.ownerDocument?.body || p
  }
  const blockText = (b) => {
    if (!b) return ''
    const hs = walk(b, (x) => /^(H1|H2|H3|LEGEND|LABEL|P|SPAN|DIV)$/.test(x.tagName) && x.childElementCount === 0 && visible(x)).slice(0, 60)
    return hs.map((x) => x.textContent).join(' ').replace(/\s+/g, ' ').slice(0, 4000)
  }
  /** The page's own headings and main text near the top: what the step is about. */
  function pageText(doc) {
    const hs = walk(doc.body || doc.documentElement, (x) => /^(H1|H2|H3|H4|LEGEND)$/.test(x.tagName) || (x.childElementCount === 0 && /^(P|SPAN|DIV|LABEL|STRONG|B)$/.test(x.tagName)))
      .filter(visible).slice(0, 120)
    return [doc.title || '', ...hs.map((x) => x.textContent)].join(' ').replace(/\s+/g, ' ').slice(0, 6000)
  }

  /** The account a later step shows (Google's chip, Microsoft's identity line): an email-like text near the field. */
  function shownAccount(doc, block) {
    const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/
    // The block first, then the page; any visible text, also next to a link ("erin@example.com Change").
    for (const root of [block, doc.body]) {
      if (!root) continue
      const it = (root.ownerDocument || doc).createTreeWalker(root, 4 /* NodeFilter.SHOW_TEXT */)
      for (let n = it.nextNode(), i = 0; n && i < 2000; n = it.nextNode(), i++) {
        const m = EMAIL.exec(n.nodeValue || '')
        if (m && n.parentElement && visible(n.parentElement)) return m[0].toLowerCase()
      }
    }
    return ''
  }

  /**
   * What the page asks for now. `kind`:
   *   'login'    username and password together
   *   'password' a password step (the username came before; `account` the one the page shows, if any)
   *   'username' the first step of a multi-step sign-in (Google, Microsoft, Amazon, Apple)
   *   'otp'      a one-time code (`split`: one box per digit; `authenticator`: the page asks for an app's code)
   *   'signup' / 'change'  an account is made or a password changed: never offered
   *   null       nothing to sign in
   */
  function scan(doc = document) {
    const inputs = walk(doc.documentElement, (e) => e.tagName === 'INPUT').filter((e) => !['hidden', 'submit', 'button', 'image', 'reset', 'file', 'checkbox', 'radio', 'search', 'range', 'color'].includes(e.type))
    const live = inputs.filter(typeable)
    const pws = live.filter((e) => e.type === 'password')
    const out = { kind: null, user: null, pass: null, otp: [], split: false, authenticator: false, account: '', block: null }
    if (pws.length) {
      const fresh = pws.filter((e) => auto(e).includes('new-password'))
      const current = pws.filter((e) => !auto(e).includes('new-password'))
      const block = blockOf(pws[0])
      const words = `${blockText(block)} ${doc.title || ''}`
      const btns = buttonsIn(block).map(wordsOf).join(' ')
      // A password to make or to change: two or more password fields, or one marked new-password with no current one.
      if (current.length && fresh.length) return { ...out, kind: 'change', block }
      if (pws.length >= 2) return { ...out, kind: CHANGE_RE.test(words) ? 'change' : 'signup', block }
      if (fresh.length && !current.length) return { ...out, kind: CHANGE_RE.test(words) ? 'change' : 'signup', block }
      if (CHANGE_RE.test(words) && !/sign.?in|log.?in|anmelden/i.test(btns)) return { ...out, kind: 'change', block }
      const pw = current[0]
      const users = live.filter(isUser)
      const before = users.filter((u) => u.compareDocumentPosition(pw) & 4)
      const user = (pw.form && users.find((u) => u.form === pw.form)) || before[before.length - 1] || null
      if (user && SIGNUP_RE.test(btns) && !/sign.?in|log.?in|anmelden/i.test(btns)) return { ...out, kind: 'signup', block }
      if (user) return { ...out, kind: 'login', user, pass: pw, block }
      return { ...out, kind: 'password', pass: pw, block, account: shownAccount(doc, block) }
    }
    const boxes = splitBoxes(live)
    const otps = boxes.length ? boxes : live.filter(isOtp)
    if (otps.length) {
      const block = blockOf(otps[0])
      const near = `${textOf(otps[0])} ${blockText(block)}`
      const all = `${near} ${pageText(doc)}`
      const authenticator = AUTHENTICATOR_RE.test(all) && !OTHER_CODE_RE.test(`${textOf(otps[0])} ${blockText(block)}`.replace(AUTHENTICATOR_RE, ''))
      return { ...out, kind: 'otp', otp: boxes.length ? boxes : [otps[0]], split: !!boxes.length, authenticator, block }
    }
    const users = live.filter(isUser)
    if (users.length) {
      const u = users[0]
      const block = blockOf(u)
      const words = `${blockText(block)} ${textOf(u)}`
      const btns = buttonsIn(block).map(wordsOf).join(' ')
      // A newsletter or contact box is no sign-in; a sign-up page with only an email field neither.
      if (NEWSLETTER_RE.test(words) && !/sign.?in|log.?in|anmelden/i.test(words)) return out
      if (SIGNUP_RE.test(btns) && !/sign.?in|log.?in|anmelden|next|weiter|continue/i.test(btns)) return { ...out, kind: 'signup', block }
      // Several text fields besides it (a contact or address form): no first step of a sign-in.
      const others = live.filter((e) => e !== u && ['text', 'email', 'tel', ''].includes(e.type) && blockOf(e) === block)
      if (others.length > 1) return out
      const a = auto(u)
      const strong = a.includes('username') || a.includes('webauthn') || /identifier|loginfmt|login|username|benutzer|anmelde|sign.?in/i.test(textOf(u)) || /sign.?in|log.?in|anmelden|einloggen/i.test(`${btns} ${pageText(doc)}`)
      if (!strong && !/next|continue|weiter|fortfahren/i.test(btns)) return out
      return { ...out, kind: 'username', user: u, block }
    }
    return out
  }

  // ---------- buttons ----------

  function buttonsIn(block) {
    if (!block) return []
    return walk(block, (x) => x.matches?.('button, input[type=submit], input[type=button], input[type=image], [role=button], a[role=button]')).filter(visible)
  }
  /** A button's words, split at spaces, dashes, underscores and camelCase ("identifierNext" → "identifier next"). */
  function wordsOf(b) {
    const raw = [b.textContent, b.value, attr(b, 'aria-label'), attr(b, 'title'), b.id, b.name, attr(b, 'data-testid'), attr(b, 'jsname') ? '' : ''].filter(Boolean).join(' ')
    return raw.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_\-./]+/g, ' ').replace(/\s+/g, ' ').trim().toLowerCase()
  }
  function refused(b) {
    const w = wordsOf(b)
    if (NO_PHRASES.test(w)) return true
    return w.split(' ').some((x) => NO_WORDS.has(x)) && !/^(sign in|log in|next|weiter|continue|verify|anmelden)$/.test((b.textContent || b.value || '').trim().toLowerCase())
  }
  const goes = (b) => { const w = wordsOf(b).split(' '); return w.some((x) => GO_WORDS.has(x)) || /sign.?in|log.?in/.test(wordsOf(b)) }

  /** The button that sends this step: a sign-in / next / verify button of the field's block that says none of the
   *  refused words; else its form's own submit button; else null (the caller uses form.requestSubmit()). */
  function submitButton(field, block = blockOf(field)) {
    const ok = buttonsIn(block).filter((b) => !refused(b))
    const isSubmit = (b) => (b.tagName === 'BUTTON' && (b.type === 'submit')) || (b.tagName === 'INPUT' && b.type === 'submit')
    // After the field in the page, nearest first.
    const after = (b) => field.compareDocumentPosition(b) & 4
    const rank = (b) => (goes(b) ? 0 : 2) + (isSubmit(b) ? 0 : 1) + (after(b) ? 0 : 3)
    const best = ok.filter((b) => goes(b) || isSubmit(b)).sort((a, b) => rank(a) - rank(b))[0]
    return best || null
  }

  /** Where the form sends its values: only https (or the person's own http address) on the page's own site, never
   *  another site (loginfill.ts's rule). `site` is the registrable domain the item is for. */
  function sendsHome(field, button, site) {
    const form = (button && button.form) || field.form
    const target = (button && attr(button, 'formaction')) || (form && attr(form, 'action')) || ''
    let dest = null
    try { dest = new URL(target || location.href, document.baseURI) } catch { dest = null }
    if (!dest) return false
    if (dest.protocol === 'javascript:') return true // a page that handles the click itself sends nowhere
    const h = dest.hostname.toLowerCase().replace(/\.$/, '')
    const here = location.hostname.toLowerCase().replace(/\.$/, '')
    const okProto = dest.protocol === 'https:' || (dest.protocol === 'http:' && isOwnAddress(h))
    const s = String(site || '').toLowerCase()
    return okProto && (h === here || (!!s && (h === s || h.endsWith(`.${s}`))))
  }

  /** localhost or a private address of the person's own network (http is allowed there only). */
  function isOwnAddress(h) {
    h = String(h || '').toLowerCase().replace(/^\[|\]$/g, '')
    if (h === 'localhost' || h.endsWith('.localhost') || h === '::1') return true
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h)
    if (!m) return /^f[cd][0-9a-f]{2}:/.test(h) || /^fe80:/.test(h)
    const [a, b] = [Number(m[1]), Number(m[2])]
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)
  }

  // ---------- filling ----------

  const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set
  /** Types `v` the way a page that listens to keys and input events (React, Vue, Angular) takes it in. */
  function put(e, v) {
    e.focus()
    e.dispatchEvent(new FocusEvent('focusin', { bubbles: true }))
    const key = v.slice(-1)
    e.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }))
    e.dispatchEvent(new KeyboardEvent('keypress', { key, bubbles: true, cancelable: true }))
    e.dispatchEvent(new InputEvent('beforeinput', { inputType: 'insertText', data: v, bubbles: true, cancelable: true }))
    valueSetter.call(e, v)
    e.dispatchEvent(new InputEvent('input', { inputType: 'insertText', data: v, bubbles: true }))
    e.dispatchEvent(new KeyboardEvent('keyup', { key, bubbles: true }))
    e.dispatchEvent(new Event('change', { bubbles: true }))
  }
  /** A code into one field, or one character per box (only when the boxes are exactly as many as the code). */
  function putCode(boxes, code) {
    if (boxes.length === 1 || boxes.length !== code.length) return put(boxes[0], code)
    // Many code widgets take a paste on the first box (Proton's order); then every box is checked and set.
    try {
      const dt = new DataTransfer()
      dt.setData('text/plain', code)
      boxes[0].focus()
      boxes[0].dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }))
    } catch { /* no paste support: set each box below */ }
    boxes.forEach((b, i) => { if (b.value !== code[i]) put(b, code[i]) })
  }

  const wait = (ms) => new Promise((r) => setTimeout(r, ms))
  /**
   * Before a step goes out: the tab is shown (up to 20 s; the app's unlock question can cover Chrome for a moment, and a
   * site's bot check runs only in a shown page), and a bot check that puts its token into the form by itself
   * (Cloudflare Turnstile, as on Auth0's sign-in) has done so (up to 10 s). Sent without the token, the site answers 400
   * and shows the step again. After the waits the step goes out as before.
   */
  async function ready(field) {
    for (let i = 0; document.visibilityState === 'hidden' && i < 200; i++) await wait(100)
    const token = () => (field.form || document).querySelector('input[name="cf-turnstile-response"]')
    for (let i = 0; token() && !token().value && i < 100; i++) await wait(100)
  }
  /**
   * Sends the step: the sign-in button's click, else form.requestSubmit() (which runs the page's checks and handlers),
   * never form.submit(). Waits 150 ms first (React takes in the values), then for the page (ready), and up to 1 s for a
   * disabled button to turn on.
   * Returns 'clicked', 'requested', 'elsewhere' (the form posts to another site: filled, not sent) or 'none'.
   */
  async function send(field, site) {
    await wait(150)
    await ready(field)
    const block = blockOf(field)
    let b = submitButton(field, block)
    for (let i = 0; b && (b.disabled || b.getAttribute('aria-disabled') === 'true') && i < 10; i++) { await wait(100); b = submitButton(field, block) }
    if (!sendsHome(field, b, site)) return 'elsewhere'
    if (b && !b.disabled) { b.click(); return 'clicked' }
    const form = field.form
    if (form && typeof form.requestSubmit === 'function') {
      // Only where Enter would send it too: one field to type in (Keyguard's rule for a form without a clear button).
      const typeIn = [...form.elements].filter((x) => x.tagName === 'INPUT' && typeable(x) && !['checkbox', 'radio', 'hidden', 'submit', 'button'].includes(x.type))
      if (typeIn.length <= 2) { form.requestSubmit(); return 'requested' }
    }
    return 'none'
  }

  globalThis.__dsAf = { scan, put, putCode, send, submitButton, sendsHome, isOwnAddress, visible, walk, wordsOf, refused, _re: { OTP_RE, NOT_OTP_RE, AUTHENTICATOR_RE, OTHER_CODE_RE } }
})()
