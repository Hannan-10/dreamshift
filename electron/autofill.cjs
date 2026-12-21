// AutoFill in the person's own Chrome, the unlocker (docs/passwords.md "AutoFill in Chrome"): the Dreamshift desktop
// app on this computer opens a login for the Dreamshift extension in Chrome, locally. Every platform the same way:
//
// - The extension reaches it on the app's Chrome relay port (chromerelay.cjs, `POST /autofill/v1/<op>`, only Origin
//   chrome-extension://…). Not through the server: the values never leave this computer, and no server sees them.
// - The extension proves it is the Chrome the person connected: `hello` gives a nonce, `session` takes the HMAC of it
//   with the extension's bridge token and this port, and the server checks it (POST /api/passwords/chrome-proof; the
//   server holds the token, the app never does). Another program on this computer, or another user of it, has no token.
// - `list` asks the server for the logins of the page (POST /api/passwords/autofill: ranked rows, each login's sealed
//   fields and this computer's own `keep` box of its vault, nothing readable).
// - `fill` opens one login: the computer's key opens its `keep` box of the vault after the person's yes (Mac: the
//   Secure Enclave helper with Touch ID, native/loginskey.swift `open` with purpose keep; Windows: the app's dialog and
//   Windows Hello where set up; Linux: the app's dialog, devicekey.cjs `openKeep`), the vault's key opens that item's
//   fields here, and a code is computed here. One yes per sign-in: the same login on the same site fills again without
//   asking for 90 s (email page → password page → code page), and nothing else does.
// - The usernames of a protected vault are sealed, so right after a yes opened a vault here the app opens the usernames
//   of all its logins (`{users: slug}`) into this computer's own encrypted cache (autofillusers.cjs): the next picker
//   names each account before any unlock. A free vault's usernames come from the server (it reads those anyway).
// - A free vault this computer has no `keep` box of: the server reads it (its key is there anyway, like login_fill),
//   after the same yes here.
//
// Pure apart from the calls it is given (server, unlock, clock); tested in autofill.test.cjs, also against the server's
// own pwstore.ts sealing and onepass.ts codes.
'use strict';

const { createECDH, createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { open, keyCode } = require('./devicekey.cjs');
const { t: L } = require('./i18n.cjs');

/** How long one yes opens the same login on the same site again (one sign-in: email, password, code). */
const WINDOW_MS = 90_000;
const NONCE_MS = 2 * 60_000;
const SESSION_MS = 12 * 60 * 60_000;
const LIST_MS = 60_000;
const OPS = new Set(['hello', 'session', 'list', 'fill']);
const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ID = /^[a-z0-9]{26}$/;

// ---------- the vault's key and its fields (the same as server/pwstore.ts) ----------

/** The person, vault and private key in a vault token (`tdv_<base64url JSON {p, v, k}>`), checked against the vault's
 *  public key. */
function keyOfToken(token, publicKey) {
  const t = String(token || '').trim();
  if (!t.startsWith('tdv_')) throw new Error('Not a Dreamshift vault token.');
  let c;
  try {
    c = JSON.parse(Buffer.from(t.slice(4), 'base64url').toString('utf8'));
  } catch {
    throw new Error('Not a Dreamshift vault token.');
  }
  if (!c || typeof c.p !== 'string' || typeof c.v !== 'string' || typeof c.k !== 'string') throw new Error('Not a Dreamshift vault token.');
  let priv = Buffer.from(c.k, 'base64url');
  // Tokens made before the padding may hold 31 bytes (node drops leading zero bytes).
  if (priv.length >= 28 && priv.length < 32) priv = Buffer.concat([Buffer.alloc(32 - priv.length), priv]);
  const e = createECDH('prime256v1');
  e.setPrivateKey(priv);
  if (e.getPublicKey().toString('base64') !== publicKey) throw new Error('This key does not open the vault.');
  return { person: c.p, vault: c.v, priv };
}
function fieldAad(person, vault, item, field) {
  for (const f of [person, vault, item]) if (/[\r\n]/.test(f)) throw new Error('A line break in a field name.');
  return Buffer.from(`taskdesk-pw/v1\n${person}\n${vault}\n${item}\n${field}`, 'utf8');
}

// ---------- one-time codes (the same as server/onepass.ts) ----------

function base32(s) {
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(s).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let val = 0;
  const out = [];
  for (const ch of clean) {
    const i = abc.indexOf(ch);
    if (i < 0) throw new Error('Not a base32 secret.');
    val = (val << 5) | i;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function parseTotp(v) {
  let secret = String(v).trim();
  let digits = 6;
  let period = 30;
  let algorithm = 'sha1';
  if (/^otpauth:\/\//i.test(secret)) {
    const u = new URL(secret);
    if (u.host.toLowerCase() !== 'totp') throw new Error('Only TOTP codes are supported.');
    secret = u.searchParams.get('secret') ?? '';
    digits = Number(u.searchParams.get('digits') ?? 6) || 6;
    period = Number(u.searchParams.get('period') ?? 30) || 30;
    const a = (u.searchParams.get('algorithm') ?? 'SHA1').toLowerCase();
    algorithm = a === 'sha256' ? 'sha256' : a === 'sha512' ? 'sha512' : 'sha1';
  }
  if (digits < 6 || digits > 10 || period < 10 || period > 300) throw new Error('Unusual TOTP settings.');
  const key = base32(secret);
  if (key.length < 10) throw new Error('TOTP secret too short.');
  return { secret: key, digits, period, algorithm };
}
function totpCode(t, now) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / t.period)));
  const h = createHmac(t.algorithm, t.secret).update(msg).digest();
  const o = h[h.length - 1] & 0x0f;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 10 ** t.digits).padStart(t.digits, '0');
}
const totpLeft = (t, now) => t.period - (Math.floor(now / 1000) % t.period);

// ---------- the extension's proof ----------

/** HMAC-SHA256 with the bridge token over the nonce and the port (chrome-extension/extension/autofill/worker.js). */
const autofillProof = (token, nonce, hostPort) => createHmac('sha256', String(token)).update(`taskdesk-autofill-v1|${nonce}|${hostPort}`).digest('hex');

const hostOf = (u) => {
  try {
    const x = new URL(String(u));
    return x.protocol === 'https:' || x.protocol === 'http:' ? x.hostname.toLowerCase() : '';
  } catch {
    return '';
  }
};

/**
 * The unlocker. `api(method, path, body)` calls the person's server (the app's own requests over the Dreamshift
 * network) and resolves {status, body}; `unlock({title, info, person, boxes})` asks the person and opens the `keep`
 * boxes ({slug: box}) with this computer's key, resolving {slug: token} on a yes (an empty object when no box was
 * given) and null on a no; `kid()` names this computer's key (keyCode of its public key) or null; `port()` the relay's.
 */
function createAutofill({ api, unlock, kid, port, users = null, server = () => '', now = () => Date.now(), log = () => {} }) {
  // `users` (autofillusers.cjs): this computer's own cache of the protected vaults' usernames, filled after each yes,
  // for the scope of this server, person and key.
  const scopeOf = (person) => `${server()}|${person}|${kid() || ''}`;
  const nameOf = (person, row) => row.user || users?.name(scopeOf(person), row.vault, row.id) || null;
  const nonces = new Map(); // nonce -> at
  const sessions = new Map(); // sid -> {at, origin}
  const opened = new Map(); // `${vault}/${id}|${site}` -> {token|null (a free vault read by the server), until}
  const lists = new Map(); // `${url}|${q}` -> {at, list}
  let asking = null;

  const sweep = () => {
    const t = now();
    for (const [k, at] of nonces) if (t - at > NONCE_MS) nonces.delete(k);
    for (const [k, s] of sessions) if (t - s.at > SESSION_MS) sessions.delete(k);
    for (const [k, o] of opened) if (t > o.until) opened.delete(k);
    for (const [k, l] of lists) if (t - l.at > LIST_MS) lists.delete(k);
  };

  /** The page's logins from the server (`q`: also those whose title, site or username has it; `item`: also that one).
   *  `fresh`: asked again (a page's prompt: the switches and logins as they are now); a fill's steps use the last one. */
  async function listOf(url, q = '', item = null, fresh = false) {
    const key = `${url}|${q}|${item ? `${item.vault}/${item.id}` : ''}`;
    const c = lists.get(key);
    if (!fresh && c && now() - c.at < LIST_MS) return c.list;
    const r = await api('POST', '/api/passwords/autofill', { url, kid: kid(), ...(q ? { q } : {}), ...(item ? { item } : {}) });
    if (r.status !== 200) throw Object.assign(new Error(r.body?.error || `The server answered ${r.status}.`), { status: 502 });
    lists.set(key, { at: now(), list: r.body });
    return r.body;
  }
  /** What the extension sees of the list: no sealed boxes, no keys. */
  const shown = (l) => ({ site: l.site, autoSignIn: l.autoSignIn !== false, rows: (l.rows || []).map(({ fields, keep, publicKey, level, ...row }) => ({ ...row, user: nameOf(l.person, row) })) });

  /** Right after the person's yes opened `vault` here: the usernames of all its logins into this computer's cache. */
  async function learn(person, vault, token) {
    if (!users) return;
    try {
      const r = await api('POST', '/api/passwords/autofill', { users: vault });
      if (r.status !== 200 || !r.body?.publicKey || !Array.isArray(r.body.users)) return;
      const k = keyOfToken(token, r.body.publicKey);
      if (k.vault !== vault || k.person !== person) return;
      const names = {};
      for (const u of r.body.users) {
        if (!u || !ID.test(String(u.id))) continue;
        try {
          names[u.id] = open(k.priv, r.body.publicKey, u.username, fieldAad(person, vault, u.id, 'username'));
        } catch {}
      }
      users.learn(scopeOf(person), vault, names);
    } catch (e) {
      log(`usernames of ${vault} not kept: ${e.message}`);
    }
  }
  let learning = Promise.resolve();

  /** One request of the extension. Resolves {status, body}. */
  async function handle(op, body, origin) {
    sweep();
    if (!OPS.has(op)) return { status: 404, body: { error: 'Not found' } };
    if (op === 'hello') {
      const nonce = randomBytes(24).toString('base64url');
      nonces.set(nonce, now());
      return { status: 200, body: { nonce } };
    }
    if (op === 'session') {
      const nonce = String(body?.nonce || '');
      const proof = String(body?.proof || '');
      if (!nonces.has(nonce) || !/^[0-9a-f]{64}$/.test(proof)) return { status: 401, body: { error: 'Start again.' } };
      nonces.delete(nonce);
      const r = await api('POST', '/api/passwords/chrome-proof', { nonce, proof, port: port() }).catch((e) => ({ status: 502, body: { error: e.message } }));
      if (r.status !== 200 || r.body?.ok !== true) {
        log(`session refused: ${r.body?.error || r.status}`);
        return { status: 403, body: { error: r.body?.error || 'Dreamshift does not know this Chrome: connect it again (Settings › Agent browser › Your Chrome).' } };
      }
      const sid = randomBytes(24).toString('base64url');
      sessions.set(sid, { at: now(), origin });
      return { status: 200, body: { sid } };
    }
    const s = sessions.get(String(body?.sid || ''));
    if (!s || s.origin !== origin) return { status: 401, body: { error: 'No session.' } };
    const url = String(body?.url || '');
    const host = hostOf(url);
    if (!host) return { status: 400, body: { error: 'No page address.' } };
    try {
      if (op === 'list') return { status: 200, body: shown(await listOf(url, typeof body.q === 'string' ? body.q.slice(0, 100) : '', null, true)) };
      return await fill(url, body);
    } catch (e) {
      return { status: e.status || 500, body: { error: e.message } };
    }
  }

  async function fill(url, body) {
    const vault = String(body.vault || '');
    const id = String(body.id || '');
    const want = String(body.want || '');
    if (!SLUG.test(vault) || !ID.test(id) || !['username', 'password', 'login', 'code'].includes(want)) return { status: 400, body: { error: 'Bad request.' } };
    let list = await listOf(url);
    let row = list.rows.find((r) => r.vault === vault && r.id === id);
    if (!row) {
      list = await listOf(url, '', { vault, id });
      row = list.rows.find((r) => r.vault === vault && r.id === id);
    }
    if (!row) return { status: 404, body: { error: 'This login is not in Dreamshift any more.' } };
    // Only a login made for this site (its own address, a subdomain, the same registrable domain): another site's
    // login only by the person's own pick from the list (`picked`), never by an automatic step.
    if (!row.suggested && body.picked !== true) return { status: 403, body: { error: 'This login is not for this site.' } };
    const key = `${vault}/${id}|${list.site}`;
    let o = opened.get(key);
    if (!o || now() > o.until) {
      o = await ask(row, list);
      if (!o) return { status: 403, body: { error: 'Not approved on this computer.' } };
    }
    o.until = now() + WINDOW_MS;
    opened.set(key, o);
    const values = await valuesOf(row, list, o, want);
    // Used now: the phones and the web rank it first next time (G8, the server's use tracking).
    void api('POST', '/api/passwords/used', { slug: vault, id }).catch(() => {});
    return { status: 200, body: { values, account: values.account || nameOf(list.person, row) || '' } };
  }

  /** The person's yes and this computer's key: the vault's token (or null for a free vault the server reads). */
  async function ask(row, list) {
    // One question at a time: a second fill waits for the first answer (a double click asks once).
    while (asking) await asking.catch(() => {});
    let done;
    asking = new Promise((r) => (done = r));
    try {
      const k = `${row.vault}/${row.id}|${list.site}`;
      const again = opened.get(k);
      if (again && now() <= again.until) return again;
      const title = L('Sign in to {site} in Chrome?', { site: list.site || 'this site' });
      const user = nameOf(list.person, row);
      const info = L('Dreamshift fills {login} from {vault}. One yes covers this sign-in: the email, password and code steps of the next 90 seconds.', { login: user ? `${row.title} (${user})` : row.title, vault: row.vaultName });
      if (row.keep) {
        const tokens = await unlock({ title, info, person: list.person, boxes: { [row.vault]: row.keep } });
        if (!tokens || !tokens[row.vault]) return null;
        learning = learn(list.person, row.vault, tokens[row.vault]);
        return { token: tokens[row.vault], until: 0 };
      }
      if (row.level !== 'free') throw Object.assign(new Error(`${row.vaultName} is not on this computer yet: set it up in Settings › Passwords and keys › Your devices.`), { status: 409 });
      const yes = await unlock({ title, info, person: list.person, boxes: {} });
      return yes ? { token: null, until: 0 } : null;
    } finally {
      asking = null;
      done();
    }
  }

  async function valuesOf(row, list, o, want) {
    let secrets;
    if (o.token) {
      const k = keyOfToken(o.token, row.publicKey);
      if (k.vault !== row.vault || k.person !== list.person) throw new Error('This key belongs to another vault.');
      secrets = {};
      for (const f of ['username', 'password', 'otp']) {
        const box = row.fields?.[f];
        if (box) secrets[f] = open(k.priv, row.publicKey, box, fieldAad(list.person, row.vault, row.id, f));
      }
    } else {
      const r = await api('POST', '/api/passwords/reveal', { slug: row.vault, id: row.id });
      if (r.status !== 200) throw new Error(r.body?.error || 'The server could not read this login.');
      secrets = r.body.secrets || {};
    }
    const out = { account: secrets.username ?? '' };
    if (want === 'username' || want === 'login') out.username = secrets.username ?? '';
    if (want === 'password' || want === 'login') out.password = secrets.password ?? '';
    if (want === 'code') {
      if (!secrets.otp) throw Object.assign(new Error('This login has no verification code.'), { status: 409 });
      const t = parseTotp(secrets.otp);
      const at = now();
      out.code = totpCode(t, at);
      out.left = totpLeft(t, at);
    }
    return out;
  }

  return { handle, learned: () => learning, _state: () => ({ sessions: sessions.size, opened: [...opened.keys()] }) };
}

/**
 * The Mac's unlock: the Secure Enclave helper of the service (native/loginskey.swift, the same file and key the Mac's
 * approvals use, server/loginsmac.ts). `open` with purpose `keep` asks Touch ID and opens this Mac's own boxes;
 * `confirm` only asks (a free vault without a box here). `run(args, input)` starts the helper and resolves its first JSON
 * line (main.cjs spawns it; tests give a double).
 */
function helperUnlock(run) {
  return async ({ title, info, person, boxes }) => {
    const sealed = boxes || {};
    if (!Object.keys(sealed).length) {
      const r = await run(['confirm'], JSON.stringify({ title, info })).catch(() => null);
      return r?.ok === true ? {} : null;
    }
    const r = await run(['open'], JSON.stringify({ title, info, person, purpose: 'keep', sealed })).catch(() => null);
    if (r?.ok !== true || !r.tokens || typeof r.tokens !== 'object') return null;
    const out = {};
    for (const slug of Object.keys(sealed)) if (typeof r.tokens[slug] === 'string') out[slug] = r.tokens[slug];
    return out;
  };
}

/**
 * Windows and Linux: the unlock's question brings the app's window to the front (main.cjs deviceFront), above the
 * Chrome the person signs in with. After the answer the windows go back as they were: a window that had the focus
 * stays, a hidden one hides again, a minimized one minimizes, one behind the browser gives the focus back (blur: Windows
 * activates the next window, X11 lowers it). Without it the app's window stayed over Chrome, the person had to go back
 * to the browser, and Chrome counted the covered tab as hidden, where a site's next sign-in step does not render
 * (seen on Calendly and Auth0). `win`: the BrowserWindow or null. Resolves what `unlock(a)` resolves.
 */
function frontBack(win, unlock) {
  return async (a) => {
    const w = win();
    const was = w && !w.isDestroyed() ? { focused: w.isFocused(), visible: w.isVisible(), minimized: w.isMinimized() } : null;
    try {
      return await unlock(a);
    } finally {
      const now = win();
      const act = backStep(was);
      if (act && now && now === w && !now.isDestroyed()) {
        try {
          now[act]();
        } catch {}
      }
    }
  };
}
/** What puts the app's window back after a question: null (it had the focus, or no window), 'hide', 'minimize' or 'blur'. Pure. */
function backStep(was) {
  if (!was || was.focused) return null;
  if (was.minimized) return 'minimize';
  if (!was.visible) return 'hide';
  return 'blur';
}

/** This computer's key's code (the `kid` of its boxes) from its public key, or null. */
const kidOf = (publicKey) => (publicKey ? keyCode(publicKey) : null);

module.exports = { WINDOW_MS, createAutofill, helperUnlock, frontBack, backStep, autofillProof, keyOfToken, fieldAad, parseTotp, totpCode, kidOf, timingSafeEqual };
