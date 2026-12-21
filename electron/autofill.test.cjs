// AutoFill in the person's Chrome, the desktop app's unlocker (autofill.cjs, docs/passwords.md "AutoFill in Chrome"),
// against the server's own vaults (pwstore.ts sealing, pwautofill.ts rows, onepass.ts codes): a session only with the
// extension's proof, one yes per sign-in (90 s, same login and site), another site's login only by the person's pick,
// a free vault without a box here read by the server after the same yes, and the Mac's and Windows/Linux unlocks.
// Fake keys and passwords only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createECDH } = require('node:crypto');
const afh = require('./autofill.cjs');
const { createUserCache } = require('./autofillusers.cjs');
const dk = require('./devicekey.cjs');

const ORIGIN = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
const PORT = 40555;
const TOKEN = 'tdb_' + 'q'.repeat(40);
const PASSWORD = ['fake', 'chrome', 'pass', '3'].join('-');
const OTP = 'JBSWY3DPEHPK3PXP';
const P = 'erin';
const key = () => {
  const e = createECDH('prime256v1');
  e.generateKeys();
  return { pub: e.getPublicKey().toString('base64'), priv: e.getPrivateKey() };
};

let server; // the server's own modules, on a data folder of this test
test.before(async () => {
  process.env.TASKDESK_MODE = 'server';
  process.env.TASKDESK_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'td-autofill-'));
  process.env.TASKDESK_SECRETS_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'td-autofill-secrets-'));
  process.env.TASKDESK_LOGINS_KEY_FILE = path.join(process.env.TASKDESK_DATA, 'logins-key.json');
  fs.writeFileSync(
    path.join(process.env.TASKDESK_DATA, 'people.json'),
    JSON.stringify({ people: [{ id: P, name: 'Erin', logins: ['erin@example.com'], linuxUser: 'td-erin', admin: true, git: { name: 'Erin', email: 'erin@example.com' }, gateway: { port: 7400 }, accountOrder: [], allowAgentWake: 'no' }] }),
  );
  (await import('../server/people.ts')).reloadPeople();
  server = {
    sl: await import('../server/sitelogins.ts'),
    pw: await import('../server/pwstore.ts'),
    af: await import('../server/pwautofill.ts'),
    onepass: await import('../server/onepass.ts'),
  };
});

/** The person's server as the app reaches it: the three routes AutoFill uses, through JSON like the wire. */
function fakeServer(calls) {
  const wire = (v) => JSON.parse(JSON.stringify(v));
  return async (method, p, body) => {
    calls.push(p);
    const b = wire(body);
    if (p === '/api/passwords/autofill' && typeof b.users === 'string') return { status: 200, body: wire(server.af.autofillUsers(P, b.users)) };
    if (p === '/api/passwords/autofill') return { status: 200, body: wire(server.af.autofillRows(P, b.url, { kid: b.kid, q: b.q, item: b.item })) };
    if (p === '/api/passwords/chrome-proof') return server.af.checkAutofillProof(TOKEN, b.nonce, b.proof, b.port) ? { status: 200, body: { ok: true } } : { status: 403, body: { error: 'Not this Chrome.' } };
    if (p === '/api/passwords/reveal') return { status: 200, body: { secrets: wire(server.pw.revealItem(P, b.slug, b.id)) } };
    if (p === '/api/passwords/used') return { status: 200, body: { ok: true } };
    return { status: 404, body: {} };
  };
}

async function sessionOf(h, token = TOKEN) {
  const { body: hello } = await h.handle('hello', {}, ORIGIN);
  const r = await h.handle('session', { nonce: hello.nonce, proof: afh.autofillProof(token, hello.nonce, `127.0.0.1:${PORT}`) }, ORIGIN);
  return r;
}

test('the same field boxes and codes as the server', async () => {
  const k = key();
  assert.deepEqual(afh.fieldAad(P, 'v', 'i', 'password'), server.pw.fieldAad(P, 'v', 'i', 'password'));
  const t = afh.parseTotp(`otpauth://totp/x?secret=${OTP}&digits=8&period=60&algorithm=SHA256`);
  const at = 1_700_000_000_000;
  assert.equal(afh.totpCode(t, at), server.onepass.totpCode(server.onepass.parseTotp(`otpauth://totp/x?secret=${OTP}&digits=8&period=60&algorithm=SHA256`), at));
  assert.equal(afh.totpCode(afh.parseTotp(OTP), at), server.onepass.totpCode(server.onepass.parseTotp(OTP), at));
  assert.equal(afh.kidOf(k.pub), dk.keyCode(k.pub));
  assert.equal(afh.autofillProof(TOKEN, 'n'.repeat(32), '127.0.0.1:1234'), server.af.autofillProof(TOKEN, 'n'.repeat(32), '127.0.0.1:1234'));
});

test('a sign-in: session by proof, one yes for email, password and code on the same site, values only from this computer\'s key', async () => {
  const computer = key();
  server.sl.registerComputerKey(P, { publicKey: computer.pub, host: 'erins-laptop', node: 'node-laptop', platform: 'linux' });
  const vault = server.pw.createVault(P, { name: 'Bank', level: 'approval' });
  const free = server.pw.createVault(P, { name: 'Everyday', level: 'free' });
  const g = server.pw.putItem(P, vault.slug, { kind: 'login', title: 'Google', urls: ['https://accounts.google.com/'], username: 'erin@example.com', password: PASSWORD, otp: OTP });
  const other = server.pw.putItem(P, vault.slug, { kind: 'login', title: 'Shop', urls: ['https://shop.example/'], username: 'erin-shop', password: PASSWORD });

  let clock = 1_800_000_000_000;
  const calls = [];
  const asked = [];
  let answer = true;
  const h = afh.createAutofill({
    api: fakeServer(calls),
    unlock: async ({ title, person, boxes }) => {
      asked.push(title);
      if (!answer) return null;
      const out = {};
      for (const [slug, box] of Object.entries(boxes)) out[slug] = dk.open(computer.priv, computer.pub, box, dk.aadFor('keep', person, slug));
      return out;
    },
    kid: () => afh.kidOf(computer.pub),
    port: () => PORT,
    now: () => clock,
  });

  // No session: nothing.
  assert.equal((await h.handle('list', { url: 'https://accounts.google.com/' }, ORIGIN)).status, 401);
  assert.equal((await sessionOf(h, 'another-token')).status, 403, 'another Chrome\'s token');
  const { body: hello } = await h.handle('hello', {}, ORIGIN);
  assert.equal((await h.handle('session', { nonce: 'made-up-nonce-0000000000', proof: afh.autofillProof(TOKEN, hello.nonce, `127.0.0.1:${PORT}`) }, ORIGIN)).status, 401, 'a nonce the app never gave');
  const s = await sessionOf(h);
  assert.equal(s.status, 200);
  const sid = s.body.sid;
  assert.equal((await h.handle('list', { sid, url: 'https://accounts.google.com/' }, 'chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba')).status, 401, 'the session belongs to its extension');

  const list = await h.handle('list', { sid, url: 'https://accounts.google.com/v3/signin' }, ORIGIN);
  assert.equal(list.status, 200);
  assert.equal(list.body.site, 'google.com');
  assert.deepEqual(list.body.rows.map((r) => r.id), [g.id]);
  const shown = JSON.stringify(list.body);
  for (const hidden of ['fields', 'keep', 'publicKey', PASSWORD]) assert.ok(!shown.includes(hidden), `the extension never sees ${hidden}`);

  // Email step: the yes opens this computer's box; the value is the vault's.
  const u = await h.handle('fill', { sid, url: 'https://accounts.google.com/v3/signin/identifier', vault: vault.slug, id: g.id, want: 'username' }, ORIGIN);
  assert.equal(u.status, 200);
  assert.deepEqual(u.body.values, { account: 'erin@example.com', username: 'erin@example.com' });
  assert.equal(asked.length, 1);
  assert.match(asked[0], /google\.com/);
  // Password step, 30 s later: no second question.
  clock += 30_000;
  const pass = await h.handle('fill', { sid, url: 'https://accounts.google.com/v3/signin/challenge/pwd', vault: vault.slug, id: g.id, want: 'password' }, ORIGIN);
  assert.equal(pass.body.values.password, PASSWORD);
  assert.equal(asked.length, 1, 'one yes per sign-in');
  // Code step: computed here, the same code as the server's.
  clock += 30_000;
  const code = await h.handle('fill', { sid, url: 'https://accounts.google.com/v3/signin/challenge/totp', vault: vault.slug, id: g.id, want: 'code' }, ORIGIN);
  assert.equal(code.body.values.code, server.onepass.totpCode(server.onepass.parseTotp(OTP), clock));
  assert.ok(code.body.values.left > 0 && code.body.values.left <= 30);
  assert.equal(asked.length, 1);
  // 90 s after the last fill: asked again.
  clock += 91_000;
  await h.handle('fill', { sid, url: 'https://accounts.google.com/', vault: vault.slug, id: g.id, want: 'login' }, ORIGIN);
  assert.equal(asked.length, 2, 'the window ended');

  // Another site's login: never by an automatic step, only by the person's pick.
  const auto = await h.handle('fill', { sid, url: 'https://evil.example/login', vault: vault.slug, id: other.id, want: 'login' }, ORIGIN);
  assert.equal(auto.status, 403);
  assert.match(auto.body.error, /not for this site/);
  const picked = await h.handle('fill', { sid, url: 'https://evil.example/login', vault: vault.slug, id: other.id, want: 'login', picked: true }, ORIGIN);
  assert.equal(picked.status, 200);
  assert.equal(picked.body.values.username, 'erin-shop');
  assert.equal(asked.length, 3, 'its own question');

  // A no opens nothing.
  answer = false;
  clock += 200_000;
  const no = await h.handle('fill', { sid, url: 'https://accounts.google.com/', vault: vault.slug, id: g.id, want: 'password' }, ORIGIN);
  assert.equal(no.status, 403);
  assert.ok(!JSON.stringify(no.body).includes(PASSWORD));
  answer = true;

  // A code for a login without one: refused, nothing else said.
  const noCode = await h.handle('fill', { sid, url: 'https://shop.example/', vault: vault.slug, id: other.id, want: 'code' }, ORIGIN);
  assert.equal(noCode.status, 409);

  // Bad input.
  for (const bad of [{ vault: 'Bad Slug', id: g.id, want: 'login' }, { vault: vault.slug, id: 'x', want: 'login' }, { vault: vault.slug, id: g.id, want: 'notes' }]) assert.equal((await h.handle('fill', { sid, url: 'https://accounts.google.com/', ...bad }, ORIGIN)).status, 400);
  assert.equal((await h.handle('fill', { sid, url: 'javascript:alert(1)', vault: vault.slug, id: g.id, want: 'login' }, ORIGIN)).status, 400);

  // A free vault: with this computer's box, opened here; the server's reveal is not needed.
  const f = server.pw.putItem(P, free.slug, { kind: 'login', title: 'Forum', urls: ['https://forum.example/'], username: 'erin-forum', password: PASSWORD });
  calls.length = 0;
  const ff = await h.handle('fill', { sid, url: 'https://forum.example/', vault: free.slug, id: f.id, want: 'login' }, ORIGIN);
  assert.equal(ff.body.values.password, PASSWORD);
  assert.ok(!calls.includes('/api/passwords/reveal'));
});

test('a free vault without a box on this computer: the server reads it after the same yes here; a vault that asks needs the box', async () => {
  const none = key(); // a computer that is not set up: no box of any vault
  const free = server.pw.createVault(P, { name: 'Shared', level: 'free' });
  const it = server.pw.putItem(P, free.slug, { kind: 'login', title: 'Wiki', urls: ['https://wiki.example/'], username: 'erin-wiki', password: PASSWORD });
  const bank = server.pw.storedVaults(P).find((v) => v.level === 'approval');
  const b = server.pw.putItem(P, bank.slug, { kind: 'login', title: 'Card', urls: ['https://card.example/'], username: 'erin-card', password: PASSWORD });
  const calls = [];
  const boxes = [];
  const h = afh.createAutofill({ api: fakeServer(calls), unlock: async (a) => (boxes.push(a.boxes), {}), kid: () => afh.kidOf(none.pub), port: () => PORT });
  const { body } = await sessionOf(h);
  const r = await h.handle('fill', { sid: body.sid, url: 'https://wiki.example/', vault: free.slug, id: it.id, want: 'login' }, ORIGIN);
  assert.equal(r.status, 200);
  assert.equal(r.body.values.password, PASSWORD);
  assert.deepEqual(boxes, [{}], 'the yes was asked, nothing to open');
  assert.ok(calls.includes('/api/passwords/reveal'));
  const asks = await h.handle('fill', { sid: body.sid, url: 'https://card.example/', vault: bank.slug, id: b.id, want: 'login' }, ORIGIN);
  assert.equal(asks.status, 409);
  assert.match(asks.body.error, /not on this computer yet/);
});

test('the Mac: the Secure Enclave helper opens the keep boxes (open, purpose keep), or only asks (confirm)', async () => {
  const seen = [];
  const k = key();
  const box = dk.seal(k.pub, 'tdv_token', dk.aadFor('keep', P, 'bank'));
  const run = async (args, input) => {
    const req = JSON.parse(input);
    seen.push([args[0], req.purpose ?? null]);
    if (args[0] === 'confirm') return { ok: true };
    const tokens = {};
    for (const [slug, b] of Object.entries(req.sealed)) tokens[slug] = dk.open(k.priv, k.pub, b, dk.aadFor(req.purpose, req.person, slug));
    return { ok: true, tokens: { ...tokens, extra: 'not asked for' } };
  };
  const unlock = afh.helperUnlock(run);
  assert.deepEqual(await unlock({ title: 't', info: 'i', person: P, boxes: { bank: box } }), { bank: 'tdv_token' });
  assert.deepEqual(await unlock({ title: 't', info: 'i', person: P, boxes: {} }), {});
  assert.deepEqual(seen, [['open', 'keep'], ['confirm', null]]);
  assert.equal(await afh.helperUnlock(async () => ({ ok: false }))({ title: 't', info: 'i', person: P, boxes: { bank: box } }), null, 'Touch ID refused');
  assert.equal(await afh.helperUnlock(async () => ({ ok: false }))({ title: 't', info: 'i', person: P, boxes: {} }), null);
  assert.equal(await afh.helperUnlock(async () => Promise.reject(new Error('gone')))({ title: 't', info: 'i', person: P, boxes: {} }), null, 'no helper');
});

test('Windows and Linux: the device key opens only its own keep boxes after the yes (openKeep)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-autofill-device-'));
  const safeStorage = {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => 'gnome_libsecret',
    encryptString: (s) => Buffer.from(`enc:${Buffer.from(s).toString('hex')}`),
    decryptString: (b) => Buffer.from(b.toString().slice(4), 'hex').toString(),
  };
  const keyStore = dk.createKeyStore({ platform: 'linux', file: path.join(dir, 'device-key.json'), safeStorage });
  keyStore.ensure();
  const answers = [];
  const asked = [];
  const d = dk.createDevice({
    platform: 'linux',
    host: 'box',
    keyStore,
    presence: dk.createPresence({ platform: 'linux', dialog: async (o) => (asked.push(o), answers.shift() ?? false) }),
    pairFile: path.join(dir, 'device-pairing.json'),
  });
  const pub = d.publicKey();
  assert.ok(pub);
  const box = dk.seal(pub, 'tdv_mine', dk.aadFor('keep', P, 'bank'));
  answers.push(true);
  assert.deepEqual(await d.openKeep({ title: 'Sign in to google.com in Chrome?', info: 'i', person: P, boxes: { bank: box } }), { bank: 'tdv_mine' });
  assert.equal(asked[0].button, 'Sign in');
  answers.push(false);
  assert.equal(await d.openKeep({ title: 't', info: 'i', person: P, boxes: { bank: box } }), null, 'a no');
  answers.push(true);
  assert.deepEqual(await d.openKeep({ title: 't', info: 'i', person: P, boxes: {} }), {}, 'only the yes');
  answers.push(true);
  const release = dk.seal(pub, 'tdv_mine', dk.aadFor('release', P, 'bank'));
  assert.equal(await d.openKeep({ title: 't', info: 'i', person: P, boxes: { bank: release } }), null, 'a release box never opens as keep');
  answers.push(true);
  const another = dk.seal(key().pub, 'tdv_other', dk.aadFor('keep', P, 'bank'));
  assert.equal(await d.openKeep({ title: 't', info: 'i', person: P, boxes: { bank: another } }), null, 'another computer\'s box');
});

test('after one yes the picker names every account of that protected vault, from this computer\'s own cache only', async () => {
  const computer = key();
  server.sl.registerComputerKey(P, { publicKey: computer.pub, host: 'erins-desk', node: 'node-desk', platform: 'windows' });
  const vault = server.pw.createVault(P, { name: 'Office', level: 'approval' });
  const a = server.pw.putItem(P, vault.slug, { kind: 'login', title: 'Mail', urls: ['https://mail.example/'], username: 'erin@example.org', password: PASSWORD });
  const b = server.pw.putItem(P, vault.slug, { kind: 'login', title: 'Mail (team)', urls: ['https://mail.example/'], username: 'team@example.org', password: PASSWORD });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'td-afusers-'));
  const safe = { isEncryptionAvailable: () => true, encryptString: (x) => Buffer.from(x).reverse(), decryptString: (x) => Buffer.from(x).reverse().toString('utf8') };
  const users = createUserCache({ file: path.join(dir, 'u.bin'), safeStorage: safe });
  const calls = [];
  let asked = 0;
  const make = () => afh.createAutofill({
    api: fakeServer(calls),
    unlock: async ({ person, boxes }) => {
      asked++;
      const out = {};
      for (const [slug, box] of Object.entries(boxes)) out[slug] = dk.open(computer.priv, computer.pub, box, dk.aadFor('keep', person, slug));
      return out;
    },
    kid: () => afh.kidOf(computer.pub),
    port: () => PORT,
    users,
    server: () => 'http://127.0.0.1:5270',
  });
  let h = make();
  let { body: { sid } } = await sessionOf(h);
  const before = await h.handle('list', { sid, url: 'https://mail.example/' }, ORIGIN);
  assert.deepEqual(before.body.rows.map((r) => r.user), [null, null], 'sealed on the server: no account yet');
  assert.ok(!JSON.stringify(server.af.autofillUsers(P, vault.slug)).includes('example.org'), 'the server sends them sealed');
  await h.handle('fill', { sid, url: 'https://mail.example/', vault: vault.slug, id: a.id, want: 'username' }, ORIGIN);
  await h.learned();
  assert.equal(asked, 1);
  // A new app start (a new unlocker): the cache names both accounts, without a question.
  h = make();
  ({ body: { sid } } = await sessionOf(h));
  const after = await h.handle('list', { sid, url: 'https://mail.example/' }, ORIGIN);
  assert.deepEqual(after.body.rows.map((r) => r.user).sort(), ['erin@example.org', 'team@example.org']);
  assert.equal(asked, 1, 'no unlock for the names');
  assert.ok(!fs.readFileSync(path.join(dir, 'u.bin'), 'utf8').includes('example.org'), 'encrypted on disk');
  // Another server: nothing of it.
  const other = afh.createAutofill({ api: fakeServer([]), unlock: async () => null, kid: () => afh.kidOf(computer.pub), port: () => PORT, users, server: () => 'http://127.0.0.1:6000' });
  const { body: s2 } = await sessionOf(other);
  assert.deepEqual((await other.handle('list', { sid: s2.sid, url: 'https://mail.example/' }, ORIGIN)).body.rows.map((r) => r.user), [null, null]);
  void b;
  fs.rmSync(dir, { recursive: true, force: true });
});

test('Windows and Linux: after the unlock the app\'s window goes back as it was, Chrome stays in front (frontBack)', async () => {
  assert.equal(afh.backStep(null), null, 'no window');
  assert.equal(afh.backStep({ focused: true, visible: true, minimized: false }), null, 'the person was in the app: it stays');
  assert.equal(afh.backStep({ focused: false, visible: true, minimized: false }), 'blur', 'behind the browser: the focus goes back');
  assert.equal(afh.backStep({ focused: false, visible: false, minimized: true }), 'minimize', 'minimized (also counted as not visible)');
  assert.equal(afh.backStep({ focused: false, visible: false, minimized: false }), 'hide', 'in the tray');
  const fake = (state) => {
    const calls = [];
    const w = { ...state, isDestroyed: () => false, isFocused: () => state.focused, isVisible: () => state.visible, isMinimized: () => state.minimized };
    for (const k of ['blur', 'minimize', 'hide']) w[k] = () => calls.push(k);
    return { w, calls };
  };
  // The question brings the window forward (deviceFront) while it runs; afterwards it goes back, after an answer and after an error.
  for (const [state, want] of [[{ focused: false, visible: true, minimized: false }, ['blur']], [{ focused: false, visible: false, minimized: false }, ['hide']], [{ focused: true, visible: true, minimized: false }, []]]) {
    const { w, calls } = fake(state);
    const yes = afh.frontBack(() => w, async (a) => {
      Object.assign(state, { focused: true, visible: true });
      return { bank: a.title };
    });
    assert.deepEqual(await yes({ title: 't' }), { bank: 't' }, 'the unlock\'s answer comes through');
    assert.deepEqual(calls, want);
  }
  const { w, calls } = fake({ focused: false, visible: true, minimized: false });
  await assert.rejects(afh.frontBack(() => w, async () => {
    throw new Error('x');
  })({}), /x/);
  assert.deepEqual(calls, ['blur'], 'also after an error');
  assert.equal(await afh.frontBack(() => null, async () => null)({}), null, 'no window: nothing to do');
});
