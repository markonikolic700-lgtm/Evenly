'use strict';
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error('Nedostaje DATABASE_URL.'); process.exit(1); }
const pool = new Pool({ connectionString: DATABASE_URL, max: 8 });
const q = (text, params) => pool.query(text, params);

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, name_key TEXT NOT NULL UNIQUE,
  salt TEXT NOT NULL, hash TEXT NOT NULL, created BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, created BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS people (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, user_id TEXT UNIQUE REFERENCES users(id) ON DELETE SET NULL,
  created_by TEXT, created BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS groups (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, cur TEXT NOT NULL, direct BOOLEAN NOT NULL DEFAULT FALSE,
  invite TEXT UNIQUE, created BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS group_members (
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  person_id TEXT NOT NULL REFERENCES people(id) ON DELETE CASCADE, PRIMARY KEY (group_id, person_id));
CREATE TABLE IF NOT EXISTS expenses (
  id TEXT PRIMARY KEY, group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  data JSONB NOT NULL, created BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS expenses_group ON expenses(group_id);
`;

const rid = (n = 9) => crypto.randomBytes(n).toString('base64url');
const hashToken = t => crypto.createHash('sha256').update(t).digest('hex');
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, (e, k) => e ? rej(e) : res(k.toString('hex'))));
const keyOf = n => n.trim().toLowerCase().replace(/\s+/g, ' ');
const cleanName = n => String(n || '').trim().replace(/\s+/g, ' ').slice(0, 40);
const ID_RE = /^[A-Za-z0-9_-]{1,40}$/;
const CUR_RE = /^[A-Z]{3}$/;

class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const bad = (msg) => new HttpError(400, msg);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '64kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// ---- rate limit for sign-in attempts (in memory) ----
const attempts = new Map();
function limited(key) {
  const now = Date.now(), a = (attempts.get(key) || []).filter(t => now - t < 10 * 60 * 1000);
  attempts.set(key, a);
  return a.length >= 10;
}
function noteAttempt(key) { const a = attempts.get(key) || []; a.push(Date.now()); attempts.set(key, a); }
setInterval(() => { const now = Date.now(); for (const [k, a] of attempts) if (!a.some(t => now - t < 600000)) attempts.delete(k); }, 600000).unref();

async function newSession(userId) {
  const token = rid(32);
  await q('INSERT INTO sessions(token_hash,user_id,created) VALUES($1,$2,$3)', [hashToken(token), userId, Date.now()]);
  return token;
}
const auth = wrap(async (req, res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'Prijavi se.');
  const r = await q(`SELECT u.id, u.name, p.id AS person_id FROM sessions s JOIN users u ON u.id=s.user_id
    LEFT JOIN people p ON p.user_id=u.id WHERE s.token_hash=$1 AND s.created > $2`, [hashToken(m[1]), Date.now() - 180 * 864e5]);
  if (!r.rowCount) throw new HttpError(401, 'Prijava je istekla. Prijavi se ponovo.');
  req.user = { id: r.rows[0].id, name: r.rows[0].name, personId: r.rows[0].person_id };
  next();
});

async function isMember(groupId, personId, c = pool) {
  const r = await c.query('SELECT 1 FROM group_members WHERE group_id=$1 AND person_id=$2', [groupId, personId]);
  return r.rowCount > 0;
}

// ---- auth ----
app.post('/api/register', wrap(async (req, res) => {
  const name = cleanName(req.body.name), pw = String(req.body.password || '');
  const code = req.body.invite ? String(req.body.invite) : null, claim = req.body.claim ? String(req.body.claim) : null;
  if (name.length < 2) throw bad('Ime mora imati bar 2 slova.');
  if (pw.length < 6) throw bad('Lozinka mora imati bar 6 znakova.');
  const lk = 'r:' + req.ip;
  if (limited(lk)) throw new HttpError(429, 'Previše pokušaja. Probaj za desetak minuta.');
  noteAttempt(lk);
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    let group = null;
    if (code) {
      const g = await c.query('SELECT id FROM groups WHERE invite=$1 AND direct=FALSE', [code]);
      if (!g.rowCount) throw bad('Link za poziv nije ispravan.');
      group = g.rows[0].id;
    }
    const salt = rid(16), hash = await scrypt(pw, salt), id = 'u' + rid(8), now = Date.now();
    try {
      await c.query('INSERT INTO users(id,name,name_key,salt,hash,created) VALUES($1,$2,$3,$4,$5,$6)', [id, name, keyOf(name), salt, hash, now]);
    } catch (e) {
      if (e.code === '23505') { await c.query('ROLLBACK'); throw new HttpError(409, 'To ime je već zauzeto. Dodaj prezime ili broj.'); }
      throw e;
    }
    let personId = null;
    if (group && claim) {
      const p = await c.query(`SELECT p.id FROM people p JOIN group_members m ON m.person_id=p.id
        WHERE p.id=$1 AND m.group_id=$2 AND p.user_id IS NULL FOR UPDATE`, [claim, group]);
      if (p.rowCount) { personId = claim; await c.query('UPDATE people SET user_id=$1 WHERE id=$2', [id, claim]); }
    }
    if (!personId) {
      personId = 'p' + rid(8);
      await c.query('INSERT INTO people(id,name,user_id,created_by,created) VALUES($1,$2,$3,$4,$5)', [personId, name, id, id, now]);
    }
    if (group) await c.query('INSERT INTO group_members(group_id,person_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [group, personId]);
    await c.query('COMMIT');
    res.json({ token: await newSession(id) });
  } catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; }
  finally { c.release(); }
}));

app.post('/api/login', wrap(async (req, res) => {
  const name = cleanName(req.body.name), pw = String(req.body.password || '');
  const lk = 'l:' + req.ip + ':' + keyOf(name);
  if (limited(lk)) throw new HttpError(429, 'Previše pokušaja. Probaj za desetak minuta.');
  const r = await q('SELECT id,salt,hash FROM users WHERE name_key=$1', [keyOf(name)]);
  let ok = false;
  if (r.rowCount) {
    const h = await scrypt(pw, r.rows[0].salt);
    ok = crypto.timingSafeEqual(Buffer.from(h, 'hex'), Buffer.from(r.rows[0].hash, 'hex'));
  } else { await scrypt(pw, 'x'.repeat(16)); }
  if (!ok) { noteAttempt(lk); throw new HttpError(401, 'Pogrešno ime ili lozinka.'); }
  res.json({ token: await newSession(r.rows[0].id) });
}));

app.post('/api/logout', auth, wrap(async (req, res) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization);
  await q('DELETE FROM sessions WHERE token_hash=$1', [hashToken(m[1])]);
  res.json({ ok: true });
}));

// ---- invite preview (public) ----
app.get('/api/invite/:code', wrap(async (req, res) => {
  const g = await q('SELECT id,name FROM groups WHERE invite=$1 AND direct=FALSE', [req.params.code]);
  if (!g.rowCount) throw new HttpError(404, 'Link za poziv nije ispravan ili je grupa obrisana.');
  const free = await q(`SELECT p.id,p.name FROM people p JOIN group_members m ON m.person_id=p.id
    WHERE m.group_id=$1 AND p.user_id IS NULL ORDER BY p.name`, [g.rows[0].id]);
  res.json({ group: g.rows[0].name, free: free.rows });
}));
app.post('/api/join', auth, wrap(async (req, res) => {
  const g = await q('SELECT id FROM groups WHERE invite=$1 AND direct=FALSE', [String(req.body.invite || '')]);
  if (!g.rowCount) throw new HttpError(404, 'Link za poziv nije ispravan.');
  await q('INSERT INTO group_members(group_id,person_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [g.rows[0].id, req.user.personId]);
  res.json({ ok: true, group: g.rows[0].id });
}));

// ---- state ----
app.get('/api/state', auth, wrap(async (req, res) => {
  const me = req.user.personId;
  const gs = await q(`SELECT g.id,g.name,g.cur,g.direct,g.invite,g.created FROM groups g
    JOIN group_members m ON m.group_id=g.id WHERE m.person_id=$1 ORDER BY g.created`, [me]);
  const ids = gs.rows.map(g => g.id);
  const mem = ids.length ? await q('SELECT group_id,person_id FROM group_members WHERE group_id = ANY($1)', [ids]) : { rows: [] };
  const exp = ids.length ? await q('SELECT id,group_id,data,created FROM expenses WHERE group_id = ANY($1) ORDER BY created', [ids]) : { rows: [] };
  const pids = new Set([me]); mem.rows.forEach(r => pids.add(r.person_id));
  const mine = await q('SELECT id FROM people WHERE created_by=$1', [req.user.id]); mine.rows.forEach(r => pids.add(r.id));
  const ppl = await q('SELECT id,name,user_id IS NOT NULL AS joined FROM people WHERE id = ANY($1)', [[...pids]]);
  const people = {}; ppl.rows.forEach(p => people[p.id] = { name: p.name, joined: p.joined });
  const groups = gs.rows.map(g => ({
    id: g.id, name: g.name, cur: g.cur, direct: g.direct, invite: g.direct ? null : g.invite, created: Number(g.created),
    members: mem.rows.filter(r => r.group_id === g.id).map(r => r.person_id),
    expenses: exp.rows.filter(r => r.group_id === g.id).map(r => Object.assign({}, r.data, { id: r.id, created: Number(r.created) }))
  }));
  res.set('Cache-Control', 'no-store');
  res.json({ me, myName: req.user.name, people, groups });
}));

app.put('/api/me', auth, wrap(async (req, res) => {
  const n = cleanName(req.body.name); if (n.length < 2) throw bad('Ime mora imati bar 2 slova.');
  await q('UPDATE people SET name=$1 WHERE id=$2', [n, req.user.personId]);
  res.json({ ok: true });
}));

app.put('/api/people/:id', auth, wrap(async (req, res) => {
  const id = req.params.id; if (!ID_RE.test(id)) throw bad('Neispravan id.');
  const n = cleanName(req.body.name); if (!n) throw bad('Upiši ime.');
  const ex = await q('SELECT created_by,user_id FROM people WHERE id=$1', [id]);
  if (!ex.rowCount) await q('INSERT INTO people(id,name,created_by,created) VALUES($1,$2,$3,$4)', [id, n, req.user.id, Date.now()]);
  else if (ex.rows[0].created_by === req.user.id && !ex.rows[0].user_id) await q('UPDATE people SET name=$1 WHERE id=$2', [n, id]);
  else throw new HttpError(403, 'Ne možeš mijenjati ovu osobu.');
  res.json({ ok: true });
}));

app.put('/api/groups/:id', auth, wrap(async (req, res) => {
  const id = req.params.id; if (!ID_RE.test(id)) throw bad('Neispravan id.');
  const b = req.body, name = cleanName(b.name), cur = String(b.cur || '');
  const direct = !!b.direct, members = Array.isArray(b.members) ? [...new Set(b.members.map(String))] : [];
  if (!CUR_RE.test(cur)) throw bad('Neispravna valuta.');
  if (!direct && !name) throw bad('Daj grupi naziv.');
  if (!members.includes(req.user.personId)) throw bad('Moraš biti član grupe.');
  if (members.length > 40 || !members.every(m => ID_RE.test(m))) throw bad('Neispravni članovi.');
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const ex = await c.query('SELECT direct FROM groups WHERE id=$1 FOR UPDATE', [id]);
    if (ex.rowCount) {
      if (!(await isMember(id, req.user.personId, c))) throw new HttpError(403, 'Nisi član ove grupe.');
      await c.query('UPDATE groups SET name=$1,cur=$2 WHERE id=$3', [name, cur, id]);
    } else {
      await c.query('INSERT INTO groups(id,name,cur,direct,invite,created) VALUES($1,$2,$3,$4,$5,$6)',
        [id, name, cur, direct, direct ? null : rid(12), Number(b.created) || Date.now()]);
    }
    // members must be people the caller can see: self, own placeholders, or already in this group
    const known = await c.query(`SELECT id FROM people WHERE id = ANY($1) AND (id=$2 OR created_by=$3
      OR id IN (SELECT person_id FROM group_members WHERE group_id=$4))`, [members, req.user.personId, req.user.id, id]);
    if (known.rowCount !== members.length) throw bad('Neka osoba ne postoji.');
    const cur2 = await c.query('SELECT person_id FROM group_members WHERE group_id=$1', [id]);
    const have = new Set(cur2.rows.map(r => r.person_id));
    for (const p of cur2.rows) if (!members.includes(p.person_id)) {
      const used = await c.query(`SELECT 1 FROM expenses WHERE group_id=$1 AND data::text LIKE $2 LIMIT 1`, [id, '%"' + p.person_id + '"%']);
      if (used.rowCount) throw bad('Osoba ima troškove u grupi pa ne može biti uklonjena.');
      await c.query('DELETE FROM group_members WHERE group_id=$1 AND person_id=$2', [id, p.person_id]);
    }
    for (const m of members) if (!have.has(m)) await c.query('INSERT INTO group_members(group_id,person_id) VALUES($1,$2)', [id, m]);
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; }
  finally { c.release(); }
}));

app.delete('/api/groups/:id', auth, wrap(async (req, res) => {
  if (!(await isMember(req.params.id, req.user.personId))) throw new HttpError(403, 'Nisi član ove grupe.');
  await q('DELETE FROM groups WHERE id=$1', [req.params.id]);
  res.json({ ok: true });
}));

function checkExpense(d, members) {
  if (!d || typeof d !== 'object') throw bad('Neispravan trošak.');
  if (d.type !== 'expense' && d.type !== 'payment') throw bad('Neispravna vrsta.');
  if (!Number.isSafeInteger(d.amount) || d.amount <= 0) throw bad('Neispravan iznos.');
  if (!CUR_RE.test(String(d.cur))) throw bad('Neispravna valuta.');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(d.date))) throw bad('Neispravan datum.');
  if (d.type === 'payment') {
    if (!members.includes(d.from) || !members.includes(d.to) || d.from === d.to) throw bad('Neispravna uplata.');
  } else {
    if (!members.includes(d.paidBy)) throw bad('Platac nije član grupe.');
    if (!d.splits || typeof d.splits !== 'object') throw bad('Nedostaje podjela.');
    let sum = 0;
    for (const k in d.splits) {
      if (!members.includes(k) || !Number.isSafeInteger(d.splits[k]) || d.splits[k] < 0) throw bad('Neispravna podjela.');
      sum += d.splits[k];
    }
    if (sum !== d.amount) throw bad('Podjela se ne slaže s iznosom.');
    if (typeof d.desc !== 'string' || !d.desc.trim() || d.desc.length > 120) throw bad('Neispravan opis.');
  }
}
app.put('/api/groups/:gid/expenses/:id', auth, wrap(async (req, res) => {
  const { gid, id } = req.params; if (!ID_RE.test(id)) throw bad('Neispravan id.');
  if (!(await isMember(gid, req.user.personId))) throw new HttpError(403, 'Nisi član ove grupe.');
  const mem = (await q('SELECT person_id FROM group_members WHERE group_id=$1', [gid])).rows.map(r => r.person_id);
  const d = req.body; checkExpense(d, mem);
  const data = Object.assign({}, d); delete data.id; delete data.created;
  if (typeof data.note === 'string') data.note = data.note.slice(0, 300);
  const created = Number(d.created) || Date.now();
  const ex = await q('SELECT group_id FROM expenses WHERE id=$1', [id]);
  if (ex.rowCount && ex.rows[0].group_id !== gid) throw new HttpError(409, 'Id je zauzet.');
  await q(`INSERT INTO expenses(id,group_id,data,created) VALUES($1,$2,$3,$4)
    ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data`, [id, gid, JSON.stringify(data), created]);
  res.json({ ok: true });
}));
app.delete('/api/groups/:gid/expenses/:id', auth, wrap(async (req, res) => {
  if (!(await isMember(req.params.gid, req.user.personId))) throw new HttpError(403, 'Nisi član ove grupe.');
  await q('DELETE FROM expenses WHERE id=$1 AND group_id=$2', [req.params.id, req.params.gid]);
  res.json({ ok: true });
}));

app.get('/healthz', (req, res) => res.send('ok'));
app.use('/api', (req, res) => res.status(404).json({ error: 'Nema takve adrese.' }));
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h', setHeaders: (res, p) => { if (/sw\.js$|index\.html$/.test(p)) res.setHeader('Cache-Control', 'no-cache'); } }));
app.use((req, res, next) => {
  if (req.method !== 'GET') return next();
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  if (err instanceof HttpError) return res.status(err.code).json({ error: err.message });
  if (err.type === 'entity.parse.failed' || err.type === 'entity.too.large') return res.status(400).json({ error: 'Neispravan zahtjev.' });
  console.error(err);
  res.status(500).json({ error: 'Greška na serveru. Probaj ponovo.' });
});

(async () => {
  for (let i = 0; ; i++) {
    try { await q(SCHEMA); break; } catch (e) { if (i > 8) { console.error('Baza nije dostupna:', e.message); process.exit(1); } await new Promise(r => setTimeout(r, 2000)); }
  }
  app.listen(PORT, () => console.log('Evenly radi na portu ' + PORT));
})();
