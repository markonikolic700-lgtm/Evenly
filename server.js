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
      const g = await c.query('SELECT id FROM groups WHERE invite=$1', [code]);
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
  const g = await q('SELECT id,name,direct FROM groups WHERE invite=$1', [req.params.code]);
  if (!g.rowCount) throw new HttpError(404, 'Link za poziv nije ispravan ili je grupa obrisana.');
  const gid = g.rows[0].id;
  const free = await q(`SELECT p.id,p.name FROM people p JOIN group_members m ON m.person_id=p.id
    WHERE m.group_id=$1 AND p.user_id IS NULL ORDER BY p.name`, [gid]);
  const by = await q(`SELECT p.name FROM people p JOIN group_members m ON m.person_id=p.id
    WHERE m.group_id=$1 AND p.user_id IS NOT NULL ORDER BY p.created LIMIT 1`, [gid]);
  res.json({ group: g.rows[0].name, direct: g.rows[0].direct, by: by.rowCount ? by.rows[0].name : '', free: free.rows });
}));

// Replace placeholder person X with real person P everywhere (members and expenses).
async function mergePerson(c, X, P) {
  if (X === P) return;
  const gs = await c.query('SELECT group_id FROM group_members WHERE person_id=$1', [X]);
  for (const { group_id } of gs.rows) {
    await c.query('INSERT INTO group_members(group_id,person_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [group_id, P]);
    const ex = await c.query('SELECT id,data FROM expenses WHERE group_id=$1', [group_id]);
    for (const row of ex.rows) {
      const d = row.data; let changed = false;
      for (const k of ['paidBy', 'from', 'to']) if (d[k] === X) { d[k] = P; changed = true; }
      if (d.splits && X in d.splits) { d.splits[P] = (d.splits[P] || 0) + d.splits[X]; delete d.splits[X]; changed = true; }
      if (d.inputs && X in d.inputs) { if (!d.inputs[P]) d.inputs[P] = d.inputs[X]; delete d.inputs[X]; changed = true; }
      if (!changed) continue;
      if (d.type === 'payment' && d.from === d.to) await c.query('DELETE FROM expenses WHERE id=$1', [row.id]);
      else await c.query('UPDATE expenses SET data=$1 WHERE id=$2', [JSON.stringify(d), row.id]);
    }
  }
  await c.query('DELETE FROM group_members WHERE person_id=$1', [X]);
  await c.query('DELETE FROM people WHERE id=$1', [X]);
}

app.post('/api/join', auth, wrap(async (req, res) => {
  const claim = req.body.claim ? String(req.body.claim) : null;
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const g = await c.query('SELECT id FROM groups WHERE invite=$1', [String(req.body.invite || '')]);
    if (!g.rowCount) throw new HttpError(404, 'Link za poziv nije ispravan.');
    const gid = g.rows[0].id, me = req.user.personId;
    const already = await isMember(gid, me, c);
    if (already && claim) throw bad('Već si u ovoj grupi.');
    await c.query('INSERT INTO group_members(group_id,person_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [gid, me]);
    if (claim && claim !== me) {
      const p = await c.query(`SELECT p.id FROM people p JOIN group_members m ON m.person_id=p.id
        WHERE p.id=$1 AND m.group_id=$2 AND p.user_id IS NULL FOR UPDATE`, [claim, gid]);
      if (!p.rowCount) throw bad('Izabrano ime više nije slobodno.');
      await mergePerson(c, claim, me);
    }
    await c.query('COMMIT');
    res.json({ ok: true, group: gid });
  } catch (e) { try { await c.query('ROLLBACK'); } catch (_) {} throw e; }
  finally { c.release(); }
}));

// ---- state ----
app.get('/api/state', auth, wrap(async (req, res) => {
  const me = req.user.personId;
  const gs = await q(`SELECT g.id,g.name,g.cur,g.direct,g.invite,g.created FROM groups g
    JOIN group_members m ON m.group_id=g.id WHERE m.person_id=$1 ORDER BY g.created`, [me]);
  for (const g of gs.rows) if (!g.invite) { g.invite = rid(12); await q('UPDATE groups SET invite=$1 WHERE id=$2 AND invite IS NULL', [g.invite, g.id]); }
  const ids = gs.rows.map(g => g.id);
  const mem = ids.length ? await q('SELECT group_id,person_id FROM group_members WHERE group_id = ANY($1)', [ids]) : { rows: [] };
  const exp = ids.length ? await q('SELECT id,group_id,data,created FROM expenses WHERE group_id = ANY($1) ORDER BY created', [ids]) : { rows: [] };
  const pids = new Set([me]); mem.rows.forEach(r => pids.add(r.person_id));
  const mine = await q('SELECT id FROM people WHERE created_by=$1', [req.user.id]); mine.rows.forEach(r => pids.add(r.id));
  const ppl = await q('SELECT id,name,user_id IS NOT NULL AS joined FROM people WHERE id = ANY($1)', [[...pids]]);
  const people = {}; ppl.rows.forEach(p => people[p.id] = { name: p.name, joined: p.joined });
  const groups = gs.rows.map(g => ({
    id: g.id, name: g.name, cur: g.cur, direct: g.direct, invite: g.invite, created: Number(g.created),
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
        [id, name, cur, direct, rid(12), Number(b.created) || Date.now()]);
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

const ICON_PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAIAAADdvvtQAAAYz0lEQVR4Xu2dC3RV1ZmAz9nndV95P4AkQCCAQIAGIlYBkRTbgkSB1rooIDPT6WgV6mo706m1a2Y6M7o6q3VWcUSt2tKlLdhq1aqoVWoVeQoYoTwTXpIXkPd93/Pcs/bZyWkkJLm5JzmPm/0tVhaPcOHu+529///fL9r/0PcpAiFVQKp/kUBAEIEIpiACEUxBBCKYgghEMAURiGAKIhDBFEQggimIQARTEIEIpiACEUxBBCKYgghEMAURiGAKIhDBFEQggimIQARTEIEIpiACEUxBBCKYgghEMAURiGAKIhDBFEQggimIQARTEIEIpiACEUxBBCKYgghEMAURiGAKIhDBFEQggimIQARTsKb+drpAUxRF03T3F/2X1wLqvwkhRD/BX0c9o1Qg7ApAziAtFFVVNU1GXzSkhKZ2y3IVDEB20bTAsjRN8wDo1lGaLtPoNGp0CQR0aSBFyaoqKbIqK8gfADK9viyOG5eZNTYjU9G0iqKiLK8XQkrXQ1eMphRVO9xYr2haRJLOtrbKmtoWiVBIOEgxrIdlOYZBLw6hOpr6plEhEEMjVAhjkqQqMgWYPJ//uvyCGyZOLMvLrxhXPDE3t9AfyPR4GJBUUNgZj0Ul6Uxr68mWyxfaOw40XDzb1toaiWiyTLGsn+fx62ialvbDHJ3Gp7TSNM3o3kREkVJVjuPKx45bOnXaotLJ84pLirOy+uqi6Z0H/toXPOQhGfv8WVs0cvzy5b2fnv/zmTOHGi5G43GKpn2CwDGMBmF/L5gGpKdAeKhKKIooJliOX1g6eVX5rEWTJlcUl7C9+hhV7yFwPGTE0cmA4+juaJqiGAB6K3Wq5crB+os7Th7feaYuGIkwHOcXBIpC/1wyL+4u0k0gBgAIYVSSNEUen5e/bm7lyvLZN04sNT4VRdO6jblWR5IyUO9m4Gdlqm1teevkiW1HPv64vp4CtJ8XGADSbFxLH4Hw+BJOJBgA5hYX33vTojtmzioMBHDGrUKIUqZhlaY/kEkQGlmepKrv1J76xf597587ExcTPo+XBSBteqN0EAjHOmFRpCjqy9Omf++WJVVTpjI0CmMVTcPDWcpdixlw9GMMmscuNW/Zu/uFTz4Oi2KGx0NTVBrka64XiAUgLsuSJFWMn/CT225fdt10/JGrujqW9DiDAPV0zPjPnLxy+YdvvfH6yRM0TWcKgqp3V4O9hnNxsUC4ohOJxSbl5//Hl5avnVuJUx5IQdz9OA08tOHU789n6n787tt7z53xerwcw7h3RHOrQCwAEUmkIbVp0eIfLf1Svt+Peh2oOVOd3uCUHtC0omnPHNj37++81R6JZPl8OCV0He4TCAenoWh0ZlHxYytX3zr1OhzrXJVLOxxV/w9TFHW2re27r72y48Qxv9fLuDC4dplADACyqsbFxL0Lbv5p9cpMQUDqOCPWSQFF03CI/fjeD3+w43VJVQMej6KqKbyUXTgxVugPjmHCiYTAMFvXrP/FV+9CEaj+ATghUk4NFgCcqX174eK/fGvTtILCYCTCAia1V7MF1wjEAtAVDlcWl3xw/wP/MP/zKGLoCUhdDa4yKJp248TSvZu+s/b6+cFwCJWRXPKu3DGZygAQjMVWzJqzbd2GLI/H6PnTBlxazPF6t63dUJaXv2XPh5JeMXd+WO30HggVCQEIhcP3L1q84x/vyfJ48LCVNuoY4PCOoqh1867H9Yie1SSOxtGfBA5uQtHopiVfeGL1naoeLiS54sJ1KJrGMUxNU+PCLZs743FWn9Rz/rtw7hCG7YmKiWfXrP3mDTc5p7I8EuBBuaapcdmzT4USCS/Pu6W06NweCNB0JBb75V3Inu4yj01TWiNNb3u64nEX2ePcS3dx3PPALVXfmP95bM9If4p2kYw9DpnUuyZO/GBYhgnFYhtvqXps5Ve664R2fbwjTJL2RCVJUhRndsCOE4hlmGA4vKJ81hY9ah60yozW+mga2k7hipizF8nYwzJMOBR68Au3PrxsRSQU4pzXEzsriGYAiMTjlaWlz69Zr+nFtAEeO7wIkAGA6RUbGXNMDidJe4Kh0P1VSx9ZtoKiqDNtrc/u250VyHDUXIeDBKJpWlHVgCA8t2Z9rj47PUDoo+krDBmajojikeYmRVMDvDCvZDxe0tqzT9ChJG/PxluqUE+saTRNb175lZqmxiONDX69GOaQ9+YggVDalUj8Zv3flY8ZO3CtGdvTGY/98K0dO+tOX+jsgBDyDDutoHDt3MoffuFWvIzVmUFDCvYAmtYg9HHcc2vWLXz855KqGs+J7TglBmIBCEWj9y1avH7e9cnY80lT44LHNz+9e1djKBjghQzBw7PsqZYrD73x6u1bn+nSd9U4MChKzR5cjlc1rXzM2C1f+VpcFO1apNsXRwgEAIhJ0syiop9Vr8SBc38PFnaiLRpdu/3501cu5WRl8QyLJ7Sh/ozmZGbtOFKz8Y9/0Lp3KTuIlO3B74EBQNG09fOu3zD/86Fo1CHzOY4QiNIzqSdWf83P89SAQw8evH787tunm5pyAhmSovTuZjQIJUXJyc7Z/tGBPxw7yuiz3A4xyKQ9GDyWPVq9cnxubkKWndAP2S8QC0A4FvvO4iVLyqYMXDPE6zeCicRbp08KXi+eeuwL2sHDsr8/UgN125wg0LDYgwWCEBYEAo+t+qpDKkM2C0TTdEKWJ+bn/9utX0Y5+YCfN15NfOzSpU87O3iG6S/E0SDkOO5wY0NIjxVsj4SGyx5jIFM1bfWsObfPmh2Kx22v0dssEEPToiQ9srw6G52GkVTeJKlKMrPUCgqC7B+/htceDF4n9Gj1Sr++JtPeLtZOgQAAEVGsGD/ha7MrcHCTTFtkejwcwwy80AFC6Od5jrF5behI2IMGMn1/9NT8gvWV10fjMXujaTsF0k8ngI/evopn0Xg0aNkGFT8oas64oumFhSiE7Keuz9C0JElLyqYE9Ad00JcdIUbInu5OSB+a//OLy4tzckVbp8lsEwjNWiQSy6bPWDplKkrdk5vl0TSNZ5gNlfMVUbzmk4dalqJYlt1QecMImZEMI2oPjqZVCMdkZGxceHMikRg4dhxRbBMIpUgA/KAKVY2pZIIaHXS6BYTfW1xVPaeis7OTZ1m0HawHFqBfhDo7/2vZipsnTbZrXmyk7eluCr0TuufGhSV5eQn7OiF7BAIAxCVpbknJgtJJQ91cgWZYKeq5NevW3rigMxgMxeOyqsqqKipKMBqNiOLDq+98sGqpXYtfrbEHT/ZpEOb5fKtmzRZF0a5OyJ65MEBRiixvXHAzq1dX2eTC597Df67Pt23t3bfNmPnqX48ebKhXoRbg+UWTyu6unL+kbIpdFSDL7Omdjm1csPhXBz+yq2Rqg0Co9qMo4/Pzb59Rjk5kGoo9vR1CGxjmVq6bWxlKJFSoeVjOy3H4XI4kI6rhxWJ7utMxCK8rLFw6deqbJ05keL3WZ/U2DGGo9pNIbKicn+f3p5wl4bAHryPL9HhyvD4vx6GVZXC02IPBWxA3LViMj64e3kciGWwQSIWQ4/mV5bPx+YRmYPSoWa8GdB8vZ8vpHNb3PQb4jJsFpZMm5+fbEkpbLRADQEwUF06aXFkyfqjhc390J2FmTDSBjfbgUFrVtAxBWFMxT7IjlLZaIBodA6+umjUHTyyb+OAcgb32GKE0RVGryufw+nlnFreL1QKpELIct3hSGZ7TcTVOsAcXFSmKKh87dkJOjvVVaUsFQuUfWZ4zbtzMMWPwibjuFcgh9hijmI/jlk6ZJktSClmtGSz9CAFFqZL0xWnTBZa1PuEcRpxjT2+qZ86yfiGvpQKhVIlhFpROdvX45UB78Cg2t6g4LyNDtnb+2DqBaJqWNS3X768sLnH4tpsBcKA9uDEhhOMyM2cUoHUKVi5AsFQgSVUnZGcX+P2wJ/RzF860B4MXVM0YMxaqqnUfKmWhQCgAkuUFpZN4lnXCWsGh4mR78J1mFEVVTZmKwqChvjcTWCkrRUNYll9gvFsX4XB7jJhyUm4ew6J9Tpa1rXUC6ae0M+WFY10XQTvfHqMaVJabl+fzoRuJhj5FnRoWCYT2vWtaptc7KTfPXRG0K+wx4uhMj2dCdo5s4foyiwTS7yFAC93HZmS4qAdyiz0YSFECyxbgNQ6p9SdDxyKB0NVGmjYuIxNtqLBwhDaDu+wxIssJOblWruuwSiD96JaSrCwvx6FVHFaN0CnjOnuMm+zL8vOp9OuBMKKipPyJWokb7TGIy7KVbWVVD6Rfgv254mLjQXEs7rUHxz0VRcWUhXGCRQLhHjbXh271sq5GMXTca48BamQLa4kWCqTf6jX0z9Q60sAe6xvZUoEsyy1TID3ssb5EYqlAjiVt7LEeIhCxxxSWCuTA8k/69T0WN7KlAvV3KJ1dpJ89FGV1I1skEErdGeZwQ70xb2w76WcPro8cbqynFCXJ07rMY5FAGOfMgqWfPQYWN7JFAuE1rCExIauq7cl8utqDG7YzFrPyrkyrBIKQY9mz7e1xfcm3xU9Jb9LVHmOV1fHLlyj9LEBrsEgg/PZkRQklEjbOZqSxPRhZVSOShE9csAaLBEI9EACt0ei5jna7gqH0tgefqRWTpLPtrRzLWtbHWyRQdwerqqdaLtvSA6W3PcYzeaGzoz2KDv5NR4H0d3m+HfVAFpP29hjPZH1Xl2jt9njreiCNogDL7r94AV+DaplDo8EeQ6DdF84OfFvNsGOdQOhOOJY929YWjMctS8RGiT1GefZoU5OVKZilO1NRHM0wLZHI8SsoDLJg89vosQdH0B2x2OnWFoHjLGhbA+t6oO7rrmR538ULFsTRo8ce42k8fuVyY1fXAPcYjQSWCoT2Y7Dse3W1yV+tkhqjyh7jadxZdxqdrGBhfGnpEIZPcPby/IH6i+fa29EZiSOzwnW02YNvgJBV9c1TJ9DG+NSeuVSxtAeiKHQ/YTQeP1D/KaRQXjbsjEJ7NH0X2IWOjrrWVhQAjcxj2R9WC4Sg6ddPHKNH4IigUWgPCoD0Rn279lQ0FuMsP3bSaoE0CL2CsLOu9mx72/Ce9Ds67UHjF01Lirqt5jDLcSPRqQ+M1QKhahDDBCORN0+dHMZk3i32QD0QxDc0aBAq6G4GU/Oe+K6IY5cv1TQ2eHje4vHL6iAao0HI8vzzHx+MyzK+9MpkJOQWezT9XgsGAHxDA6DRBWe4BVJvBD3nevbgPtXy/Atjw209GoQ+nq+pv7jr/Lll101Hl+uYyDxdZA/QD0l6+/TJ10+eaOzqhPq5qivLZ984sbT72pQhtgM6soumWyKRl44e8QiClfVDAxsEwgAaPLFv95enTR9qq/XGXfaca2/75osvfFBXSwGAe453Tp74n7/svPemRT+tviPAC0OdxsIXpW89dKAjHM7y+23Z+GuPQKggJAjv1dXWtbVMKyjUNK2/G3QHwF32fNrRsXDL5ivhcFZGhrFuGV/g/fTuD+paW3becz+yKonLhzF4+kJUlO7w2XQkkBpWB9F/6/oAiIvizz/8ADfiUHGLPTi4icvy37+4/Uo4nO3zKaqKYmf9B/5JTmb2+7Wnf/SnN1FamnRDoIiKpl8+dvR4c7OP50edQAqEPq93W83hM22t6CrdoZS/3GKPcXzzrvPndtWezvJ6r7kzTtZUr9f7iwN7r0TCSWYV+JZ0SVV/9sF7rIWHufTFth6IgpAFICKK/7LjNdQhJx0/usgeg5ePHaH7L/F1lzaisT/VnsaHSQ7aDeHJxMf27DrS0OC3KXzujmUH/b+OHOimNI/njePH9lw4z+gXpw36b7nOHpwiNHR2wsEWutOaVt/ZMWgLGPlaZzy++cMPBDvuCOuNnQLhhdIMAA++/QbKIAarCbnOHoNkMs3kj47E3c8j773b3NnpsXD9/DWxWSBV03yCsPfMma2HPmIGvMPQpfbg2PZzRcX0gAdf4oUu6HS6we7hw3dSH73U/OTe3X6vN5nxbkSxWSAcZvq83gfffP18RzsA4JrZhEvtMWy4c07FAEMYACAhy8VZ2UsmTxn4Ghqc08mqet8rL0qKwli4+6I/7BcIQsgyTGc0+sAfX0Y3qvYJId1rD16po0FYWVzyrYU3h0IhnmHozx7UBvThTRLFR5avCAgCWpvRfz6hQsgA8Oiu9/efPRuw45Z4J2VhvVA1Lcvne/P4sSf372EB6F1RdbU9GLwB5dHqlVUzZnaGwyrUWADwDwYAUVFCkch3qpZuqJyPKsv9J2uqhv7i4caG/975J7/Pl0zOYQH290AYdBGC1/vPr716uLGBBQC3ThrYY2xZ9/P8u/fc//2lX/QwbDAWC0YiwUgklIiPDQS2rr3753esVjVtgNWouPDTFY/f/cJvZFV1wuDV/Xj4H/q+BZ4mA75SfkpBwf5N383yeBVN5Rimpqlx2bNPdcXjXp7v+8yxDBMMhTbeUrVl9Z34A0gm37EFbABFUc2h4M662oauToqiK4qKl0yZEuAF40/7Az9L67b/Zvvhg1mBgKKqtryLvjhIILQ2QF8qtPb6G3779fU0TX/c1Lg8LezBwJ4JrKs+BhTZDFhHlVX0LD2xb8+ml36H7EmiYGYZ9kym9vucqWpWILD94P6p+fl3zqlY9syTwUTC7X2PAd1zuamRe+N1vcnY89qJ499+5aUM/SYey+RIBmf1QN1Pqp6XeVi2MxZLG3tSA1d98DgeFkWOYeyaNO0PpwTRvcELr0Ki6OE4V8c9JsH2fNITBaK7ZpOYJrMYJwqEimn6BqC+7eWiqNkk2J6uRPzr255ri0Z9guC0wQvjrBjIABVc+zxtLHBNzmUSbE9nPF79q6frWlszPV7npF1X4VCB+gJoOhjqun/JUudn7CbBOVdNU+O6bc/Xtl7J0CsaJl9z5HCHQICmE5L00LIVjyyvxscLObbeYxLDnmXPPtUWjWZ60QpGk685orhDIBQVMUy214c3R6tQYxx99U8qQAg1Cp2A88qxo/e9/GJXPO7kkcvAiUF0X/DZQv/66kv/9NLvougIt8/Ml6UBeH8gQ4PH93545/Nbg6Lo5Xknj1wuEwgvw8vOyv7lvj1Lnnr86KVmPF+W+n48xwD1KT8cMq/b/vwDf3gxIHh4hnFmznWN2NQxLTk4sqpmZ2R83Niw5Mn/+/Whjxi0vTOphbCOBdUp9LXh+y9+unDL5u2HD2UFAnjXs2P/z1fhJoHwWqoMj0dUlG/8fvvdL/z2cjiMF9y4qMUxEEI8+6tB+PCf31369BN1rS1Om+dKBidOZQwKrW8sD0WjE/Pyflq96q7PVeDTq5w8G2+ADkbSxyyKog411H/3tVf2njvr9/mYnkUs7sKVAmHQ1kRZlhTljvJZP7nt9pljxuIlRI5N8nur0xKJ/OQvO5/ZvzeuKJker6qprhm0PouLBcKndtI0HYrHMwRhzdzKH39peVFmJu6NcC/lkKcZpeg9qw1lVf3fXe8/vnd3c1eH3+N1acdj4G6BMPgziMZjxTl599604N4bFxQGMnCcgXbAAGCXR3gBEDpDQx+wREX5/ZGazbt3fdJQLwiCh2VRIukQx1MlHQTC644ZABKKIiYS4/PyqmfOuu+mhbPHFeFmUXrCI2tMwt6gY5B6Fjg3BYNbD3304tGa483NgGEy9N2AaVCDQC3vnCWt5tFrcTTSSBS9Hk9V2dT7blp4S1lZhuDBL46LKyM0umFpcI9o/HOHGup/ffjgK3890hYOMxzn53nj29KDtBIIgzVSNC0qihRFTc7Pv2tOxcry2XPGFfl43vjYjEodCpVSmlrDfQj+ik8cM7ypa215p/bUtk9qjjQ3KorqEQRBXwvmunLDoKShQAa4J4jLsiyJHC+UZmcvmTLttukz55WUTMjOuappUFW7Z1Dpb6Qz4hUcvF/1bR2x2NFLze/WnX779MlzbW2ReAywnI/n8YnYbo91+iOdBerdIakQiooiSxIF6Dx/YEbhmOmFY26eXDY5N++6gsI8vz+FlK0jFrvQ0d7Q1bXn0/NHm5tqW1sau7qgqjIsK3Ac584K51BJf4EM8NAG9XJ2QpahqlI0zTBMvt9fkp2T7/OV5uZNyMlRNK2iqDjL40Ur2rp7GbR1XdXUQw0NiqYFE/G/XmqOy/KZ1taOeEyUJApqFGAEjuMZBheX0yRCTgJ3LOcYFiCECg5yaTogCPhiUQhhMJFobWpEJ1xpmr4MElIMe+2LjxVFD7LQ4hKKpgWW5QAQfD50yBqkNAqFOOkX5QzMKBLIwEiz8e+wAHCMXr7u+Q78DX0bDni6szkjdsZTWsPit0sZjQJdRbcuSUyAj7beJRlcNhtPcBpEIIIpiEAEUxCBCKYgAhFMQQQimIIIRDAFEYhgCiIQwRREIIIpiEAEUxCBCKYgAhFMQQQimIIIRDAFEYhgCiIQwRREIIIpiEAEUxCBCKYgAhFMQQQimIIIRDAFEYhgCiIQwRREIIIpiEAEUxCBCKYgAhFMQQQimIIIRDAFEYhgCiIQwRT/D0cu5Cjvh8OPAAAAAElFTkSuQmCC', 'base64');
const svgIcon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" fill="#0B7A75"/><circle cx="256" cy="256" r="158" fill="#fff"/><path d="M350 162L162 350" stroke="#0B7A75" stroke-width="22" stroke-linecap="round"/><circle cx="208" cy="208" r="18" fill="#0B7A75"/><circle cx="304" cy="304" r="18" fill="#0B7A75"/></svg>`;
app.get(['/icon-192.png', '/apple-touch-icon.png'], (req, res) => { res.type('png').set('Cache-Control', 'public, max-age=86400').send(ICON_PNG); });
app.get('/icon.svg', (req, res) => { res.type('image/svg+xml').set('Cache-Control', 'public, max-age=86400').send(svgIcon); });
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
