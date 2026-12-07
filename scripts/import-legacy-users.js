#!/usr/bin/env node
/*
  Import users + admins from db/pudscd_db.sql into the Postgres accounts table.

  - users  table -> role='va'    (filtered to status=1, has email, non-empty first_name)
  - admins table -> role='admin'

  Passwords: the dump stores bcrypt ($2y$10$). We keep that hash in
  accounts.legacy_password_hash. The scrypt password_hash+password_salt columns
  are NOT NULL, so each new row gets a random placeholder scrypt hash that
  nobody knows. On first successful login, server.js:/api/login detects the
  bcrypt match, re-hashes with scrypt, and clears legacy_password_hash.

  Idempotent: ON CONFLICT (email) DO NOTHING — reruns won't touch existing
  accounts. Safe to run multiple times.

  Usage:
    node scripts/import-legacy-users.js             # dry-run (prints counts)
    node scripts/import-legacy-users.js --write     # actually upsert into DB
    node scripts/import-legacy-users.js --write --only=admins
    node scripts/import-legacy-users.js --write --only=users
*/

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');

(function loadEnv() {
  const envPath = path.resolve(__dirname, '..', '.env');
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/i);
    if (!m) continue;
    const [, k, v] = m;
    if (!process.env[k]) process.env[k] = v.replace(/^["']|["']$/g, '');
  }
})();

const { Pool } = require('pg');

const ROOT = path.resolve(__dirname, '..');
const SQL_FILE = path.join(ROOT, 'db', 'pudscd_db.sql');

const args = process.argv.slice(2);
const WRITE = args.includes('--write');
const only  = (args.find(a => a.startsWith('--only=')) || '').split('=')[1] || 'both';

// ---- MySQL tuple parser (copied from scripts/import-sql.js) ----
function parseTuple(src, start) {
  const values = [];
  let i = start;
  if (src[i] !== '(') throw new Error('expected ( at ' + i);
  i++;
  while (i < src.length) {
    while (i < src.length && src[i] === ' ') i++;
    if (src[i] === ')') return { values, end: i + 1 };
    if (src[i] === "'") {
      i++;
      let out = '';
      while (i < src.length) {
        const c = src[i];
        if (c === '\\') {
          const n = src[i + 1];
          if      (n === 'n')  out += '\n';
          else if (n === 'r')  out += '\r';
          else if (n === 't')  out += '\t';
          else if (n === '0')  out += '\0';
          else                 out += n;
          i += 2;
        } else if (c === "'") {
          if (src[i + 1] === "'") { out += "'"; i += 2; }
          else { i++; break; }
        } else {
          out += c; i++;
        }
      }
      values.push(out);
    } else if (src[i] === 'N' && src.substr(i, 4) === 'NULL') {
      values.push(null); i += 4;
    } else {
      let out = '';
      while (i < src.length && src[i] !== ',' && src[i] !== ')') { out += src[i]; i++; }
      out = out.trim();
      if (out === '') values.push(null);
      else if (/^-?\d+$/.test(out)) values.push(parseInt(out, 10));
      else if (/^-?\d+\.\d+$/.test(out)) values.push(parseFloat(out));
      else values.push(out);
    }
    while (i < src.length && src[i] === ' ') i++;
    if (src[i] === ',') { i++; continue; }
    if (src[i] === ')') return { values, end: i + 1 };
  }
  throw new Error('unterminated tuple at ' + start);
}

function tupleFromLine(line) {
  let i;
  if (/^INSERT INTO/.test(line)) {
    const v = line.indexOf(' VALUES ');
    if (v < 0) return null;
    i = line.indexOf('(', v);
  } else {
    i = line.indexOf('(');
  }
  if (i < 0) return null;
  try { return parseTuple(line, i).values; }
  catch (_e) { return null; }
}

// ---- Column maps for the two tables we care about ----
const USERS_COLS  = ['id','first_name','middle_name','last_name','photo','username','email','password','title','phone','city','state','address','country','remember_token','featured','feature_time','status','online_status','verification_link','email_verified','created_at','updated_at','subdomain_status'];
const ADMINS_COLS = ['id','role_id','username','email','first_name','last_name','image','password','status','created_at','updated_at'];

function obj(cols, vals) {
  const o = {};
  for (let k = 0; k < cols.length; k++) o[cols[k]] = vals[k];
  return o;
}

function randomScryptPlaceholder() {
  // Fills password_hash + password_salt with values nobody knows — the real
  // credential check happens against legacy_password_hash until first login.
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(crypto.randomBytes(32).toString('hex'), salt, 64).toString('hex');
  return { salt, hash };
}

function genId() { return 'u_' + crypto.randomBytes(8).toString('hex'); }

function toMsEpoch(mysqlTs) {
  if (!mysqlTs) return Date.now();
  const t = Date.parse(String(mysqlTs).replace(' ', 'T') + 'Z');
  return Number.isFinite(t) ? t : Date.now();
}

async function main() {
  if (!fs.existsSync(SQL_FILE)) {
    console.error('SQL dump not found at ' + SQL_FILE);
    console.error('Decompress db/pudscd_db.sql.gz first.');
    process.exit(1);
  }
  if (WRITE && !process.env.DATABASE_URL) {
    console.error('DATABASE_URL is not set. Add it to .env.');
    process.exit(2);
  }

  console.log(`[mode] ${WRITE ? 'WRITE' : 'dry-run'}  [only] ${only}`);
  console.log('Streaming ' + path.relative(ROOT, SQL_FILE) + ' ...');
  const rl = readline.createInterface({
    input: fs.createReadStream(SQL_FILE),
    crlfDelay: Infinity,
  });

  const users = [];
  const admins = [];
  let currentTable = null;
  let lineCount = 0;

  for await (const line of rl) {
    lineCount++;
    if (lineCount % 200000 === 0) process.stdout.write('.');

    const lock = line.match(/^LOCK TABLES `([^`]+)` WRITE;/);
    if (lock) {
      currentTable = (lock[1] === 'users' || lock[1] === 'admins') ? lock[1] : null;
      continue;
    }
    if (/^UNLOCK TABLES;/.test(line)) { currentTable = null; continue; }
    if (!currentTable) continue;
    if (line[0] !== '(' && !/^INSERT INTO/.test(line)) continue;

    const vals = tupleFromLine(line);
    if (!vals) continue;

    if (currentTable === 'users') {
      if (vals.length !== USERS_COLS.length) continue;
      users.push(obj(USERS_COLS, vals));
    } else {
      if (vals.length !== ADMINS_COLS.length) continue;
      admins.push(obj(ADMINS_COLS, vals));
    }
  }
  process.stdout.write('\n');
  console.log(`Parsed: users=${users.length.toLocaleString()}  admins=${admins.length.toLocaleString()}  (${lineCount.toLocaleString()} lines)`);

  // ---- Build a filtered, de-duped import plan ----
  const emailsSeen = new Set();
  const plan = [];
  let dropNoEmail = 0, dropInactive = 0, dropNoName = 0, dropNoHash = 0, dropDupEmail = 0;

  function queue(src, role) {
    for (const row of src) {
      if (role === 'va' && row.status !== 1)   { dropInactive++; continue; }
      if (role === 'admin' && row.status !== 1){ dropInactive++; continue; }
      const email = (row.email || '').trim().toLowerCase();
      if (!email || !/@/.test(email))          { dropNoEmail++; continue; }
      if (emailsSeen.has(email))               { dropDupEmail++; continue; }
      const first = (row.first_name || '').trim();
      const last  = (row.last_name  || '').trim();
      if (!first && !last)                     { dropNoName++; continue; }
      const legacyHash = row.password || null;
      if (!legacyHash || !/^\$2[aby]\$/.test(legacyHash)) { dropNoHash++; continue; }
      emailsSeen.add(email);

      const createdAtMs = toMsEpoch(row.created_at);
      const title = role === 'va' ? ((row.title || '').trim() || 'Virtual Assistant') : null;
      plan.push({
        role,
        email,
        legacyHash,
        firstName: first || 'User',
        lastName:  last  || '',
        title,
        mobile:    role === 'va' ? ((row.phone || '').trim() || null) : null,
        city:      role === 'va' ? ((row.city  || '').trim() || null) : null,
        verified:  role === 'admin' ? true : (row.email_verified === 1),
        createdAt: createdAtMs,
      });
    }
  }
  if (only === 'both' || only === 'admins') queue(admins, 'admin');
  if (only === 'both' || only === 'users')  queue(users,  'va');

  console.log('\nFilter summary:');
  console.log('  inactive status:   ' + dropInactive.toLocaleString());
  console.log('  no email:          ' + dropNoEmail.toLocaleString());
  console.log('  no first/last:     ' + dropNoName.toLocaleString());
  console.log('  missing bcrypt:    ' + dropNoHash.toLocaleString());
  console.log('  duplicate email:   ' + dropDupEmail.toLocaleString());
  console.log('  to import (plan):  ' + plan.length.toLocaleString() +
    `   [admin=${plan.filter(p => p.role === 'admin').length}, va=${plan.filter(p => p.role === 'va').length}]`);

  if (!WRITE) {
    console.log('\nDry-run complete. Re-run with --write to apply.');
    return;
  }

  // ---- Write: upsert in batches so we don't balloon memory on 30K parameters ----
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false },
    max: 4,
  });

  let inserted = 0, skippedConflict = 0;
  const BATCH = 500;
  for (let i = 0; i < plan.length; i += BATCH) {
    const batch = plan.slice(i, i + BATCH);
    const values = [];
    const params = [];
    for (const p of batch) {
      const { salt, hash } = randomScryptPlaceholder();
      const id = genId();
      const idx = params.length;
      values.push(`($${idx+1},$${idx+2},$${idx+3},$${idx+4},$${idx+5},$${idx+6},$${idx+7},$${idx+8},$${idx+9},$${idx+10},$${idx+11},$${idx+12},$${idx+13},$${idx+14})`);
      params.push(
        id, p.role, p.email, hash, salt, p.legacyHash,
        p.firstName.slice(0, 80), p.lastName.slice(0, 80),
        p.verified, p.title, p.mobile, p.city,
        'Imported from legacy pudscd_db on 2026-11-25.',
        p.createdAt
      );
    }
    const sql = `
      INSERT INTO accounts
        (id, role, email, password_hash, password_salt, legacy_password_hash,
         first_name, last_name, verified, title, mobile, city,
         admin_notes, created_at)
      VALUES ${values.join(',')}
      ON CONFLICT (email) DO NOTHING
      RETURNING id`;
    const r = await pool.query(sql, params);
    inserted += r.rowCount;
    skippedConflict += (batch.length - r.rowCount);
    if ((i / BATCH) % 10 === 0) {
      process.stdout.write(`  batch ${i}-${i + batch.length}: +${r.rowCount}\n`);
    }
  }

  await pool.end();
  console.log('\nImport complete.');
  console.log('  inserted:          ' + inserted.toLocaleString());
  console.log('  skipped (existed): ' + skippedConflict.toLocaleString());
}

main().catch(err => { console.error(err); process.exit(1); });
