#!/usr/bin/env node
/**
 * Import existing users from game_site and/or ai-chat SQLite databases into dkz-auth,
 * preserving their usernames, display names, password hashes (argon2id or bcrypt),
 * and existing legacy Clerk user IDs (so linked site accounts & OWNER_USER_ID stay intact!).
 *
 * Usage:
 *   node scripts/import-existing-users.mjs \
 *     --auth-db /path/to/dkz-auth/data/auth.db \
 *     --game-db /path/to/game_site/data/game.db \
 *     --chat-db /path/to/ai-chat/data/chat.db \
 *     [--owner-username leo --owner-id user_xxx --owner-password ...]
 */
import Database from 'better-sqlite3';
import argon2 from 'argon2';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k.startsWith('--')) {
      const key = k.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        out[key] = true;
      } else {
        out[key] = next;
        i++;
      }
    }
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const authDbPath = args['auth-db'] || path.resolve(process.cwd(), 'data/auth.db');
fs.mkdirSync(path.dirname(authDbPath), { recursive: true });

const authDb = new Database(authDbPath);
authDb.pragma('journal_mode = WAL');
authDb.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT,
    email TEXT,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    disabled_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

const findByUsername = authDb.prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE');
const findById = authDb.prepare('SELECT * FROM users WHERE id = ?');
const insertUser = authDb.prepare(`
  INSERT INTO users (id, username, display_name, email, password_hash, role)
  VALUES (?, ?, ?, ?, ?, ?)
`);

let imported = 0;
let skipped = 0;
let needsPasswordReset = [];

function upsertCandidate({ id, username, displayName, email, passwordHash, role, source }) {
  if (!username) return;
  const cleanUser = String(username).trim();
  if (findByUsername.get(cleanUser)) {
    skipped++;
    return;
  }
  const finalId = id && !findById.get(id) ? id : `usr_${randomBytes(12).toString('hex')}`;
  if (!passwordHash) {
    // Account previously relied solely on Clerk with no local password hash.
    // Record it with a placeholder locked hash so admin can set a password via --set-password.
    needsPasswordReset.push({ id: finalId, username: cleanUser, source });
    insertUser.run(finalId, cleanUser, displayName || cleanUser, email || null, '!NEEDS_PASSWORD_RESET', role || 'user');
    imported++;
    return;
  }
  insertUser.run(finalId, cleanUser, displayName || cleanUser, email || null, passwordHash, role || 'user');
  imported++;
}

if (args['game-db']) {
  const gdb = new Database(args['game-db'], { readonly: true });
  const cols = gdb.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  const hasClerkCol = cols.includes('clerk_user_id');
  const hasDisplayCol = cols.includes('display_name');
  const rows = gdb.prepare('SELECT * FROM users').all();
  for (const r of rows) {
    upsertCandidate({
      id: hasClerkCol && r.clerk_user_id ? r.clerk_user_id : undefined,
      username: r.username,
      displayName: hasDisplayCol ? r.display_name : r.username,
      email: null,
      passwordHash: r.password_hash || '',
      role: 'user',
      source: 'game_site',
    });
  }
  gdb.close();
}

if (args['chat-db']) {
  const cdb = new Database(args['chat-db'], { readonly: true });
  const cols = cdb.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  const hasClerkCol = cols.includes('clerk_user_id');
  const rows = cdb.prepare('SELECT * FROM users').all();
  for (const r of rows) {
    upsertCandidate({
      id: hasClerkCol && r.clerk_user_id ? r.clerk_user_id : undefined,
      username: r.username,
      displayName: r.username,
      email: r.email || null,
      passwordHash: r.password || '',
      role: r.role || 'user',
      source: 'ai-chat',
    });
  }
  cdb.close();
}

if (args['set-password'] && args['username']) {
  const hash = await argon2.hash(String(args['set-password']), {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
  });
  const existing = findByUsername.get(String(args['username']).trim());
  if (existing) {
    authDb.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(hash, existing.id);
    console.log(`Updated password for existing user @${existing.username} (id=${existing.id})`);
  } else {
    const id = args['user-id'] ? String(args['user-id']) : `usr_${randomBytes(12).toString('hex')}`;
    insertUser.run(id, String(args['username']).trim(), args['display-name'] || String(args['username']).trim(), null, hash, args['role'] || 'admin');
    console.log(`Created user @${args['username']} (id=${id})`);
  }
}

console.log(`Done. Imported: ${imported}, Skipped (already exists): ${skipped}`);
if (needsPasswordReset.length > 0) {
  console.log('\nAccounts imported without a local password (previously Clerk-only) — set a password using:');
  for (const u of needsPasswordReset) {
    console.log(`  node scripts/import-existing-users.mjs --auth-db "${authDbPath}" --username "${u.username}" --set-password "<new-password>"   # id=${u.id} (${u.source})`);
  }
}
authDb.close();
