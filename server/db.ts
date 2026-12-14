// SQLite storage for dkz-auth (users & SSO sessions) with argon2id + legacy bcrypt support.
import Database from 'better-sqlite3';
import argon2 from 'argon2';
import bcrypt from 'bcryptjs';
import { randomBytes, createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface UserRow {
  id: string;
  username: string;
  display_name: string | null;
  email: string | null;
  password_hash: string;
  role: string;
  disabled_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface SessionRow {
  id: string;
  user_id: string;
  token_hash: string;
  auth_time: number;
  expires_at: number;
  user_agent: string | null;
  ip: string | null;
  created_at: string;
}

export const USERNAME_RE = /^[a-zA-Z0-9_-]{3,32}$/;
export const MIN_PASSWORD_LEN = 8;

const ARGON2_OPTS = {
  type: argon2.argon2id,
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
} as const;

export function hashToken(raw: string): string {
  return createHash('sha256').update(raw).digest('hex');
}

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, ARGON2_OPTS);
}

/**
 * Verifies a password against either an argon2id hash or a legacy bcrypt ($2a$/$2b$/$2y$) hash.
 * Returns { ok, needsRehash } so bcrypt accounts are seamlessly upgraded to argon2id on login.
 */
export async function verifyPassword(
  storedHash: string,
  password: string,
): Promise<{ ok: boolean; needsRehash: boolean }> {
  if (!storedHash) return { ok: false, needsRehash: false };
  if (storedHash.startsWith('$argon2')) {
    try {
      const ok = await argon2.verify(storedHash, password);
      return { ok, needsRehash: false };
    } catch {
      return { ok: false, needsRehash: false };
    }
  }
  if (/^\$2[aby]\$/.test(storedHash)) {
    const ok = await bcrypt.compare(password, storedHash);
    return { ok, needsRehash: ok };
  }
  return { ok: false, needsRehash: false };
}

export class AuthStore {
  readonly db: Database.Database;

  constructor(dbPath: string) {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new Database(dbPath);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    this.migrate();
  }

  private migrate() {
    this.db.exec(`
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

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        auth_time INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        user_agent TEXT,
        ip TEXT,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );

      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
    `);
  }

  findUserByUsername(username: string): UserRow | undefined {
    return this.db
      .prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE')
      .get(username.trim()) as UserRow | undefined;
  }

  findUserById(id: string): UserRow | undefined {
    return this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;
  }

  createUser(params: {
    id?: string;
    username: string;
    displayName?: string | null;
    email?: string | null;
    passwordHash: string;
    role?: string;
  }): UserRow {
    const id = params.id || `usr_${randomBytes(12).toString('hex')}`;
    this.db
      .prepare(
        `INSERT INTO users (id, username, display_name, email, password_hash, role)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.username.trim(),
        params.displayName?.trim() || params.username.trim(),
        params.email?.trim() || null,
        params.passwordHash,
        params.role || 'user',
      );
    return this.findUserById(id)!;
  }

  updatePasswordHash(userId: string, newHash: string) {
    this.db
      .prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`)
      .run(newHash, userId);
  }

  updateDisplayName(userId: string, displayName: string) {
    this.db
      .prepare(`UPDATE users SET display_name = ?, updated_at = datetime('now') WHERE id = ?`)
      .run(displayName.trim(), userId);
  }

  createSession(params: {
    userId: string;
    ttlSeconds: number;
    userAgent?: string;
    ip?: string;
  }): { session: SessionRow; rawToken: string } {
    const id = `sess_${randomBytes(12).toString('hex')}`;
    const rawToken = randomBytes(32).toString('base64url');
    const tokenHash = hashToken(rawToken);
    const now = Math.floor(Date.now() / 1000);
    const expiresAt = now + params.ttlSeconds;

    this.db
      .prepare(
        `INSERT INTO sessions (id, user_id, token_hash, auth_time, expires_at, user_agent, ip)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, params.userId, tokenHash, now, expiresAt, params.userAgent ?? null, params.ip ?? null);

    const session = this.db.prepare('SELECT * FROM sessions WHERE id = ?').get(id) as SessionRow;
    return { session, rawToken };
  }

  findValidSessionByToken(rawToken: string): { session: SessionRow; user: UserRow } | null {
    const tokenHash = hashToken(rawToken);
    const now = Math.floor(Date.now() / 1000);
    const session = this.db
      .prepare('SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?')
      .get(tokenHash, now) as SessionRow | undefined;
    if (!session) return null;
    const user = this.findUserById(session.user_id);
    if (!user || user.disabled_at) return null;
    return { session, user };
  }

  refreshAuthTime(sessionId: string): number {
    const now = Math.floor(Date.now() / 1000);
    this.db.prepare('UPDATE sessions SET auth_time = ? WHERE id = ?').run(now, sessionId);
    return now;
  }

  deleteSessionByToken(rawToken: string) {
    this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(rawToken));
  }

  deleteAllUserSessions(userId: string, exceptSessionId?: string) {
    if (exceptSessionId) {
      this.db
        .prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?')
        .run(userId, exceptSessionId);
    } else {
      this.db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
    }
  }

  pruneExpiredSessions() {
    const now = Math.floor(Date.now() / 1000);
    this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  }

  close() {
    this.db.close();
  }
}
