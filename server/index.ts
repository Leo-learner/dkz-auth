// Entry point for dkz-auth server (accounts.dkz12345.com).
import path from 'node:path';
import { AuthStore } from './db.js';
import { loadOrCreateKeys } from './keys.js';
import { buildApp } from './app.js';
import { AUTH_ISSUER } from '../gate/dkz-gate.js';

const PORT = Number(process.env.PORT || 4100);
const HOST = process.env.HOST || '127.0.0.1';
const DATA_DIR = process.env.DKZ_AUTH_DATA_DIR || path.resolve(process.cwd(), 'data');
const DB_PATH = process.env.DKZ_AUTH_DB_PATH || path.join(DATA_DIR, 'auth.db');
const KEY_DIR = process.env.DKZ_AUTH_KEY_DIR || path.join(DATA_DIR, 'keys');
const ISSUER = process.env.DKZ_AUTH_ISSUER || AUTH_ISSUER;
const COOKIE_DOMAIN = process.env.DKZ_AUTH_COOKIE_DOMAIN || undefined;
const COOKIE_SECURE = process.env.DKZ_AUTH_COOKIE_SECURE
  ? process.env.DKZ_AUTH_COOKIE_SECURE === 'true'
  : process.env.NODE_ENV === 'production';
const ALLOW_REGISTRATION = process.env.DKZ_AUTH_ALLOW_REGISTRATION !== 'false';
const EXTRA_ORIGINS = (process.env.DKZ_AUTH_ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const store = new AuthStore(DB_PATH);
const keys = loadOrCreateKeys(KEY_DIR);

// Prune expired sessions once an hour
setInterval(() => store.pruneExpiredSessions(), 60 * 60 * 1000).unref();

const app = await buildApp({
  store,
  keys,
  issuer: ISSUER,
  cookieDomain: COOKIE_DOMAIN,
  cookieSecure: COOKIE_SECURE,
  allowRegistration: ALLOW_REGISTRATION,
  allowedOrigins: EXTRA_ORIGINS,
});

await app.listen({ port: PORT, host: HOST });
console.log(`[dkz-auth] listening on http://${HOST}:${PORT} (issuer: ${ISSUER})`);
console.log(`[dkz-auth] public key: ${path.join(KEY_DIR, 'public.pem')}`);
