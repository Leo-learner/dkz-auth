// Fastify application for dkz-auth (https://accounts.dkz12345.com).
import Fastify, { type FastifyInstance, type FastifyRequest, type FastifyReply } from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import fastifyStatic from '@fastify/static';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AuthStore,
  USERNAME_RE,
  MIN_PASSWORD_LEN,
  hashPassword,
  verifyPassword,
} from './db.js';
import { signJwt, type SigningKeys } from './keys.js';
import { AUTH_ISSUER } from '../gate/dkz-gate.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const SSO_COOKIE_NAME = '__dkz_sso';
const SESSION_TTL_SEC = 30 * 24 * 60 * 60; // 30 days
const JWT_TTL_SEC = 300; // 5 minutes

export interface AppConfig {
  store: AuthStore;
  keys: SigningKeys;
  issuer?: string;
  cookieDomain?: string;
  cookieSecure?: boolean;
  allowRegistration?: boolean;
  allowedOrigins?: string[];
  trustProxy?: boolean;
}

function isOriginAllowed(origin: string, extraAllowed: string[]): boolean {
  if (!origin) return false;
  if (extraAllowed.includes(origin)) return true;
  try {
    const u = new URL(origin);
    if (u.protocol === 'https:' && (u.hostname === 'dkz12345.com' || u.hostname.endsWith('.dkz12345.com'))) {
      return true;
    }
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

export function isRedirectAllowed(redirectUrl: string, extraAllowed: string[]): boolean {
  if (!redirectUrl) return false;
  if (redirectUrl.startsWith('/') && !redirectUrl.startsWith('//')) return true;
  try {
    const u = new URL(redirectUrl);
    return isOriginAllowed(u.origin, extraAllowed);
  } catch {
    return false;
  }
}

export async function buildApp(config: AppConfig): Promise<FastifyInstance> {
  const issuer = (config.issuer ?? AUTH_ISSUER).replace(/\/+$/, '');
  const extraOrigins = config.allowedOrigins ?? [];
  const allowRegistration = config.allowRegistration !== false;
  const cookieSecure = config.cookieSecure ?? process.env.NODE_ENV === 'production';
  const cookieDomain = config.cookieDomain;

  const app = Fastify({
    logger: false,
    trustProxy: config.trustProxy ?? true,
  });

  await app.register(cookie);
  await app.register(cors, {
    credentials: true,
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      if (isOriginAllowed(origin, extraOrigins)) return cb(null, true);
      return cb(null, false);
    },
    methods: ['GET', 'POST', 'OPTIONS'],
  });

  await app.register(rateLimit, {
    global: false,
  });

  // Security headers
  app.addHook('onSend', async (_req, reply) => {
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    reply.header(
      'Content-Security-Policy',
      "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
    );
  });

  function setSsoCookie(reply: FastifyReply, rawToken: string) {
    reply.setCookie(SSO_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: cookieSecure,
      sameSite: 'lax',
      path: '/',
      maxAge: SESSION_TTL_SEC,
      ...(cookieDomain ? { domain: cookieDomain } : {}),
    });
  }

  function clearSsoCookie(reply: FastifyReply) {
    reply.clearCookie(SSO_COOKIE_NAME, {
      httpOnly: true,
      secure: cookieSecure,
      sameSite: 'lax',
      path: '/',
      ...(cookieDomain ? { domain: cookieDomain } : {}),
    });
  }

  function getSession(req: FastifyRequest) {
    const raw = req.cookies[SSO_COOKIE_NAME];
    if (!raw) return null;
    return config.store.findValidSessionByToken(raw);
  }

  function sanitizeUser(u: { id: string; username: string; display_name: string | null; email: string | null; role: string }) {
    return {
      id: u.id,
      username: u.username,
      name: u.display_name || u.username,
      email: u.email,
      role: u.role,
    };
  }

  // Health & public key discovery
  app.get('/api/health', async () => ({ ok: true, issuer }));
  app.get('/healthz', async () => ({ ok: true, issuer }));

  app.get('/.well-known/jwks.json', async (_req, reply) => {
    reply.header('Cache-Control', 'public, max-age=300');
    return { keys: [config.keys.jwk] };
  });

  app.get('/public-key.pem', async (_req, reply) => {
    reply.header('Content-Type', 'application/x-pem-file; charset=utf-8');
    reply.header('Cache-Control', 'public, max-age=300');
    return config.keys.publicPem;
  });

  // Current SSO session info
  app.get('/api/me', async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const found = getSession(req);
    if (!found) return reply.code(401).send({ error: 'Not signed in' });
    return {
      user: {
        ...sanitizeUser(found.user),
        authTime: found.session.auth_time,
      },
      allowRegistration,
    };
  });

  // Mint short-lived RS256 JWT for the calling *.dkz12345.com origin
  app.get('/api/token', async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const found = getSession(req);
    if (!found) return reply.code(401).send({ error: 'Not signed in' });

    const query = req.query as { aud?: string };
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : '';
    const requestedAzp = originHeader || (typeof query.aud === 'string' ? query.aud : '');
    const azp = requestedAzp.replace(/\/+$/, '');

    if (!azp || !isOriginAllowed(azp, extraOrigins)) {
      return reply.code(400).send({ error: 'Invalid or disallowed origin' });
    }

    const now = Math.floor(Date.now() / 1000);
    const payload = {
      iss: issuer,
      sub: found.user.id,
      sid: found.session.id,
      azp,
      iat: now,
      nbf: now - 5,
      exp: now + JWT_TTL_SEC,
      auth_time: found.session.auth_time,
      username: found.user.username,
      name: found.user.display_name || found.user.username,
      email: found.user.email,
      image: null,
    };

    const token = signJwt(config.keys, payload);
    return {
      token,
      expiresIn: JWT_TTL_SEC,
      user: {
        ...sanitizeUser(found.user),
        authTime: found.session.auth_time,
      },
    };
  });

  // Register (username + password)
  app.post(
    '/api/register',
    { config: { rateLimit: { max: 20, timeWindow: '15 minutes' } } },
    async (req, reply) => {
      if (!allowRegistration) {
        return reply.code(403).send({ error: 'Registration is currently disabled' });
      }
      const body = (req.body || {}) as {
        username?: string;
        password?: string;
        displayName?: string;
      };
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';
      const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';

      if (!USERNAME_RE.test(username)) {
        return reply.code(400).send({ error: '用户名需为 3-32 位字母、数字、下划线或连字符' });
      }
      if (password.length < MIN_PASSWORD_LEN || password.length > 128) {
        return reply.code(400).send({ error: `密码长度需为 ${MIN_PASSWORD_LEN}-128 位` });
      }
      if (config.store.findUserByUsername(username)) {
        return reply.code(409).send({ error: '该用户名已被占用' });
      }

      const passwordHash = await hashPassword(password);
      const user = config.store.createUser({
        username,
        displayName: displayName || username,
        passwordHash,
      });

      const { session, rawToken } = config.store.createSession({
        userId: user.id,
        ttlSeconds: SESSION_TTL_SEC,
        userAgent: req.headers['user-agent'],
        ip: req.ip,
      });

      setSsoCookie(reply, rawToken);
      return reply.code(201).send({
        user: { ...sanitizeUser(user), authTime: session.auth_time },
      });
    },
  );

  // Login (username + password)
  app.post(
    '/api/login',
    { config: { rateLimit: { max: 30, timeWindow: '15 minutes' } } },
    async (req, reply) => {
      const body = (req.body || {}) as { username?: string; password?: string };
      const username = typeof body.username === 'string' ? body.username.trim() : '';
      const password = typeof body.password === 'string' ? body.password : '';

      if (!username || !password) {
        return reply.code(400).send({ error: '请输入用户名和密码' });
      }

      const user = config.store.findUserByUsername(username);
      if (!user || user.disabled_at) {
        return reply.code(401).send({ error: '用户名或密码错误' });
      }

      const check = await verifyPassword(user.password_hash, password);
      if (!check.ok) {
        return reply.code(401).send({ error: '用户名或密码错误' });
      }

      // Transparently upgrade legacy bcrypt hashes to argon2id on successful login.
      if (check.needsRehash) {
        const upgraded = await hashPassword(password);
        config.store.updatePasswordHash(user.id, upgraded);
      }

      const { session, rawToken } = config.store.createSession({
        userId: user.id,
        ttlSeconds: SESSION_TTL_SEC,
        userAgent: req.headers['user-agent'],
        ip: req.ip,
      });

      setSsoCookie(reply, rawToken);
      return {
        user: { ...sanitizeUser(user), authTime: session.auth_time },
      };
    },
  );

  // Re-authenticate password to refresh auth_time (for owner sites like NBD / ClawDrop / PLOS)
  app.post(
    '/api/reauth',
    { config: { rateLimit: { max: 20, timeWindow: '15 minutes' } } },
    async (req, reply) => {
      const found = getSession(req);
      if (!found) return reply.code(401).send({ error: '请先登录' });

      const body = (req.body || {}) as { password?: string };
      const password = typeof body.password === 'string' ? body.password : '';
      if (!password) return reply.code(400).send({ error: '请输入密码' });

      const check = await verifyPassword(found.user.password_hash, password);
      if (!check.ok) return reply.code(401).send({ error: '密码错误' });

      const authTime = config.store.refreshAuthTime(found.session.id);
      return {
        ok: true,
        user: { ...sanitizeUser(found.user), authTime },
      };
    },
  );

  // Change password (and optionally sign out other devices)
  app.post('/api/change-password', async (req, reply) => {
    const found = getSession(req);
    if (!found) return reply.code(401).send({ error: '请先登录' });

    const body = (req.body || {}) as { currentPassword?: string; newPassword?: string };
    const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
    const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

    if (newPassword.length < MIN_PASSWORD_LEN || newPassword.length > 128) {
      return reply.code(400).send({ error: `新密码长度需为 ${MIN_PASSWORD_LEN}-128 位` });
    }

    const check = await verifyPassword(found.user.password_hash, currentPassword);
    if (!check.ok) return reply.code(401).send({ error: '当前密码错误' });

    const newHash = await hashPassword(newPassword);
    config.store.updatePasswordHash(found.user.id, newHash);
    config.store.deleteAllUserSessions(found.user.id, found.session.id);
    const authTime = config.store.refreshAuthTime(found.session.id);

    return { ok: true, authTime };
  });

  // Update display name
  app.post('/api/profile', async (req, reply) => {
    const found = getSession(req);
    if (!found) return reply.code(401).send({ error: '请先登录' });

    const body = (req.body || {}) as { displayName?: string };
    const displayName = typeof body.displayName === 'string' ? body.displayName.trim() : '';
    if (!displayName || displayName.length > 40) {
      return reply.code(400).send({ error: '昵称长度需为 1-40 位' });
    }
    config.store.updateDisplayName(found.user.id, displayName);
    return { ok: true, displayName };
  });

  // Logout current session
  app.post('/api/logout', async (req, reply) => {
    const raw = req.cookies[SSO_COOKIE_NAME];
    if (raw) config.store.deleteSessionByToken(raw);
    clearSsoCookie(reply);
    return { ok: true };
  });

  // Logout all sessions across all devices
  app.post('/api/logout-all', async (req, reply) => {
    const found = getSession(req);
    if (found) config.store.deleteAllUserSessions(found.user.id);
    clearSsoCookie(reply);
    return { ok: true };
  });

  // Static portal UI (works both from server/ via tsx and dist/server/ via node)
  const devPublicDir = path.resolve(__dirname, '../public');
  const publicDir = fs.existsSync(devPublicDir)
    ? devPublicDir
    : path.resolve(__dirname, '../../public');
  await app.register(fastifyStatic, {
    root: publicDir,
    prefix: '/',
    index: 'index.html',
  });

  // SPA fallback for /login, /register, /reauth, /account, /error
  for (const route of ['/login', '/register', '/reauth', '/account', '/error']) {
    app.get(route, async (_req, reply) => {
      return reply.sendFile('index.html');
    });
  }

  // Render unified Crystal Liquid Glass error page for browser HTML 404s; keep JSON 404 for APIs
  app.setNotFoundHandler(async (req, reply) => {
    const accept = typeof req.headers.accept === 'string' ? req.headers.accept : '';
    const isApi = req.url.startsWith('/api/') || req.url.startsWith('/.well-known/');
    if (req.method === 'GET' && !isApi && accept.includes('text/html')) {
      return reply.code(404).sendFile('index.html');
    }
    return reply.code(404).send({
      message: `Route ${req.method}:${req.url} not found`,
      error: 'Not Found',
      statusCode: 404,
    });
  });

  return app;
}
