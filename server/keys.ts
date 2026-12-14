// RSA-2048 keypair management and RS256 JWT signing for dkz-auth.
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  createHash,
  type KeyObject,
} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface SigningKeys {
  kid: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
  publicPem: string;
  jwk: Record<string, unknown>;
}

const base64url = (input: Buffer | string) => Buffer.from(input).toString('base64url');

export function loadOrCreateKeys(keyDir: string): SigningKeys {
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  const privPath = path.join(keyDir, 'private.pem');
  const pubPath = path.join(keyDir, 'public.pem');

  let privatePem: string;
  let publicPem: string;

  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    privatePem = fs.readFileSync(privPath, 'utf8');
    publicPem = fs.readFileSync(pubPath, 'utf8');
  } else {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    privatePem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    publicPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    fs.writeFileSync(privPath, privatePem, { mode: 0o600 });
    fs.writeFileSync(pubPath, publicPem, { mode: 0o644 });
  }

  const privateKey = createPrivateKey(privatePem);
  const publicKey = createPublicKey(publicPem);
  const kid = 'dkz_' + createHash('sha256').update(publicPem).digest('hex').slice(0, 12);
  const exportedJwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;

  return {
    kid,
    privateKey,
    publicKey,
    publicPem,
    jwk: {
      ...exportedJwk,
      kid,
      use: 'sig',
      alg: 'RS256',
    },
  };
}

export function signJwt(keys: SigningKeys, payload: Record<string, unknown>): string {
  const header = { alg: 'RS256', typ: 'JWT', kid: keys.kid };
  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
  const signature = cryptoSign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), keys.privateKey);
  return `${signingInput}.${base64url(signature)}`;
}
