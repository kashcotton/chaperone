import crypto from 'node:crypto';

const ALGO = 'aes-256-gcm';
const IV_BYTES = 12;

const SCRYPT_LEGACY = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const SCRYPT_CURRENT = { N: 32768, r: 8, p: 1, maxmem: 96 * 1024 * 1024 };

export function encryptText(plaintext, keyBuffer, aad) {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, keyBuffer, iv);
  if (aad) cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const body = `${iv.toString('base64')}.${authTag.toString('base64')}.${encrypted.toString('base64')}`;
  return aad ? `v2.${body}` : body;
}

export function decryptText(payload, keyBuffer, aad) {
  let raw = String(payload);
  let bound = false;
  if (raw.startsWith('v2.')) {
    raw = raw.slice(3);
    bound = true;
  }
  const parts = raw.split('.');
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted payload format');
  }
  const [ivB64, tagB64, dataB64] = parts;
  const decipher = crypto.createDecipheriv(ALGO, keyBuffer, Buffer.from(ivB64, 'base64'));
  if (bound) {
    if (!aad) throw new Error('Associated data required');
    decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  }
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64')), decipher.final()]);
  return decrypted.toString('utf8');
}

export function hashSecret(secret) {
  const { N, r, p } = SCRYPT_CURRENT;
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(secret), salt, 64, SCRYPT_CURRENT).toString('hex');
  return `scrypt2$${N}$${r}$${p}$${salt}$${derived}`;
}

export function verifySecret(secret, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  let params;
  let salt;
  let expectedHex;

  if (parts.length === 3 && parts[0] === 'scrypt') {
    params = SCRYPT_LEGACY;
    [, salt, expectedHex] = parts;
  } else if (parts.length === 6 && parts[0] === 'scrypt2') {
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    if (!Number.isInteger(N) || N < 16384 || N > 1048576 || r !== 8 || p < 1 || p > 4) return false;
    params = { N, r, p, maxmem: 256 * N * r + 32 * 1024 * 1024 };
    salt = parts[4];
    expectedHex = parts[5];
  } else {
    return false;
  }

  const derived = crypto.scryptSync(String(secret), salt, 64, params);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function needsRehash(storedHash) {
  return typeof storedHash === 'string' && !storedHash.startsWith(`scrypt2$${SCRYPT_CURRENT.N}$`);
}

export function generateToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token), 'utf8').digest('hex');
}

export function hmac(key, value) {
  return crypto.createHmac('sha256', key).update(String(value), 'utf8').digest('base64url');
}

export function safeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

export function randomDigits(length = 6) {
  let out = '';
  for (let i = 0; i < length; i += 1) out += crypto.randomInt(0, 10);
  return out;
}

export function randomGroupedCode(groups = 2, size = 4) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const parts = [];
  for (let g = 0; g < groups; g += 1) {
    let s = '';
    for (let i = 0; i < size; i += 1) s += alphabet[crypto.randomInt(0, alphabet.length)];
    parts.push(s);
  }
  return parts.join('-');
}

export function normalizeCode(code) {
  return String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function maskIp(ip) {
  if (!ip) return 'unknown';
  const clean = ip.replace(/^::ffff:/, '');
  if (clean === '::1' || clean === '127.0.0.1') return 'the server itself';
  if (clean.includes('.')) {
    const parts = clean.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.${parts[2]}.x`;
  }
  if (clean.includes(':')) {
    const parts = clean.split(':');
    return `${parts.slice(0, 3).join(':')}::x`;
  }
  return 'local';
}
