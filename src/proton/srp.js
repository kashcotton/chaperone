import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import * as openpgp from 'openpgp';

export const BIT_LENGTH = 2048;
const BYTE_LENGTH = BIT_LENGTH / 8;

export const MODULUS_PUBKEY = [
  '-----BEGIN PGP PUBLIC KEY BLOCK-----',
  '',
  'xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm',
  'L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ',
  'BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U',
  'MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat',
  'Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE',
  'kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF',
  'hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU',
  'WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE',
  '=Y4Mw',
  '-----END PGP PUBLIC KEY BLOCK-----',
].join('\n');

const STD_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BCRYPT_B64 = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

export class SrpError extends Error {}

function bcryptBase64(buf) {
  const std = Buffer.from(buf).toString('base64').replace(/=+$/, '');
  let out = '';
  for (const ch of std) out += BCRYPT_B64[STD_B64.indexOf(ch)];
  return out;
}

export function expandHash(data) {
  const parts = [];
  for (let i = 0; i < 4; i += 1) {
    parts.push(crypto.createHash('sha512').update(Buffer.concat([data, Buffer.from([i])])).digest());
  }
  return Buffer.concat(parts);
}

export function toBigInt(le) {
  const be = Buffer.from(le).reverse();
  return be.length ? BigInt(`0x${be.toString('hex')}`) : 0n;
}

export function fromBigInt(n, length = BYTE_LENGTH) {
  let hex = n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const be = Buffer.from(hex, 'hex');
  if (be.length > length) throw new SrpError('Number is too large for the SRP field.');
  const out = Buffer.alloc(length);
  be.reverse().copy(out, 0);
  return out;
}

export function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function bitLength(n) {
  return n === 0n ? 0 : n.toString(2).length;
}

export function hashPassword(version, password, username, saltB64, modulusBytes) {
  const pass = String(password);
  if (version === 3 || version === 4) {
    const salt = Buffer.concat([Buffer.from(saltB64, 'base64'), Buffer.from('proton')]);
    const crypted = bcrypt.hashSync(pass, `$2y$10$${bcryptBase64(salt)}`);
    return expandHash(Buffer.concat([Buffer.from(crypted), modulusBytes]));
  }
  throw new SrpError(`This Proton account uses an old sign-in scheme (version ${version}) that Chaperone doesn’t support.`);
}

export async function readSignedModulus(signed) {
  let message;
  try {
    message = await openpgp.readCleartextMessage({ cleartextMessage: String(signed) });
  } catch {
    throw new SrpError('Proton sent a sign-in challenge Chaperone couldn’t read.');
  }
  const verificationKeys = await openpgp.readKey({ armoredKey: MODULUS_PUBKEY });
  const result = await openpgp.verify({ message, verificationKeys, expectSigned: false });
  try {
    await result.signatures[0].verified;
  } catch {
    throw new SrpError('Proton’s sign-in challenge wasn’t signed by Proton. Stopping in case someone is in the middle.');
  }
  const text = String(result.data).trim();
  if (!/^[A-Za-z0-9+/=]+$/.test(text)) throw new SrpError('Proton’s sign-in challenge was malformed.');
  return Buffer.from(text, 'base64');
}

function checkParams(N, B) {
  if (bitLength(N) !== BIT_LENGTH) throw new SrpError('Proton’s sign-in modulus has the wrong size.');
  if (N % 8n !== 3n) throw new SrpError('Proton’s sign-in modulus failed a safety check.');
  if (B <= 1n || B >= N - 1n) throw new SrpError('Proton’s sign-in challenge was out of range.');
  if (modPow(2n, N >> 1n, N) !== N - 1n) throw new SrpError('Proton’s sign-in modulus failed a safety check.');
}

function randomBelow(max) {
  const bytes = Math.ceil(bitLength(max) / 8);
  for (;;) {
    const candidate = BigInt(`0x${crypto.randomBytes(bytes).toString('hex')}`);
    if (candidate < max) return candidate;
  }
}

export function multiplier(N) {
  const k = toBigInt(expandHash(Buffer.concat([fromBigInt(2n), fromBigInt(N)]))) % N;
  if (k <= 1n || k >= N - 1n) throw new SrpError('Proton’s sign-in multiplier was out of range.');
  return k;
}

export function generateProofs({ modulusBytes, serverEphemeralB64, hashedPassword, secret }) {
  const N = toBigInt(modulusBytes);
  const serverEphemeral = Buffer.from(serverEphemeralB64, 'base64');
  const B = toBigInt(serverEphemeral);
  checkParams(N, B);

  const g = 2n;
  const k = multiplier(N);
  const x = toBigInt(hashedPassword);
  const lower = BigInt(BIT_LENGTH * 2);

  let a;
  let A;
  let u;
  for (;;) {
    a = secret ?? randomBelow(N - 1n);
    if (a <= lower || a >= N - 1n) {
      if (secret !== undefined) throw new SrpError('Bad client secret.');
      continue;
    }
    A = fromBigInt(modPow(g, a, N));
    u = toBigInt(expandHash(Buffer.concat([A, serverEphemeral])));
    if (u !== 0n) break;
    if (secret !== undefined) throw new SrpError('Bad client secret.');
  }

  const base = (((B - ((k * modPow(g, x, N)) % N)) % N) + N) % N;
  const exponent = (u * x + a) % (N - 1n);
  const S = fromBigInt(modPow(base, exponent, N));
  const clientProof = expandHash(Buffer.concat([A, serverEphemeral, S]));
  const expectedServerProof = expandHash(Buffer.concat([A, clientProof, S]));

  return {
    clientEphemeral: A.toString('base64'),
    clientProof: clientProof.toString('base64'),
    expectedServerProof: expectedServerProof.toString('base64'),
  };
}

export async function computeLogin({ version, username, password, saltB64, signedModulus, serverEphemeralB64 }) {
  const modulusBytes = await readSignedModulus(signedModulus);
  const hashedPassword = hashPassword(version, password, username, saltB64, modulusBytes);
  return generateProofs({ modulusBytes, serverEphemeralB64, hashedPassword });
}
