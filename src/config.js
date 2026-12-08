import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(process.cwd(), 'data'));

export function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

function resolveDbPath() {
  if (process.env.DB_PATH) return process.env.DB_PATH;
  const current = path.join(DATA_DIR, 'chaperone.db');
  const legacy = path.join(DATA_DIR, 'protonshare.db');
  if (!fs.existsSync(current) && fs.existsSync(legacy)) return legacy;
  return current;
}

export function loadVaultKey() {
  if (process.env.VAULT_KEY) {
    const raw = process.env.VAULT_KEY.trim();
    if (/^[0-9a-fA-F]{64}$/.test(raw)) {
      return Buffer.from(raw, 'hex');
    }
    console.warn(
      '[chaperone] VAULT_KEY is not a 64-character hex key, so it is being hashed into one. ' +
        'For new installs, generate a proper key with `openssl rand -hex 32`.'
    );
    return crypto.createHash('sha256').update(raw, 'utf8').digest();
  }

  ensureDataDir();
  const keyFile = path.join(DATA_DIR, 'vault.key');
  if (fs.existsSync(keyFile)) {
    try {
      const mode = fs.statSync(keyFile).mode & 0o777;
      if (mode & 0o077) fs.chmodSync(keyFile, 0o600);
    } catch {}
    const hex = fs.readFileSync(keyFile, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
    throw new Error(`vault.key at ${keyFile} is malformed. Refusing to start rather than overwrite it.`);
  }

  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, key.toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  return key;
}

function num(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function flag(value) {
  return value === 'true' || value === '1';
}

export const config = {
  port: num(process.env.PORT, 3080),
  host: process.env.HOST || '0.0.0.0',
  dataDir: DATA_DIR,
  dbPath: resolveDbPath(),
  trustProxy: flag(process.env.TRUST_PROXY),
  sessionTtlMs: num(process.env.SESSION_TTL_HOURS, 12) * 60 * 60 * 1000,
  sessionIdleMs: num(process.env.SESSION_IDLE_MINUTES, 30) * 60 * 1000,
  defaultMaxSlots: num(process.env.DEFAULT_MAX_SLOTS, 10),
  defaultDeviceLimit: num(process.env.DEFAULT_DEVICES_PER_PERSON, 1),
  publicUrl: (process.env.PUBLIC_URL || '').replace(/\/+$/, ''),
  setupCode: (process.env.SETUP_CODE || '').trim(),
  protonSignIn: flag(String(process.env.PROTON_SIGN_IN || '').toLowerCase()),
  protonApiUrl: (process.env.PROTON_API_URL || 'https://vpn-api.proton.me').replace(/\/+$/, ''),
  protonAppVersion: (process.env.PROTON_APP_VERSION || '').trim(),
  protonSessionMs: num(process.env.PROTON_SESSION_HOURS, 12) * 60 * 60 * 1000,
};
