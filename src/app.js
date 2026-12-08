import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import express from 'express';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import QRCode from 'qrcode';

import { config as defaultConfig, loadVaultKey } from './config.js';
import {
  encryptText,
  decryptText,
  hashSecret,
  verifySecret,
  needsRehash,
  generateToken,
  hashToken,
  hmac,
  safeEqual,
  randomDigits,
  randomGroupedCode,
  normalizeCode,
  maskIp,
} from './crypto.js';
import { generateTotpSecret, verifyTotp, otpauthUri } from './totp.js';
import { parseWireGuardConfig } from './wireguard.js';
import {
  ProtonClient,
  ProtonError,
  DEFAULT_APP_VERSION,
  generateWireGuardKeys,
  buildWireGuardConfig,
  pickServer,
  countriesFrom,
  protonDeviceName,
} from './proton/client.js';
import { SrpError } from './proton/srp.js';
import {
  getDb,
  getSetting,
  setSetting,
  deleteSetting,
  logAudit,
  purgeExpiredSessions,
} from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');

const COOKIE_PLAIN = 'chaperone_session';
const COOKIE_SECURE = '__Host-chaperone_session';
const MAX_PIN_ATTEMPTS = 5;
const MAX_CHALLENGE_ATTEMPTS = 5;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const LOCKOUT_FREE_FAILURES = 5;
const LOCKOUT_BASE_MS = 60 * 1000;
const LOCKOUT_MAX_MS = 60 * 60 * 1000;
const MIN_PASSPHRASE = 12;
const RECOVERY_CODE_COUNT = 8;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const ID_RE = /^[0-9a-f-]{36}$/;
const PROTON_WG_URL = 'https://account.protonvpn.com/u/0/vpn/WireGuard';

const QR_STYLE = {
  errorCorrectionLevel: 'M',
  margin: 1,
  width: 360,
  color: { dark: '#1D2125', light: '#FFFFFF' },
};

function sanitizeFilename(name) {
  const cleaned = String(name || 'family-vpn')
    .replace(/[^a-zA-Z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 15);
  return `${cleaned || 'family-vpn'}.conf`;
}

function cleanText(value, max) {
  return String(value ?? '')
    .replace(/[\u0000-\u001F\u007F]/g, ' ')
    .trim()
    .slice(0, max);
}

function validatePassphrase(passphrase) {
  if (passphrase.length < MIN_PASSPHRASE) {
    return `Use at least ${MIN_PASSPHRASE} characters. A few unrelated words works well.`;
  }
  if (passphrase.length > 256) {
    return 'That passphrase is too long (256 characters max).';
  }
  if (/^(.)\1+$/.test(passphrase) || new Set(passphrase).size < 5) {
    return 'That passphrase is too repetitive. Mix in more distinct characters.';
  }
  return null;
}

function nameKey(name) {
  return String(name || '').trim().replace(/\s+/g, ' ').toLocaleLowerCase('en');
}

function parseFeatures(json) {
  try {
    const list = JSON.parse(json || '[]');
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

export function createApp(options = {}) {
  const appConfig = { ...defaultConfig, ...(options.config || {}) };
  const db = options.db || getDb();
  const vaultKey = options.vaultKey || loadVaultKey();
  const disableRateLimit = Boolean(options.disableRateLimit);
  const now = () => (options.now ? options.now() : Date.now());

  const csrfKey = Buffer.from(crypto.hkdfSync('sha256', vaultKey, Buffer.alloc(0), 'chaperone/csrf', 32));

  const app = express();
  app.set('trust proxy', appConfig.trustProxy ? 1 : false);

  const setupCode = String(options.setupCode ?? appConfig.setupCode ?? '').trim() || randomGroupedCode(2, 4);
  app.locals.setupCode = setupCode;
  app.locals.isSetupComplete = () => Boolean(getSetting(db, 'admin_hash'));

  const protonEnabled = appConfig.protonSignIn === true;
  const PROTON_LOCK_COOLDOWN_MS = 60 * 60 * 1000;
  let protonBlockedUntil = 0;
  const proton = new ProtonClient({
    baseUrl: appConfig.protonApiUrl || 'https://vpn-api.proton.me',
    appVersion: appConfig.protonAppVersion || DEFAULT_APP_VERSION,
    fetchImpl: options.protonFetch || fetch,
    now,
  });
  let protonSince = 0;
  let protonLastUsed = 0;

  function protonExpired() {
    const ttl = appConfig.protonSessionMs || 12 * 60 * 60 * 1000;
    return proton.session && protonLastUsed && now() - protonLastUsed > ttl;
  }

  async function protonForget() {
    await proton.logout();
    protonSince = 0;
    protonLastUsed = 0;
  }

  function maxSlotsSetting() {
    return Number(getSetting(db, 'max_slots', String(appConfig.defaultMaxSlots)));
  }

  function defaultDeviceLimit() {
    const stored = Number(getSetting(db, 'default_device_limit', ''));
    if (Number.isInteger(stored) && stored >= 1) return stored;
    return Math.max(1, Math.trunc(appConfig.defaultDeviceLimit));
  }

  function customLimits() {
    const map = new Map();
    for (const row of db.prepare('SELECT name_key, device_limit FROM member_limits').all()) {
      map.set(row.name_key, Number(row.device_limit));
    }
    return map;
  }

  function limitFor(key, custom = customLimits()) {
    return custom.get(key) ?? defaultDeviceLimit();
  }

  function activeCountFor(key) {
    return db
      .prepare("SELECT member_name FROM configs WHERE status = 'active'")
      .all()
      .filter((r) => nameKey(r.member_name) === key).length;
  }

  function nextSlotNo() {
    const taken = new Set(
      db.prepare("SELECT slot_no FROM configs WHERE status = 'active' AND slot_no IS NOT NULL").all().map((r) => Number(r.slot_no))
    );
    let n = 1;
    while (taken.has(n)) n += 1;
    return n;
  }

  function migrate() {
    const missing = db.prepare("SELECT id FROM configs WHERE status = 'active' AND slot_no IS NULL ORDER BY created_at ASC").all();
    for (const row of missing) {
      db.prepare('UPDATE configs SET slot_no = ? WHERE id = ?').run(nextSlotNo(), row.id);
    }
    db.prepare("UPDATE configs SET slot_no = NULL WHERE status = 'revoked'").run();

    if (getSetting(db, 'features_v2') !== '1') {
      const rows = db.prepare("SELECT id, encrypted_conf FROM configs WHERE status = 'active' AND encrypted_conf IS NOT NULL").all();
      for (const row of rows) {
        try {
          const parsed = parseWireGuardConfig(decryptText(row.encrypted_conf, vaultKey, row.id));
          if (!parsed.valid) continue;
          db.prepare('UPDATE configs SET features_json = ?, port_forwarding = ? WHERE id = ?').run(
            JSON.stringify(parsed.metadata.features),
            parsed.metadata.portForwarding ? 1 : 0,
            row.id
          );
        } catch {}
      }
      setSetting(db, 'features_v2', '1');
    }
  }

  migrate();

  app.use(
    helmet({
      referrerPolicy: { policy: 'no-referrer' },
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'none'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          connectSrc: ["'self'"],
          fontSrc: ["'self'"],
          manifestSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameSrc: protonEnabled ? [new URL(appConfig.protonApiUrl || 'https://vpn-api.proton.me').origin] : ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"],
          formAction: ["'self'"],
          requireTrustedTypesFor: ["'script'"],
          trustedTypes: ["'none'"],
        },
      },
      crossOriginEmbedderPolicy: false,
      strictTransportSecurity: { maxAge: 31536000, includeSubDomains: false },
    })
  );

  app.use((_req, res, next) => {
    res.setHeader(
      'Permissions-Policy',
      'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), interest-cohort=(), browsing-topics=()'
    );
    res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
    next();
  });

  app.use(cookieParser());
  app.use(express.json({ limit: '48kb', strict: true }));

  function allowedOrigins(req) {
    const set = new Set();
    const host = req.get('host');
    if (host) {
      set.add(`http://${host}`);
      set.add(`https://${host}`);
    }
    const fwdHost = appConfig.trustProxy ? req.get('x-forwarded-host') : null;
    if (fwdHost) set.add(`https://${fwdHost.split(',')[0].trim()}`);
    if (appConfig.publicUrl) {
      try {
        set.add(new URL(appConfig.publicUrl).origin);
      } catch {}
    }
    return set;
  }

  app.use('/api', (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      if (!req.is('application/json')) {
        return res.status(415).json({ error: 'Requests must be sent as JSON.' });
      }
      const origin = req.get('origin');
      if (origin && !allowedOrigins(req).has(origin)) {
        return res.status(403).json({ error: 'Cross-origin request blocked.' });
      }
    }
    next();
  });

  const noopLimiter = (_req, _res, next) => next();
  const limiter = (max, windowMs, message) =>
    disableRateLimit
      ? noopLimiter
      : rateLimit({ windowMs, max, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: message } });

  const apiLimiter = limiter(600, 60 * 1000, 'Too many requests. Slow down for a minute.');
  const authLimiter = limiter(10, 15 * 60 * 1000, 'Too many sign-in attempts from this network. Try again in 15 minutes.');
  const claimLimiter = limiter(30, 15 * 60 * 1000, 'Too many requests. Wait a few minutes, then try again.');

  app.use('/api', apiLimiter);

  function isSecureRequest(req) {
    return req.secure;
  }

  function readSessionToken(req) {
    const raw = req.cookies?.[COOKIE_SECURE] || req.cookies?.[COOKIE_PLAIN];
    return typeof raw === 'string' && raw.length <= 64 ? raw : null;
  }

  function clearSessionCookies(res) {
    res.clearCookie(COOKIE_PLAIN, { path: '/', httpOnly: true, sameSite: 'strict' });
    res.clearCookie(COOKIE_SECURE, { path: '/', httpOnly: true, sameSite: 'strict', secure: true });
  }

  function issueSession(req, res) {
    const rawToken = generateToken(32);
    const t = now();
    db.prepare('INSERT INTO sessions (token_hash, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?)').run(
      hashToken(rawToken),
      t,
      t + appConfig.sessionTtlMs,
      t
    );
    const secure = isSecureRequest(req);
    clearSessionCookies(res);
    res.cookie(secure ? COOKIE_SECURE : COOKIE_PLAIN, rawToken, {
      httpOnly: true,
      sameSite: 'strict',
      secure,
      path: '/',
    });
    return hashToken(rawToken);
  }

  function csrfFor(tokenHash) {
    return hmac(csrfKey, tokenHash);
  }

  function getAuthenticatedSession(req) {
    const rawToken = readSessionToken(req);
    if (!rawToken) return null;

    purgeExpiredSessions(db, appConfig.sessionIdleMs);
    const tokenHash = hashToken(rawToken);
    const t = now();
    const session = db
      .prepare('SELECT token_hash, expires_at, last_seen_at FROM sessions WHERE token_hash = ? AND expires_at > ? AND last_seen_at > ?')
      .get(tokenHash, t, t - appConfig.sessionIdleMs);

    if (!session) return null;
    db.prepare('UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?').run(t, tokenHash);
    return session;
  }

  function requireAdmin(req, res, next) {
    if (!getSetting(db, 'admin_hash')) {
      return res.status(403).json({ error: 'Finish setting up Chaperone first.' });
    }
    const session = getAuthenticatedSession(req);
    if (!session) {
      return res.status(401).json({ error: 'Your session ended. Unlock again to continue.', reason: 'unauthenticated' });
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      const provided = req.get('x-csrf-token') || '';
      if (!safeEqual(provided, csrfFor(session.token_hash))) {
        return res.status(403).json({ error: 'Security check failed. Reload the page and try again.', reason: 'csrf' });
      }
    }
    req.session = session;
    next();
  }

  function lockoutRemainingMs() {
    const until = Number(getSetting(db, 'login_locked_until', '0'));
    return Math.max(0, until - now());
  }

  function recordLoginFailure(req, reason) {
    const failures = Number(getSetting(db, 'login_failures', '0')) + 1;
    setSetting(db, 'login_failures', String(failures));
    if (failures >= LOCKOUT_FREE_FAILURES) {
      const lockMs = Math.min(LOCKOUT_MAX_MS, LOCKOUT_BASE_MS * 2 ** (failures - LOCKOUT_FREE_FAILURES));
      setSetting(db, 'login_locked_until', String(now() + lockMs));
      logAudit(db, 'login_locked', `Sign-in paused for ${Math.round(lockMs / 60000)} min after ${failures} failed attempts`, maskIp(req.ip));
    } else {
      logAudit(db, 'login_failed', reason, maskIp(req.ip));
    }
  }

  function resetLoginFailures() {
    setSetting(db, 'login_failures', '0');
    deleteSetting(db, 'login_locked_until');
  }

  function lockedResponse(res) {
    const mins = Math.ceil(lockoutRemainingMs() / 60000);
    return res.status(429).json({
      error: `Too many failed attempts. Sign-in is paused for ${mins} more minute${mins === 1 ? '' : 's'}.`,
      reason: 'locked',
      retryAfterMs: lockoutRemainingMs(),
    });
  }

  function totpEnabled() {
    return Boolean(getSetting(db, 'totp_secret'));
  }

  function readTotpSecret(key) {
    const enc = getSetting(db, key);
    if (!enc) return null;
    try {
      return decryptText(enc, vaultKey, key);
    } catch {
      return null;
    }
  }

  function consumeSecondFactor(code) {
    const secret = readTotpSecret('totp_secret');
    if (!secret) return false;
    const clean = String(code || '').trim();

    if (/^\d{6}$/.test(clean.replace(/\s/g, ''))) {
      const lastStep = Number(getSetting(db, 'totp_last_step', '-1'));
      const step = verifyTotp(secret, clean, { now: now(), lastUsedStep: lastStep });
      if (step === null) return false;
      setSetting(db, 'totp_last_step', String(step));
      return 'totp';
    }

    const normalized = normalizeCode(clean);
    if (normalized.length !== 10) return false;
    let codes = [];
    try {
      codes = JSON.parse(getSetting(db, 'totp_recovery', '[]'));
    } catch {
      codes = [];
    }
    const h = hashToken(normalized);
    const idx = codes.findIndex((c) => safeEqual(c, h));
    if (idx === -1) return false;
    codes.splice(idx, 1);
    setSetting(db, 'totp_recovery', JSON.stringify(codes));
    return 'recovery';
  }

  function newRecoveryCodes() {
    const plain = [];
    const hashed = [];
    for (let i = 0; i < RECOVERY_CODE_COUNT; i += 1) {
      const code = randomGroupedCode(2, 5);
      plain.push(code);
      hashed.push(hashToken(normalizeCode(code)));
    }
    setSetting(db, 'totp_recovery', JSON.stringify(hashed));
    return plain;
  }

  function recoveryCodesLeft() {
    try {
      return JSON.parse(getSetting(db, 'totp_recovery', '[]')).length;
    } catch {
      return 0;
    }
  }

  function revokeOtherSessions(keepHash) {
    if (keepHash) {
      db.prepare('DELETE FROM sessions WHERE token_hash != ?').run(keepHash);
    } else {
      db.prepare('DELETE FROM sessions').run();
    }
  }

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  app.get('/api/auth/status', (req, res) => {
    const setupComplete = Boolean(getSetting(db, 'admin_hash'));
    const session = setupComplete ? getAuthenticatedSession(req) : null;
    const body = {
      setupComplete,
      authenticated: Boolean(session),
      householdName: getSetting(db, 'household_name', 'Family VPN'),
    };
    if (session) {
      body.csrfToken = csrfFor(session.token_hash);
      body.twoFactorEnabled = totpEnabled();
      body.recoveryCodesLeft = totpEnabled() ? recoveryCodesLeft() : 0;
      body.maxSlots = maxSlotsSetting();
      body.defaultDeviceLimit = defaultDeviceLimit();
      body.idleMinutes = Math.round(appConfig.sessionIdleMs / 60000);
      body.sessionExpiresAt = session.expires_at;
    }
    res.json(body);
  });

  app.post('/api/auth/setup', authLimiter, (req, res) => {
    if (getSetting(db, 'admin_hash')) {
      return res.status(409).json({ error: 'Chaperone is already set up.' });
    }

    if (!safeEqual(normalizeCode(req.body?.setupCode), normalizeCode(setupCode))) {
      logAudit(db, 'setup_failed', 'Setup attempted with a wrong setup code', maskIp(req.ip));
      return res.status(403).json({
        error: 'That setup code doesn’t match. Find it in the server’s console output (or in `docker logs chaperone`).',
        field: 'setupCode',
      });
    }

    if (req.body?.acceptTerms !== true) {
      return res.status(400).json({
        error: 'Tick the box to confirm you understand Chaperone isn’t made by Proton and your Proton account is your responsibility.',
        field: 'acceptTerms',
      });
    }

    const passphrase = String(req.body?.passphrase || '');
    const householdName = cleanText(req.body?.householdName, 60) || 'Family VPN';
    const maxSlots = Math.min(100, Math.max(1, Math.trunc(Number(req.body?.maxSlots) || appConfig.defaultMaxSlots)));

    const problem = validatePassphrase(passphrase);
    if (problem) return res.status(400).json({ error: problem, field: 'passphrase' });

    setSetting(db, 'admin_hash', hashSecret(passphrase));
    setSetting(db, 'household_name', householdName);
    setSetting(db, 'max_slots', String(maxSlots));
    setSetting(db, 'setup_completed_at', String(now()));
    setSetting(db, 'terms_accepted_at', String(now()));
    setSetting(db, 'features_v2', '1');
    resetLoginFailures();

    logAudit(db, 'admin_setup', `Vault created for “${householdName}” with ${maxSlots} connections`, maskIp(req.ip));
    const tokenHash = issueSession(req, res);
    res.status(201).json({ ok: true, householdName, maxSlots, csrfToken: csrfFor(tokenHash) });
  });

  app.post('/api/auth/login', authLimiter, (req, res) => {
    const adminHash = getSetting(db, 'admin_hash');
    if (!adminHash) {
      return res.status(400).json({ error: 'Chaperone hasn’t been set up yet.' });
    }
    if (lockoutRemainingMs() > 0) return lockedResponse(res);

    const passphrase = String(req.body?.passphrase || '').slice(0, 256);
    if (!verifySecret(passphrase, adminHash)) {
      recordLoginFailure(req, 'Wrong passphrase entered');
      if (lockoutRemainingMs() > 0) return lockedResponse(res);
      return res.status(401).json({ error: 'That passphrase isn’t right.' });
    }

    if (needsRehash(adminHash)) {
      setSetting(db, 'admin_hash', hashSecret(passphrase));
    }

    if (totpEnabled()) {
      const challenge = generateToken(32);
      db.prepare('INSERT INTO login_challenges (token_hash, expires_at) VALUES (?, ?)').run(
        hashToken(challenge),
        now() + CHALLENGE_TTL_MS
      );
      return res.json({ ok: true, twoFactorRequired: true, challenge });
    }

    resetLoginFailures();
    logAudit(db, 'admin_login', 'Admin unlocked the vault', maskIp(req.ip));
    const tokenHash = issueSession(req, res);
    res.json({ ok: true, csrfToken: csrfFor(tokenHash) });
  });

  app.post('/api/auth/login/verify', authLimiter, (req, res) => {
    if (lockoutRemainingMs() > 0) return lockedResponse(res);
    purgeExpiredSessions(db);

    const challenge = String(req.body?.challenge || '');
    const row = TOKEN_RE.test(challenge)
      ? db.prepare('SELECT token_hash, attempts FROM login_challenges WHERE token_hash = ? AND expires_at > ?').get(hashToken(challenge), now())
      : null;
    if (!row) {
      return res.status(401).json({ error: 'That sign-in attempt expired. Enter your passphrase again.', reason: 'challenge_expired' });
    }

    const used = consumeSecondFactor(req.body?.code);
    if (!used) {
      const attempts = row.attempts + 1;
      if (attempts >= MAX_CHALLENGE_ATTEMPTS) {
        db.prepare('DELETE FROM login_challenges WHERE token_hash = ?').run(row.token_hash);
      } else {
        db.prepare('UPDATE login_challenges SET attempts = ? WHERE token_hash = ?').run(attempts, row.token_hash);
      }
      recordLoginFailure(req, 'Wrong two-factor code entered');
      if (lockoutRemainingMs() > 0) return lockedResponse(res);
      return res.status(401).json({
        error: 'That code didn’t work. Codes change every 30 seconds, so try the newest one.',
        reason: attempts >= MAX_CHALLENGE_ATTEMPTS ? 'challenge_expired' : 'bad_code',
      });
    }

    db.prepare('DELETE FROM login_challenges WHERE token_hash = ?').run(row.token_hash);
    resetLoginFailures();
    logAudit(
      db,
      'admin_login',
      used === 'recovery' ? `Admin unlocked with a recovery code (${recoveryCodesLeft()} left)` : 'Admin unlocked with two-factor',
      maskIp(req.ip)
    );
    const tokenHash = issueSession(req, res);
    res.json({ ok: true, csrfToken: csrfFor(tokenHash), usedRecoveryCode: used === 'recovery' });
  });

  app.post('/api/auth/logout', (req, res) => {
    const rawToken = readSessionToken(req);
    if (rawToken) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(rawToken));
    }
    clearSessionCookies(res);
    res.json({ ok: true });
  });

  app.post('/api/security/sessions/revoke-others', requireAdmin, (req, res) => {
    const count = db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE token_hash != ?').get(req.session.token_hash).n;
    revokeOtherSessions(req.session.token_hash);
    logAudit(db, 'sessions_revoked', `Signed out ${count} other session${count === 1 ? '' : 's'}`, maskIp(req.ip));
    res.json({ ok: true, revoked: Number(count) });
  });

  app.post('/api/security/passphrase', requireAdmin, authLimiter, async (req, res) => {
    const current = String(req.body?.current || '');
    const next = String(req.body?.next || '');
    if (!verifySecret(current, getSetting(db, 'admin_hash'))) {
      recordLoginFailure(req, 'Wrong current passphrase while changing passphrase');
      return res.status(401).json({ error: 'Your current passphrase isn’t right.', field: 'current' });
    }
    const problem = validatePassphrase(next);
    if (problem) return res.status(400).json({ error: problem, field: 'next' });
    if (current === next) return res.status(400).json({ error: 'Choose a passphrase you haven’t used here before.', field: 'next' });

    setSetting(db, 'admin_hash', hashSecret(next));
    revokeOtherSessions(null);
    if (proton.session) await protonForget();
    logAudit(db, 'passphrase_changed', 'Admin passphrase changed; all other sessions signed out', maskIp(req.ip));
    const tokenHash = issueSession(req, res);
    res.json({ ok: true, csrfToken: csrfFor(tokenHash) });
  });

  app.post('/api/security/2fa/begin', requireAdmin, authLimiter, async (req, res) => {
    if (totpEnabled()) return res.status(409).json({ error: 'Two-factor is already on.' });
    if (!verifySecret(String(req.body?.passphrase || ''), getSetting(db, 'admin_hash'))) {
      recordLoginFailure(req, 'Wrong passphrase while turning on two-factor');
      return res.status(401).json({ error: 'That passphrase isn’t right.', field: 'passphrase' });
    }
    const secret = generateTotpSecret();
    setSetting(db, 'totp_pending', encryptText(secret, vaultKey, 'totp_pending'));
    const household = getSetting(db, 'household_name', 'Family VPN');
    const uri = otpauthUri(secret, household);
    const qrDataUrl = await QRCode.toDataURL(uri, QR_STYLE);
    res.json({ secret: secret.replace(/(.{4})/g, '$1 ').trim(), qrDataUrl });
  });

  app.post('/api/security/2fa/enable', requireAdmin, (req, res) => {
    const pending = readTotpSecret('totp_pending');
    if (!pending) return res.status(409).json({ error: 'Start two-factor setup again.' });
    const step = verifyTotp(pending, req.body?.code, { now: now() });
    if (step === null) {
      return res.status(400).json({ error: 'That code didn’t match. Check your device’s clock and use the newest code.', field: 'code' });
    }
    setSetting(db, 'totp_secret', encryptText(pending, vaultKey, 'totp_secret'));
    setSetting(db, 'totp_last_step', String(step));
    deleteSetting(db, 'totp_pending');
    const recoveryCodes = newRecoveryCodes();
    revokeOtherSessions(req.session.token_hash);
    logAudit(db, '2fa_enabled', 'Two-factor turned on; other sessions signed out', maskIp(req.ip));
    res.json({ ok: true, recoveryCodes });
  });

  app.post('/api/security/2fa/disable', requireAdmin, authLimiter, (req, res) => {
    if (!totpEnabled()) return res.json({ ok: true });
    if (!verifySecret(String(req.body?.passphrase || ''), getSetting(db, 'admin_hash'))) {
      recordLoginFailure(req, 'Wrong passphrase while turning off two-factor');
      return res.status(401).json({ error: 'That passphrase isn’t right.', field: 'passphrase' });
    }
    if (!consumeSecondFactor(req.body?.code)) {
      return res.status(400).json({ error: 'That code didn’t work.', field: 'code' });
    }
    for (const key of ['totp_secret', 'totp_pending', 'totp_recovery', 'totp_last_step']) deleteSetting(db, key);
    logAudit(db, '2fa_disabled', 'Two-factor turned off', maskIp(req.ip));
    res.json({ ok: true });
  });

  app.post('/api/security/2fa/recovery-codes', requireAdmin, authLimiter, (req, res) => {
    if (!totpEnabled()) return res.status(409).json({ error: 'Turn on two-factor first.' });
    if (!consumeSecondFactor(req.body?.code)) {
      return res.status(400).json({ error: 'That code didn’t work.', field: 'code' });
    }
    const recoveryCodes = newRecoveryCodes();
    logAudit(db, '2fa_recovery_regenerated', 'New recovery codes created; old ones no longer work', maskIp(req.ip));
    res.json({ ok: true, recoveryCodes });
  });

  app.get('/api/dashboard', requireAdmin, (_req, res) => {
    const householdName = getSetting(db, 'household_name', 'Family VPN');
    const maxSlots = maxSlotsSetting();
    const t = now();

    const rows = db
      .prepare(`
        SELECT
          c.id, c.member_name, c.device_label, c.proton_key_name, c.server_label,
          c.endpoint, c.features_json, c.status, c.notes, c.created_at, c.revoked_at,
          c.slot_no, c.port_forwarding, c.proton_serial, c.proton_deleted,
          li.id AS latest_invite_id,
          li.expires_at AS latest_invite_expires_at,
          li.claimed_at AS latest_invite_claimed_at,
          li.revoked_at AS latest_invite_revoked_at,
          li.pin_hash IS NOT NULL AS latest_invite_has_pin,
          (SELECT COUNT(*) FROM invites i WHERE i.config_id = c.id AND i.claimed_at IS NOT NULL) AS claim_count,
          (SELECT MAX(i.claimed_at) FROM invites i WHERE i.config_id = c.id) AS last_claimed_at
        FROM configs c
        LEFT JOIN invites li ON li.id = (
          SELECT i.id FROM invites i WHERE i.config_id = c.id ORDER BY i.created_at DESC LIMIT 1
        )
        ORDER BY CASE WHEN c.status = 'active' THEN 0 ELSE 1 END, c.created_at ASC
      `)
      .all();

    const configs = rows.map((r) => {
      let inviteState = 'none';
      if (r.status === 'revoked') inviteState = 'revoked';
      else if (r.latest_invite_id) {
        if (r.latest_invite_claimed_at) inviteState = 'claimed';
        else if (r.latest_invite_revoked_at) inviteState = 'cancelled';
        else if (r.latest_invite_expires_at <= t) inviteState = 'expired';
        else inviteState = 'pending';
      }

      return {
        id: r.id,
        slotNo: r.slot_no === null ? null : Number(r.slot_no),
        personKey: nameKey(r.member_name),
        memberName: r.member_name,
        deviceLabel: r.device_label,
        protonKeyName: r.proton_key_name,
        serverLabel: r.server_label,
        endpoint: r.endpoint,
        features: parseFeatures(r.features_json),
        portForwarding: Boolean(r.port_forwarding),
        madeWithProton: Boolean(r.proton_serial || r.proton_deleted),
        deletedInProton: Boolean(r.proton_deleted),
        status: r.status,
        notes: r.notes,
        createdAt: r.created_at,
        revokedAt: r.revoked_at,
        inviteState,
        latestInviteExpiresAt: r.latest_invite_expires_at,
        latestInviteClaimedAt: r.latest_invite_claimed_at,
        latestInviteHasPin: Boolean(r.latest_invite_has_pin),
        claimCount: Number(r.claim_count || 0),
        lastClaimedAt: r.last_claimed_at,
      };
    });

    const active = configs.filter((c) => c.status === 'active');
    const custom = customLimits();
    const peopleMap = new Map();
    for (const c of active) {
      const person = peopleMap.get(c.personKey) || { key: c.personKey, name: c.memberName, activeCount: 0, firstAt: c.createdAt };
      person.activeCount += 1;
      person.firstAt = Math.min(person.firstAt, c.createdAt);
      peopleMap.set(c.personKey, person);
    }
    const people = [...peopleMap.values()]
      .sort((a, b) => a.firstAt - b.firstAt)
      .map(({ firstAt, ...p }) => ({
        ...p,
        deviceLimit: limitFor(p.key, custom),
        customLimit: custom.has(p.key),
      }));

    const auditLogs = db
      .prepare('SELECT id, event_type, summary, actor_ip, created_at FROM audit_logs ORDER BY created_at DESC, id DESC LIMIT 40')
      .all()
      .map((row) => ({
        id: row.id,
        eventType: row.event_type,
        summary: row.summary,
        actorIp: row.actor_ip,
        createdAt: row.created_at,
      }));

    res.json({
      householdName,
      maxSlots,
      activeCount: active.length,
      claimedCount: active.filter((c) => c.claimCount > 0).length,
      pendingInviteCount: active.filter((c) => c.inviteState === 'pending').length,
      defaultDeviceLimit: defaultDeviceLimit(),
      people,
      configs,
      auditLogs,
      twoFactorEnabled: totpEnabled(),
    });
  });

  app.patch('/api/settings', requireAdmin, (req, res) => {
    const householdName = cleanText(req.body?.householdName, 60);
    const maxSlots = Number(req.body?.maxSlots);
    const perPerson = Number(req.body?.defaultDeviceLimit);

    if (req.body?.defaultDeviceLimit !== undefined && !(Number.isInteger(perPerson) && perPerson >= 1 && perPerson <= 100)) {
      return res.status(400).json({ error: 'Devices per person must be a whole number from 1 to 100.', field: 'defaultDeviceLimit' });
    }

    if (req.body?.maxSlots !== undefined && !(Number.isInteger(maxSlots) && maxSlots >= 1 && maxSlots <= 100)) {
      return res.status(400).json({ error: 'Connections must be a whole number from 1 to 100.', field: 'maxSlots' });
    }
    const active = db.prepare("SELECT COUNT(*) AS n FROM configs WHERE status = 'active'").get().n;
    if (Number.isInteger(maxSlots) && maxSlots < active) {
      return res.status(400).json({
        error: `${active} devices are active. Revoke some before lowering the limit below ${active}.`,
        field: 'maxSlots',
      });
    }

    if (householdName) setSetting(db, 'household_name', householdName);
    if (Number.isInteger(maxSlots)) setSetting(db, 'max_slots', String(maxSlots));
    if (Number.isInteger(perPerson)) setSetting(db, 'default_device_limit', String(perPerson));

    logAudit(db, 'settings_updated', 'Household settings updated', maskIp(req.ip));
    res.json({
      ok: true,
      householdName: getSetting(db, 'household_name', 'Family VPN'),
      maxSlots: maxSlotsSetting(),
      defaultDeviceLimit: defaultDeviceLimit(),
    });
  });

  app.put('/api/people/limit', requireAdmin, (req, res) => {
    const name = cleanText(req.body?.name, 60);
    const key = nameKey(name);
    if (!key) return res.status(400).json({ error: 'Pick a person first.', field: 'name' });

    const raw = req.body?.deviceLimit;
    if (raw === null) {
      db.prepare('DELETE FROM member_limits WHERE name_key = ?').run(key);
      logAudit(db, 'limit_changed', `${name} is back on the household default of ${plural(defaultDeviceLimit(), 'device')}`, maskIp(req.ip));
    } else {
      const limit = Number(raw);
      if (!(Number.isInteger(limit) && limit >= 1 && limit <= 100)) {
        return res.status(400).json({ error: 'The limit has to be a whole number from 1 to 100.', field: 'deviceLimit' });
      }
      db.prepare(`
        INSERT INTO member_limits (name_key, device_limit) VALUES (?, ?)
        ON CONFLICT(name_key) DO UPDATE SET device_limit = excluded.device_limit
      `).run(key, limit);
      logAudit(db, 'limit_changed', `${name} can now have ${plural(limit, 'device')} at once`, maskIp(req.ip));
    }

    const deviceLimit = limitFor(key);
    const activeCount = activeCountFor(key);
    res.json({ ok: true, key, deviceLimit, activeCount, customLimit: raw !== null });
  });

  function buildBaseUrl(req) {
    if (appConfig.publicUrl) return appConfig.publicUrl;
    return `${req.protocol}://${req.get('host') || `localhost:${appConfig.port}`}`;
  }

  function readPinInput(body) {
    if (body?.generatePin === true) return { pin: randomDigits(6) };
    const pin = typeof body?.pin === 'string' ? body.pin.trim() : '';
    if (pin && !/^[A-Za-z0-9]{4,12}$/.test(pin)) {
      return { error: 'A PIN must be 4–12 letters or numbers.' };
    }
    return { pin };
  }

  async function createInvite(req, configId, expiresInHours, pin) {
    const t = now();
    const hours = Math.min(168, Math.max(1, Math.trunc(Number(expiresInHours) || 24)));
    const expiresAt = t + hours * 60 * 60 * 1000;

    db.prepare('UPDATE invites SET revoked_at = ? WHERE config_id = ? AND claimed_at IS NULL AND revoked_at IS NULL').run(t, configId);

    const inviteId = crypto.randomUUID();
    const rawToken = generateToken(32);
    db.prepare(
      'INSERT INTO invites (id, config_id, token_hash, pin_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(inviteId, configId, hashToken(rawToken), pin ? hashSecret(pin) : null, expiresAt, t);

    const url = `${buildBaseUrl(req)}/claim/${rawToken}`;
    const qrDataUrl = await QRCode.toDataURL(url, QR_STYLE);
    return { id: inviteId, url, qrDataUrl, expiresAt, hasPin: Boolean(pin), pin: pin || null };
  }

  function readDeviceInput(body) {
    const memberName = cleanText(body?.memberName, 60);
    const deviceLabel = cleanText(body?.deviceLabel, 60);
    if (!memberName) return { status: 400, body: { error: 'Add the person’s name.', field: 'memberName' } };
    if (!deviceLabel) return { status: 400, body: { error: 'Add which device this is for, like iPhone or MacBook.', field: 'deviceLabel' } };
    const pinInput = readPinInput(body);
    if (pinInput.error) return { status: 400, body: { error: pinInput.error, field: 'pin' } };
    return { memberName, deviceLabel, pin: pinInput.pin, notes: cleanText(body?.notes, 240) };
  }

  function capacityProblem(memberName) {
    const maxSlots = maxSlotsSetting();
    const activeCount = Number(db.prepare("SELECT COUNT(*) AS n FROM configs WHERE status = 'active'").get().n);
    if (activeCount >= maxSlots) {
      return {
        status: 409,
        body: {
          error: `All ${maxSlots} connections are in use. Revoke a device you no longer need, or raise the limit in Settings.`,
          reason: 'household_full',
        },
      };
    }
    const personKey = nameKey(memberName);
    const personLimit = limitFor(personKey);
    const personCount = activeCountFor(personKey);
    if (personCount >= personLimit) {
      return {
        status: 409,
        body: {
          error: `${memberName} already has ${plural(personCount, 'device')}, which is their limit. Revoke one of theirs first, or raise their limit.`,
          field: 'memberName',
          reason: 'person_full',
          deviceLimit: personLimit,
          activeCount: personCount,
        },
      };
    }
    return null;
  }

  async function saveDevice(req, res, { input, parsed, protonKeyName, serverLabel, protonSerial = null, auditSuffix = '' }) {
    const id = crypto.randomUUID();
    db.prepare(`
      INSERT INTO configs (id, member_name, device_label, proton_key_name, server_label,
        endpoint, features_json, encrypted_conf, status, notes, created_at, slot_no, port_forwarding, proton_serial)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
    `).run(
      id,
      input.memberName,
      input.deviceLabel,
      protonKeyName,
      serverLabel,
      parsed.metadata.endpoint,
      JSON.stringify(parsed.metadata.features),
      encryptText(parsed.normalized, vaultKey, id),
      input.notes,
      now(),
      nextSlotNo(),
      parsed.metadata.portForwarding ? 1 : 0,
      protonSerial
    );

    logAudit(db, 'config_added', `Added ${input.memberName}’s ${input.deviceLabel} with Proton key “${protonKeyName}”${auditSuffix}`, maskIp(req.ip));

    let invite = null;
    if (req.body?.createInvite !== false) {
      invite = await createInvite(req, id, req.body?.expiresInHours, input.pin);
      logAudit(db, 'invite_created', `Created a setup link for ${input.memberName}’s ${input.deviceLabel}`, maskIp(req.ip));
    }

    res.status(201).json({
      id,
      memberName: input.memberName,
      deviceLabel: input.deviceLabel,
      protonKeyName,
      serverLabel,
      endpoint: parsed.metadata.endpoint,
      features: parsed.metadata.features,
      portForwarding: parsed.metadata.portForwarding,
      madeWithProton: Boolean(protonSerial),
      warnings: parsed.warnings,
      invite,
    });
  }

  app.post('/api/configs', requireAdmin, async (req, res) => {
    const input = readDeviceInput(req.body);
    if (input.status) return res.status(input.status).json(input.body);

    const parsed = parseWireGuardConfig(String(req.body?.confText || ''));
    if (!parsed.valid) return res.status(400).json({ error: parsed.error, field: 'confText' });

    const problem = capacityProblem(input.memberName);
    if (problem) return res.status(problem.status).json(problem.body);

    const protonKeyName = cleanText(req.body?.protonKeyName, 80) || parsed.metadata.keyNameHint || `${input.memberName}-${input.deviceLabel}`;
    const serverLabel = cleanText(req.body?.serverLabel, 60) || parsed.metadata.serverHint || parsed.metadata.endpoint;
    await saveDevice(req, res, { input, parsed, protonKeyName, serverLabel });
  });

  function protonStatus() {
    return {
      enabled: protonEnabled,
      connected: proton.connected,
      waitingForCode: proton.waitingForTwoFactor,
      account: proton.connected || proton.waitingForTwoFactor ? proton.username : '',
      plan: proton.maxTier === null ? 'unknown' : proton.maxTier > 0 ? 'paid' : 'free',
      since: protonSince || null,
      apiOrigin: proton.origin,
    };
  }

  function requireProtonEnabled(_req, res, next) {
    if (!protonEnabled) return res.status(404).json({ error: 'Proton sign-in is turned off on this server.' });
    next();
  }

  async function requireProtonSession(_req, res, next) {
    if (protonExpired()) await protonForget();
    if (!proton.connected) {
      return res.status(409).json({ error: 'Sign in with Proton first, in Settings.', reason: 'proton_signed_out' });
    }
    protonLastUsed = now();
    next();
  }

  function sendProtonError(res, err, fallbackStatus = 502) {
    if (err instanceof ProtonError) {
      if (err.reason === 'captcha') {
        return res.status(409).json({
          error: err.message,
          reason: 'captcha',
          captchaUrl: err.details.url,
          apiOrigin: proton.origin,
        });
      }
      if (err.reason === 'expired') return res.status(409).json({ error: err.message, reason: 'proton_signed_out' });
      const status = err.code === 8002 ? 401 : fallbackStatus;
      return res.status(status).json({ error: err.message, reason: err.reason, code: err.code || undefined });
    }
    if (err instanceof SrpError) {
      return res.status(fallbackStatus).json({ error: err.message || 'Proton sign-in failed.', reason: 'proton' });
    }
    return res.status(500).json({ error: 'Something went wrong talking to Proton.' });
  }

  app.get('/api/proton/status', requireAdmin, async (_req, res) => {
    if (protonExpired()) await protonForget();
    res.json(protonStatus());
  });

  app.post('/api/proton/login', requireAdmin, requireProtonEnabled, authLimiter, async (req, res) => {
    const username = cleanText(req.body?.username, 120);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const hvToken = typeof req.body?.captchaToken === 'string' ? req.body.captchaToken.trim().slice(0, 4096) : '';
    if (!username) return res.status(400).json({ error: 'Enter your Proton username or email.', field: 'username' });
    if (!password) return res.status(400).json({ error: 'Enter your Proton password.', field: 'password' });

    if (protonBlockedUntil > now()) {
      const minutes = Math.ceil((protonBlockedUntil - now()) / 60000);
      return res.status(429).json({
        error: `Proton limited your account a little while ago, so Chaperone is holding off for ${plural(minutes, 'minute')}. Trying again sooner can make the lock last longer.`,
        reason: 'proton_cooldown',
      });
    }

    await protonForget();
    try {
      const result = await proton.login(username, password, { hvToken: hvToken || undefined });
      protonSince = now();
      protonLastUsed = now();
      if (result.twoFactorRequired) {
        return res.json({ ...protonStatus(), twoFactorRequired: true });
      }
      logAudit(db, 'proton_connected', 'Signed in to Proton (session kept in memory only)', maskIp(req.ip));
      res.json({ ...protonStatus(), twoFactorRequired: false });
    } catch (err) {
      if (err instanceof ProtonError && err.code === 8002) {
        logAudit(db, 'proton_failed', 'Proton sign-in failed: wrong username or password', maskIp(req.ip));
      }
      if (err instanceof ProtonError && err.code === 2028) {
        protonBlockedUntil = now() + PROTON_LOCK_COOLDOWN_MS;
        logAudit(db, 'proton_locked', 'Proton limited the account; Chaperone paused Proton sign-in for an hour', maskIp(req.ip));
        return res.status(403).json({
          error: `${err.message} Chaperone won’t try again for an hour. Uploading WireGuard files still works.`,
          reason: 'proton_locked',
        });
      }
      sendProtonError(res, err);
    }
  });

  app.post('/api/proton/2fa', requireAdmin, requireProtonEnabled, authLimiter, async (req, res) => {
    try {
      await proton.submitTwoFactor(req.body?.code);
      protonLastUsed = now();
      logAudit(db, 'proton_connected', 'Signed in to Proton with two-factor (session kept in memory only)', maskIp(req.ip));
      res.json(protonStatus());
    } catch (err) {
      if (err instanceof ProtonError && !err.code && err.reason === 'proton') {
        return res.status(400).json({ error: err.message, field: 'code' });
      }
      if (err instanceof ProtonError && err.code === 8002) {
        return res.status(401).json({ error: 'That code didn’t work. Try the next one.', field: 'code' });
      }
      sendProtonError(res, err);
    }
  });

  app.post('/api/proton/logout', requireAdmin, async (req, res) => {
    const was = proton.session;
    await protonForget();
    if (was) logAudit(db, 'proton_disconnected', 'Signed out of Proton and forgot the session', maskIp(req.ip));
    res.json(protonStatus());
  });

  app.get('/api/proton/countries', requireAdmin, requireProtonEnabled, requireProtonSession, async (_req, res) => {
    try {
      const list = await proton.logicals();
      res.json({ plan: protonStatus().plan, countries: countriesFrom(list, proton.maxTier) });
    } catch (err) {
      sendProtonError(res, err);
    }
  });

  app.post('/api/configs/proton', requireAdmin, requireProtonEnabled, requireProtonSession, async (req, res) => {
    const input = readDeviceInput(req.body);
    if (input.status) return res.status(input.status).json(input.body);

    const country = String(req.body?.country || '').toUpperCase();
    if (country && !/^[A-Z]{2}$/.test(country)) return res.status(400).json({ error: 'Pick a country from the list.', field: 'country' });
    const portForwarding = req.body?.portForwarding === true;
    const moderateNat = req.body?.moderateNat === true && !portForwarding;
    const netShield = [0, 1, 2].includes(Number(req.body?.netShield)) ? Number(req.body.netShield) : 1;

    const problem = capacityProblem(input.memberName);
    if (problem) return res.status(problem.status).json(problem.body);

    if (portForwarding && proton.maxTier === 0) {
      return res.status(400).json({ error: 'Port forwarding needs a paid Proton VPN plan.', field: 'portForwarding' });
    }

    let picked;
    try {
      picked = pickServer(await proton.logicals(), { country, portForwarding, maxTier: proton.maxTier });
    } catch (err) {
      return sendProtonError(res, err);
    }
    if (!picked) {
      return res.status(409).json({
        error: portForwarding
          ? 'No server there supports port forwarding right now. Try another country, or leave the country blank.'
          : 'No servers are online there right now. Try another country, or leave the country blank.',
        field: 'country',
      });
    }

    const deviceName = protonDeviceName(input.memberName, input.deviceLabel);
    const keys = generateWireGuardKeys();
    let cert;
    try {
      cert = await proton.createCertificate({ publicKeyPem: keys.publicKeyPem, deviceName, netShield, portForwarding, moderateNat });
    } catch (err) {
      return sendProtonError(res, err);
    }

    const confText = buildWireGuardConfig({
      deviceName,
      privateKey: keys.wireguardPrivateKey,
      server: picked.server,
      physical: picked.physical,
      features: { netShield, portForwarding, moderateNat },
    });
    const parsed = parseWireGuardConfig(confText);
    if (!parsed.valid) {
      if (cert.serialNumber) await proton.revokeCertificate(cert.serialNumber).catch(() => {});
      return res.status(502).json({ error: 'Proton sent back a key Chaperone couldn’t use. Nothing was saved.' });
    }

    try {
      await saveDevice(req, res, {
        input,
        parsed,
        protonKeyName: deviceName,
        serverLabel: picked.server.Name,
        protonSerial: cert.serialNumber || null,
        auditSuffix: ', made through Proton sign-in',
      });
    } catch (err) {
      if (cert.serialNumber) await proton.revokeCertificate(cert.serialNumber).catch(() => {});
      throw err;
    }
  });

  function findConfig(id) {
    if (!ID_RE.test(String(id))) return null;
    return db
      .prepare('SELECT id, member_name, device_label, proton_key_name, status, encrypted_conf, proton_serial FROM configs WHERE id = ?')
      .get(id);
  }

  app.post('/api/configs/:id/invite', requireAdmin, async (req, res) => {
    const row = findConfig(req.params.id);
    if (!row) return res.status(404).json({ error: 'That device no longer exists.' });
    if (row.status !== 'active' || !row.encrypted_conf) {
      return res.status(409).json({ error: 'This device was revoked, so it can’t get a new link.' });
    }

    const pinInput = readPinInput(req.body);
    if (pinInput.error) return res.status(400).json({ error: pinInput.error, field: 'pin' });

    const invite = await createInvite(req, row.id, req.body?.expiresInHours, pinInput.pin);
    logAudit(db, 'invite_created', `Created a new setup link for ${row.member_name}’s ${row.device_label}`, maskIp(req.ip));
    res.status(201).json(invite);
  });

  app.post('/api/configs/:id/cancel-invite', requireAdmin, (req, res) => {
    const row = findConfig(req.params.id);
    if (!row) return res.status(404).json({ error: 'That device no longer exists.' });
    const result = db
      .prepare('UPDATE invites SET revoked_at = ? WHERE config_id = ? AND claimed_at IS NULL AND revoked_at IS NULL')
      .run(now(), row.id);
    if (result.changes) {
      logAudit(db, 'invite_cancelled', `Cancelled the setup link for ${row.member_name}’s ${row.device_label}`, maskIp(req.ip));
    }
    res.json({ ok: true });
  });

  app.post('/api/configs/:id/revoke', requireAdmin, async (req, res) => {
    const row = findConfig(req.params.id);
    if (!row) return res.status(404).json({ error: 'That device no longer exists.' });

    const t = now();
    db.prepare("UPDATE configs SET status = 'revoked', encrypted_conf = NULL, slot_no = NULL, revoked_at = ? WHERE id = ?").run(t, row.id);
    db.prepare('UPDATE invites SET revoked_at = ? WHERE config_id = ? AND claimed_at IS NULL AND revoked_at IS NULL').run(t, row.id);

    let protonDeleted = false;
    if (row.proton_serial && protonEnabled) {
      if (protonExpired()) await protonForget();
      if (proton.connected) {
        try {
          await proton.revokeCertificate(row.proton_serial);
          protonDeleted = true;
          protonLastUsed = now();
          db.prepare('UPDATE configs SET proton_serial = NULL, proton_deleted = 1 WHERE id = ?').run(row.id);
        } catch {}
      }
    }

    logAudit(
      db,
      'config_revoked',
      protonDeleted
        ? `Revoked ${row.member_name}’s ${row.device_label}, wiped its key and deleted “${row.proton_key_name}” in Proton`
        : `Revoked ${row.member_name}’s ${row.device_label} and wiped its key (Proton key “${row.proton_key_name}”)`,
      maskIp(req.ip)
    );
    res.json({ ok: true, protonDeleted, protonKeyName: row.proton_key_name, protonDashboardUrl: PROTON_WG_URL });
  });

  app.delete('/api/configs/:id', requireAdmin, (req, res) => {
    const row = findConfig(req.params.id);
    if (!row) return res.status(404).json({ error: 'That device no longer exists.' });
    if (row.status === 'active') {
      return res.status(409).json({ error: 'Revoke this device before removing it.' });
    }
    db.prepare('DELETE FROM configs WHERE id = ?').run(row.id);
    logAudit(db, 'config_deleted', `Removed ${row.member_name}’s ${row.device_label} from the list`, maskIp(req.ip));
    res.json({ ok: true });
  });

  function lookupInviteByToken(rawToken) {
    if (!TOKEN_RE.test(String(rawToken))) return null;
    return db
      .prepare(`
        SELECT i.id, i.config_id, i.pin_hash, i.expires_at, i.claimed_at, i.revoked_at, i.failed_pin_attempts,
          c.member_name, c.device_label, c.server_label, c.endpoint, c.features_json, c.encrypted_conf, c.port_forwarding,
          c.status AS config_status
        FROM invites i JOIN configs c ON c.id = i.config_id
        WHERE i.token_hash = ?
      `)
      .get(hashToken(rawToken));
  }

  function evaluateInviteState(invite) {
    if (!invite) return { ok: false, reason: 'not_found' };
    if (invite.claimed_at) return { ok: false, reason: 'claimed' };
    if (invite.revoked_at || invite.config_status !== 'active' || !invite.encrypted_conf) return { ok: false, reason: 'revoked' };
    if (invite.expires_at <= now()) return { ok: false, reason: 'expired' };
    return { ok: true };
  }

  app.get('/api/claim/:token', claimLimiter, (req, res) => {
    const invite = lookupInviteByToken(req.params.token);
    const state = evaluateInviteState(invite);
    const householdName = getSetting(db, 'household_name', 'Family VPN');

    if (!state.ok) {
      return res.status(410).json({ valid: false, reason: state.reason, householdName });
    }

    res.json({
      valid: true,
      householdName,
      memberName: invite.member_name,
      deviceLabel: invite.device_label,
      requiresPin: Boolean(invite.pin_hash),
      pinAttemptsLeft: MAX_PIN_ATTEMPTS - Number(invite.failed_pin_attempts || 0),
      expiresAt: invite.expires_at,
      portForwarding: Boolean(invite.port_forwarding),
    });
  });

  app.post('/api/claim/:token', claimLimiter, async (req, res) => {
    const invite = lookupInviteByToken(req.params.token);
    const state = evaluateInviteState(invite);

    if (!state.ok) {
      return res.status(410).json({ error: 'This setup link can’t be used anymore.', reason: state.reason });
    }

    if (invite.pin_hash) {
      const providedPin = String(req.body?.pin || '').trim().slice(0, 12);
      if (!providedPin || !verifySecret(providedPin, invite.pin_hash)) {
        db.prepare('UPDATE invites SET failed_pin_attempts = failed_pin_attempts + 1 WHERE id = ?').run(invite.id);
        const attempts = Number(db.prepare('SELECT failed_pin_attempts AS n FROM invites WHERE id = ?').get(invite.id).n);
        if (attempts >= MAX_PIN_ATTEMPTS) {
          db.prepare('UPDATE invites SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL').run(now(), invite.id);
          logAudit(db, 'invite_locked', `Setup link for ${invite.member_name}’s ${invite.device_label} locked after ${MAX_PIN_ATTEMPTS} wrong PINs`, maskIp(req.ip));
          return res.status(410).json({ error: 'Too many wrong PINs. This link is now locked.', reason: 'locked' });
        }
        logAudit(db, 'pin_failed', `Wrong PIN for ${invite.member_name}’s setup link (${attempts} of ${MAX_PIN_ATTEMPTS})`, maskIp(req.ip));
        const left = MAX_PIN_ATTEMPTS - attempts;
        return res.status(401).json({
          error: `That PIN isn’t right. ${left} ${left === 1 ? 'try' : 'tries'} left before the link locks.`,
          attemptsRemaining: left,
        });
      }
    }

    const t = now();
    const updateResult = db
      .prepare('UPDATE invites SET claimed_at = ? WHERE id = ? AND claimed_at IS NULL AND revoked_at IS NULL AND expires_at > ?')
      .run(t, invite.id, t);

    if (updateResult.changes !== 1) {
      return res.status(410).json({ error: 'This setup link was already used.', reason: 'claimed' });
    }

    let configText;
    try {
      configText = decryptText(invite.encrypted_conf, vaultKey, invite.config_id);
    } catch {
      return res.status(500).json({ error: 'Chaperone couldn’t unlock this setup. Ask your admin to check the vault key.' });
    }

    const qrDataUrl = await QRCode.toDataURL(configText, QR_STYLE);

    logAudit(db, 'invite_claimed', `${invite.member_name} opened their setup for ${invite.device_label}`, maskIp(req.ip));

    res.json({
      householdName: getSetting(db, 'household_name', 'Family VPN'),
      memberName: invite.member_name,
      deviceLabel: invite.device_label,
      serverLabel: invite.server_label,
      features: parseFeatures(invite.features_json),
      portForwarding: Boolean(invite.port_forwarding),
      filename: sanitizeFilename(getSetting(db, 'household_name', 'FamilyVPN').replace(/\s+/g, '')),
      configText,
      qrDataUrl,
    });
  });

  app.get('/api/configs/:id/preview', requireAdmin, async (req, res) => {
    if (!ID_RE.test(String(req.params.id))) return res.status(404).json({ error: 'That device no longer exists.' });
    const row = db
      .prepare(`
        SELECT c.id, c.member_name, c.device_label, c.server_label, c.features_json, c.port_forwarding, c.status, c.encrypted_conf,
          li.expires_at AS invite_expires_at, li.pin_hash IS NOT NULL AS invite_has_pin,
          li.claimed_at AS invite_claimed_at, li.revoked_at AS invite_revoked_at
        FROM configs c
        LEFT JOIN invites li ON li.id = (SELECT i.id FROM invites i WHERE i.config_id = c.id ORDER BY i.created_at DESC LIMIT 1)
        WHERE c.id = ?
      `)
      .get(req.params.id);
    if (!row) return res.status(404).json({ error: 'That device no longer exists.' });
    if (row.status !== 'active' || !row.encrypted_conf) {
      return res.status(409).json({ error: 'This device was revoked, so there’s nothing to preview.' });
    }

    let configText;
    try {
      configText = decryptText(row.encrypted_conf, vaultKey, row.id);
    } catch {
      return res.status(500).json({ error: 'This device’s setup couldn’t be read.' });
    }
    const redacted = configText.replace(/^(\s*PrivateKey\s*=\s*).*$/gim, '$1hidden-in-preview');
    configText = null;

    const t = now();
    const pending = row.invite_expires_at && !row.invite_claimed_at && !row.invite_revoked_at && row.invite_expires_at > t;
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      householdName: getSetting(db, 'household_name', 'Family VPN'),
      invite: {
        memberName: row.member_name,
        deviceLabel: row.device_label,
        requiresPin: pending ? Boolean(row.invite_has_pin) : false,
        expiresAt: pending ? row.invite_expires_at : t + 24 * 60 * 60 * 1000,
        portForwarding: Boolean(row.port_forwarding),
      },
      revealed: {
        memberName: row.member_name,
        deviceLabel: row.device_label,
        serverLabel: row.server_label,
        features: parseFeatures(row.features_json),
        portForwarding: Boolean(row.port_forwarding),
        filename: sanitizeFilename(getSetting(db, 'household_name', 'FamilyVPN').replace(/\s+/g, '')),
        configText: redacted,
        qrDataUrl: await QRCode.toDataURL(redacted, QR_STYLE),
      },
    });
  });

  app.use(
    express.static(PUBLIC_DIR, {
      index: false,
      maxAge: '1h',
      setHeaders(res, filePath) {
        if (filePath.endsWith('.html')) res.setHeader('Cache-Control', 'no-store');
      },
    })
  );

  app.get('/preview/:id', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.sendFile(path.join(PUBLIC_DIR, 'claim.html'));
  });

  app.get('/claim/:token', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.sendFile(path.join(PUBLIC_DIR, 'claim.html'));
  });

  app.get('/', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
  });

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'Not found.' });
  });

  app.use((_req, res) => {
    res.status(404).type('text/plain').send('Not found');
  });

  app.use((err, _req, res, _next) => {
    if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed request.' });
    if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'That file is too large.' });
    console.error('[chaperone] Request error:', err?.message || 'Unknown error');
    res.status(500).json({ error: 'Something went wrong on the server.' });
  });

  return app;
}
