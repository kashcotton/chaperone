import crypto from 'node:crypto';
import { computeLogin } from './srp.js';

export const DEFAULT_API_URL = 'https://vpn-api.proton.me';
export const DEFAULT_APP_VERSION = 'external-chaperone@3.0.0';
const CERT_DURATION = '525600 min';
const LOGICALS_TTL_MS = 10 * 60 * 1000;

const FEATURE_SECURE_CORE = 1;
const FEATURE_TOR = 2;
const FEATURE_P2P = 4;

export class ProtonError extends Error {
  constructor(message, { code = 0, status = 0, reason = 'proton', details = {} } = {}) {
    super(message);
    this.code = code;
    this.status = status;
    this.reason = reason;
    this.details = details;
  }
}

function friendlyError(code, fallback) {
  const known = {
    8002: 'That Proton username or password isn’t right.',
    10002: 'That Proton account has been deleted.',
    10003: 'That Proton account is disabled.',
    10013: 'This account uses Proton’s old two-password mode. Switch to one password in Proton’s settings, then try again.',
  };
  return known[code] || fallback || 'Proton didn’t accept that request.';
}

export function generateWireGuardKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const seed = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url');
  const hash = crypto.createHash('sha512').update(seed).digest();
  hash[0] &= 0xf8;
  hash[31] &= 0x7f;
  hash[31] |= 0x40;
  const x25519Private = hash.subarray(0, 32).toString('base64');
  seed.fill(0);
  hash.fill(0);
  return { publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }), wireguardPrivateKey: x25519Private };
}

export function protonDeviceName(memberName, deviceLabel) {
  const clean = `${memberName}-${deviceLabel}`.normalize('NFKD').replace(/[^A-Za-z0-9-]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '');
  return (clean || 'Chaperone-device').slice(0, 30);
}

export function buildWireGuardConfig({ deviceName, privateKey, server, physical, features }) {
  const lines = [
    '[Interface]',
    `# Key for ${deviceName}`,
    `# NetShield = ${features.netShield}`,
    `# Moderate NAT = ${features.moderateNat ? 'on' : 'off'}`,
    `# NAT-PMP (Port Forwarding) = ${features.portForwarding ? 'on' : 'off'}`,
    '# VPN Accelerator = on',
    `PrivateKey = ${privateKey}`,
    'Address = 10.2.0.2/32',
    'DNS = 10.2.0.1',
    '',
    '[Peer]',
    `# ${server.Name}`,
    `PublicKey = ${physical.X25519PublicKey}`,
    'AllowedIPs = 0.0.0.0/0, ::/0',
    `Endpoint = ${physical.EntryIP}:51820`,
    '',
  ];
  return lines.join('\n');
}

export function pickServer(logicals, { country, portForwarding, maxTier }) {
  const tierCap = Number.isInteger(maxTier) ? maxTier : 2;
  const candidates = logicals.filter((s) => {
    if (s.Status !== 1) return false;
    if (s.Features & (FEATURE_TOR | FEATURE_SECURE_CORE)) return false;
    if (s.Tier > tierCap) return false;
    if (tierCap > 0 && s.Tier === 0) return false;
    if (country && s.ExitCountry !== country) return false;
    if (portForwarding && !(s.Features & FEATURE_P2P)) return false;
    return (s.Servers || []).some((p) => p.Status === 1 && p.X25519PublicKey && p.EntryIP);
  });
  candidates.sort((a, b) => (a.Score ?? 0) - (b.Score ?? 0) || (a.Load ?? 0) - (b.Load ?? 0));
  const server = candidates[0];
  if (!server) return null;
  const online = server.Servers.filter((p) => p.Status === 1 && p.X25519PublicKey && p.EntryIP);
  return { server, physical: online[crypto.randomInt(online.length)] };
}

export function countriesFrom(logicals, maxTier) {
  const tierCap = Number.isInteger(maxTier) ? maxTier : 2;
  const map = new Map();
  for (const s of logicals) {
    if (s.Status !== 1 || s.Features & (FEATURE_TOR | FEATURE_SECURE_CORE) || s.Tier > tierCap) continue;
    if (tierCap > 0 && s.Tier === 0) continue;
    const entry = map.get(s.ExitCountry) || { code: s.ExitCountry, servers: 0, p2p: false };
    entry.servers += 1;
    if (s.Features & FEATURE_P2P) entry.p2p = true;
    map.set(s.ExitCountry, entry);
  }
  return [...map.values()].sort((a, b) => a.code.localeCompare(b.code));
}

export class ProtonClient {
  constructor({ baseUrl = DEFAULT_API_URL, appVersion = DEFAULT_APP_VERSION, fetchImpl = fetch, now = Date.now } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.appVersion = appVersion;
    this.fetch = fetchImpl;
    this.now = now;
    this.session = null;
    this.username = '';
    this.maxTier = null;
    this.logicalsCache = null;
  }

  get origin() {
    return new URL(this.baseUrl).origin;
  }

  get connected() {
    return Boolean(this.session && this.session.scopes.includes('vpn'));
  }

  get waitingForTwoFactor() {
    return Boolean(this.session && !this.session.scopes.includes('vpn') && this.session.scopes.includes('twofactor'));
  }

  async request(method, path, { body, auth = true, headers = {}, retry = true } = {}) {
    const h = {
      Accept: 'application/vnd.protonmail.v1+json',
      'x-pm-appversion': this.appVersion,
      ...headers,
    };
    if (body !== undefined) h['Content-Type'] = 'application/json';
    if (auth && this.session) {
      h.Authorization = `Bearer ${this.session.accessToken}`;
      h['x-pm-uid'] = this.session.uid;
    }

    let res;
    try {
      res = await this.fetch(`${this.baseUrl}${path}`, {
        method,
        headers: h,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(20000),
      });
    } catch {
      throw new ProtonError('Couldn’t reach Proton. Check the server’s internet connection.', { reason: 'network' });
    }

    const data = await res.json().catch(() => ({}));

    if (res.status === 401 && auth && retry && this.session?.refreshToken) {
      await this.refresh();
      return this.request(method, path, { body, auth, headers, retry: false });
    }

    const code = Number(data.Code || 0);
    if (code === 9001) {
      const token = data.Details?.HumanVerificationToken || '';
      throw new ProtonError('Proton wants to check you’re human before signing in.', {
        code,
        status: res.status,
        reason: 'captcha',
        details: {
          token,
          methods: data.Details?.HumanVerificationMethods || [],
          url: token ? `${this.baseUrl}/core/v4/captcha?Token=${encodeURIComponent(token)}` : '',
        },
      });
    }
    if (!res.ok || (code && code !== 1000 && code !== 1001)) {
      console.warn(`[chaperone] Proton replied HTTP ${res.status}, code ${code || 'none'}, on ${method} ${path.split('?')[0]}`);
      throw new ProtonError(friendlyError(code, data.Error), { code, status: res.status });
    }
    return data;
  }

  async login(username, password, { hvToken } = {}) {
    this.session = null;
    const user = String(username || '').trim();
    const headers = {};
    if (hvToken) {
      headers['x-pm-human-verification-token'] = hvToken;
      headers['x-pm-human-verification-token-type'] = 'captcha';
    }

    const info = await this.request('POST', '/auth/info', { body: { Username: user }, auth: false, headers });
    if (!info.Modulus || !info.ServerEphemeral) throw new ProtonError('Proton didn’t send a sign-in challenge.');

    const proofs = await computeLogin({
      version: Number(info.Version),
      username: user,
      password,
      saltB64: info.Salt,
      signedModulus: info.Modulus,
      serverEphemeralB64: info.ServerEphemeral,
    });

    const auth = await this.request('POST', '/auth', {
      auth: false,
      headers,
      body: {
        Username: user,
        ClientEphemeral: proofs.clientEphemeral,
        ClientProof: proofs.clientProof,
        SRPSession: info.SRPSession,
      },
    });

    const serverProof = Buffer.from(String(auth.ServerProof || ''), 'base64');
    const expected = Buffer.from(proofs.expectedServerProof, 'base64');
    if (serverProof.length !== expected.length || !crypto.timingSafeEqual(serverProof, expected)) {
      throw new ProtonError('Proton’s reply didn’t prove it knew your password. Stopping in case someone is in the middle.');
    }

    this.session = {
      uid: auth.UID,
      accessToken: auth.AccessToken,
      refreshToken: auth.RefreshToken,
      scopes: Array.isArray(auth.Scopes) ? auth.Scopes : String(auth.Scope || '').split(/\s+/),
      twoFactor: auth['2FA'] || {},
    };
    this.username = user;

    if (this.waitingForTwoFactor) {
      const fido = Number(this.session.twoFactor.Enabled || 0) & 2;
      const totp = Number(this.session.twoFactor.TOTP ?? (Number(this.session.twoFactor.Enabled || 0) & 1));
      if (!totp && fido) {
        this.session = null;
        throw new ProtonError('This account only has a security key for two-factor. Chaperone can only use authenticator-app codes.');
      }
      return { twoFactorRequired: true };
    }
    if (!this.connected) {
      this.session = null;
      throw new ProtonError('Proton signed you in, but without access to Proton VPN.');
    }
    await this.loadPlan();
    return { twoFactorRequired: false };
  }

  async submitTwoFactor(code) {
    if (!this.waitingForTwoFactor) throw new ProtonError('Start the Proton sign-in again.', { reason: 'expired' });
    const clean = String(code || '').replace(/\s/g, '');
    if (!/^\d{6}$/.test(clean)) throw new ProtonError('Enter the 6-digit code from your authenticator app.');
    const data = await this.request('POST', '/auth/2fa', { body: { TwoFactorCode: clean } });
    const scopes = Array.isArray(data.Scopes) ? data.Scopes : String(data.Scope || '').split(/\s+/);
    if (scopes.length) this.session.scopes = scopes;
    if (!this.connected) throw new ProtonError('Proton accepted the code but didn’t give access to Proton VPN.');
    await this.loadPlan();
  }

  async refresh() {
    const data = await this.request('POST', '/auth/refresh', {
      auth: false,
      retry: false,
      headers: { 'x-pm-uid': this.session.uid },
      body: {
        ResponseType: 'token',
        GrantType: 'refresh_token',
        RefreshToken: this.session.refreshToken,
        RedirectURI: 'http://protonmail.ch',
      },
    }).catch((err) => {
      this.session = null;
      throw new ProtonError('Your Proton sign-in ran out. Sign in with Proton again.', { reason: 'expired', code: err.code });
    });
    this.session.accessToken = data.AccessToken;
    this.session.refreshToken = data.RefreshToken;
  }

  async loadPlan() {
    try {
      const data = await this.request('GET', '/vpn/v2');
      const tier = data.VPN?.MaxTier;
      this.maxTier = Number.isInteger(tier) ? tier : null;
    } catch {
      this.maxTier = null;
    }
  }

  async logicals() {
    if (this.logicalsCache && this.now() - this.logicalsCache.at < LOGICALS_TTL_MS) return this.logicalsCache.list;
    const data = await this.request('GET', '/vpn/v1/logicals?SecureCoreFilter=all&WithState=true');
    const list = Array.isArray(data.LogicalServers) ? data.LogicalServers : [];
    this.logicalsCache = { at: this.now(), list };
    return list;
  }

  async createCertificate({ publicKeyPem, deviceName, netShield, portForwarding, moderateNat }) {
    const data = await this.request('POST', '/vpn/v1/certificate', {
      body: {
        ClientPublicKey: publicKeyPem,
        Duration: CERT_DURATION,
        Features: {
          RandomNAT: !moderateNat,
          SplitTCP: true,
          PortForwarding: Boolean(portForwarding),
          NetShieldLevel: netShield,
        },
        Mode: 'persistent',
        DeviceName: deviceName,
      },
    });
    return { serialNumber: String(data.SerialNumber || ''), expiresAt: Number(data.ExpirationTime || 0) * 1000 };
  }

  async revokeCertificate(serialNumber) {
    const data = await this.request('DELETE', '/vpn/v1/certificate', { body: { SerialNumber: serialNumber } });
    return Number(data.Count ?? 1) > 0;
  }

  async logout() {
    if (this.session) {
      await this.request('DELETE', '/auth', { retry: false }).catch(() => {});
    }
    this.session = null;
    this.username = '';
    this.maxTier = null;
    this.logicalsCache = null;
  }
}
