import crypto from 'node:crypto';
import fs from 'node:fs';

import { readSignedModulus, hashPassword, expandHash, toBigInt, fromBigInt, modPow, multiplier } from '../src/proton/srp.js';

export const SIGNED_MODULUS = fs.readFileSync(new URL('./fixtures/go-srp-modulus.asc', import.meta.url), 'utf8');

export const LOGICALS = [
  {
    Name: 'CH#9',
    ExitCountry: 'CH',
    Tier: 2,
    Features: 4,
    Score: 1.2,
    Load: 30,
    Status: 1,
    Servers: [{ EntryIP: '185.159.157.10', X25519PublicKey: 'aGVsbG8tc2VydmVyLXB1YmxpYy1rZXktZm9yLXRlc3RzLTE=', Status: 1 }],
  },
  {
    Name: 'US-NY#5',
    ExitCountry: 'US',
    Tier: 2,
    Features: 0,
    Score: 0.8,
    Load: 20,
    Status: 1,
    Servers: [{ EntryIP: '149.22.84.5', X25519PublicKey: 'aGVsbG8tc2VydmVyLXB1YmxpYy1rZXktZm9yLXRlc3RzLTI=', Status: 1 }],
  },
  {
    Name: 'US-FREE#1',
    ExitCountry: 'US',
    Tier: 0,
    Features: 0,
    Score: 0.1,
    Load: 90,
    Status: 1,
    Servers: [{ EntryIP: '10.0.0.1', X25519PublicKey: 'ZnJlZS1zZXJ2ZXI=', Status: 1 }],
  },
  {
    Name: 'IS-TOR#1',
    ExitCountry: 'IS',
    Tier: 2,
    Features: 2,
    Score: 0.01,
    Load: 5,
    Status: 1,
    Servers: [{ EntryIP: '10.0.0.2', X25519PublicKey: 'dG9yLXNlcnZlcg==', Status: 1 }],
  },
];

function json(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

export async function mockProton({ username = 'family', password = 'correct horse battery', twoFactor = false, captchaFirst = false, lockAccount = false } = {}) {
  const modulusBytes = await readSignedModulus(SIGNED_MODULUS);
  const N = toBigInt(modulusBytes);
  const salt = crypto.randomBytes(10).toString('base64');
  const x = toBigInt(hashPassword(4, password, username, salt, modulusBytes));
  const v = modPow(2n, x, N);
  const k = multiplier(N);

  const state = { pending: null, sessions: new Map(), certs: new Map(), captchaSolved: !captchaFirst, calls: [] };

  async function handler(url, init = {}) {
    const { pathname } = new URL(url);
    const headers = init.headers || {};
    const body = init.body ? JSON.parse(init.body) : {};
    state.calls.push({ method: init.method, pathname, headers });

    const session = state.sessions.get(headers['x-pm-uid']);
    const authed = session && headers.Authorization === `Bearer ${session.token}`;

    if (pathname === '/auth/info') {
      if (!state.captchaSolved) {
        if (headers['x-pm-human-verification-token'] === 'challenge:solved') state.captchaSolved = true;
        else return json(422, { Code: 9001, Error: 'Human verification required', Details: { HumanVerificationToken: 'abc123', HumanVerificationMethods: ['captcha'] } });
      }
      const b = toBigInt(crypto.randomBytes(256)) % (N - 2n) + 1n;
      const B = (k * v + modPow(2n, b, N)) % N;
      state.pending = { b, B: fromBigInt(B), user: body.Username };
      return json(200, {
        Code: 1000,
        Version: 4,
        Modulus: SIGNED_MODULUS,
        ServerEphemeral: fromBigInt(B).toString('base64'),
        Salt: salt,
        SRPSession: 'srp-session-1',
      });
    }

    if (pathname === '/auth' && init.method === 'POST' && lockAccount) {
      return json(422, { Code: 2028, Error: 'Our systems detected unusual activity targeting your account.' });
    }
    if (pathname === '/auth' && init.method === 'POST') {
      const p = state.pending;
      state.pending = null;
      if (!p || body.SRPSession !== 'srp-session-1' || body.Username !== username) return json(422, { Code: 8002, Error: 'Incorrect login credentials' });
      const A = Buffer.from(body.ClientEphemeral, 'base64');
      const u = toBigInt(expandHash(Buffer.concat([A, p.B])));
      const S = fromBigInt(modPow((toBigInt(A) * modPow(v, u, N)) % N, p.b, N));
      const M1 = expandHash(Buffer.concat([A, p.B, S]));
      if (!M1.equals(Buffer.from(body.ClientProof, 'base64'))) return json(422, { Code: 8002, Error: 'Incorrect login credentials' });
      const uid = crypto.randomUUID();
      const token = crypto.randomBytes(16).toString('hex');
      const scopes = twoFactor ? ['twofactor'] : ['self', 'vpn'];
      state.sessions.set(uid, { token, refresh: 'r1', scopes });
      return json(200, {
        Code: 1000,
        UID: uid,
        AccessToken: token,
        RefreshToken: 'r1',
        Scopes: scopes,
        ServerProof: expandHash(Buffer.concat([A, M1, S])).toString('base64'),
        '2FA': { Enabled: twoFactor ? 1 : 0, TOTP: twoFactor ? 1 : 0 },
      });
    }

    if (!authed) return json(401, { Code: 401, Error: 'Invalid access token' });

    if (pathname === '/auth/2fa') {
      if (body.TwoFactorCode !== '123456') return json(422, { Code: 8002, Error: 'Incorrect code' });
      session.scopes = ['self', 'vpn'];
      return json(200, { Code: 1000, Scopes: session.scopes });
    }
    if (!session.scopes.includes('vpn')) return json(403, { Code: 9100, Error: 'Missing scope' });

    if (pathname === '/vpn/v2') return json(200, { Code: 1000, VPN: { MaxTier: 2 } });
    if (pathname === '/vpn/v1/logicals') return json(200, { Code: 1000, LogicalServers: LOGICALS });
    if (pathname === '/vpn/v1/certificate' && init.method === 'POST') {
      if (!/BEGIN PUBLIC KEY/.test(body.ClientPublicKey)) return json(422, { Code: 2001, Error: 'Bad key' });
      const serial = `serial-${state.certs.size + 1}`;
      state.certs.set(serial, body);
      return json(200, { Code: 1000, SerialNumber: serial, ExpirationTime: 1900000000 });
    }
    if (pathname === '/vpn/v1/certificate' && init.method === 'DELETE') {
      const existed = state.certs.delete(body.SerialNumber);
      return json(200, { Code: 1000, Count: existed ? 1 : 0 });
    }
    if (pathname === '/auth' && init.method === 'DELETE') {
      state.sessions.delete(headers['x-pm-uid']);
      return json(200, { Code: 1000 });
    }
    return json(404, { Code: 2501, Error: 'Not found' });
  }

  return { handler, state, username, password };
}
