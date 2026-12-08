import test from 'node:test';
import assert from 'node:assert/strict';

import { readSignedModulus } from '../src/proton/srp.js';
import { generateWireGuardKeys, pickServer, buildWireGuardConfig } from '../src/proton/client.js';
import { parseWireGuardConfig } from '../src/wireguard.js';
import { startServer, setup } from './helpers.js';
import { mockProton, LOGICALS, SIGNED_MODULUS } from './mock-proton.js';

async function signedInAdmin(mock) {
  const server = await startServer({ protonFetch: mock.handler, config: { protonApiUrl: 'https://vpn-api.example', protonSignIn: true } });
  await setup(server.req);
  return server;
}

test('Proton’s signed SRP modulus verifies and a tampered one is refused', async () => {
  const modulus = await readSignedModulus(SIGNED_MODULUS);
  assert.equal(modulus.length, 256);
  await assert.rejects(readSignedModulus(SIGNED_MODULUS.replace('W2z5', 'W2z6')));
});

test('WireGuard keys derive from an Ed25519 key the way Proton expects', () => {
  const keys = generateWireGuardKeys();
  assert.match(keys.publicKeyPem, /^-----BEGIN PUBLIC KEY-----/);
  const raw = Buffer.from(keys.wireguardPrivateKey, 'base64');
  assert.equal(raw.length, 32);
  assert.equal(raw[0] & 7, 0);
  assert.equal(raw[31] & 0x80, 0);
  assert.equal(raw[31] & 0x40, 0x40);
});

test('server picking skips Tor, free-tier and non-P2P servers when it should', () => {
  assert.equal(pickServer(LOGICALS, { maxTier: 2 }).server.Name, 'US-NY#5');
  assert.equal(pickServer(LOGICALS, { maxTier: 2, portForwarding: true }).server.Name, 'CH#9');
  assert.equal(pickServer(LOGICALS, { maxTier: 0 }).server.Name, 'US-FREE#1');
  assert.equal(pickServer(LOGICALS, { maxTier: 2, country: 'IS' }), null);

  const conf = buildWireGuardConfig({
    deviceName: 'Mom-iPhone',
    privateKey: generateWireGuardKeys().wireguardPrivateKey,
    server: LOGICALS[0],
    physical: LOGICALS[0].Servers[0],
    features: { netShield: 2, portForwarding: true, moderateNat: false },
  });
  const parsed = parseWireGuardConfig(conf);
  assert.ok(parsed.valid, parsed.error);
  assert.equal(parsed.metadata.keyNameHint, 'Mom-iPhone');
  assert.equal(parsed.metadata.serverHint, 'CH#9');
  assert.equal(parsed.metadata.portForwarding, true);
});

test('Proton sign-in: wrong password, then a real SRP login, device, and revoke', async () => {
  const mock = await mockProton();
  const { req, db, close } = await signedInAdmin(mock);
  try {
    const before = await req('/api/proton/status', { auth: true });
    assert.equal(before.json.connected, false);
    assert.equal(before.json.enabled, true);

    const blocked = await req('/api/configs/proton', { method: 'POST', auth: true, body: { memberName: 'Mom', deviceLabel: 'iPhone' } });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.reason, 'proton_signed_out');

    const wrong = await req('/api/proton/login', { method: 'POST', auth: true, body: { username: mock.username, password: 'nope' } });
    assert.equal(wrong.status, 401);

    const ok = await req('/api/proton/login', { method: 'POST', auth: true, body: { username: mock.username, password: mock.password } });
    assert.equal(ok.status, 200, JSON.stringify(ok.json));
    assert.equal(ok.json.connected, true);
    assert.equal(ok.json.plan, 'paid');

    const countries = await req('/api/proton/countries', { auth: true });
    assert.deepEqual(countries.json.countries.map((c) => c.code), ['CH', 'US']);
    assert.equal(countries.json.countries.find((c) => c.code === 'CH').p2p, true);

    const made = await req('/api/configs/proton', {
      method: 'POST',
      auth: true,
      body: { memberName: 'Mom', deviceLabel: 'iPhone', country: 'CH', portForwarding: true, netShield: 2 },
    });
    assert.equal(made.status, 201, JSON.stringify(made.json));
    assert.equal(made.json.madeWithProton, true);
    assert.equal(made.json.portForwarding, true);
    assert.equal(made.json.serverLabel, 'CH#9');
    assert.ok(made.json.invite.url.includes('/claim/'));
    assert.equal(mock.state.certs.size, 1);
    const sent = [...mock.state.certs.values()][0];
    assert.equal(sent.Features.PortForwarding, true);
    assert.equal(sent.Features.NetShieldLevel, 2);
    assert.equal(sent.Mode, 'persistent');

    const second = await req('/api/configs/proton', { method: 'POST', auth: true, body: { memberName: 'mom', deviceLabel: 'iPad' } });
    assert.equal(second.status, 409);
    assert.equal(second.json.reason, 'person_full');
    assert.equal(mock.state.certs.size, 1, 'no Proton key is made when the person is at their limit');

    const revoked = await req(`/api/configs/${made.json.id}/revoke`, { method: 'POST', auth: true });
    assert.equal(revoked.json.protonDeleted, true);
    assert.equal(mock.state.certs.size, 0);
    assert.equal(db.prepare('SELECT proton_serial FROM configs WHERE id = ?').get(made.json.id).proton_serial, null);
    const dash = await req('/api/dashboard', { auth: true });
    assert.equal(dash.json.configs.find((c) => c.id === made.json.id).deletedInProton, true);

    const out = await req('/api/proton/logout', { method: 'POST', auth: true });
    assert.equal(out.json.connected, false);
    assert.equal(mock.state.sessions.size, 0);

    const stored = JSON.stringify(db.prepare('SELECT key, value FROM settings').all()) + JSON.stringify(db.prepare('SELECT summary FROM audit_logs').all());
    assert.ok(!stored.includes(mock.password), 'the Proton password never reaches the database');
  } finally {
    await close();
  }
});

test('Proton sign-in handles two-factor and CAPTCHA steps', async () => {
  const mock = await mockProton({ twoFactor: true, captchaFirst: true });
  const { req, close } = await signedInAdmin(mock);
  try {
    const first = await req('/api/proton/login', { method: 'POST', auth: true, body: { username: mock.username, password: mock.password } });
    assert.equal(first.status, 409);
    assert.equal(first.json.reason, 'captcha');
    assert.equal(first.json.captchaUrl, 'https://vpn-api.example/core/v4/captcha?Token=abc123');

    const second = await req('/api/proton/login', {
      method: 'POST',
      auth: true,
      body: { username: mock.username, password: mock.password, captchaToken: 'challenge:solved' },
    });
    assert.equal(second.status, 200, JSON.stringify(second.json));
    assert.equal(second.json.twoFactorRequired, true);
    assert.equal(second.json.connected, false);

    const badCode = await req('/api/proton/2fa', { method: 'POST', auth: true, body: { code: '000000' } });
    assert.equal(badCode.status, 401);

    const good = await req('/api/proton/2fa', { method: 'POST', auth: true, body: { code: '123 456' } });
    assert.equal(good.status, 200, JSON.stringify(good.json));
    assert.equal(good.json.connected, true);
  } finally {
    await close();
  }
});

test('changing the admin passphrase forgets the Proton session', async () => {
  const mock = await mockProton();
  const { req, close } = await signedInAdmin(mock);
  try {
    await req('/api/proton/login', { method: 'POST', auth: true, body: { username: mock.username, password: mock.password } });
    const changed = await req('/api/security/passphrase', {
      method: 'POST',
      auth: true,
      body: { current: 'my-super-strong-vault-passphrase', next: 'a-brand-new-long-passphrase' },
    });
    assert.equal(changed.status, 200);
    const status = await req('/api/proton/status', { auth: true });
    assert.equal(status.json.connected, false);
  } finally {
    await close();
  }
});

test('Proton sign-in can be switched off', async () => {
  const mock = await mockProton();
  const { req, close } = await startServer({ protonFetch: mock.handler, config: { protonSignIn: false } });
  try {
    await setup(req);
    const res = await req('/api/proton/login', { method: 'POST', auth: true, body: { username: 'a', password: 'b' } });
    assert.equal(res.status, 404);
    assert.equal(mock.state.calls.length, 0);
  } finally {
    await close();
  }
});

test('an account lock from Proton pauses further sign-in attempts', async () => {
  const mock = await mockProton({ lockAccount: true });
  const { req, close } = await signedInAdmin(mock);
  try {
    const first = await req('/api/proton/login', { method: 'POST', auth: true, body: { username: mock.username, password: mock.password } });
    assert.equal(first.status, 403);
    assert.equal(first.json.reason, 'proton_locked');
    assert.match(first.json.error, /unusual activity/);

    const calls = mock.state.calls.length;
    const second = await req('/api/proton/login', { method: 'POST', auth: true, body: { username: mock.username, password: mock.password } });
    assert.equal(second.status, 429);
    assert.equal(second.json.reason, 'proton_cooldown');
    assert.equal(mock.state.calls.length, calls, 'no request reaches Proton during the cooldown');
  } finally {
    await close();
  }
});

test('Proton sign-in is off unless switched on', async () => {
  const mock = await mockProton();
  const { req, close } = await startServer({ protonFetch: mock.handler });
  try {
    await setup(req);
    const status = await req('/api/proton/status', { auth: true });
    assert.equal(status.json.enabled, false);
  } finally {
    await close();
  }
});
