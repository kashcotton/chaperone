import crypto from 'node:crypto';
import http from 'node:http';

import { getDb } from '../src/db.js';
import { createApp } from '../src/app.js';

export const PASS = 'my-super-strong-vault-passphrase';
export const SETUP_CODE = 'ABCD-EFGH';

export async function startServer(appOptions = {}) {
  const db = getDb(':memory:');
  const vaultKey = crypto.randomBytes(32);
  const app = createApp({ db, vaultKey, disableRateLimit: true, setupCode: SETUP_CODE, ...appOptions });
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const client = { cookie: '', csrf: '' };
  async function req(path, { method = 'GET', body, auth = false, csrf = true, headers: extra = {} } = {}) {
    const headers = { 'Content-Type': 'application/json', ...extra };
    if (auth && client.cookie) headers.Cookie = client.cookie;
    if (auth && csrf && client.csrf) headers['X-CSRF-Token'] = client.csrf;
    const res = await fetch(`${baseUrl}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const setCookie = res.headers.get('set-cookie');
    if (setCookie) {
      const live = setCookie.split(/,(?=\s*\w[\w-]*=)/).map((c) => c.split(';')[0].trim()).find((c) => !/=$/.test(c));
      if (live) client.cookie = live;
    }
    const json = await res.json().catch(() => ({}));
    if (json.csrfToken) client.csrf = json.csrfToken;
    return { status: res.status, headers: res.headers, json };
  }

  async function close() {
    await new Promise((resolve) => server.close(resolve));
    db.close();
  }
  return { db, baseUrl, req, client, close };
}

export async function setup(req) {
  return req('/api/auth/setup', {
    method: 'POST',
    body: { setupCode: SETUP_CODE, householdName: 'Test Household', maxSlots: 3, passphrase: PASS, acceptTerms: true },
  });
}
