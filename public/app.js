'use strict';

const $ = (id) => document.getElementById(id);

const state = {
  csrf: '',
  status: null,
  dash: null,
  colors: new Map(),
  idleMinutes: 30,
  lastActivity: Date.now(),
  idleTimer: null,
  challenge: '',
  useRecovery: false,
  showAllEvents: false,
  pendingConf: '',
  invite: null,
  stuck: false,
  proton: { enabled: false, connected: false },
  protonCountries: null,
  protonCreds: null,
  addSource: 'file',
};

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'text') el.textContent = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2).toLowerCase(), value);
    else el.setAttribute(key, value === true ? '' : String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function icon(name, cls = '') {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('class', `icon ${cls}`.trim());
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(NS, 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
}

function initials(name) {
  const parts = String(name || '?').trim().split(/\s+/);
  const first = Array.from(parts[0] || '?')[0] || '?';
  const second = parts.length > 1 ? Array.from(parts[parts.length - 1])[0] : '';
  return (first + second).toUpperCase();
}

function nameKey(name) {
  return String(name || '').trim().replace(/\s+/g, ' ').toLocaleLowerCase('en');
}

function hashOf(text) {
  let hash = 0;
  for (const ch of String(text)) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  return hash;
}

function assignColors(people) {
  const map = new Map();
  const taken = new Set();
  for (const p of people) {
    let idx = hashOf(p.key) % 8;
    for (let tries = 0; tries < 8 && taken.has(idx); tries += 1) idx = (idx + 1) % 8;
    taken.add(idx);
    if (taken.size === 8) taken.clear();
    map.set(p.key, `m${idx}`);
  }
  return map;
}

function colorFor(key) {
  return state.colors.get(key) || `m${hashOf(key) % 8}`;
}

function possessive(name) {
  return /s$/i.test(name) ? `${name}’` : `${name}’s`;
}

function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
function relative(ts) {
  const diff = ts - Date.now();
  const abs = Math.abs(diff);
  for (const [unit, ms] of [['day', 86400000], ['hour', 3600000], ['minute', 60000]]) {
    if (abs >= ms) return rtf.format(Math.round(diff / ms), unit);
  }
  return diff < 0 ? 'just now' : 'in a moment';
}

function timeLeft(ts) {
  const ms = ts - Date.now();
  if (ms <= 0) return 'expired';
  const hrs = Math.floor(ms / 3600000);
  if (hrs >= 48) return `${Math.round(hrs / 24)} days left`;
  if (hrs >= 1) return `${plural(hrs, 'hour')} left`;
  return `${Math.max(1, Math.round(ms / 60000))} min left`;
}

const dateFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
const dateTimeFmt = new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });

function randomPin(len = 6) {
  const buf = new Uint32Array(len);
  crypto.getRandomValues(buf);
  return Array.from(buf, (n) => n % 10).join('');
}

let toastTimer;
function toast(message) {
  $('toast-text').textContent = message;
  $('toast').classList.remove('is-hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('toast').classList.add('is-hidden'), 2600);
}

function setBusy(button, busy) {
  if (!button) return;
  button.disabled = busy;
  button.classList.toggle('is-busy', busy);
  button.setAttribute('aria-busy', String(busy));
}

function formError(scope, message) {
  const box = scope.querySelector('.form-error');
  if (!box) return;
  box.replaceChildren();
  if (message) {
    box.append(icon('alert'), h('span', { text: message }));
    box.hidden = false;
  } else {
    box.hidden = true;
  }
}

function markInvalid(scope, fieldEl) {
  scope.querySelectorAll('[aria-invalid="true"]').forEach((el) => el.removeAttribute('aria-invalid'));
  if (fieldEl) {
    fieldEl.setAttribute('aria-invalid', 'true');
    fieldEl.focus();
  }
}

async function copyText(text, message = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
    toast(message);
    return true;
  } catch {
    toast('Couldn’t copy that. Select the text and copy it by hand.');
    return false;
  }
}

class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

async function api(path, { method = 'GET', body } = {}) {
  const headers = { Accept: 'application/json' };
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    if (state.csrf) headers['X-CSRF-Token'] = state.csrf;
  }
  let res;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: method === 'GET' ? undefined : JSON.stringify(body || {}),
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch {
    throw new ApiError('Can’t reach Chaperone. Is the server running?', 0, {});
  }
  const data = await res.json().catch(() => ({}));
  if (data.csrfToken) state.csrf = data.csrfToken;

  if (res.status === 401 && data.reason === 'unauthenticated' && state.status?.authenticated) {
    lock('expired');
    throw new ApiError(data.error, 401, data);
  }
  if (!res.ok) throw new ApiError(data.error || 'Something went wrong.', res.status, data);
  return data;
}

function showView(name) {
  for (const id of ['view-loading', 'view-setup', 'view-login', 'view-app']) {
    $(id).hidden = id !== `view-${name}`;
  }
  document.title = name === 'app' && state.dash ? `${state.dash.householdName} · Chaperone` : 'Chaperone';
}

async function boot() {
  try {
    const status = await api('/api/auth/status');
    state.status = status;
    if (!status.setupComplete) {
      showView('setup');
      $('setup-code').focus();
      return;
    }
    if (!status.authenticated) {
      showLogin();
      return;
    }
    await enterApp();
  } catch (err) {
    showLogin(err.message);
  }
}

function showLogin(notice) {
  state.status = { ...(state.status || {}), authenticated: false };
  $('login-title').textContent = `Unlock ${state.status.householdName || 'Chaperone'}`;
  $('login-form').hidden = false;
  $('code-form').hidden = true;
  formError($('login-form'), '');
  $('login-pass').value = '';
  $('login-notice').hidden = !notice;
  $('login-notice-text').textContent = notice || '';
  showView('login');
  $('login-pass').focus();
}

async function enterApp() {
  const status = await api('/api/auth/status');
  state.status = status;
  state.idleMinutes = status.idleMinutes || 30;
  await refresh();
  await loadProton().catch(() => {});
  showView('app');
  startIdleWatch();
}

function lock(reason) {
  stopIdleWatch();
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  if ($('menu').matches(':popover-open')) $('menu').hidePopover();
  if (reason !== 'expired') {
    fetch('/api/auth/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }).catch(() => {});
  }
  state.csrf = '';
  state.dash = null;
  state.stuck = false;
  wipeInvite();
  wipePendingConf();
  const notices = {
    idle: `Locked after ${state.idleMinutes} minutes without use.`,
    expired: 'Your session ended. Unlock to carry on.',
  };
  showLogin(notices[reason]);
}

function startIdleWatch() {
  state.lastActivity = Date.now();
  stopIdleWatch();
  state.idleTimer = setInterval(() => {
    if (Date.now() - state.lastActivity > state.idleMinutes * 60000) lock('idle');
  }, 15000);
}

function stopIdleWatch() {
  clearInterval(state.idleTimer);
  state.idleTimer = null;
}

for (const evt of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
  window.addEventListener(evt, () => { state.lastActivity = Date.now(); }, { passive: true });
}

function passReqs(pass, confirm) {
  return {
    length: pass.length >= 12,
    varied: pass.length > 0 && new Set(pass).size >= 5 && !/^(.)\1+$/.test(pass),
    match: pass.length > 0 && pass === confirm,
  };
}

function updateReqs() {
  const reqs = passReqs($('setup-pass').value, $('setup-pass2').value);
  for (const [key, met] of Object.entries(reqs)) {
    document.querySelector(`#setup-reqs [data-req="${key}"]`).classList.toggle('met', met);
  }
  return reqs;
}
$('setup-pass').addEventListener('input', updateReqs);
$('setup-pass2').addEventListener('input', updateReqs);

$('setup-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = form.querySelector('[type="submit"]');
  const reqs = updateReqs();
  formError(form, '');

  if (!$('setup-code').value.trim()) {
    markInvalid(form, $('setup-code'));
    return formError(form, 'Type the setup code from the server log.');
  }
  if (!reqs.length || !reqs.varied) {
    markInvalid(form, $('setup-pass'));
    return formError(form, 'Pick a passphrase with at least 12 characters and some variety.');
  }
  if (!reqs.match) {
    markInvalid(form, $('setup-pass2'));
    return formError(form, 'The two passphrases don’t match.');
  }
  if (!$('setup-terms').checked) {
    markInvalid(form, $('setup-terms'));
    return formError(form, 'Tick the box to say you’ve read the note about Proton.');
  }

  setBusy(btn, true);
  try {
    await api('/api/auth/setup', {
      method: 'POST',
      body: {
        setupCode: $('setup-code').value,
        householdName: $('setup-household').value,
        maxSlots: Number($('setup-slots').value),
        passphrase: $('setup-pass').value,
        acceptTerms: true,
      },
    });
    $('setup-pass').value = '';
    $('setup-pass2').value = '';
    const perPerson = Number($('setup-per-person').value);
    if (Number.isInteger(perPerson) && perPerson >= 1) {
      await api('/api/settings', { method: 'PATCH', body: { defaultDeviceLimit: perPerson } }).catch(() => {});
    }
    await enterApp();
    toast('Household created');
  } catch (err) {
    const fieldMap = { setupCode: 'setup-code', passphrase: 'setup-pass', acceptTerms: 'setup-terms' };
    markInvalid(form, err.data?.field ? $(fieldMap[err.data.field]) : null);
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = form.querySelector('[type="submit"]');
  formError(form, '');
  if (!$('login-pass').value) return markInvalid(form, $('login-pass'));
  setBusy(btn, true);
  try {
    const data = await api('/api/auth/login', { method: 'POST', body: { passphrase: $('login-pass').value } });
    $('login-pass').value = '';
    if (data.twoFactorRequired) {
      state.challenge = data.challenge;
      setRecoveryMode(false);
      form.hidden = true;
      $('code-form').hidden = false;
      $('login-notice').hidden = true;
      formError($('code-form'), '');
      $('login-code').focus();
      return;
    }
    await enterApp();
  } catch (err) {
    markInvalid(form, $('login-pass'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

function setRecoveryMode(on) {
  state.useRecovery = on;
  const input = $('login-code');
  input.value = '';
  input.classList.toggle('input-code', !on);
  input.classList.toggle('mono', on);
  input.inputMode = on ? 'text' : 'numeric';
  input.maxLength = on ? 11 : 6;
  input.placeholder = on ? 'XXXXX-XXXXX' : '000000';
  input.autocomplete = on ? 'off' : 'one-time-code';
  $('code-label').textContent = on ? 'One of your saved recovery codes' : '6-digit code from your authenticator app';
  $('code-toggle').textContent = on ? 'Use your authenticator app instead' : 'Use a recovery code instead';
}

$('code-toggle').addEventListener('click', () => {
  setRecoveryMode(!state.useRecovery);
  $('login-code').focus();
});
$('code-back').addEventListener('click', () => showLogin());

$('login-code').addEventListener('input', (e) => {
  if (!state.useRecovery) {
    e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
    if (e.target.value.length === 6) $('code-form').requestSubmit();
  }
});

$('code-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = form.querySelector('[type="submit"]');
  formError(form, '');
  setBusy(btn, true);
  try {
    const data = await api('/api/auth/login/verify', {
      method: 'POST',
      body: { challenge: state.challenge, code: $('login-code').value },
    });
    state.challenge = '';
    await enterApp();
    if (data.usedRecoveryCode) toast(`Recovery code used. ${state.status.recoveryCodesLeft} left.`);
  } catch (err) {
    if (err.data?.reason === 'challenge_expired') {
      showLogin(err.message);
      return;
    }
    $('login-code').value = '';
    markInvalid(form, $('login-code'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

async function refresh() {
  const dash = await api('/api/dashboard');
  state.dash = dash;
  state.colors = assignColors(dash.people);
  render();
}

function deviceState(cfg) {
  if (cfg.status === 'revoked') return 'revoked';
  if (cfg.inviteState === 'pending') return 'waiting';
  if (cfg.claimCount > 0) return 'set';
  return 'idle';
}

function activeConfigs() {
  return state.dash ? state.dash.configs.filter((c) => c.status === 'active') : [];
}

function householdFull() {
  return activeConfigs().length >= state.dash.maxSlots;
}

function findPerson(key) {
  return state.dash?.people.find((p) => p.key === key) || null;
}

function render() {
  const d = state.dash;
  const active = activeConfigs();
  const revoked = d.configs.filter((c) => c.status === 'revoked');

  $('household-name').textContent = d.householdName;
  document.title = `${d.householdName} · Chaperone`;

  const perPerson = d.defaultDeviceLimit === 1 ? '1 device each' : `${d.defaultDeviceLimit} devices each`;
  $('household-sub').replaceChildren(
    h('strong', { text: `${active.length} of ${d.maxSlots}` }),
    ` connections used · ${perPerson} unless you say otherwise`
  );

  renderDots(active, d.maxSlots);
  renderChart(active);
  renderRevoked(revoked);
  renderNeeds(active);
  renderEvents(d.auditLogs);
  $('people-list').replaceChildren(...d.people.map((p) => h('option', { value: p.name })));
}

function renderDots(active, max) {
  const bySlot = new Map(active.filter((c) => c.slotNo).map((c) => [c.slotNo, c]));
  const dots = [];
  for (let n = 1; n <= max; n += 1) {
    const cfg = bySlot.get(n);
    if (cfg) {
      dots.push(h('li', {},
        h('button', {
          type: 'button',
          class: `dot is-used ${colorFor(cfg.personKey)}`,
          title: `No. ${n}: ${possessive(cfg.memberName)} ${cfg.deviceLabel}`,
          'aria-label': `Connection ${n}, ${possessive(cfg.memberName)} ${cfg.deviceLabel}`,
          onclick: () => focusCell(cfg.id),
          text: String(n),
        })));
    } else {
      dots.push(h('li', { class: 'dot is-free', title: `No. ${n} is free`, 'aria-label': `Connection ${n}, free`, text: String(n) }));
    }
  }
  $('dots').replaceChildren(...dots);
}

function focusCell(id) {
  const cell = document.querySelector(`[data-config="${id}"]`);
  if (!cell) return;
  cell.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'center' });
  cell.focus({ preventScroll: true });
}

function deviceLine(cfg) {
  const st = deviceState(cfg);
  const server = cfg.serverLabel || cfg.endpoint;
  const parts = [];
  if (st === 'set') parts.push('Set up');
  if (st === 'waiting') parts.push(`Link sent · ${timeLeft(cfg.latestInviteExpiresAt)}`);
  if (server && st !== 'waiting') parts.push(server);
  if (cfg.portForwarding) parts.push('Port forwarding');
  return parts.join(' · ');
}

function idleReason(cfg) {
  if (cfg.inviteState === 'expired') return 'Link expired';
  if (cfg.inviteState === 'cancelled') return 'Link cancelled';
  return 'Needs a link';
}

function magnetFor(cfg, i) {
  const st = deviceState(cfg);
  const m = h('span', { class: `magnet ${colorFor(cfg.personKey)}${st === 'waiting' ? ' is-waiting' : ''}${st === 'idle' ? ' is-idle' : ''}`, 'aria-hidden': 'true', text: initials(cfg.memberName) });
  m.style.setProperty('--i', String(i));
  return m;
}

function renderChart(active) {
  const chart = $('chart');
  const d = state.dash;
  document.querySelector('.board-main > .legend')?.remove();

  if (!active.length) {
    chart.replaceChildren(
      h('div', { class: 'chart-empty' },
        h('h2', { text: 'Nobody’s on the fridge yet' }),
        h('p', { text: 'Each person gets a row. Every device you add for them sticks on as a magnet, and uses one of your Proton connections.' }),
        h('ol', {},
          h('li', {}, h('span', {}, h('strong', { text: 'Make a WireGuard file in Proton' }), ', one per person and device.')),
          h('li', {}, h('span', {}, h('strong', { text: 'Drop it into Chaperone' }), '. It’s encrypted straight away.')),
          h('li', {}, h('span', {}, h('strong', { text: 'Send them the setup link' }), '. It works once, then it’s gone.'))
        ),
        h('button', { type: 'button', class: 'btn btn-ink', onclick: () => openAdd() }, icon('plus'), 'Add the first device')
      )
    );
    return;
  }

  const byPerson = new Map();
  for (const cfg of active) {
    if (!byPerson.has(cfg.personKey)) byPerson.set(cfg.personKey, []);
    byPerson.get(cfg.personKey).push(cfg);
  }

  const full = householdFull();
  const widest = Math.max(1, ...d.people.map((p) => Math.max(p.deviceLimit, p.activeCount)));
  const cols = Math.min(4, widest);
  chart.style.setProperty('--cols', String(cols));

  let magnetIndex = 0;
  const rows = [
    h('div', { class: 'chart-row chart-head', 'aria-hidden': 'true' }, h('span', { text: 'Person' }), h('span', { text: 'Devices' })),
  ];

  for (const person of d.people) {
    const devices = byPerson.get(person.key) || [];
    const over = person.activeCount > person.deviceLimit;
    const limitText = over
      ? `Limit ${person.deviceLimit} · ${person.activeCount - person.deviceLimit} over`
      : `Limit ${person.deviceLimit}${person.customLimit ? '' : ' (default)'}`;

    const who = h('button', {
      type: 'button',
      class: 'who',
      'aria-haspopup': 'menu',
      'aria-label': `${person.name}, ${plural(person.activeCount, 'device')}, limit ${person.deviceLimit}. Options`,
      onclick: (e) => openPersonMenu(e.currentTarget, person),
    },
      h('span', { class: 'who-name', text: person.name }),
      h('span', { class: `who-limit${over ? ' is-over' : ''}`, text: limitText })
    );

    const cells = [];
    for (const cfg of devices) {
      const st = deviceState(cfg);
      const label = h('span', { class: 'lbl' }, h('span', { class: 'lbl-name', text: cfg.deviceLabel }));
      const line = deviceLine(cfg);
      if (line) label.append(h('span', { class: 'lbl-sub', text: line }));
      if (st === 'idle') label.append(h('span', { class: 'tape', text: idleReason(cfg) }));
      cells.push(h('button', {
        type: 'button',
        class: 'cell',
        'data-config': cfg.id,
        'aria-haspopup': 'menu',
        'aria-label': `${possessive(person.name)} ${cfg.deviceLabel}, connection ${cfg.slotNo ?? ''}. ${st === 'idle' ? idleReason(cfg) : line}. Options`,
        onclick: (e) => openDeviceMenu(e.currentTarget, cfg),
      },
        magnetFor(cfg, magnetIndex++),
        label,
        cfg.slotNo ? h('span', { class: 'slot-no', 'aria-hidden': 'true', text: `No. ${cfg.slotNo}` }) : null
      ));
    }

    const free = Math.max(0, person.deviceLimit - devices.length);
    for (let i = 0; i < free; i += 1) {
      if (full) {
        cells.push(h('div', { class: 'cell' },
          h('span', { class: 'slot-blank', 'aria-hidden': 'true' }),
          h('span', { class: 'lbl-free', text: 'Free, but the household is full' })));
      } else {
        cells.push(h('button', {
          type: 'button',
          class: 'cell',
          'aria-label': `Add a device for ${person.name}`,
          onclick: () => openAdd(person.name),
        },
          h('span', { class: 'slot-blank', 'aria-hidden': 'true' }, icon('plus')),
          h('span', { class: 'lbl-free', text: `Free for ${person.name}` })));
      }
    }

    while (cells.length % cols !== 0 || cells.length === 0) {
      cells.push(h('div', { class: 'cell cell-no', 'aria-hidden': 'true' }));
    }
    cells.forEach((c, i) => { if (i >= cols) c.classList.add('cell-wrap'); });

    rows.push(h('div', { class: 'chart-row' }, who, h('div', { class: 'cells' }, ...cells)));
  }

  chart.replaceChildren(...rows);

  const present = new Set(active.map(deviceState));
  const legend = h('div', { class: 'legend', 'aria-hidden': 'true' },
    present.has('set') ? h('span', {}, h('i'), 'Set up') : null,
    present.has('waiting') ? h('span', {}, h('i', { class: 'is-waiting' }), 'Link sent') : null,
    present.has('idle') ? h('span', {}, h('i', { class: 'is-idle' }), 'Needs a link') : null,
    h('span', {}, h('i', { class: 'is-free' }), 'Free')
  );
  chart.after(legend);

  if (!state.stuck && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
    state.stuck = true;
    chart.classList.add('is-sticking');
    setTimeout(() => chart.classList.remove('is-sticking'), 700 + magnetIndex * 45);
  }
  state.stuck = true;
}

function renderRevoked(revoked) {
  $('revoked-shelf').hidden = !revoked.length;
  $('revoked-list').replaceChildren(
    ...revoked.map((cfg) =>
      h('li', { 'data-config': cfg.id },
        h('span', { class: 'magnet', 'aria-hidden': 'true', text: initials(cfg.memberName) }),
        h('div', { class: 'grow lbl' },
          h('span', { class: 'lbl-name', text: `${possessive(cfg.memberName)} ${cfg.deviceLabel}` }),
          h('span', {
            class: 'lbl-sub',
            text: `Revoked ${cfg.revokedAt ? dateFmt.format(cfg.revokedAt) : ''} · ${cfg.deletedInProton ? 'Deleted in Proton too' : `Proton key “${cfg.protonKeyName}”`}`,
          })
        ),
        h('span', {},
          cfg.deletedInProton ? null : h('button', { type: 'button', class: 'btn-link', onclick: () => copyText(cfg.protonKeyName, 'Key name copied') }, 'Copy key name'),
          h('button', { type: 'button', class: 'btn-link link-danger', onclick: () => removeDevice(cfg) }, 'Clear'))
      )
    )
  );
}

function renderNeeds(active) {
  const d = state.dash;
  const items = [];

  for (const cfg of active) {
    if (deviceState(cfg) !== 'idle') continue;
    const reason = idleReason(cfg);
    const text = cfg.inviteState === 'expired'
      ? `Nobody opened the link for ${possessive(cfg.memberName)} ${cfg.deviceLabel} in time.`
      : `${possessive(cfg.memberName)} ${cfg.deviceLabel} doesn’t have a working link.`;
    items.push(h('li', {},
      h('span', { class: 'tape', text: reason }),
      h('span', { text }),
      h('button', { type: 'button', class: 'btn-link', onclick: () => openRelink(cfg) }, 'Make a new link')));
  }

  for (const p of d.people) {
    if (p.activeCount <= p.deviceLimit) continue;
    items.push(h('li', {},
      h('span', { class: 'tape', text: 'Over their limit' }),
      h('span', { text: `${p.name} has ${plural(p.activeCount, 'device')} but a limit of ${p.deviceLimit}. Revoke one, or raise the limit.` }),
      h('button', { type: 'button', class: 'btn-link', onclick: () => openLimit(p) }, 'Change limit')));
  }

  if (d.twoFactorEnabled && (state.status?.recoveryCodesLeft ?? 8) <= 2) {
    items.push(h('li', {},
      h('span', { class: 'tape', text: 'Recovery codes' }),
      h('span', { text: `Only ${plural(state.status.recoveryCodesLeft, 'recovery code')} left.` }),
      h('button', { type: 'button', class: 'btn-link', onclick: () => openVerify('codes') }, 'Make new ones')));
  }

  if (!items.length) {
    items.push(h('li', { class: 'needs-quiet', text: 'Nothing right now.' }));
  }

  if (householdFull()) {
    items.push(h('li', { class: 'needs-quiet', text: `All ${d.maxSlots} connections are used. Revoke one to free it up.` }));
  }
  if (!d.twoFactorEnabled) {
    items.push(h('li', { class: 'needs-quiet' },
      h('span', { text: 'Two-factor is off.' }),
      h('button', { type: 'button', class: 'btn-link', onclick: openSettings }, 'Turn it on in Settings')));
  }

  $('needs-list').replaceChildren(...items);
}

function whereFrom(ip) {
  if (!ip || ip === 'unknown') return '';
  if (ip === 'the server itself' || ip === 'this device') return '';
  if (ip === 'local') return 'from this network';
  return `from ${ip}`;
}

function renderEvents(logs) {
  const shown = state.showAllEvents ? logs : logs.slice(0, 6);
  $('events-more').hidden = logs.length <= 6;
  $('events-more').textContent = state.showAllEvents ? 'Show less' : 'Show everything';
  if (!logs.length) {
    $('events-list').replaceChildren(h('li', { class: 'needs-quiet', text: 'Nothing yet.' }));
    return;
  }
  $('events-list').replaceChildren(
    ...shown.map((log) => {
      const from = whereFrom(log.actorIp);
      return h('li', {},
        log.summary,
        h('small', {},
          h('time', { datetime: new Date(log.createdAt).toISOString(), title: dateTimeFmt.format(log.createdAt), text: relative(log.createdAt) }),
          from ? ` · ${from}` : ''));
    })
  );
}

$('events-more').addEventListener('click', () => {
  state.showAllEvents = !state.showAllEvents;
  renderEvents(state.dash.auditLogs);
});

function showMenu(anchor, children) {
  const menu = $('menu');
  menu.replaceChildren(...children.filter(Boolean));
  menu.showPopover();
  const r = anchor.getBoundingClientRect();
  const mw = menu.offsetWidth;
  const mh = menu.offsetHeight;
  let left = Math.min(window.innerWidth - mw - 8, r.left);
  let top = r.bottom + 6;
  if (top + mh > window.innerHeight - 8) top = Math.max(8, r.top - mh - 6);
  left = Math.max(8, left);
  menu.style.left = `${left}px`;
  menu.style.top = `${top}px`;
  menu.querySelector('button')?.focus();
}

function menuItem(label, ic, action, cls = '') {
  return h('button', { type: 'button', role: 'menuitem', class: cls, onclick: () => { $('menu').hidePopover(); action(); } }, icon(ic), label);
}

function openDeviceMenu(anchor, cfg) {
  const st = deviceState(cfg);
  showMenu(anchor, [
    h('p', { class: 'menu-label', text: `${possessive(cfg.memberName)} ${cfg.deviceLabel}${cfg.slotNo ? ` · No. ${cfg.slotNo}` : ''}` }),
    menuItem(st === 'waiting' ? 'Replace the link' : 'Make a new link', 'link', () => openRelink(cfg)),
    st === 'waiting' ? menuItem('Cancel the link', 'x-circle', () => cancelLink(cfg)) : null,
    menuItem('Preview what they’ll see', 'eye', () => window.open(`/preview/${encodeURIComponent(cfg.id)}`, '_blank', 'noopener')),
    menuItem('Copy Proton key name', 'key', () => copyText(cfg.protonKeyName, 'Key name copied')),
    h('hr'),
    menuItem('Revoke', 'trash', () => revokeDevice(cfg), 'danger'),
  ]);
}

function openPersonMenu(anchor, person) {
  const atLimit = person.activeCount >= person.deviceLimit;
  showMenu(anchor, [
    h('p', { class: 'menu-label', text: `${person.name} · ${person.activeCount} of ${person.deviceLimit}` }),
    atLimit ? null : menuItem(`Add a device for ${person.name}`, 'plus', () => openAdd(person.name)),
    menuItem('Change their limit', 'people', () => openLimit(person)),
  ]);
}

$('menu').addEventListener('keydown', (e) => {
  const items = [...$('menu').querySelectorAll('button')];
  const idx = items.indexOf(document.activeElement);
  if (e.key === 'ArrowDown') { e.preventDefault(); items[(idx + 1) % items.length].focus(); }
  if (e.key === 'ArrowUp') { e.preventDefault(); items[(idx - 1 + items.length) % items.length].focus(); }
});
window.addEventListener('resize', () => { if ($('menu').matches(':popover-open')) $('menu').hidePopover(); });

function openDialog(id) {
  const dlg = $(id);
  if (!dlg.open) dlg.showModal();
  return dlg;
}

document.addEventListener('click', (e) => {
  const closer = e.target.closest('[data-close]');
  if (closer) closer.closest('dialog')?.close();
});

document.querySelectorAll('dialog.sheet').forEach((dlg) => {
  dlg.addEventListener('mousedown', (e) => {
    if (e.target !== dlg || dlg.id === 'dlg-invite' || dlg.id === 'dlg-codes') return;
    const r = dlg.getBoundingClientRect();
    const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
    if (!inside) dlg.close();
  });
});

function confirmDialog({ title, text, ok = 'Confirm', danger = true }) {
  const dlg = $('dlg-confirm');
  $('confirm-title').textContent = title;
  $('confirm-text').textContent = text;
  $('confirm-ok').textContent = ok;
  $('confirm-ok').className = `btn ${danger ? 'btn-danger' : 'btn-ink'}`;
  return new Promise((resolve) => {
    const done = (result) => {
      $('confirm-ok').removeEventListener('click', onOk);
      $('confirm-cancel').removeEventListener('click', onCancel);
      dlg.removeEventListener('close', onClose);
      if (dlg.open) dlg.close();
      resolve(result);
    };
    const onOk = () => done(true);
    const onCancel = () => done(false);
    const onClose = () => done(false);
    $('confirm-ok').addEventListener('click', onOk);
    $('confirm-cancel').addEventListener('click', onCancel);
    dlg.addEventListener('close', onClose);
    dlg.showModal();
    $('confirm-cancel').focus();
  });
}

document.querySelectorAll('[data-stepper]').forEach((wrap) => {
  const input = wrap.querySelector('input');
  wrap.querySelectorAll('[data-step]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const min = Number(input.min || 1);
      const max = Number(input.max || 100);
      const next = Math.min(max, Math.max(min, (Number(input.value) || min) + Number(btn.dataset.step)));
      input.value = String(next);
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
  });
});

const linkOptions = {};
document.querySelectorAll('[data-link-options]').forEach((host) => {
  const key = host.dataset.linkOptions;
  host.append($('tpl-link-options').content.cloneNode(true));
  const ref = (name) => host.querySelector(`[data-ref="${name}"]`);

  const seg = ref('expiry');
  seg.setAttribute('aria-labelledby', `${key}-expiry-label`);
  ref('expiry-label').id = `${key}-expiry-label`;
  seg.querySelectorAll('input').forEach((input, i) => {
    input.name = `${key}-expiry`;
    input.id = `${key}-expiry-${i}`;
    input.nextElementSibling.htmlFor = input.id;
  });

  const toggle = ref('pin-toggle');
  toggle.id = `${key}-pin-toggle`;
  ref('pin-label').htmlFor = toggle.id;
  const pin = ref('pin');
  const row = ref('pin-row');

  toggle.addEventListener('change', () => {
    row.hidden = !toggle.checked;
    if (toggle.checked && !pin.value) pin.value = randomPin();
  });
  ref('pin-new').addEventListener('click', () => { pin.value = randomPin(); pin.focus(); });

  linkOptions[key] = {
    read() {
      const checked = seg.querySelector('input:checked');
      return { expiresInHours: Number(checked ? checked.value : 24), pin: toggle.checked ? pin.value.trim() : '' };
    },
    reset() {
      seg.querySelector('input[value="24"]').checked = true;
      toggle.checked = false;
      row.hidden = true;
      pin.value = '';
    },
    validate() {
      if (toggle.checked && !/^[A-Za-z0-9]{4,12}$/.test(pin.value.trim())) {
        pin.setAttribute('aria-invalid', 'true');
        pin.focus();
        return 'A PIN has to be 4 to 12 letters or numbers.';
      }
      pin.removeAttribute('aria-invalid');
      return null;
    },
  };
});

function isOn(value) {
  return /^(on|true|yes|[1-9]\d*)$/i.test(String(value).trim());
}

function parseConfLocally(text) {
  const normalized = String(text || '').replace(/^﻿/, '').replace(/\r\n?/g, '\n').trim();
  if (!normalized) return { error: 'That file is empty.' };
  if (normalized.length > 16384) return { error: 'That file is too big to be a WireGuard config.' };
  if (!/^\s*\[interface\]/im.test(normalized) || !/^\s*\[peer\]/im.test(normalized)) {
    return { error: 'That doesn’t look like a WireGuard config. It should have [Interface] and [Peer] sections.' };
  }
  if (/^\s*(pre|post)(up|down)\s*=/im.test(normalized)) {
    return { error: 'This file has script commands in it. Proton’s files never do, so Chaperone won’t take it.' };
  }
  let section = '';
  const out = { keyName: '', server: '', endpoint: '', features: [], portForwarding: false, moderateNat: false };
  for (const raw of normalized.split('\n')) {
    const line = raw.trim();
    const sec = line.match(/^\[([^\]]+)\]$/);
    if (sec) { section = sec[1].toLowerCase(); continue; }
    if (line.startsWith('#')) {
      const c = line.replace(/^#+\s*/, '');
      const opt = c.match(/^(.+?)\s*=\s*(.+)$/);
      if (!out.keyName && /^key for\s+/i.test(c)) out.keyName = c.replace(/^key for\s+/i, '').trim();
      else if (opt) {
        const name = opt[1].trim().toLowerCase();
        if (name === 'netshield' && Number.parseInt(opt[2], 10) > 0) out.features.push('NetShield');
        else if (name.startsWith('moderate nat')) out.moderateNat = isOn(opt[2]);
        else if (name.startsWith('nat-pmp') || name.includes('port forwarding')) out.portForwarding = isOn(opt[2]);
      } else if (!out.server && /^[A-Z]{2}(-[A-Z0-9]+)?#\d+/i.test(c)) out.server = c.split(/\s+/)[0];
      continue;
    }
    const m = line.match(/^endpoint\s*=\s*(.+)$/i);
    if (m && section === 'peer') out.endpoint = m[1].trim();
  }
  if (!out.endpoint) return { error: 'This config has no server Endpoint. Download it from Proton again.' };
  if (out.portForwarding) out.features.push('Port forwarding');
  if (out.moderateNat) out.features.push('Moderate NAT');
  return { ...out, text: normalized };
}

function splitKeyName(keyName) {
  const parts = String(keyName).split(/[-_\s]+/).filter(Boolean);
  if (parts.length < 2) return null;
  return { member: parts[0], device: parts.slice(1).join(' ') };
}

function wipePendingConf() {
  state.pendingConf = '';
  if ($('conf-text')) $('conf-text').value = '';
}

function resetAdd() {
  wipePendingConf();
  $('add-form').reset();
  $('drop').hidden = false;
  $('file-card').hidden = true;
  $('file-warning').hidden = true;
  $('paste-field').hidden = true;
  $('add-keyname').placeholder = 'Read from the file';
  $('add-server').placeholder = 'Read from the file';
  linkOptions.add.reset();
  $('ns-1').checked = true;
  setAddSource(state.proton.connected ? 'proton' : 'file');
  syncChips();
  syncPersonNote();
  formError($('add-form'), '');
  markInvalid($('add-form'), null);
}

function openAdd(forName) {
  if (state.dash && householdFull()) {
    confirmDialog({
      title: `All ${state.dash.maxSlots} connections are used`,
      text: 'Revoke a device nobody uses any more, or raise the number in Settings if your Proton plan has more.',
      ok: 'Open Settings',
      danger: false,
    }).then((go) => { if (go) openSettings(); });
    return;
  }
  resetAdd();
  if (forName) {
    $('add-member').value = forName;
    syncPersonNote();
  }
  $('add-title').textContent = forName ? `Add a device for ${forName}` : 'Add a device';
  openDialog('dlg-add');
  if (state.addSource === 'proton' && state.proton.connected) $('src-proton').focus();
  else $('choose-file').focus();
}

function setAddSource(source) {
  const useProton = source === 'proton' && state.proton.enabled;
  state.addSource = useProton ? 'proton' : 'file';
  $('source-section').hidden = !state.proton.enabled;
  $(useProton ? 'src-proton' : 'src-file').checked = true;
  $('proton-section').hidden = !useProton;
  $('file-section').hidden = useProton;
  $('manual-section').hidden = useProton;
  $('proton-signed-out').hidden = state.proton.connected;
  $('proton-fields').hidden = !state.proton.connected;
  $('add-sub').textContent = useProton
    ? 'Chaperone asks Proton for a fresh key for this device.'
    : 'Bring a WireGuard file from your Proton account. It’s encrypted the moment it lands here.';
  if (useProton && state.proton.connected) loadCountries();
}

document.querySelectorAll('input[name="add-source"]').forEach((input) =>
  input.addEventListener('change', () => { if (input.checked) setAddSource(input.value); })
);

const regionNames = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(undefined, { type: 'region' }) : null;
function countryName(code) {
  try {
    return regionNames?.of(code === 'UK' ? 'GB' : code) || code;
  } catch {
    return code;
  }
}

function fillCountries() {
  const select = $('add-country');
  const keep = select.value;
  const wantP2P = $('add-pf').checked;
  const list = (state.protonCountries || [])
    .filter((c) => !wantP2P || c.p2p)
    .map((c) => ({ ...c, label: countryName(c.code) }))
    .sort((a, b) => a.label.localeCompare(b.label));
  select.replaceChildren(
    h('option', { value: '', text: wantP2P ? 'Fastest P2P server' : 'Fastest available' }),
    ...list.map((c) => h('option', { value: c.code, text: c.label }))
  );
  if (list.some((c) => c.code === keep)) select.value = keep;
}

async function loadCountries() {
  if (state.protonCountries) return fillCountries();
  try {
    const data = await api('/api/proton/countries');
    state.protonCountries = data.countries;
    const free = data.plan === 'free';
    $('add-pf').disabled = free;
    if (free) $('add-pf').checked = false;
    fillCountries();
  } catch (err) {
    if (err.data?.reason === 'proton_signed_out') {
      state.proton.connected = false;
      setAddSource('proton');
    }
    formError($('add-form'), err.message);
  }
}

$('add-pf').addEventListener('change', () => {
  if ($('add-pf').checked) $('add-nat').checked = false;
  fillCountries();
});
$('add-nat').addEventListener('change', () => {
  if ($('add-nat').checked) {
    $('add-pf').checked = false;
    fillCountries();
  }
});
$('add-proton-signin').addEventListener('click', () => openProtonSignIn());

function syncPersonNote() {
  const name = $('add-member').value.trim();
  const note = $('person-note');
  if (!name || !state.dash) {
    note.hidden = true;
    return;
  }
  const person = findPerson(nameKey(name));
  let text;
  if (!person) {
    text = `New on the chart. ${name} gets the household default of ${plural(state.dash.defaultDeviceLimit, 'device')}.`;
  } else if (person.activeCount >= person.deviceLimit) {
    text = `${person.name} already has ${person.activeCount} of ${person.deviceLimit}. Revoke one of theirs or raise their limit first.`;
  } else {
    text = `${person.name} has ${person.activeCount} of ${person.deviceLimit} so far.`;
  }
  $('person-note-text').textContent = text;
  note.hidden = false;
}
$('add-member').addEventListener('input', syncPersonNote);

function loadConf(text, sourceLabel) {
  const parsed = parseConfLocally(text);
  const form = $('add-form');
  if (parsed.error) {
    formError(form, parsed.error);
    return false;
  }
  formError(form, '');
  state.pendingConf = parsed.text;
  $('conf-text').value = parsed.text;
  $('drop').hidden = true;
  $('paste-field').hidden = true;
  $('file-card').hidden = false;
  $('file-title').textContent = parsed.server ? `Server ${parsed.server}` : 'WireGuard file';
  $('file-sub').textContent = [
    parsed.keyName ? `Key “${parsed.keyName}”` : sourceLabel,
    ...parsed.features,
    parsed.endpoint,
  ].filter(Boolean).join(' · ');

  const clash = parsed.portForwarding && parsed.moderateNat;
  $('file-warning').hidden = !clash;
  $('file-warning-text').textContent = clash
    ? 'Port forwarding and Moderate NAT are both on. Proton says they don’t work together, so make a new file with just one.'
    : '';

  if (parsed.keyName) $('add-keyname').placeholder = parsed.keyName;
  if (parsed.server) $('add-server').placeholder = parsed.server;

  const guess = splitKeyName(parsed.keyName);
  if (guess) {
    if (!$('add-member').value) $('add-member').value = guess.member;
    if (!$('add-device').value) $('add-device').value = guess.device;
    syncChips();
    syncPersonNote();
  }
  ($('add-member').value ? ($('add-device').value ? $('add-submit') : $('add-device')) : $('add-member')).focus();
  return true;
}

async function readFile(file) {
  if (!file) return;
  if (file.size > 16384) {
    formError($('add-form'), 'That file is too big to be a WireGuard config.');
    return;
  }
  loadConf(await file.text(), file.name);
}

$('paste-key').textContent = /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent) ? '⌘' : 'Ctrl';
$('choose-file').addEventListener('click', () => $('file-input').click());
$('file-input').addEventListener('change', (e) => {
  readFile(e.target.files[0]);
  e.target.value = '';
});
$('file-replace').addEventListener('click', () => {
  wipePendingConf();
  $('file-card').hidden = true;
  $('file-warning').hidden = true;
  $('drop').hidden = false;
  $('choose-file').focus();
});
$('paste-btn').addEventListener('click', async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (text && loadConf(text, 'Pasted text')) return;
  } catch {}
  $('paste-field').hidden = false;
  $('conf-text').focus();
});
$('conf-text').addEventListener('input', (e) => {
  if (/\[peer\][\s\S]*endpoint\s*=/i.test(e.target.value)) loadConf(e.target.value, 'Pasted text');
});

const dlgAdd = $('dlg-add');
['dragenter', 'dragover'].forEach((evt) =>
  dlgAdd.addEventListener(evt, (e) => {
    e.preventDefault();
    if (!$('drop').hidden) $('drop').classList.add('is-over');
  })
);
['dragleave', 'drop'].forEach((evt) =>
  dlgAdd.addEventListener(evt, (e) => {
    if (evt === 'dragleave' && dlgAdd.contains(e.relatedTarget)) return;
    $('drop').classList.remove('is-over');
  })
);
dlgAdd.addEventListener('drop', (e) => {
  e.preventDefault();
  readFile(e.dataTransfer?.files?.[0]);
});
window.addEventListener('dragover', (e) => { if (!$('view-app').hidden) e.preventDefault(); });
window.addEventListener('drop', (e) => {
  if ($('view-app').hidden || dlgAdd.open) return;
  e.preventDefault();
  const file = e.dataTransfer?.files?.[0];
  if (file) { openAdd(); readFile(file); }
});
document.addEventListener('paste', (e) => {
  if (!dlgAdd.open || $('drop').hidden) return;
  if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) return;
  const text = e.clipboardData?.getData('text/plain');
  if (text) {
    e.preventDefault();
    loadConf(text, 'Pasted text');
  }
});
dlgAdd.addEventListener('close', wipePendingConf);

function syncChips() {
  const value = $('add-device').value.trim().toLowerCase();
  document.querySelectorAll('#device-chips .chip').forEach((chip) => {
    chip.setAttribute('aria-pressed', String(chip.dataset.device.toLowerCase() === value));
  });
}
$('add-device').addEventListener('input', syncChips);
$('device-chips').addEventListener('click', (e) => {
  const chip = e.target.closest('.chip');
  if (!chip) return;
  $('add-device').value = chip.dataset.device;
  syncChips();
});

$('add-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  formError(form, '');
  markInvalid(form, null);

  const viaProton = state.addSource === 'proton';
  if (viaProton && !state.proton.connected) {
    formError(form, 'Sign in with Proton first, or switch to uploading a file.');
    $('add-proton-signin').focus();
    return;
  }
  if (!viaProton && !state.pendingConf) {
    formError(form, 'Add the WireGuard file from Proton first.');
    $('choose-file').focus();
    return;
  }
  if (!$('add-member').value.trim()) { markInvalid(form, $('add-member')); return formError(form, 'Who’s it for?'); }
  if (!$('add-device').value.trim()) { markInvalid(form, $('add-device')); return formError(form, 'Which device is it for?'); }
  const pinProblem = linkOptions.add.validate();
  if (pinProblem) return formError(form, pinProblem);

  const opts = linkOptions.add.read();
  const btn = $('add-submit');
  setBusy(btn, true);
  try {
    const common = {
      memberName: $('add-member').value,
      deviceLabel: $('add-device').value,
      expiresInHours: opts.expiresInHours,
      pin: opts.pin,
    };
    const data = viaProton
      ? await api('/api/configs/proton', {
          method: 'POST',
          body: {
            ...common,
            country: $('add-country').value,
            netShield: Number(document.querySelector('input[name="add-netshield"]:checked')?.value ?? 1),
            portForwarding: $('add-pf').checked,
            moderateNat: $('add-nat').checked,
          },
        })
      : await api('/api/configs', {
          method: 'POST',
          body: {
            ...common,
            protonKeyName: $('add-keyname').value,
            serverLabel: $('add-server').value,
            confText: state.pendingConf,
          },
        });
    dlgAdd.close();
    showInvite({ ...data.invite, configId: data.id, memberName: data.memberName, deviceLabel: data.deviceLabel });
    refresh().catch(() => {});
  } catch (err) {
    const fields = { memberName: 'add-member', deviceLabel: 'add-device', country: 'add-country', portForwarding: 'add-pf' };
    if (err.data?.field && fields[err.data.field]) markInvalid(form, $(fields[err.data.field]));
    if (err.data?.reason === 'proton_signed_out') {
      state.proton.connected = false;
      setAddSource('proton');
    }
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

let relinkTarget = null;
function openRelink(cfg) {
  relinkTarget = cfg;
  linkOptions.relink.reset();
  formError($('relink-form'), '');
  $('relink-sub').textContent = `For ${possessive(cfg.memberName)} ${cfg.deviceLabel}`;
  openDialog('dlg-relink');
}

$('relink-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const pinProblem = linkOptions.relink.validate();
  if (pinProblem) return formError(form, pinProblem);
  const btn = form.querySelector('[type="submit"]');
  setBusy(btn, true);
  try {
    const invite = await api(`/api/configs/${encodeURIComponent(relinkTarget.id)}/invite`, {
      method: 'POST',
      body: linkOptions.relink.read(),
    });
    $('dlg-relink').close();
    showInvite({ ...invite, configId: relinkTarget.id, memberName: relinkTarget.memberName, deviceLabel: relinkTarget.deviceLabel });
    refresh().catch(() => {});
  } catch (err) {
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

async function cancelLink(cfg) {
  try {
    await api(`/api/configs/${encodeURIComponent(cfg.id)}/cancel-invite`, { method: 'POST' });
    toast('Link cancelled');
    await refresh();
  } catch (err) {
    toast(err.message);
  }
}

async function revokeDevice(cfg) {
  const ok = await confirmDialog({
    title: `Revoke ${possessive(cfg.memberName)} ${cfg.deviceLabel}?`,
    text: cfg.madeWithProton && state.proton.connected
      ? 'Chaperone wipes its key, deletes it in your Proton account, and any unused link stops working.'
      : 'Chaperone wipes its key and any unused link stops working. The device can still connect until you delete the key in Proton as well.',
    ok: 'Revoke',
  });
  if (!ok) return;
  try {
    const data = await api(`/api/configs/${encodeURIComponent(cfg.id)}/revoke`, { method: 'POST' });
    if (data.protonDeleted) {
      toast(`Revoked, and deleted in Proton`);
      await refresh();
      return;
    }
    $('revoked-key-text').textContent = data.protonKeyName;
    $('revoked-proton').href = data.protonDashboardUrl;
    openDialog('dlg-revoked');
    await refresh();
  } catch (err) {
    toast(err.message);
  }
}
$('revoked-key').addEventListener('click', () => copyText($('revoked-key-text').textContent, 'Key name copied'));

async function removeDevice(cfg) {
  const ok = await confirmDialog({
    title: `Clear ${possessive(cfg.memberName)} ${cfg.deviceLabel}?`,
    text: cfg.deletedInProton ? 'This only tidies the list. The key is already gone from Proton.' : 'This only tidies the list. Make sure you’ve deleted the key in Proton first.',
    ok: 'Clear it',
  });
  if (!ok) return;
  try {
    await api(`/api/configs/${encodeURIComponent(cfg.id)}`, { method: 'DELETE' });
    toast('Cleared');
    await refresh();
  } catch (err) {
    toast(err.message);
  }
}

let limitTarget = null;
function openLimit(person) {
  limitTarget = person;
  const def = state.dash.defaultDeviceLimit;
  $('limit-title').textContent = `${possessive(person.name)} limit`;
  $('limit-sub').textContent = `${person.name} has ${plural(person.activeCount, 'device')} right now.`;
  $('limit-default-text').textContent = `Use the household default (${plural(def, 'device')})`;
  $('limit-default').checked = !person.customLimit;
  $('limit-value').value = String(person.deviceLimit);
  syncLimitField();
  formError($('limit-form'), '');
  openDialog('dlg-limit');
}

function syncLimitField() {
  const useDefault = $('limit-default').checked;
  $('limit-field').querySelectorAll('input, button').forEach((el) => { el.disabled = useDefault; });
  if (useDefault) $('limit-value').value = String(state.dash.defaultDeviceLimit);
}
$('limit-default').addEventListener('change', syncLimitField);

$('limit-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = form.querySelector('[type="submit"]');
  formError(form, '');
  setBusy(btn, true);
  try {
    const deviceLimit = $('limit-default').checked ? null : Number($('limit-value').value);
    const data = await api('/api/people/limit', { method: 'PUT', body: { name: limitTarget.name, deviceLimit } });
    $('dlg-limit').close();
    toast(`${limitTarget.name} can have ${plural(data.deviceLimit, 'device')}`);
    await refresh();
  } catch (err) {
    markInvalid(form, $('limit-value'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

function inviteMessage(inv) {
  const pinLine = inv.hasPin ? '\n\nI’ll tell you the PIN separately.' : '';
  return `Hi ${inv.memberName}, here’s the VPN setup for your ${inv.deviceLabel}. Open it on the ${inv.deviceLabel} if you can. It only works once:\n\n${inv.url}${pinLine}`;
}

function showInvite(inv) {
  state.invite = inv;
  $('invite-title').textContent = `${possessive(inv.memberName)} link is ready`;
  $('invite-sub').textContent = `For their ${inv.deviceLabel}`;
  $('invite-qr').src = inv.qrDataUrl;
  $('invite-url').textContent = inv.url;
  $('invite-exp').textContent = relative(inv.expiresAt);
  $('invite-pin-box').hidden = !inv.pin;
  $('invite-pin').textContent = inv.pin ? inv.pin.replace(/^(\d{3})(\d{3})$/, '$1 $2') : '';
  $('invite-share').hidden = !(navigator.share && navigator.canShare?.({ text: 'x' }));
  $('invite-preview').href = `/preview/${encodeURIComponent(inv.configId)}`;
  openDialog('dlg-invite');
  $('invite-copy').focus();
}

function wipeInvite() {
  state.invite = null;
  $('invite-qr').removeAttribute('src');
  $('invite-url').textContent = '';
  $('invite-pin').textContent = '';
}

$('dlg-invite').addEventListener('close', wipeInvite);
$('invite-copy').addEventListener('click', () => state.invite && copyText(state.invite.url, 'Link copied'));
$('invite-copy-msg').addEventListener('click', () => state.invite && copyText(inviteMessage(state.invite), 'Message copied'));
$('invite-share').addEventListener('click', async () => {
  if (!state.invite) return;
  try {
    await navigator.share({ title: 'Your VPN setup', text: inviteMessage(state.invite) });
  } catch {}
});

$('settings-btn').addEventListener('click', openSettings);

function syncSecurityRows() {
  const on = Boolean(state.dash?.twoFactorEnabled);
  const left = state.status?.recoveryCodesLeft ?? 0;
  $('twofa-status').textContent = on ? `On, with ${plural(left, 'recovery code')} left` : 'Off. Turn it on to need a code from your phone as well.';
  $('twofa-on').hidden = on;
  $('twofa-off').hidden = !on;
  $('twofa-codes').hidden = !on;
  $('idle-note').textContent = `This one locks after ${state.idleMinutes} minutes without use.`;
}

async function loadProton() {
  state.proton = await api('/api/proton/status');
  if (!state.proton.connected) state.protonCountries = null;
  syncProtonRow();
}

function syncProtonRow() {
  const p = state.proton;
  $('proton-settings').hidden = !p.enabled;
  $('proton-connect').hidden = p.connected;
  $('proton-disconnect').hidden = !p.connected;
  $('proton-name').textContent = p.connected ? `Signed in as ${p.account}` : 'Not signed in';
  $('proton-sub').textContent = p.connected
    ? `${p.plan === 'free' ? 'Free plan. ' : ''}Signed in ${relative(p.since)}, kept in memory only. New devices can get keys straight from Proton.`
    : 'Optional. Sign in to make keys from here instead of downloading files.';
}

function protonStep(step) {
  $('proton-login').hidden = step !== 'login';
  $('proton-captcha').hidden = step !== 'captcha';
  $('proton-code').hidden = step !== 'code';
  $('proton-dlg-sub').textContent = {
    login: 'Optional, and in beta.',
    captcha: 'One more check from Proton.',
    code: 'Your Proton account has two-factor on.',
  }[step];
  if (step !== 'captcha') $('captcha-host').replaceChildren();
}

function openProtonSignIn() {
  state.protonCreds = null;
  $('proton-login').reset();
  $('proton-code').reset();
  ['proton-login', 'proton-captcha', 'proton-code'].forEach((id) => {
    formError($(id), '');
    markInvalid($(id), null);
  });
  protonStep('login');
  openDialog('dlg-proton');
  $('proton-user').focus();
}

function protonSignedIn() {
  state.protonCreds = null;
  $('proton-pass').value = '';
  $('dlg-proton').close();
  toast(`Signed in to Proton as ${state.proton.account}`);
  syncProtonRow();
  if ($('dlg-add').open) setAddSource('proton');
}

async function protonLogin(captchaToken) {
  const creds = state.protonCreds;
  const data = await api('/api/proton/login', {
    method: 'POST',
    body: { username: creds.username, password: creds.password, captchaToken },
  });
  state.proton = data;
  if (data.twoFactorRequired) {
    protonStep('code');
    $('proton-totp').focus();
    return;
  }
  protonSignedIn();
}

function showCaptcha(url, origin) {
  protonStep('captcha');
  state.captchaOrigin = origin;
  $('captcha-host').replaceChildren(
    h('iframe', { src: url, title: 'Proton human check', referrerpolicy: 'no-referrer', sandbox: 'allow-scripts allow-same-origin allow-forms' })
  );
}

window.addEventListener('message', async (e) => {
  if (!state.captchaOrigin || e.origin !== state.captchaOrigin || $('proton-captcha').hidden || !state.protonCreds) return;
  let msg = e.data;
  if (typeof msg === 'string') {
    try { msg = JSON.parse(msg); } catch { return; }
  }
  if (!msg || !['pm_captcha', 'proton_captcha'].includes(msg.type)) return;
  const token = msg.token || msg.payload?.token;
  if (typeof token !== 'string' || !token) return;
  formError($('proton-captcha'), '');
  try {
    await protonLogin(token);
  } catch (err) {
    if (err.data?.reason === 'captcha' && err.data.captchaUrl) return showCaptcha(err.data.captchaUrl, err.data.apiOrigin);
    protonStep('login');
    formError($('proton-login'), err.message);
  }
});

$('captcha-back').addEventListener('click', () => protonStep('login'));

$('proton-login').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  formError(form, '');
  markInvalid(form, null);
  const username = $('proton-user').value.trim();
  const password = $('proton-pass').value;
  if (!username) { markInvalid(form, $('proton-user')); return formError(form, 'Enter your Proton username or email.'); }
  if (!password) { markInvalid(form, $('proton-pass')); return formError(form, 'Enter your Proton password.'); }
  state.protonCreds = { username, password };
  const btn = $('proton-login-btn');
  setBusy(btn, true);
  try {
    await protonLogin();
  } catch (err) {
    if (err.data?.reason === 'captcha' && err.data.captchaUrl) {
      showCaptcha(err.data.captchaUrl, err.data.apiOrigin);
      return;
    }
    state.protonCreds = null;
    if (err.status === 401) markInvalid(form, $('proton-pass'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('proton-code').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  formError(form, '');
  const code = $('proton-totp').value.replace(/\s/g, '');
  if (!/^\d{6}$/.test(code)) {
    markInvalid(form, $('proton-totp'));
    return formError(form, 'Enter the 6-digit code from your authenticator app.');
  }
  const btn = $('proton-code-btn');
  setBusy(btn, true);
  try {
    state.proton = await api('/api/proton/2fa', { method: 'POST', body: { code } });
    protonSignedIn();
  } catch (err) {
    if (err.data?.reason === 'proton_signed_out' || err.data?.reason === 'expired') {
      protonStep('login');
      return formError($('proton-login'), err.message);
    }
    markInvalid(form, $('proton-totp'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('dlg-proton').addEventListener('close', () => {
  state.protonCreds = null;
  state.captchaOrigin = '';
  $('proton-pass').value = '';
  $('captcha-host').replaceChildren();
  if (!state.proton.connected && state.proton.waitingForCode) {
    api('/api/proton/logout', { method: 'POST' }).then((s) => { state.proton = s; }).catch(() => {});
  }
});

$('proton-connect').addEventListener('click', () => openProtonSignIn());
$('proton-disconnect').addEventListener('click', async () => {
  const ok = await confirmDialog({
    title: 'Sign out of Proton?',
    text: 'Chaperone forgets the session. Devices you already added keep working. To delete their keys in Proton later, sign in again before you revoke them.',
    ok: 'Sign out',
  });
  if (!ok) return;
  try {
    state.proton = await api('/api/proton/logout', { method: 'POST' });
    state.protonCountries = null;
    syncProtonRow();
    toast('Signed out of Proton');
  } catch (err) {
    toast(err.message);
  }
});

function openSettings() {
  loadProton().catch(() => {});
  $('set-household').value = state.dash.householdName;
  $('set-slots').value = String(state.dash.maxSlots);
  $('set-per-person').value = String(state.dash.defaultDeviceLimit);
  formError($('household-form'), '');
  syncSecurityRows();
  openDialog('dlg-settings');
}

$('household-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = form.querySelector('[type="submit"]');
  formError(form, '');
  setBusy(btn, true);
  try {
    await api('/api/settings', {
      method: 'PATCH',
      body: {
        householdName: $('set-household').value,
        maxSlots: Number($('set-slots').value),
        defaultDeviceLimit: Number($('set-per-person').value),
      },
    });
    await refresh();
    toast('Saved');
  } catch (err) {
    const fields = { maxSlots: 'set-slots', defaultDeviceLimit: 'set-per-person' };
    if (fields[err.data?.field]) markInvalid(form, $(fields[err.data.field]));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('signout-others').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  setBusy(btn, true);
  try {
    const data = await api('/api/security/sessions/revoke-others', { method: 'POST' });
    toast(data.revoked ? `Signed out ${plural(data.revoked, 'other browser')}` : 'No other browsers were signed in');
  } catch (err) {
    toast(err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('pass-change').addEventListener('click', () => {
  $('pass-form').reset();
  formError($('pass-form'), '');
  openDialog('dlg-pass');
  $('pass-current').focus();
});

$('pass-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  formError(form, '');
  if ($('pass-next').value !== $('pass-next2').value) {
    markInvalid(form, $('pass-next2'));
    return formError(form, 'The new passphrases don’t match.');
  }
  const btn = form.querySelector('[type="submit"]');
  setBusy(btn, true);
  try {
    await api('/api/security/passphrase', {
      method: 'POST',
      body: { current: $('pass-current').value, next: $('pass-next').value },
    });
    form.reset();
    $('dlg-pass').close();
    toast('Passphrase changed');
  } catch (err) {
    markInvalid(form, err.data?.field === 'current' ? $('pass-current') : $('pass-next'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('twofa-on').addEventListener('click', () => {
  $('twofa-step1').reset();
  $('twofa-step2').reset();
  $('twofa-step1').hidden = false;
  $('twofa-step2').hidden = true;
  $('twofa-sub').textContent = 'First, your passphrase.';
  formError($('twofa-step1'), '');
  openDialog('dlg-2fa');
  $('twofa-pass').focus();
});

$('twofa-step1').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = form.querySelector('[type="submit"]');
  formError(form, '');
  setBusy(btn, true);
  try {
    const data = await api('/api/security/2fa/begin', { method: 'POST', body: { passphrase: $('twofa-pass').value } });
    form.reset();
    form.hidden = true;
    $('twofa-qr').src = data.qrDataUrl;
    $('twofa-secret').textContent = data.secret;
    $('twofa-sub').textContent = 'Scan the code, then type the number your app shows.';
    $('twofa-step2').hidden = false;
    formError($('twofa-step2'), '');
    $('twofa-code').focus();
  } catch (err) {
    markInvalid(form, $('twofa-pass'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('twofa-code').addEventListener('input', (e) => {
  e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
});

$('twofa-step2').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = form.querySelector('[type="submit"]');
  formError(form, '');
  setBusy(btn, true);
  try {
    const data = await api('/api/security/2fa/enable', { method: 'POST', body: { code: $('twofa-code').value } });
    $('dlg-2fa').close();
    showCodes(data.recoveryCodes);
    state.status = await api('/api/auth/status');
    await refresh();
    syncSecurityRows();
  } catch (err) {
    markInvalid(form, $('twofa-code'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});
$('dlg-2fa').addEventListener('close', () => {
  $('twofa-qr').removeAttribute('src');
  $('twofa-secret').textContent = '';
});

let shownCodes = [];
function showCodes(codes) {
  shownCodes = codes;
  $('codes-list').replaceChildren(...codes.map((c) => h('span', { text: c })));
  openDialog('dlg-codes');
}
$('dlg-codes').addEventListener('close', () => {
  shownCodes = [];
  $('codes-list').replaceChildren();
});
$('codes-copy').addEventListener('click', () => copyText(shownCodes.join('\n'), 'Recovery codes copied'));
$('codes-download').addEventListener('click', () => {
  const text = `Chaperone recovery codes for ${state.dash?.householdName || 'your household'}\nEach one works once.\n\n${shownCodes.join('\n')}\n`;
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = h('a', { href: url, download: 'chaperone-recovery-codes.txt' });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

let verifyMode = 'off';
function openVerify(mode) {
  verifyMode = mode;
  $('verify-form').reset();
  formError($('verify-form'), '');
  const off = mode === 'off';
  $('verify-title').textContent = off ? 'Turn off two-factor' : 'New recovery codes';
  $('verify-sub').textContent = off ? 'Your passphrase and a current code, please.' : 'Your old recovery codes will stop working.';
  $('verify-pass-field').hidden = !off;
  $('verify-submit').textContent = off ? 'Turn off' : 'Make new codes';
  $('verify-submit').className = `btn ${off ? 'btn-danger' : 'btn-ink'}`;
  openDialog('dlg-2fa-verify');
  (off ? $('verify-pass') : $('verify-code')).focus();
}
$('twofa-off').addEventListener('click', () => openVerify('off'));
$('twofa-codes').addEventListener('click', () => openVerify('codes'));

$('verify-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  const btn = $('verify-submit');
  formError(form, '');
  setBusy(btn, true);
  try {
    if (verifyMode === 'off') {
      await api('/api/security/2fa/disable', {
        method: 'POST',
        body: { passphrase: $('verify-pass').value, code: $('verify-code').value },
      });
      $('dlg-2fa-verify').close();
      toast('Two-factor is off');
    } else {
      const data = await api('/api/security/2fa/recovery-codes', { method: 'POST', body: { code: $('verify-code').value } });
      $('dlg-2fa-verify').close();
      showCodes(data.recoveryCodes);
    }
    form.reset();
    state.status = await api('/api/auth/status');
    await refresh();
    syncSecurityRows();
  } catch (err) {
    markInvalid(form, err.data?.field === 'passphrase' ? $('verify-pass') : $('verify-code'));
    formError(form, err.message);
  } finally {
    setBusy(btn, false);
  }
});

$('add-btn').addEventListener('click', () => openAdd());
$('lock-btn').addEventListener('click', () => lock('manual'));

setInterval(() => { if (state.dash && !$('view-app').hidden) render(); }, 60000);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && state.dash && !$('view-app').hidden) {
    if (Date.now() - state.lastActivity > state.idleMinutes * 60000) lock('idle');
    else refresh().catch(() => {});
  }
});

boot();
