'use strict';

const $ = (id) => document.getElementById(id);
const token = (location.pathname.split('/claim/')[1] || '').split(/[/?#]/)[0];
const CLEAR_AFTER_MS = 10 * 60 * 1000;

let preview = null;
let revealed = null;
let clearAt = 0;
let tick = null;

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

function icon(name) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(NS, 'use');
  use.setAttribute('href', `#i-${name}`);
  svg.append(use);
  return svg;
}

function show(id) {
  for (const s of ['st-loading', 'st-invalid', 'st-preview', 'st-revealed', 'st-cleared']) $(s).hidden = s !== id;
}

function initials(name) {
  const parts = String(name || '?').trim().split(/\s+/);
  return ((Array.from(parts[0] || '?')[0] || '?') + (parts.length > 1 ? Array.from(parts[parts.length - 1])[0] : '')).toUpperCase();
}
function colorFor(name) {
  let hash = 0;
  for (const ch of String(name).trim().replace(/\s+/g, ' ').toLocaleLowerCase('en')) hash = (hash * 31 + ch.codePointAt(0)) >>> 0;
  return `m${hash % 8}`;
}

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
function relative(ts) {
  const diff = ts - Date.now();
  const abs = Math.abs(diff);
  if (abs >= 86400000) return rtf.format(Math.round(diff / 86400000), 'day');
  if (abs >= 3600000) return rtf.format(Math.round(diff / 3600000), 'hour');
  return rtf.format(Math.max(1, Math.round(diff / 60000)), 'minute');
}

const MOBILE = new Set(['ios', 'android']);
const OS_NAMES = { ios: 'iPhone', android: 'Android phone', macos: 'Mac', windows: 'Windows PC', linux: 'Linux computer' };

function viewerOs() {
  const ua = navigator.userAgent || '';
  if (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
  if (/Android/i.test(ua)) return 'android';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'macos';
  if (/Windows/i.test(ua)) return 'windows';
  return 'linux';
}

function targetOs(label) {
  const s = String(label || '').toLowerCase();
  if (/iphone|ipad|ios/.test(s)) return 'ios';
  if (/android|pixel|galaxy|samsung|oneplus|xiaomi|moto/.test(s)) return 'android';
  if (/linux|ubuntu|debian|fedora/.test(s)) return 'linux';
  if (/mac|imac/.test(s)) return 'macos';
  if (/windows|\bpc\b|surface|laptop/.test(s)) return 'windows';
  return null;
}

const viewer = viewerOs();
const viewerIsPhone = MOBILE.has(viewer);

const REASONS = {
  claimed: ['This link has already been used', 'Setup links only work once, so nobody else can pick up your VPN. If you still need it, ask for a new link.'],
  expired: ['This link ran out of time', 'Setup links expire to keep them safe. Ask for a new one, it only takes a minute to make.'],
  revoked: ['This link was switched off', 'It was cancelled or replaced with a newer one. Ask for a new link.'],
  locked: ['This link is locked', 'The wrong PIN was entered too many times, so it locked itself. Ask for a new link.'],
  not_found: ['This link doesn’t work', 'Part of it might have been cut off. Check the message you got, or ask for a new link.'],
};

function showInvalid(reason) {
  const [title, text] = REASONS[reason] || REASONS.not_found;
  $('invalid-title').textContent = title;
  $('invalid-text').textContent = text;
  document.title = title;
  show('st-invalid');
}

async function init() {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return showInvalid('not_found');
  try {
    const res = await fetch(`/api/claim/${encodeURIComponent(token)}`, { cache: 'no-store', credentials: 'omit' });
    const data = await res.json().catch(() => ({}));
    if (data.householdName) $('household').textContent = data.householdName;
    if (!res.ok || !data.valid) return showInvalid(data.reason || 'not_found');

    preview = data;
    $('preview-magnet').textContent = initials(data.memberName);
    $('preview-magnet').classList.add(colorFor(data.memberName));
    $('preview-title').textContent = `Hi ${data.memberName}`;
    $('preview-sub').textContent = `Your VPN for your ${data.deviceLabel} is ready to set up. It takes about two minutes.`;
    $('preview-expiry').textContent = `Expires ${relative(data.expiresAt)}`;
    document.title = `${data.memberName}’s VPN setup`;

    const target = targetOs(data.deviceLabel);
    if (target && viewerIsPhone && !MOBILE.has(target)) {
      $('device-note-text').textContent = `This is meant for your ${data.deviceLabel}. It’s easiest to open the link on the ${data.deviceLabel} itself.`;
      $('device-note').hidden = false;
    } else if (target && !viewerIsPhone && MOBILE.has(target)) {
      $('device-note-text').textContent = `You’ll scan a code with your ${data.deviceLabel}, so have it with you.`;
      $('device-note').hidden = false;
    }

    if (data.requiresPin) {
      $('pin-field').hidden = false;
      $('pin').required = true;
    }
    show('st-preview');
    (data.requiresPin ? $('pin') : $('reveal-btn')).focus();
  } catch {
    showInvalid('not_found');
  }
}

function formError(message) {
  const box = document.querySelector('#reveal-form .form-error');
  box.replaceChildren();
  if (message) box.append(icon('alert'), h('span', { text: message }));
  box.hidden = !message;
}

$('reveal-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  formError('');
  const btn = $('reveal-btn');
  if (preview?.requiresPin && !$('pin').value.trim()) {
    $('pin').setAttribute('aria-invalid', 'true');
    $('pin').focus();
    return formError('Enter your PIN first.');
  }
  btn.disabled = true;
  btn.classList.add('is-busy');
  try {
    const res = await fetch(`/api/claim/${encodeURIComponent(token)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      cache: 'no-store',
      credentials: 'omit',
      body: JSON.stringify({ pin: $('pin').value }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 410) return showInvalid(data.reason || 'claimed');
    if (!res.ok) {
      $('pin').value = '';
      $('pin').setAttribute('aria-invalid', 'true');
      $('pin').focus();
      return formError(data.error || 'Something went wrong. Try again.');
    }
    $('pin').value = '';
    reveal(data);
  } catch {
    formError('Can’t reach the server. Check your internet connection and try again.');
  } finally {
    btn.disabled = false;
    btn.classList.remove('is-busy');
  }
});

$('pin').addEventListener('input', () => $('pin').removeAttribute('aria-invalid'));

const STORE = {
  ios: ['App Store', 'https://apps.apple.com/us/app/wireguard/id1441195209'],
  android: ['Google Play', 'https://play.google.com/store/apps/details?id=com.wireguard.android'],
  macos: ['Mac App Store', 'https://apps.apple.com/us/app/wireguard/id1451685025'],
  windows: ['wireguard.com', 'https://www.wireguard.com/install/'],
};

function tunnelName() {
  return (revealed?.filename || 'family-vpn.conf').replace(/\.conf$/, '');
}

function storeButton(os) {
  const [where, url] = STORE[os];
  return h('a', { class: 'btn btn-line', href: url, target: '_blank', rel: 'noopener noreferrer' }, icon('external'), `Get it from ${where}`);
}

function downloadButton() {
  return h('button', { type: 'button', class: 'btn btn-ink', onclick: downloadConf }, icon('download'), 'Download setup');
}

function strongText(...parts) {
  return parts.map((p) => {
    if (Array.isArray(p)) return h('strong', { text: p[0] });
    if (p && typeof p === 'object' && 'tunnel' in p) return h('span', { class: 'tunnel', text: p.tunnel });
    return p;
  });
}

function stepsFor(os, scanning) {
  const name = tunnelName();
  const S = (title, body, ...actions) => ({ title, body, actions });

  if (os === 'linux') {
    return [
      S('Install WireGuard', strongText('Use your package manager:'), h('code', { class: 'cmd', text: 'sudo apt install wireguard' })),
      S('Add your setup', strongText('Download the file, then move it into place:'), downloadButton(),
        h('code', { class: 'cmd', text: `sudo install -m 600 ~/Downloads/${name}.conf /etc/wireguard/` })),
      S('Turn it on', strongText('Connect any time. Use ', ['down'], ' to disconnect.'), h('code', { class: 'cmd', text: `sudo wg-quick up ${name}` })),
    ];
  }

  const device = OS_NAMES[os];

  const install = S(
    scanning ? `Get WireGuard on your ${device}` : 'Get the WireGuard app',
    strongText('It’s free. Your VPN runs inside it.'),
    storeButton(os)
  );

  if (scanning) {
    const where = os === 'ios' ? 'Create from QR code' : 'Scan from QR code';
    return [
      install,
      S('Scan the code', strongText('Open WireGuard, tap ', ['+'], ', choose ', [where], ', and point the camera at the code here.')),
      S('Turn it on', strongText('Call it anything you like, allow the VPN when asked, then flip the switch.')),
    ];
  }

  if (os === 'ios') {
    return [
      install,
      S('Add your setup', strongText('Download the file. Then open WireGuard, tap ', ['+'], ', choose ', ['Create from file or archive'], ', and pick it from ', ['Downloads'], '.'), downloadButton()),
      S('Turn it on', strongText('Tap ', ['Allow'], ' when iPhone asks to add a VPN, then flip the switch next to the one called ', { tunnel: name }, '.')),
    ];
  }
  if (os === 'android') {
    return [
      install,
      S('Add your setup', strongText('Download the file. Then open WireGuard, tap ', ['+'], ', choose ', ['Import from file or archive'], ', and pick it.'), downloadButton()),
      S('Turn it on', strongText('Flip the switch next to the one called ', { tunnel: name }, ' and allow the connection request.')),
    ];
  }
  return [
    install,
    S('Add your setup', strongText('Download the file. In WireGuard, click ', ['Import tunnel(s) from file'], ' and choose it.'), downloadButton()),
    S('Turn it on', strongText('Click ', ['Activate'], '. Then delete the downloaded file, WireGuard keeps its own copy.')),
  ];
}

function renderGuide(os) {
  if (!revealed) return;
 
  const scanning = MOBILE.has(os) && !viewerIsPhone;
  const layout = $('reveal-layout');
  const panel = $('qr-panel');

  if (scanning) {
    layout.prepend(panel);
    layout.classList.remove('is-phone');
    $('qr-disclosure').hidden = true;
  } else {
    $('qr-slot').append(panel);
    layout.classList.add('is-phone');
    $('qr-disclosure').hidden = os === 'linux';
  }

  const steps = stepsFor(os, scanning).map((s, i) =>
    h('li', { class: 'step' },
      h('span', { class: 'step-num', 'aria-hidden': 'true', text: String(i + 1) }),
      h('div', {},
        h('h2', { text: s.title }),
        h('p', {}, ...s.body),
        ...s.actions
      )
    )
  );
  $('steps').replaceChildren(...steps);
  renderPorts(os);
}

const PORT_LOOP = 'while true ; do date ; natpmpc -a 1 0 udp 60 -g 10.2.0.1 && natpmpc -a 1 0 tcp 60 -g 10.2.0.1 || { echo -e "ERROR with natpmpc command \\a" ; break ; } ; sleep 45 ; done';

function renderPorts(os) {
  const box = $('ports');
  if (!revealed?.portForwarding) {
    box.hidden = true;
    return;
  }
  const body = [];
  if (MOBILE.has(os)) {
    body.push(h('p', { text: 'This setup has port forwarding switched on, but the WireGuard app on phones can’t ask Proton for a port. Everything else works as normal.' }));
  } else if (os === 'windows') {
    body.push(
      h('p', { text: 'This setup has port forwarding switched on. WireGuard on Windows can’t ask Proton for a port by itself, so you need a small helper running alongside it.' }),
      h('p', {}, 'Proton’s ', h('a', { href: 'https://protonvpn.com/support/port-forwarding-manual-setup', target: '_blank', rel: 'noopener noreferrer', text: 'manual port forwarding guide' }), ' covers the options.')
    );
  } else {
    const install = os === 'macos' ? 'brew install libnatpmp' : 'sudo apt install natpmpc';
    body.push(
      h('p', {}, 'This setup has port forwarding switched on. Proton hands out a port while something keeps asking for it. Once the VPN is on, install ', h('strong', { text: 'natpmpc' }), ':'),
      h('code', { class: 'cmd', text: install }),
      h('p', { text: 'Then run this and leave it open. Your port is the number after “Mapped public port”.' }),
      h('code', { class: 'cmd', text: PORT_LOOP }),
      h('p', { text: 'Point your app (a torrent client, game server and so on) at that port. If you stop the loop, the port goes away after a minute.' })
    );
  }
  $('ports-body').replaceChildren(...body);
  box.hidden = false;
}

function reveal(data) {
  revealed = data;
  $('qr').src = data.qrDataUrl;
  $('revealed-title').textContent = `Let’s get you connected, ${data.memberName}`;
  $('revealed-sub').textContent = [`For your ${data.deviceLabel}`, data.serverLabel ? `Server ${data.serverLabel}` : '', data.portForwarding ? 'Port forwarding on' : ''].filter(Boolean).join(' · ');

  const os = targetOs(data.deviceLabel) || viewer;
  const radio = document.querySelector(`#os-picker input[value="${os}"]`);
  if (radio) radio.checked = true;
  renderGuide(os);

  show('st-revealed');
  $('revealed-title').setAttribute('tabindex', '-1');
  $('revealed-title').focus();

  clearAt = Date.now() + CLEAR_AFTER_MS;
  updateCountdown();
  tick = setInterval(updateCountdown, 1000);
  window.addEventListener('beforeunload', warnBeforeLeave);
}

function updateCountdown() {
  const left = clearAt - Date.now();
  if (left <= 0) return clearSetup();
  const m = Math.floor(left / 60000);
  const s = Math.floor((left % 60000) / 1000);
  $('countdown').textContent = `Clears in ${m}:${String(s).padStart(2, '0')}`;
}

function warnBeforeLeave(e) {
  if (!revealed) return;
  e.preventDefault();
  e.returnValue = '';
}

function clearSetup() {
  clearInterval(tick);
  revealed = null;
  $('qr').removeAttribute('src');
  $('steps').replaceChildren();
  $('ports-body').replaceChildren();
  window.removeEventListener('beforeunload', warnBeforeLeave);
  show('st-cleared');
}

function downloadConf() {
  if (!revealed) return;
  const blob = new Blob([revealed.configText], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: revealed.filename || 'family-vpn.conf' });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

$('os-picker').addEventListener('change', (e) => renderGuide(e.target.value));
$('clear-now').addEventListener('click', clearSetup);
window.addEventListener('pagehide', () => { if (revealed) clearSetup(); });

init();
