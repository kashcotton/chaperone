'use strict';

const $ = (id) => document.getElementById(id);
const token = (location.pathname.split('/claim/')[1] || '').split(/[/?#]/)[0];
const previewId = location.pathname.startsWith('/preview/') ? location.pathname.slice('/preview/'.length).split(/[/?#]/)[0] : '';
let previewData = null;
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

function showPreviewScreen(data) {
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
    $('pin').required = !previewData;
  }
  show('st-preview');
  (data.requiresPin && !previewData ? $('pin') : $('reveal-btn')).focus();
}

async function initPreview() {
  $('preview-banner').hidden = false;
  try {
    const res = await fetch(`/api/configs/${encodeURIComponent(previewId)}/preview`, { cache: 'no-store', credentials: 'same-origin' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      $('invalid-title').textContent = res.status === 401 ? 'Unlock Chaperone first' : 'Nothing to preview';
      $('invalid-text').textContent = res.status === 401 ? 'Previews are only for the person running Chaperone. Unlock it in another tab, then reload this one.' : data.error || 'That device no longer exists.';
      document.title = 'Preview';
      return show('st-invalid');
    }
    previewData = data;
    $('household').textContent = data.householdName;
    $('preview-banner-text').textContent = `Preview of what ${data.invite.memberName} sees. Their link isn’t used, and the setup here has its key removed, so it won’t connect.`;
    if (data.invite.requiresPin) $('pin').placeholder = 'They’d type the PIN here';
    showPreviewScreen(data.invite);
  } catch {
    showInvalid('not_found');
  }
}

async function init() {
  if (previewId) return initPreview();
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return showInvalid('not_found');
  try {
    const res = await fetch(`/api/claim/${encodeURIComponent(token)}`, { cache: 'no-store', credentials: 'omit' });
    const data = await res.json().catch(() => ({}));
    if (data.householdName) $('household').textContent = data.householdName;
    if (!res.ok || !data.valid) return showInvalid(data.reason || 'not_found');
    showPreviewScreen(data);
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
  if (previewData) {
    $('pin').value = '';
    return reveal(previewData.revealed);
  }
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
  renderAdvanced(os);
}

const SH_HELPER = `#!/usr/bin/env bash
set -u
GATEWAY=10.2.0.1
PORT_FILE="\${CHAPERONE_PORT_FILE:-$HOME/.chaperone-port}"

if ! command -v natpmpc >/dev/null 2>&1; then
  echo "natpmpc isn't installed yet."
  echo "  Mac:            brew install libnatpmp"
  echo "  Debian, Ubuntu: sudo apt install natpmpc"
  echo "  Fedora, Arch:   install the libnatpmp package"
  exit 1
fi

current=""
trap 'echo; echo "Stopped. Proton closes the port within a minute."; rm -f "$PORT_FILE"; exit 0' INT TERM

echo "Asking Proton for a port. Leave this window open while you need it."
while true; do
  if ! natpmpc -a 1 0 udp 60 -g "$GATEWAY" >/dev/null 2>&1; then
    echo "Couldn't reach Proton's port service. Is the VPN on? Trying again in 10 seconds."
    sleep 10
    continue
  fi
  reply=$(natpmpc -a 1 0 tcp 60 -g "$GATEWAY" 2>&1)
  port=$(printf '%s\\n' "$reply" | sed -n 's/.*Mapped public port \\([0-9][0-9]*\\).*/\\1/p' | head -n 1)
  if [ -z "$port" ]; then
    echo "Proton didn't hand out a port. Trying again in 10 seconds."
    sleep 10
    continue
  fi
  if [ "$port" != "$current" ]; then
    current=$port
    printf '%s\\n' "$port" > "$PORT_FILE"
    echo
    echo "  Your port is $port (TCP and UDP)."
    echo "  Put $port into your app's incoming or listening port setting."
    echo "  It's also saved in $PORT_FILE"
    echo
    if [ -n "\${CHAPERONE_ON_CHANGE:-}" ]; then
      CHAPERONE_PORT="$port" sh -c "$CHAPERONE_ON_CHANGE"
    fi
  fi
  sleep 45
done
`;

const PS_HELPER = `$Gateway = '10.2.0.1'
$PortFile = Join-Path $env:USERPROFILE 'chaperone-port.txt'

function Request-Mapping([byte]$Op) {
  $udp = New-Object System.Net.Sockets.UdpClient
  try {
    $udp.Client.ReceiveTimeout = 3000
    $udp.Connect($Gateway, 5351)
    [byte[]]$request = 0, $Op, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60
    [void]$udp.Send($request, $request.Length)
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $reply = $udp.Receive([ref]$remote)
  } finally {
    $udp.Close()
  }
  if ($reply.Length -lt 16 -or $reply[1] -ne (128 + $Op)) { throw 'Unexpected reply' }
  $code = ([int]$reply[2] -shl 8) -bor $reply[3]
  if ($code -ne 0) { throw "Proton refused the request (code $code)" }
  return ([int]$reply[10] -shl 8) -bor $reply[11]
}

Write-Host 'Asking Proton for a port. Leave this window open while you need it.'
$current = 0
while ($true) {
  try {
    [void](Request-Mapping 1)
    $port = Request-Mapping 2
    if ($port -ne $current) {
      $current = $port
      Set-Content -Path $PortFile -Value $port
      Write-Host ''
      Write-Host "  Your port is $port (TCP and UDP)." -ForegroundColor Green
      Write-Host "  Put $port into your app's incoming or listening port setting."
      Write-Host "  It's also saved in $PortFile"
      Write-Host ''
    }
    Start-Sleep -Seconds 45
  } catch {
    Write-Host "Couldn't reach Proton's port service. Is the VPN on? Trying again in 10 seconds." -ForegroundColor Yellow
    Start-Sleep -Seconds 10
  }
}
`;

function downloadText(text, filename) {
  const blob = new Blob([text], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function cmd(text) {
  return h('code', { class: 'cmd', text });
}

function bullets(items) {
  return h('ul', { class: 'bullets' }, ...items.map((item) => h('li', {}, ...(Array.isArray(item) ? item : [item]))));
}

function renderPorts(os) {
  const box = $('ports');
  if (!revealed?.portForwarding) {
    box.hidden = true;
    return;
  }
  const body = [
    h('p', {}, 'Proton gives this device ', h('strong', { text: 'one port' }), '. You don’t pick it. Proton chooses a number, like 51234, and a small helper on your computer asks for it, shows it to you, and keeps it open.'),
  ];

  if (MOBILE.has(os)) {
    body.push(h('p', { text: 'Phones can’t do this part. The WireGuard app has no way to ask Proton for a port, so port forwarding only works from a computer. Everything else about the VPN works as normal.' }));
  } else {
    const steps = [];
    steps.push(['Turn the VPN on first.']);
    if (os === 'windows') {
      steps.push([
        'Download the helper. It’s a short PowerShell script with nothing to install.',
        h('button', { type: 'button', class: 'btn btn-line btn-inline', onclick: () => downloadText(PS_HELPER, 'chaperone-port.ps1') }, icon('download'), 'Download port helper'),
      ]);
      steps.push(['Open PowerShell and run it:', cmd('powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\chaperone-port.ps1"')]);
    } else {
      steps.push([
        'Install natpmpc, the tool that talks to Proton:',
        cmd(os === 'macos' ? 'brew install libnatpmp' : 'sudo apt install natpmpc'),
        os === 'macos' ? h('p', { class: 'fine', text: 'Needs Homebrew, from brew.sh.' }) : h('p', { class: 'fine', text: 'On Fedora or Arch, install the libnatpmp package instead.' }),
      ]);
      steps.push([
        'Download the helper and run it in Terminal:',
        h('button', { type: 'button', class: 'btn btn-line btn-inline', onclick: () => downloadText(SH_HELPER, 'chaperone-port.sh') }, icon('download'), 'Download port helper'),
        cmd('bash ~/Downloads/chaperone-port.sh'),
      ]);
    }
    steps.push(['Look for ', h('strong', { text: '“Your port is …”' }), '. That number is your port. Put it in your app, and leave the helper window open.']);
    body.push(h('ol', { class: 'mini-steps' }, ...steps.map((s) => h('li', {}, ...s))));

    body.push(
      h('h3', { text: 'Where the number goes' }),
      bullets([
        [h('strong', { text: 'qBittorrent' }), ': Settings, Connection, “Port used for incoming connections”. Untick UPnP and random port.'],
        [h('strong', { text: 'Transmission' }), ': Settings, Network, “Peer listening port”. Untick “Pick a random port”.'],
        [h('strong', { text: 'A game or media server' }), ': set its port to the same number. If it asks you to forward a port on your router, skip that, Proton is your router now.'],
      ]),
      h('h3', { text: 'Seeing your port later' }),
      h('p', {}, 'This page clears itself, but the helper doesn’t need it. ', h('strong', { text: 'Keep the helper file' }), ' and run it whenever you want a port. The WireGuard app can’t show the port, so the helper is where to look. While it runs, it also saves the number, so you can check from another window:'),
      cmd(os === 'windows' ? 'Get-Content "$env:USERPROFILE\\chaperone-port.txt"' : 'cat ~/.chaperone-port'),
      h('h3', { text: 'Good to know' }),
      bullets([
        'The port stays the same while the helper keeps running. If you disconnect or restart, you may get a new one, and the helper will tell you.',
        'Stop the helper and the port closes within a minute.',
        'Your computer’s firewall may ask to let the app accept connections. Say yes for that app.',
      ])
    );
  }
  $('ports-body').replaceChildren(...body);
  box.hidden = false;
}

function confFields(text) {
  const out = {};
  for (const line of String(text).split(/\r?\n/)) {
    const m = line.match(/^\s*(Address|DNS|PublicKey|AllowedIPs|Endpoint)\s*=\s*(.+?)\s*$/i);
    if (m && !out[m[1]]) out[m[1]] = m[2];
  }
  return out;
}

function renderAdvanced(os) {
  const box = $('advanced');
  if (!revealed) {
    box.hidden = true;
    return;
  }
  const name = tunnelName();
  const f = confFields(revealed.configText);
  const body = [];

  body.push(
    h('h3', { text: 'Connection details' }),
    h('p', { text: 'For routers and other WireGuard clients that want the settings typed in. The private key stays in the downloaded file.' }),
    h('dl', { class: 'kv' },
      ...[
        ['Address', f.Address],
        ['DNS', f.DNS],
        ['Server', revealed.serverLabel],
        ['Endpoint', f.Endpoint],
        ['Server public key', f.PublicKey],
        ['Allowed IPs', f.AllowedIPs],
      ].filter(([, v]) => v).flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { class: 'mono', text: v })])
    )
  );

  if (os === 'linux') {
    body.push(
      h('h3', { text: 'Start it at boot' }),
      cmd(`sudo systemctl enable --now wg-quick@${name}`),
      h('h3', { text: 'Or use NetworkManager' }),
      h('p', { text: 'Imports it so it shows up in your desktop’s network menu:' }),
      cmd(`nmcli connection import type wireguard file ~/Downloads/${name}.conf`),
      h('h3', { text: 'Check it' }),
      cmd('sudo wg show')
    );
    if (revealed.portForwarding) {
      body.push(
        h('h3', { text: 'Keep the port helper running as a service' }),
        h('p', { text: 'Save the helper as /usr/local/bin/chaperone-port and make it executable, then create /etc/systemd/system/chaperone-port.service:' }),
        cmd(`[Unit]\nDescription=Proton port forwarding helper\nAfter=wg-quick@${name}.service\nRequires=wg-quick@${name}.service\n\n[Service]\nEnvironment=CHAPERONE_PORT_FILE=/run/chaperone-port\nExecStart=/usr/local/bin/chaperone-port\nRestart=always\n\n[Install]\nWantedBy=multi-user.target`),
        cmd('sudo systemctl enable --now chaperone-port'),
        h('p', { text: 'The current port is then always in /run/chaperone-port.' })
      );
    }
  } else if (os === 'macos') {
    body.push(
      h('h3', { text: 'Connect automatically' }),
      h('p', { text: 'In the WireGuard app, select the tunnel, click Edit, and tick “On-Demand” for Wi-Fi and Ethernet. It reconnects by itself after sleep or a network change.' }),
      h('h3', { text: 'Command line instead of the app' }),
      cmd(`brew install wireguard-tools\nsudo wg-quick up ~/Downloads/${name}.conf`)
    );
  } else if (os === 'windows') {
    body.push(
      h('h3', { text: 'Block traffic when the VPN drops' }),
      h('p', { text: 'In WireGuard, select the tunnel, click Edit, and tick “Block untunneled traffic (kill-switch)”. Nothing leaks out if the connection falls over.' }),
      h('h3', { text: 'Install it as a service' }),
      h('p', { text: 'From an administrator prompt, so it runs at boot without anyone signing in:' }),
      cmd(`"C:\\Program Files\\WireGuard\\wireguard.exe" /installtunnelservice "%USERPROFILE%\\Downloads\\${name}.conf"`)
    );
  } else if (os === 'ios') {
    body.push(
      h('h3', { text: 'Connect automatically' }),
      h('p', { text: 'In WireGuard, tap the tunnel, then Edit, and turn on “On-Demand” for Wi-Fi and cellular. It reconnects by itself whenever the phone changes networks.' })
    );
  } else if (os === 'android') {
    body.push(
      h('h3', { text: 'Always on, nothing leaks' }),
      h('p', { text: 'Open the phone’s Settings, Network, VPN, tap the gear next to WireGuard, and turn on “Always-on VPN” and “Block connections without VPN”.' })
    );
  }

  body.push(
    h('h3', { text: 'On a router' }),
    h('p', { text: 'OpenWrt, OPNsense, pfSense and GL.iNet routers can import this file as a WireGuard client. Every device behind the router then shares this one connection, so check that’s fine with whoever runs your Chaperone first.' }),
    revealed.portForwarding ? h('p', { text: 'For port forwarding behind a router, the helper has to run on the router itself, and the router has to pass that port on to the right device.' }) : null,
    h('h3', { text: 'Troubleshooting' }),
    bullets([
      'Some sites hang or load half way: add “MTU = 1280” under [Interface] and reconnect.',
      'Check your address: it should show a Proton server, not your home connection. A DNS leak test should only show Proton.',
      'IPv6 goes through the tunnel too, because Allowed IPs includes ::/0.',
      'Use this file on one device only. Two devices sharing a key keep knocking each other off.',
    ])
  );

  if (revealed.portForwarding && (os === 'macos' || os === 'linux')) {
    body.push(
      h('h3', { text: 'Port helper options' }),
      bullets([
        [h('code', { text: 'CHAPERONE_PORT_FILE' }), ' sets where the port number is written.'],
        [h('code', { text: 'CHAPERONE_ON_CHANGE' }), ' runs a command whenever the port changes, with the number in CHAPERONE_PORT. For example, to update qBittorrent’s Web UI on this computer:'],
      ]),
      cmd(`CHAPERONE_ON_CHANGE='curl -s --data "json={\\"listen_port\\":$CHAPERONE_PORT}" http://localhost:8080/api/v2/app/setPreferences' bash ~/Downloads/chaperone-port.sh`),
      h('p', { class: 'fine', text: 'That needs “Bypass authentication for clients on localhost” turned on in qBittorrent’s Web UI settings.' })
    );
  }

  $('advanced-body').replaceChildren(...body);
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
  if (!previewData) window.addEventListener('beforeunload', warnBeforeLeave);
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
  $('advanced-body').replaceChildren();
  $('advanced').hidden = true;
  window.removeEventListener('beforeunload', warnBeforeLeave);
  show('st-cleared');
}

function downloadConf() {
  if (!revealed) return;
  downloadText(revealed.configText, revealed.filename || 'family-vpn.conf');
}

$('os-picker').addEventListener('change', (e) => renderGuide(e.target.value));
$('clear-now').addEventListener('click', clearSetup);
window.addEventListener('pagehide', () => { if (revealed) clearSetup(); });

init();
