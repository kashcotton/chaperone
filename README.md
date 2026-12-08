# Chaperone

[![CI](https://github.com/kashcotton/chaperone/actions/workflows/ci.yml/badge.svg)](https://github.com/kashcotton/chaperone/actions/workflows/ci.yml)

Share your Proton VPN connections with your family without handing out your Proton password, and without one person quietly using up all ten connections.

You make a WireGuard file in your Proton account for each person and device, drop it into Chaperone, and send them a link. Or, if you'd rather, sign in with Proton once and let Chaperone make the keys for you. The link works once. They open it on their phone or laptop, follow three steps, and they're on the VPN. Everyone gets one device by default, and you can give someone more if they need it.

> **Not affiliated with Proton.** Chaperone is independent, community-made software. It isn't made by, endorsed by or connected to Proton AG. You're responsible for your own Proton account, for who you share it with, and for following [Proton's terms of service](https://proton.me/legal/terms). Check that your plan allows what you're doing before you share it.

## What it does

- **A chart of who has what.** Each person gets a row, and each device sticks on as a coloured magnet with a connection number that doesn't move around.
- **Limits per person.** Set a household default (one device each, out of the box) and raise it for anyone who needs more. Chaperone won't let you add a device past someone's limit, so nobody can take every slot.
- **One-time setup links.** Send them by message, through the share sheet, or let someone scan a QR code in the same room. Add a PIN if you're texting it. Link previews in chat apps can't use up the link.
- **Previews.** See exactly what someone will see before you send their link, from the device's menu or the "link ready" screen. Previewing doesn't use up the link, and the private key is left out.
- **A setup page that knows the device.** Opened on a phone, it offers a download. Opened on a computer for a phone, it shows a QR code to scan in WireGuard. The page wipes itself after ten minutes.
- **Port forwarding.** If a device's setup has port forwarding on, the setup page explains that Proton picks the port, and offers a small helper for Mac, Linux and Windows that asks Proton for it, prints "Your port is …", keeps it open, and saves the number to a file. The helper keeps working after the setup page clears. Phones can't request a port, and the page says so.
- **An advanced guide.** An optional section on the setup page covers connection details for routers, starting at boot, kill switches, a systemd service for the port helper, and troubleshooting.
- **Revoking.** One click wipes the key from Chaperone and shows you the exact key name to delete in Proton. If the key was made through Proton sign-in, Chaperone deletes it in Proton too.
- **Proton sign-in (beta, optional).** Sign in with your Proton account in Settings, and Chaperone asks Proton for a fresh key each time you add a device. You pick the country, NetShield, port forwarding and Moderate NAT in the same form. Uploading files keeps working either way.

## How the device limit works

Each WireGuard file from Proton is a separate key, and each key uses one of your plan's connections while it's switched on. Chaperone counts the active devices you've given each person and refuses a new one once they're at their limit. It can't see live traffic, so it can't stop someone copying their file onto a second device. The setup page tells them not to, and it doesn't work well anyway: two devices on the same key keep knocking each other off.

## Proton sign-in

This is experimental and switched off unless you set `PROTON_SIGN_IN=true`. Uploading WireGuard files is the main way to use Chaperone, and it's the one to rely on.

**How it works.** You type your Proton username and password into Settings. Chaperone signs in the same way Proton's own apps do (SRP, so your password never travels from Chaperone to Proton, only a proof that you know it). Your browser does send the password to Chaperone, so use HTTPS, asks for your two-factor code if you have one, and keeps the session in memory. When you add a device, it makes a new key on your server, asks Proton to certify it, and builds the WireGuard file.

**What it keeps.** Your password is used once and thrown away. The session is never written to disk. It's gone when you sign out, when Chaperone restarts, after 12 hours unused, or when you change the admin passphrase. The WireGuard files it makes are stored encrypted, exactly like uploaded ones.

**What to know first.**

- It uses Proton's unofficial, undocumented API, which Proton can change or block at any time. If that happens, sign-in stops working until Chaperone is updated, and file uploads carry on as normal.
- Proton watches for sign-ins that don't come from its own apps. It may show a CAPTCHA, refuse the sign-in, or temporarily lock your account for "unusual activity". If Proton locks the account, Chaperone stops trying for an hour so it doesn't make things worse. Chaperone identifies itself honestly to Proton instead of pretending to be one of Proton's apps, which also means Proton may simply reject it.
- Proton may show a CAPTCHA, and it may refuse sign-ins from servers it doesn't recognise. Chaperone tries to show Proton's own check inside the page when that happens, but Proton can refuse to load it there.
- Only authenticator-app two-factor works. Accounts that only have a security key, or still use two-password mode, can't sign in here.
- Signing in from a third-party app may not be what Proton intended. Read [Proton's terms](https://proton.me/legal/terms) and decide for yourself. Chaperone isn't made by or connected to Proton.
- Anyone who gets into your Chaperone admin page while you're signed in can make or delete VPN keys on your account. Turn on two-factor for Chaperone, and sign out of Proton when you're done.

Set `PROTON_SIGN_IN=true` to show the option in Settings.

## Running it

You need Node.js 22.5 or newer. It uses Node's built-in SQLite, so there's nothing to compile.

```bash
git clone https://github.com/kashcotton/chaperone.git
cd chaperone
npm ci
npm start
```

Open http://localhost:3080 and type the setup code printed in the terminal.

### Docker

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
docker logs chaperone
```

That publishes it on `127.0.0.1:3080` only. The container runs read-only, with every Linux capability dropped.

### Coolify

Each push to `main` publishes a ready-made image to `ghcr.io/kashcotton/chaperone` for both Intel/AMD and ARM machines (like a Raspberry Pi). The compose file pulls that image, so Coolify never has to build anything.

1. In Coolify, add a new resource and choose **Docker Compose Empty**, then paste in the contents of [`docker-compose.yml`](docker-compose.yml). Deploying from this Git repository with the **Docker Compose** build pack works too.
2. Give the `chaperone` service a domain, like `https://vpn.example.com`. The compose file already tells Coolify the app listens on port 3080, and passes the domain through as `PUBLIC_URL`.
3. Optionally set `VAULT_KEY` in the environment variables (generate one with `openssl rand -hex 32`). If you leave it empty, Chaperone makes one and keeps it in the data volume. Set `CHAPERONE_VERSION` to a version like `3.0.0` to pin a release instead of following `latest`.
4. Deploy, then open the logs to find the setup code.

Data lives in the `chaperone-data` volume. Include it in your Coolify backups.

### Other reverse proxies

Behind Caddy, Nginx, Traefik, Tailscale Funnel or a Cloudflare Tunnel, set `TRUST_PROXY=true` and `PUBLIC_URL` to the address your family will use. Family members outside your home need HTTPS.

## Settings

| Variable | Default | What it does |
| --- | --- | --- |
| `PORT` | `3080` | Port to listen on |
| `HOST` | `0.0.0.0` | Address to bind to |
| `DATA_DIR` | `./data` | Where the database and `vault.key` live |
| `VAULT_KEY` | empty | 64-character hex key that encrypts stored files. Made for you if empty |
| `PUBLIC_URL` | empty | The address used in setup links, like `https://vpn.example.com` |
| `TRUST_PROXY` | `false` | Set to `true` behind a reverse proxy, so cookies are marked Secure |
| `SETUP_CODE` | random | Fix the first-run setup code instead of using a random one |
| `DEFAULT_MAX_SLOTS` | `10` | Connections on your Proton plan |
| `DEFAULT_DEVICES_PER_PERSON` | `1` | Starting per-person limit, until you change it in Settings |
| `SESSION_IDLE_MINUTES` | `30` | Lock the admin page after this long without use |
| `SESSION_TTL_HOURS` | `12` | Sign out after this long no matter what |
| `PROTON_SIGN_IN` | `false` | Set to `true` to offer the experimental Proton sign-in |
| `PROTON_SESSION_HOURS` | `12` | Forget the Proton session after this long unused |
| `PROTON_API_URL` | `https://vpn-api.proton.me` | Proton API address. You shouldn't need to change it |
| `PROTON_APP_VERSION` | `external-chaperone@3.0.0` | How Chaperone names itself to Proton |

## Security

- Unless you choose Proton sign-in, Chaperone never sees your Proton login and only handles the WireGuard files you export. With sign-in, the password is used once, the session stays in memory only, and Chaperone checks Proton's signature on the sign-in challenge and Proton's proof in the reply, so a fake server can't pretend to be Proton.
- Stored files are encrypted with AES-256-GCM, and each one is tied to its own database row.
- Setup links are stored only as SHA-256 hashes. Opening one burns it, and a PIN locks the link after five wrong tries.
- Files with `PreUp`, `PostUp`, `PreDown` or `PostDown` lines are refused, since those run commands on your family's computers.
- Creating the household needs a setup code from the server log, so nobody else on your network can get there first.
- The admin passphrase is hashed with scrypt. Two-factor works with any authenticator app and comes with recovery codes. Repeated wrong guesses pause sign-in for everyone, even across IP addresses.
- Every admin change needs a CSRF token and a same-origin JSON request. Pages ship with a strict Content Security Policy and Trusted Types.

See [SECURITY.md](SECURITY.md) to report a problem.

### Back up your vault key

`vault.key` in the data folder (or your `VAULT_KEY`) is the only way to read stored setup files. Lose it and you'll need fresh WireGuard files from Proton for every device.

## Upgrading from ProtonShare

Chaperone used to be called ProtonShare. Your existing `data/protonshare.db` is picked up automatically, nothing gets moved or deleted, and everyone keeps their device. You'll need to unlock again after upgrading. With Docker, point the new `chaperone-data` volume at your old data or copy it across.

## Contributing

Bug reports and ideas are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get set up, and run `npm test` before opening a pull request. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Licence and trademarks

Chaperone is released under the [MIT licence](LICENSE). It comes with no warranty.

Atkinson Hyperlegible is © 2020 Braille Institute of America, Inc., used under the [SIL Open Font License 1.1](public/fonts/OFL.txt).

The Proton sign-in code is ported from [go-srp](https://github.com/ProtonMail/go-srp) (MIT, © 2019 Proton Technologies AG) and follows the approach of [hydroxide](https://codeberg.org/emersion/hydroxide) (MIT). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details and dependency licences.

Proton and Proton VPN are trademarks of Proton AG. WireGuard is a registered trademark of Jason A. Donenfeld. They're mentioned here only to describe what Chaperone works with.
