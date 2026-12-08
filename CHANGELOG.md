# Changelog

## 3.0.0

First release as Chaperone (previously ProtonShare).

- New look: a chart of who has which device, with numbered connections that stay put.
- Per-person device limits, with a household default and overrides for individuals.
- Port forwarding support, with instructions on the setup page for Mac and Linux.
- Experimental Proton sign-in, off unless `PROTON_SIGN_IN=true`. The session is kept in memory only.
- One-time setup links that are safe from chat-app link previews, with optional PINs and in-person QR codes.
- Two-factor sign-in for the admin, with recovery codes.
- Docker and Coolify support, with a read-only container.
- Existing ProtonShare data is picked up automatically.
