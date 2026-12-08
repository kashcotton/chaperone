# Contributing

Thanks for helping. Chaperone is small on purpose, so a few ground rules keep it that way.

## Getting set up

You need Node.js 22.5 or newer.

```bash
npm install
DATA_DIR=./dev-data npm run dev
npm test
```

Use a separate `DATA_DIR` while developing so you never touch a real household's data.

## How the code is laid out

- `src/app.js` is the Express app: routes, sessions, limits and invites.
- `src/db.js` holds the SQLite schema and small migrations.
- `src/wireguard.js` parses and checks WireGuard files.
- `src/proton/` is the experimental Proton sign-in. Never test it against an account you can't afford to have locked.
- `public/` is plain HTML, CSS and JavaScript with no build step.
- `tests/` uses Node's built-in test runner. `tests/mock-proton.js` is a fake Proton server for the sign-in tests.

## Things to keep in mind

- The pages run under a strict Content Security Policy with Trusted Types. No inline scripts or styles, and no `innerHTML`. Build elements with the `h()` helper in `public/app.js`.
- New dependencies need a good reason. Check their licence works with MIT.
- Write copy in plain, friendly English, in sentence case. The people opening setup links are often not technical.
- Never add anything that makes Chaperone look like a Proton product.
- Add or update a test for anything that changes how the server behaves.

## Pull requests

Keep them focused, describe how you checked the change, and make sure `npm test` passes. Security problems go through private reporting, described in [SECURITY.md](SECURITY.md), not pull requests.
