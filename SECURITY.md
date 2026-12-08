# Security

If you find a security problem in Chaperone, please don't open a public issue.

Report it privately through GitHub instead: open the **Security** tab of this repository and choose **Report a vulnerability**. Include what you found, how to reproduce it, and which version or commit you were running.

You should hear back within a week. Once a fix is out, you'll be credited in the release notes unless you'd rather not be.

## What's in scope

- The Chaperone server and its web pages
- The Docker image and compose files in this repository

Problems with Proton VPN itself, WireGuard, or your own reverse proxy should go to those projects.

## Running it safely

- Put Chaperone behind HTTPS before anyone outside your home uses it.
- Back up `vault.key` (or your `VAULT_KEY`) somewhere other than the server.
- Turn on two-factor in Settings.
- Keep the container up to date.
