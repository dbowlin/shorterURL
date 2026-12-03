# ShorterURL

A minimalist, self-hosted URL shortener built completely from scratch with **Node.js**, **TypeScript**, and **SQLite** (zero runtime npm dependencies).

## Features
- **Public shortener (`/`)**: Instant, zero-login URL shortening with a discreet `+ Optional custom alias` toggle, one-click copy, and built-in QR code modal.
- **Zero admin exposure**: No login links, footer hints, or `robots.txt` entries pointing to the admin panel.
- **Hidden Admin Panel (`ADMIN_PATH`)**: Password-protected (`scrypt` + signed `HttpOnly` cookie) dashboard to:
  - View all links, click counts, health status, and **creator IP** (always recorded).
  - **Verify All URLs** (or individual links) with SSRF-protected HTTP health checks.
  - **Remove Dead Links** in bulk or delete individual links.
  - **Block by IP**—blocks new link creation from that IP and immediately deletes all existing links created by it.

## Local Setup

Requirements: **Node.js >= 22.5** (built-in `node:sqlite`).

1. Install TypeScript dev dependencies and build:
   ```bash
   npm install
   npm run build
   ```
2. Create `.env` from `.env.example`:
   ```bash
   cp .env.example .env
   ```
3. Generate your admin password hash and session secret:
   ```bash
   npm run hash-password
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
   Paste `ADMIN_PASSWORD_HASH` and `SESSION_SECRET` into `.env`, and customize `ADMIN_PATH` (e.g. `/_manage-9x4k`).
4. Start the server:
   ```bash
   npm start
   ```
5. Run tests:
   ```bash
   npm test
   ```

## Notes

Tests were created with assistance from Antigravity.


## License

[The Unlicense](https://unlicense.org/). This is public domain software. Use it as you wish.