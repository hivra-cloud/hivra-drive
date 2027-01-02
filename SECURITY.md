# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities in **Hivra Drive** privately rather than opening a public GitHub issue.

- **Preferred:** Open a private report via [GitHub Security Advisories](https://github.com/hivra-cloud/hivra-drive/security/advisories/new).
- **Email:** `info@hivra.cloud`

Please include:
- A clear description of the vulnerability and its impact.
- Minimal reproduction steps or a proof-of-concept script.
- The affected file, command, or module (for example `src/server.mjs`, `src/remotes/`, `src/path-safety.mjs`, or `src/e2ee.mjs`).

We aim to acknowledge reports within 48 hours and coordinate a fix and disclosure timeline with the reporter.

## Supported Versions

Security fixes are shipped on the `main` branch and included in the latest release of `@hivra/drive`.

## Security Model & Scope Notes

- **Secret Guard & Pre-Push Scanning:** `.env` files, private keys, SSH/AWS credentials, and `.git/config` are excluded from sync by default and scanned before upload.
- **Path Containment:** All drive operations enforce canonical root containment (`O_NOFOLLOW`, `fstat` regular-file checks, `nlink === 1`) and reject symlink/hardlink escapes and case-insensitive path collisions.
- **Self-Hosted Sync Server (`hivra-drive serve`):**
  - Speaks plain HTTP only. On non-loopback interfaces, terminate TLS in front of `hivra-drive serve` (for example with Caddy, Nginx, or Tailscale Serve).
  - Requires a bearer token (`>= 32` characters) on non-loopback binds and auto-generates a `0600` loopback bearer token on localhost unless `--allow-unauthenticated-loopback` is explicitly passed.
  - Rejects cross-origin browser requests (`Origin` / `Sec-Fetch-Site`) and invalid or missing `Host` headers on loopback binds.
- **Client-Side E2EE (`--e2ee`):**
  - File contents are encrypted locally with HKDF-SHA256 + AES-256-GCM bound to canonical AAD (`driveId`, `blobId`, `revId`, `path`).
  - **Metadata visibility:** Relative file paths, revision IDs, timestamps, actor labels, and ciphertext sizes remain visible in sync metadata (`state.json`, `head.json`, and change logs) so sync and conflict tracking work without exposing file contents.
