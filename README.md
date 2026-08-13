# dsh-guard 🔒

> Security guard bundle for the DeepSeek Harness (`dsh`) Web GUI — a "safety lock"
> for headless public-server deployments. Password login, API tokens, IP allowlists,
> brute-force lockout, and a fail-loud exposed-bind invariant.

## Why

The `dsh web` surface (default `http://127.0.0.1:3080`) is effectively a **remote
code execution surface**: the agent's bash/pwsh tools execute commands on the server,
and the UI can read all session data, model credentials, and plugin configuration.
The stock web profile has a DNS-rebinding trust fence (Host-header validation) but
**no authentication whatsoever**.

Two common ways it ends up naked on the internet:

1. Someone patches the `webserver` row to bind `0.0.0.0` (the CLI blocks
   `--host 0.0.0.0`, but patch layers can override the bind);
2. A public **Caddy/Nginx reverse proxy → 127.0.0.1:3080** — equally public, zero auth.

`dsh-guard` enforces authentication **before any route logic runs**, covering:

- every HTTP route (`/api/*` gateway, `/plugins/*`, HMR),
- WebSocket upgrade handshakes (`/api/events.mux`, `/api/events.host`),
- the SPA static fallback.

## Screenshot

Industrial access-console login page: 3D perspective panel with pointer parallax,
perspective wireframe grid, radar sweep, scanlines/grain, live UTC clock and
security readouts, hand-drawn SVG icons, password visibility toggle:

![dsh-guard login page](docs/screenshot-login.png)

## Features

| Feature | Notes |
| --- | --- |
| 🔑 Password login | Login page + HMAC-signed session cookies (scrypt hashing via Node's built-in crypto — zero third-party dependencies) |
| 🪙 API tokens | `Authorization: Bearer` or `?token=`; `sha256:` hashed token storage supported |
| 🌐 IP allowlist | IPv4/IPv6 CIDR list; loopback exempt by default (great for SSH port-forwarding) |
| 🔒 Safety lock | Non-loopback bind with **no credentials configured** → refuse to start (exit 1) |
| 🛡️ Brute-force defense | Per-IP failure counting, lockout after threshold (10 fails / 15 min by default), constant-time compares |
| 🧾 Auditing | Login outcomes + rate-limited auth-failure logs; `guard/login` and `guard/auth-failure` Cordis events |
| 🏗️ Hardening | `X-Frame-Options`/`nosniff`/`Referrer-Policy` headers, `X-Forwarded-For` support behind proxies, HttpOnly + SameSite cookies |

## Install

### A. npm bundle (multi-server deployments)

```bash
dsh plugin --profile web add dsh-guard
# the package declares dsh.bundle and joins the profile layer stack automatically
dsh web
```

**Air-gapped / offline servers** (no npm registry access):

```bash
npm pack dsh-guard                        # on a connected machine
scp dsh-guard-1.0.0.tgz server:/tmp/
# on the server (tarballs install as real directories; peers resolve through
# the profile's flat node_modules fallback):
dsh plugin --profile web add /tmp/dsh-guard-1.0.0.tgz
```

> Note: `dsh plugin add <source-dir>` uses a `link:` install, so Node resolves the
> package's dependencies from the source checkout's real path (the same contract
> as official plugins) — run `pnpm install` inside the checkout first. Production
> installs should use the registry or a tarball.

### B. No-npm single file (lock one box down fast)

```bash
cp standalone/guard.js ~/.dsh/profiles/web/guard.js
# merge standalone/install.patch.yml into ~/.dsh/profiles/web/cordis.patch.yml
# (disable the webserver row + insert the guard-webserver row), then:
dsh web
```

## Configuration

Credentials belong in the **process environment** (the harness deliberately rejects
`DSH_*` variables in `.env` files — pass them via systemd `Environment=` or shell
`export`):

| Variable | Meaning |
| --- | --- |
| `DSH_GUARD_MODE` | `auto` (default: protection + safety lock) / `off` (full bypass — you accept the risk) |
| `DSH_GUARD_HOST` / `DSH_GUARD_PORT` | Override the bind host/port |
| `DSH_GUARD_PASSWORD` | Plaintext password, hashed with scrypt at boot (convenience) |
| `DSH_GUARD_PASSWORD_HASH` | Precomputed hash (preferred — no plaintext in the environment) |
| `DSH_GUARD_TOKENS` | Comma-separated API tokens (`sha256:<hex>` form accepted) |
| `DSH_GUARD_ALLOWLIST` | Comma-separated CIDRs, e.g. `10.0.0.0/8,192.168.1.0/24` |
| `DSH_GUARD_SESSION_SECRET` | Session HMAC secret (default: random per boot → re-login after restarts) |

Generate a password hash:

```bash
npx dsh-guard-hash 'your-password'
# or: node standalone/hash-password.js 'your-password'
# → scrypt$16384$8$1$<salt>$<hash> for DSH_GUARD_PASSWORD_HASH
```

Token hashing (store hashes instead of plaintext):

```bash
printf 'my-secret-token' | sha256sum   # → DSH_GUARD_TOKENS='sha256:<hex>'
```

Row-level config in `cordis.patch.yml` (`guard:` object; environment variables win):
see `GuardConfigSchema` at the top of `standalone/guard.js` — `mode`, `behindProxy`,
`allowLoopback`, `maxFailedAttempts`, `lockoutSeconds`, `sessionTtlSeconds`,
`publicPaths`, `cookieSecure`, `hsts`, etc.

## Usage

- **Browser**: unauthenticated navigation redirects to `/auth/login`; a successful
  login sets a 7-day session cookie. Logout: `/auth/logout`. Health check:
  `/auth/status` → `{"authenticated":bool}`.
- **Scripts**:
  ```bash
  curl -H "Authorization: Bearer my-token" http://server:3080/api/...
  curl "http://server:3080/api/...?token=my-token"
  ```

## Public deployment playbook (headless Linux)

1. **SSH tunnel** (zero exposure): `ssh -N -L 3080:127.0.0.1:3080 user@server`
2. **Direct public**: `DSH_GUARD_HOST=0.0.0.0` + credentials. No credentials ⇒ the
   safety lock refuses to boot.
3. **Reverse proxy + TLS** (recommended): bind loopback, terminate TLS at
   Caddy/Nginx — see `docs/`. ⚠️ The safety lock only sees the bind host, so proxy
   deployments **must** configure credentials (`behindProxy: true` + trusted proxies).

systemd example: `docs/dsh-guard.service.example`.

## Security design notes

- **Race-free**: the guard wraps `register`/`registerUpgrade`/`registerFallback`
  synchronously in the `WebServer` constructor, so every route registered by any
  plugin — present or future — is gated. No activation-order dependence, no patches
  to other rows.
- **Stateless sessions**: HMAC-SHA256 cookies (`exp.id.signature`), no storage;
  random per-boot secret by default (restart = re-login), overridable.
- **Password comparison**: scrypt + `timingSafeEqual`, self-describing hash strings.
- **Lockouts keyed by source IP**; rightmost `X-Forwarded-For` from a trusted proxy
  when `behindProxy` is enabled.
- **Audit events**: other plugins can subscribe to `guard/login` and
  `guard/auth-failure` for alerting or coordinated bans.
- **Escape hatch**: `DSH_GUARD_MODE=off` disables everything, including the lock —
  only with informed consent.

## Compatibility

- Peer packages: `@deepseek-ai/dsh-host-webserver`, `@deepseek-ai/cordis`,
  `@deepseek-ai/schemastery` (all shipped with the harness; resolvable through the
  profile's flat `node_modules` fallback — nothing extra to install).
- Target: `@deepseek-ai/dsh` 0.1.0-rc.6.

## Development

```bash
powershell -File test/run-tests.ps1   # end-to-end suite in an isolated $DSH_HOME
```

Covers: login page & password flow, session cookies, tokens (HTTP + WS upgrade),
CIDR allowlist, X-Forwarded-For, lockout, logout, the fail-loud safety lock, and
`--dump-config` composition.

## License

MIT
