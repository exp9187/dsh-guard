/**
 * dsh-guard — authentication & safety-lock guard for the DeepSeek Harness Web GUI.
 *
 * Drop-in, zero-dependency (runtime deps are the harness's own packages) replacement
 * for the `@deepseek-ai/dsh-host-webserver` row in a `dsh` web profile.
 *
 * What it does
 * ------------
 * 1. Gates EVERY HTTP route, the WebSocket upgrade path (/api/*-events), and the
 *    SPA fallback behind authentication — before any harness logic runs.
 * 2. Three composable authentication methods:
 *      - password login page + HMAC-signed session cookie (scrypt hashing)
 *      - static API tokens (plaintext or sha256: prefixed hashes)
 *      - IP allowlist (IPv4/IPv6 CIDR) with loopback allowed by default
 * 3. "Safety lock" invariant: refusing to bind a non-loopback interface with no
 *    credentials configured (fail loud at boot, exit 1).
 * 4. Login brute-force protection: per-IP attempt counting, exponential-grade
 *    lockout, constant-time comparisons.
 * 5. Security response headers, audit logging, and `guard/*` cordis events.
 *
 * Configuration
 * -------------
 * Row config (cordis.patch.yml `guard:` object) provides defaults; `DSH_GUARD_*`
 * process-environment variables override them (secrets belong in the deployment
 * environment — note the harness forbids DSH_* names in .env files on purpose).
 *
 *   DSH_GUARD_MODE            auto | off            (off = complete bypass + no safety lock)
 *   DSH_GUARD_HOST            127.0.0.1 | 0.0.0.0   (overrides the row host)
 *   DSH_GUARD_PORT            0..65535              (overrides the row port)
 *   DSH_GUARD_PASSWORD        plaintext password, hashed with scrypt at boot
 *   DSH_GUARD_PASSWORD_HASH   scrypt$N$r$p$salt$hash  (from dsh-guard-hash)
 *   DSH_GUARD_TOKENS          comma-separated API tokens (sha256:<hex> accepted)
 *   DSH_GUARD_ALLOWLIST       comma-separated CIDRs
 *   DSH_GUARD_SESSION_SECRET  persistent HMAC secret (default: random per boot)
 *
 * Usage (drop-in)
 * ---------------
 * Copy this file into $DSH_HOME/profiles/web/, then add to that profile's
 * cordis.patch.yml (see standalone/install.patch.yml):
 *
 *   - id: webserver
 *     disabled: true
 *   - insert:
 *       - id: guard-webserver
 *         name: './guard.js'
 *         inject: [webStartup]
 *         config:
 *           host: !!js ctx.webStartup.host ?? '127.0.0.1'
 *           port: !!js ctx.webStartup.port ?? 3080
 *
 * @module dsh-guard
 */
import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { Service } from "@deepseek-ai/cordis";
import z from "@deepseek-ai/schemastery";
import { WebServer } from "@deepseek-ai/dsh-host-webserver";

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/** scrypt cost parameters for password hashing (interactive-login grade). */
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };
const SCRYPT_MAXMEM = 256 * 1024 * 1024;
/** Default session lifetime: 7 days. */
const DEFAULT_SESSION_TTL_SECONDS = 604800;
/** Hard cap on login POST bodies. */
const LOGIN_BODY_MAX_BYTES = 65536;
/** Attempt map size above which expired entries are pruned. */
const ATTEMPT_PRUNE_THRESHOLD = 8192;
/** Minimum interval between two login attempts from one IP. */
const DEFAULT_MIN_LOGIN_INTERVAL_MS = 250;
/** How often (per IP) a failed-auth audit line is logged at most. */
const FAILURE_LOG_INTERVAL_MS = 10_000;

/** Config defaults; row config merges over these, env merges over the row. */
const GUARD_DEFAULTS = Object.freeze({
	mode: "auto",
	passwordHash: void 0,
	passwordPlain: void 0,
	tokens: [],
	allowlist: [],
	allowLoopback: true,
	sessionTtlSeconds: DEFAULT_SESSION_TTL_SECONDS,
	sessionSecret: void 0,
	cookieName: "dsh_guard_session",
	cookieSecure: false,
	loginPath: "/auth/login",
	logoutPath: "/auth/logout",
	statusPath: "/auth/status",
	maxFailedAttempts: 10,
	lockoutSeconds: 900,
	minLoginIntervalMs: DEFAULT_MIN_LOGIN_INTERVAL_MS,
	behindProxy: false,
	trustedProxies: ["127.0.0.1", "::1"],
	securityHeaders: true,
	hsts: false,
	publicPaths: [],
	audit: true,
});

const STANDARD_HEADERS = Object.freeze({
	"X-Content-Type-Options": "nosniff",
	"X-Frame-Options": "DENY",
	"Referrer-Policy": "no-referrer",
	"Cache-Control": "no-store",
});

const GUARD_SERVICE_NAME = "dsh-guard";

// ─────────────────────────────────────────────────────────────────────────────
// Config schema (loader-validated row config)
// ─────────────────────────────────────────────────────────────────────────────

export const GuardConfigSchema = z.object({
	mode: z.union([z.const("auto"), z.const("off")]).default("auto"),
	passwordHash: z.string(),
	passwordPlain: z.string(),
	tokens: z.array(z.string()).default([]),
	allowlist: z.array(z.string()).default([]),
	allowLoopback: z.boolean().default(true),
	sessionTtlSeconds: z.natural().default(DEFAULT_SESSION_TTL_SECONDS),
	sessionSecret: z.string(),
	cookieName: z.string().default("dsh_guard_session"),
	cookieSecure: z.boolean().default(false),
	loginPath: z.string().default("/auth/login"),
	logoutPath: z.string().default("/auth/logout"),
	statusPath: z.string().default("/auth/status"),
	maxFailedAttempts: z.natural().default(10),
	lockoutSeconds: z.natural().default(900),
	minLoginIntervalMs: z.natural().default(DEFAULT_MIN_LOGIN_INTERVAL_MS),
	behindProxy: z.boolean().default(false),
	trustedProxies: z.array(z.string()).default(["127.0.0.1", "::1"]),
	securityHeaders: z.boolean().default(true),
	hsts: z.boolean().default(false),
	publicPaths: z.array(z.string()).default([]),
	audit: z.boolean().default(true),
});

// ─────────────────────────────────────────────────────────────────────────────
// Small utilities
// ─────────────────────────────────────────────────────────────────────────────

/** Environment-driven config overrides (highest precedence). */
function envOverrides() {
	const out = {};
	const env = process.env;
	if (env.DSH_GUARD_MODE !== void 0 && env.DSH_GUARD_MODE !== "") out.mode = env.DSH_GUARD_MODE;
	if (env.DSH_GUARD_PASSWORD !== void 0 && env.DSH_GUARD_PASSWORD !== "") out.passwordPlain = env.DSH_GUARD_PASSWORD;
	if (env.DSH_GUARD_PASSWORD_HASH !== void 0 && env.DSH_GUARD_PASSWORD_HASH !== "") out.passwordHash = env.DSH_GUARD_PASSWORD_HASH;
	if (env.DSH_GUARD_TOKENS !== void 0 && env.DSH_GUARD_TOKENS !== "") out.tokens = env.DSH_GUARD_TOKENS.split(",").map((t) => t.trim()).filter(Boolean);
	if (env.DSH_GUARD_ALLOWLIST !== void 0 && env.DSH_GUARD_ALLOWLIST !== "") out.allowlist = env.DSH_GUARD_ALLOWLIST.split(",").map((c) => c.trim()).filter(Boolean);
	if (env.DSH_GUARD_SESSION_SECRET !== void 0 && env.DSH_GUARD_SESSION_SECRET !== "") out.sessionSecret = env.DSH_GUARD_SESSION_SECRET;
	return out;
}

/** Normalize a raw socket address: strip IPv4-mapped IPv6 prefixes. */
function normalizeIp(raw) {
	if (typeof raw !== "string") return "";
	const mapped = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(raw);
	if (mapped !== null) return mapped[1];
	return raw;
}

/** Constant-time string equality (byte-length-safely). */
function safeEqualStr(left, right) {
	const a = Buffer.from(left, "utf8");
	const b = Buffer.from(right, "utf8");
	if (a.length !== b.length) return false;
	return timingSafeEqual(a, b);
}

/** Constant-time lowercase-hex equality (for sha256 token hashes). */
function safeEqualHex(left, right) {
	const a = Buffer.from(left, "hex");
	const b = Buffer.from(right, "hex");
	if (a.length !== b.length) return false;
	return timingSafeEqual(a, b);
}

/** Minimal HTML escaping for login-page messages. */
function escapeHtml(text) {
	return String(text).replace(/[&<>"']/g, (ch) => ({
		"&": "&amp;",
		"<": "&lt;",
		">": "&gt;",
		'"': "&quot;",
		"'": "&#39;",
	}[ch]));
}

function parseCookies(req) {
	const header = req.headers.cookie;
	const out = {};
	if (typeof header !== "string" || header === "") return out;
	for (const part of header.split(";")) {
		const eq = part.indexOf("=");
		if (eq === -1) continue;
		const name = part.slice(0, eq).trim();
		const value = part.slice(eq + 1).trim();
		if (name !== "" && out[name] === void 0) out[name] = value;
	}
	return out;
}

/** Read a request body up to a size cap. */
function readBody(req, maxBytes) {
	return new Promise((resolve, reject) => {
		const chunks = [];
		let size = 0;
		let settled = false;
		req.on("data", (chunk) => {
			if (settled) return;
			size += chunk.length;
			if (size > maxBytes) {
				settled = true;
				req.destroy();
				reject(new Error("request body too large"));
				return;
			}
			chunks.push(chunk);
		});
		req.on("end", () => {
			if (settled) return;
			settled = true;
			resolve(Buffer.concat(chunks).toString("utf8"));
		});
		req.on("error", (err) => {
			if (settled) return;
			settled = true;
			reject(err);
		});
	});
}

/** Extract the `password` field from an urlencoded or JSON login body. */
function extractPassword(req, body) {
	const contentType = String(req.headers["content-type"] ?? "");
	if (contentType.includes("application/json")) {
		try {
			const parsed = JSON.parse(body);
			return typeof parsed === "object" && parsed !== null && typeof parsed.password === "string" ? parsed.password : null;
		} catch {
			return null;
		}
	}
	const params = new URLSearchParams(body);
	return params.has("password") ? params.get("password") : null;
}

/** Only allow same-site relative redirect targets. */
function sanitizeNext(next) {
	if (typeof next === "string" && next.startsWith("/") && !next.startsWith("//") && !next.includes("\\")) return next;
	return "/";
}

// ─────────────────────────────────────────────────────────────────────────────
// Password hashing (scrypt, self-describing hash strings)
// ─────────────────────────────────────────────────────────────────────────────

/** scrypt$N$r$p$saltB64$hashB64 */
export function hashPasswordSync(password) {
	const salt = randomBytes(16);
	const key = scryptSync(password, salt, SCRYPT.keylen, {
		N: SCRYPT.N,
		r: SCRYPT.r,
		p: SCRYPT.p,
		maxmem: SCRYPT_MAXMEM,
	});
	return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("base64")}$${key.toString("base64")}`;
}

/** Verify a password against a scrypt$... hash string. Returns false on any malformed input. */
export function verifyPasswordSync(password, hashString) {
	if (typeof hashString !== "string") return false;
	const parts = hashString.split("$");
	if (parts.length !== 6 || parts[0] !== "scrypt") return false;
	const N = Number(parts[1]);
	const r = Number(parts[2]);
	const p = Number(parts[3]);
	if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p) || N < 2 || (N & (N - 1)) !== 0 || r < 1 || p < 1) return false;
	const salt = Buffer.from(parts[4], "base64");
	const want = Buffer.from(parts[5], "base64");
	if (want.length === 0) return false;
	let got;
	try {
		got = scryptSync(password, salt, want.length, { N, r, p, maxmem: SCRYPT_MAXMEM });
	} catch {
		return false;
	}
	return got.length === want.length && timingSafeEqual(got, want);
}

// ─────────────────────────────────────────────────────────────────────────────
// CIDR matching (IPv4 + IPv6, pure BigInt math, zero dependencies)
// ─────────────────────────────────────────────────────────────────────────────

function ipv4ToBig(text) {
	const parts = text.split(".");
	if (parts.length !== 4) return null;
	let value = 0n;
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return null;
		const octet = Number(part);
		if (octet > 255) return null;
		value = (value << 8n) | BigInt(octet);
	}
	return value;
}

function v4Mask(bits) {
	return bits === 0 ? 0n : (0xFFFFFFFFn << BigInt(32 - bits)) & 0xFFFFFFFFn;
}

function expandV6Groups(text) {
	if (text.includes(".")) return null;
	const halves = text.split("::");
	if (halves.length > 2) return null;
	const left = halves[0] === "" ? [] : halves[0].split(":");
	const right = halves.length === 2 ? (halves[1] === "" ? [] : halves[1].split(":")) : [];
	const missing = 8 - left.length - right.length;
	if (missing < 0) return null;
	const groups = [...left, ...Array(missing).fill("0"), ...right];
	if (groups.length !== 8) return null;
	for (let index = 0; index < 8; index += 1) {
		const group = groups[index];
		if (!/^[0-9a-fA-F]{0,4}$/.test(group)) return null;
		groups[index] = group === "" ? "0" : group;
	}
	return groups;
}

function ipv6ToBig(text) {
	const groups = expandV6Groups(text);
	if (groups === null) return null;
	let value = 0n;
	for (const group of groups) value = (value << 16n) | BigInt(parseInt(group, 16));
	return value;
}

function ipToBig(text) {
	return text.includes(".") ? ipv4ToBig(text) : ipv6ToBig(text);
}

function isLoopback(ip) {
	if (ip.includes(".")) {
		const value = ipv4ToBig(ip);
		return value !== null && (value >> 24n) === 127n;
	}
	return ip === "::1";
}

/**
 * Parse an IPv4 or IPv6 CIDR into { kind, net, mask }. Throws on malformed input —
 * a broken allowlist is a configuration error and must fail loud.
 */
export function parseCidr(text) {
	if (typeof text !== "string" || text === "") throw new Error(`dsh-guard: empty allowlist entry`);
	const slash = text.indexOf("/");
	const addr = slash === -1 ? text : text.slice(0, slash);
	const rawPrefix = slash === -1 ? null : text.slice(slash + 1);
	const prefix = rawPrefix === null ? null : Number(rawPrefix);
	const isMappedV4 = /^::ffff:/i.test(addr);
	if (isMappedV4) {
		const v4 = ipv4ToBig(addr.slice(7));
		if (v4 === null) throw new Error(`dsh-guard: malformed allowlist entry ${JSON.stringify(text)}`);
		const bits = prefix === null ? 32 : prefix - 96;
		if (!Number.isInteger(bits) || bits < 0 || bits > 32) throw new Error(`dsh-guard: invalid prefix in allowlist entry ${JSON.stringify(text)}`);
		return { kind: "v4", net: v4 & v4Mask(bits), mask: v4Mask(bits) };
	}
	if (addr.includes(".")) {
		const v4 = ipv4ToBig(addr);
		if (v4 === null) throw new Error(`dsh-guard: malformed allowlist entry ${JSON.stringify(text)}`);
		const bits = prefix === null ? 32 : prefix;
		if (!Number.isInteger(bits) || bits < 0 || bits > 32) throw new Error(`dsh-guard: invalid prefix in allowlist entry ${JSON.stringify(text)}`);
		return { kind: "v4", net: v4 & v4Mask(bits), mask: v4Mask(bits) };
	}
	const v6 = ipv6ToBig(addr);
	if (v6 === null) throw new Error(`dsh-guard: malformed allowlist entry ${JSON.stringify(text)}`);
	const bits = prefix === null ? 128 : prefix;
	if (!Number.isInteger(bits) || bits < 0 || bits > 128) throw new Error(`dsh-guard: invalid prefix in allowlist entry ${JSON.stringify(text)}`);
	const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(128 - bits);
	return { kind: "v6", net: v6 & mask, mask };
}

// ─────────────────────────────────────────────────────────────────────────────
// Login page
// ─────────────────────────────────────────────────────────────────────────────

function renderLoginPage(cfg, message, next) {
	const errorHtml = message === null ? "" : `<div class="error" role="alert"><svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M12 3.5 21.5 20h-19Z"/><path d="M12 9.5v4.5"/><path d="M12 17.2h.01"/></svg><div>${escapeHtml(message)}</div></div>`;
	return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>DSH Guard · Identity Verification</title>
<style>
  :root {
    --bg: #04070d;
    --panel: #0a1018;
    --line: #1d2b3a;
    --cyan: #38bdf8;
    --cyan-dim: rgba(56, 189, 248, .55);
    --ok: #34d399;
    --warn: #fbbf24;
    --danger: #f87171;
    --text: #e2eef9;
    --dim: #5d7186;
    --mono: ui-monospace, "Cascadia Code", "JetBrains Mono", Consolas, "Courier New", monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    position: relative; overflow: hidden;
    background: var(--bg); color: var(--text);
    font: 15px/1.55 "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  svg { fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; }

  /* ── environment layers ─────────────────────────────────────────────── */
  #grid { position: fixed; left: 0; bottom: 0; width: 100%; height: 62%; display: block; opacity: .8; }
  .noise {
    position: fixed; inset: 0; z-index: 5; pointer-events: none; opacity: .05;
    background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='140' height='140'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='2'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E");
  }
  .scanlines {
    position: fixed; inset: 0; z-index: 6; pointer-events: none; opacity: .5;
    background: repeating-linear-gradient(0deg, rgba(148, 197, 255, .022) 0 1px, transparent 1px 3px);
    animation: flicker 9s steps(1) infinite;
  }
  @keyframes flicker {
    0%, 100% { opacity: .5; } 92% { opacity: .5; } 93% { opacity: .34; } 94% { opacity: .5; } 97% { opacity: .42; } 98% { opacity: .5; }
  }
  .vignette {
    position: fixed; inset: 0; z-index: 7; pointer-events: none;
    background: radial-gradient(ellipse at 50% 42%, transparent 55%, rgba(0, 0, 0, .55) 100%);
  }

  /* ── HUD chrome ─────────────────────────────────────────────────────── */
  .hud-top, .hud-bottom {
    position: fixed; left: 0; right: 0; z-index: 20;
    display: flex; align-items: center; justify-content: space-between;
    padding: 12px 22px; font-family: var(--mono); font-size: 11px; letter-spacing: .14em;
    color: var(--dim); text-transform: uppercase;
    background: linear-gradient(180deg, rgba(10, 16, 24, .9), rgba(10, 16, 24, 0));
  }
  .hud-top { top: 0; border-bottom: 1px solid rgba(29, 43, 58, .7); }
  .hud-bottom { bottom: 0; border-top: 1px solid rgba(29, 43, 58, .7); }
  .hud-top::after {
    content: ""; position: absolute; left: 22px; right: 22px; bottom: -1px; height: 1px;
    background: linear-gradient(90deg, transparent, var(--cyan-dim), transparent); opacity: .5;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand .mark { color: var(--cyan); filter: drop-shadow(0 0 6px rgba(56, 189, 248, .5)); }
  .brand-name { font-size: 14px; font-weight: 700; letter-spacing: .34em; color: var(--text); }
  .brand-sub { color: #41566c; font-size: 9.5px; letter-spacing: .2em; margin-top: 2px; }
  .hud-status { display: flex; align-items: center; gap: 10px; }
  .led { width: 7px; height: 7px; border-radius: 50%; background: var(--ok); box-shadow: 0 0 8px rgba(52, 211, 153, .9); }
  .led.pulse { animation: ledpulse 2.2s ease-in-out infinite; }
  .led.amber { background: var(--warn); box-shadow: 0 0 8px rgba(251, 191, 36, .8); }
  @keyframes ledpulse { 50% { opacity: .35; } }
  .clock { color: #8fa8c0; min-width: 86px; text-align: right; }

  /* ── floating geometry (3D depth layers) ────────────────────────────── */
  .deco { position: fixed; z-index: 1; pointer-events: none; will-change: transform; }
  .deco-core { display: block; animation: float 9s ease-in-out infinite; }
  .deco .d2 { animation-duration: 13s; animation-delay: -4s; }
  .deco-1 { right: 9vw; top: 16vh; color: rgba(56, 189, 248, .20); }
  .deco-2 { left: 7vw; bottom: 20vh; color: rgba(52, 211, 153, .13); }
  .deco-3 { right: 16vw; bottom: 9vh; color: rgba(56, 189, 248, .10); }
  @keyframes float {
    0%, 100% { transform: translateY(0) rotate(0deg); }
    50% { transform: translateY(-16px) rotate(3deg); }
  }

  /* ── radar ──────────────────────────────────────────────────────────── */
  .radar {
    position: fixed; left: 5vw; bottom: 13vh; width: 170px; height: 170px; z-index: 1;
    border-radius: 50%; opacity: .5; pointer-events: none;
    border: 1px solid rgba(56, 189, 248, .16);
    background:
      linear-gradient(rgba(56, 189, 248, .10) 1px, transparent 1px) center / 100% 1px no-repeat,
      linear-gradient(90deg, rgba(56, 189, 248, .10) 1px, transparent 1px) center / 1px 100% no-repeat;
  }
  .radar::before {
    content: ""; position: absolute; inset: 0; border-radius: 50%;
    background: conic-gradient(from 0deg, rgba(56, 189, 248, .30), transparent 16%, transparent 100%);
    -webkit-mask: radial-gradient(circle, transparent 0 11%, #000 11.5%);
    mask: radial-gradient(circle, transparent 0 11%, #000 11.5%);
    animation: sweep 4.6s linear infinite;
  }
  .radar::after {
    content: ""; position: absolute; inset: 26%; border-radius: 50%;
    border: 1px solid rgba(56, 189, 248, .22);
    box-shadow: 0 0 0 21px rgba(56, 189, 248, .05), 0 0 0 42px rgba(56, 189, 248, .03);
  }
  @keyframes sweep { to { transform: rotate(360deg); } }

  /* ── stage & panel (3D) ─────────────────────────────────────────────── */
  .stage {
    position: relative; z-index: 10; height: 100vh;
    display: grid; place-items: center; perspective: 1400px;
    padding: 70px 20px 60px;
  }
  .panel {
    position: relative; width: min(430px, 94vw);
    padding: 36px 32px 22px;
    background:
      linear-gradient(160deg, rgba(17, 26, 38, .97), rgba(6, 10, 16, .98));
    border: 1px solid var(--line);
    box-shadow:
      0 60px 120px rgba(0, 0, 0, .65),
      0 0 0 1px rgba(56, 189, 248, .05),
      inset 0 0 80px rgba(56, 189, 248, .028);
    transform: rotateX(7deg) rotateY(-5deg);
    transform-style: preserve-3d;
    animation: boot .7s cubic-bezier(.18, .9, .3, 1.12) both;
  }
  @keyframes boot {
    from { opacity: 0; transform: rotateX(18deg) rotateY(9deg) translateY(30px) scale(.955); filter: blur(7px); }
  }
  .panel::before {
    content: ""; position: absolute; top: -1px; left: 12%; right: 12%; height: 1px;
    background: linear-gradient(90deg, transparent, var(--cyan), transparent); opacity: .65;
  }
  .panel::after {
    content: ""; position: absolute; inset: 0; pointer-events: none;
    background: linear-gradient(115deg, rgba(56, 189, 248, .05), transparent 28%, transparent 72%, rgba(56, 189, 248, .035));
  }
  .corner { position: absolute; width: 16px; height: 16px; border: 1.5px solid var(--cyan-dim); opacity: .8; }
  .corner.tl { top: -1px; left: -1px; border-right: 0; border-bottom: 0; }
  .corner.tr { top: -1px; right: -1px; border-left: 0; border-bottom: 0; }
  .corner.bl { bottom: -1px; left: -1px; border-right: 0; border-top: 0; }
  .corner.br { bottom: -1px; right: -1px; border-left: 0; border-top: 0; }

  .panel-head { display: flex; gap: 14px; align-items: flex-start; margin-bottom: 26px; }
  .panel-head .icon {
    flex: 0 0 auto; width: 46px; height: 46px; display: grid; place-items: center;
    color: var(--cyan); border: 1px solid rgba(56, 189, 248, .35);
    background: rgba(56, 189, 248, .05);
    box-shadow: inset 0 0 18px rgba(56, 189, 248, .08), 0 0 14px rgba(56, 189, 248, .12);
    position: relative;
  }
  .panel-head .icon::after {
    content: ""; position: absolute; inset: -1px; pointer-events: none;
    border: 1px solid transparent; border-top-color: rgba(56, 189, 248, .8); border-right-color: rgba(56, 189, 248, .35);
  }
  .panel-head h1 { font-size: 19px; font-weight: 700; letter-spacing: .22em; }
  .panel-head p { margin-top: 3px; font-size: 12px; color: var(--dim); letter-spacing: .04em; }

  .field-label {
    display: flex; justify-content: space-between; align-items: baseline;
    font-family: var(--mono); font-size: 10.5px; letter-spacing: .18em; text-transform: uppercase;
    color: #8fa8c0; margin: 0 2px 8px;
  }
  .field-label .zh { color: #55687d; letter-spacing: .08em; }
  .field {
    display: flex; align-items: center; gap: 2px;
    background: rgba(3, 6, 11, .9); border: 1px solid var(--line);
    transition: border-color .18s, box-shadow .18s;
  }
  .field:focus-within { border-color: rgba(56, 189, 248, .7); box-shadow: 0 0 0 1px rgba(56, 189, 248, .18), 0 0 22px rgba(56, 189, 248, .12); }
  .prompt { padding-left: 13px; color: var(--cyan); font-family: var(--mono); font-size: 15px; user-select: none; }
  .field input {
    flex: 1; min-width: 0; border: 0; outline: 0; background: transparent;
    padding: 13px 10px 13px 6px; color: var(--text);
    font: 15px/1 var(--mono); letter-spacing: .12em; caret-color: var(--cyan);
  }
  .field input::placeholder { color: #31465c; letter-spacing: .06em; }
  .toggle {
    border: 0; background: transparent; padding: 12px 13px; cursor: pointer;
    color: #46617b; display: grid; place-items: center;
  }
  .toggle:hover, .toggle.on { color: var(--cyan); }
  .toggle .eye-off { display: none; }
  .toggle.on .eye { display: none; }
  .toggle.on .eye-off { display: block; }

  .authorize {
    position: relative; width: 100%; margin-top: 20px; padding: 14px 16px;
    display: flex; align-items: center; justify-content: center; gap: 10px;
    border: 0; cursor: pointer;
    font: 700 13px/1 var(--mono); letter-spacing: .3em; text-transform: uppercase;
    color: #7ff0c3;
    background: linear-gradient(180deg, #0c211a, #071410);
    clip-path: polygon(12px 0, 100% 0, 100% calc(100% - 12px), calc(100% - 12px) 100%, 0 100%, 0 12px);
    transition: filter .15s, color .15s;
  }
  .authorize .zh { font: 600 12px/1 "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; letter-spacing: .2em; color: #5aa98a; }
  .authorize:hover { filter: brightness(1.35) drop-shadow(0 0 14px rgba(52, 211, 153, .35)); }
  .authorize:active { transform: translateY(1px); filter: brightness(1.1); }

  .error {
    margin-top: 16px; display: flex; gap: 10px; align-items: flex-start;
    padding: 10px 12px; border-left: 3px solid var(--danger);
    background: rgba(248, 113, 113, .07);
    color: #fda4a4; font-size: 12.5px;
    animation: errin .28s ease-out both;
  }
  .error svg { margin-top: 2px; color: var(--danger); }
  @keyframes errin { from { opacity: 0; transform: translateX(-8px); } }

  .panel-foot {
    margin-top: 20px; padding-top: 12px; border-top: 1px dashed var(--line);
    display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    font-family: var(--mono); font-size: 9.5px; letter-spacing: .14em; color: #41566c;
  }
  .panel-foot .challenge { color: #6d88a2; }

  .cursor { display: inline-block; width: 7px; animation: blink 1.1s steps(1) infinite; }
  @keyframes blink { 50% { opacity: 0; } }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
    #grid, .radar, .deco { display: none; }
    .panel { transform: none; }
  }
  @media (max-width: 680px) {
    .radar, .deco-1, .deco-3 { display: none; }
    .hud-status .led, .hud-status .led + * { display: none; }
    .hud-status .clock { display: inline; }
    .panel { transform: none; padding: 30px 22px 18px; }
    .panel-head h1 { font-size: 16px; }
  }
</style>
</head>
<body>
<canvas id="grid" aria-hidden="true"></canvas>
<div class="noise" aria-hidden="true"></div>
<div class="scanlines" aria-hidden="true"></div>
<div class="vignette" aria-hidden="true"></div>

<header class="hud-top">
  <div class="brand">
    <svg class="mark" viewBox="0 0 24 24" width="30" height="30" aria-hidden="true">
      <path d="M12 2.5 20 5.5v5.8c0 5-3.6 8.6-8 10.2-4.4-1.6-8-5.2-8-10.2V5.5Z"/>
      <circle cx="12" cy="10.4" r="2.1"/>
      <path d="M12 12.5v3.2"/>
    </svg>
    <div>
      <div class="brand-name">DSH GUARD</div>
      <div class="brand-sub">DeepSeek Harness · Access Control Gateway</div>
    </div>
  </div>
  <div class="hud-status">
    <span class="led pulse" aria-hidden="true"></span><span>SYS.OPERATIONAL</span>
    <span class="led amber" aria-hidden="true"></span><span>CHANNEL.SECURED</span>
    <span class="clock" id="clock" aria-label="UTC clock">--:--:-- UTC</span>
  </div>
</header>

<div class="deco deco-1" data-depth="60" aria-hidden="true">
  <svg class="deco-core" width="90" height="104" viewBox="0 0 24 28"><path d="M12 1.5 21.5 7v14L12 26.5 2.5 21V7Z"/></svg>
</div>
<div class="deco deco-2" data-depth="120" aria-hidden="true">
  <svg class="deco-core d2" width="150" height="173" viewBox="0 0 24 28"><path d="M12 1.5 21.5 7v14L12 26.5 2.5 21V7Z"/></svg>
</div>
<div class="deco deco-3" data-depth="90" aria-hidden="true">
  <svg class="deco-core" width="60" height="60" viewBox="0 0 24 24"><path d="M12 2 21 7v10l-9 5-9-5V7Z"/></svg>
</div>
<div class="radar" aria-hidden="true"></div>

<main class="stage">
  <div class="panel" id="panel">
    <span class="corner tl" aria-hidden="true"></span><span class="corner tr" aria-hidden="true"></span>
    <span class="corner bl" aria-hidden="true"></span><span class="corner br" aria-hidden="true"></span>

    <div class="panel-head">
      <div class="icon">
        <svg viewBox="0 0 24 24" width="23" height="23" aria-hidden="true">
          <rect x="5" y="10.5" width="14" height="10" rx="1.5"/>
          <path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>
          <circle cx="12" cy="15.5" r="1.4"/>
        </svg>
      </div>
      <div>
        <h1>IDENTITY VERIFICATION</h1>
        <p>身份验证 · 此实例受访问控制保护，请输入授权密码</p>
      </div>
    </div>

    <form method="POST" action="${escapeHtml(cfg.loginPath)}" autocomplete="off">
      ${next === "/" ? "" : `<input type="hidden" name="next" value="${escapeHtml(next)}">`}
      <label class="field-label" for="password">Access Password <span class="zh">访问密码</span></label>
      <div class="field">
        <span class="prompt" aria-hidden="true">&gt;</span>
        <input id="password" type="password" name="password" autofocus required autocomplete="current-password" placeholder="················">
        <button type="button" class="toggle" id="toggle" aria-label="显示密码" title="显示密码">
          <svg class="eye" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12Z"/><circle cx="12" cy="12" r="2.6"/></svg>
          <svg class="eye-off" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path d="m4 4 16 16"/><path d="M9.9 5.2A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17.4 17.4 0 0 1-3.2 4.1M6.6 6.6A17 17 0 0 0 2 12s3.5 7 10 7c1.6 0 3-.4 4.3-1.1"/><path d="M10.5 10.5a2.6 2.6 0 0 0 3.5 3.5"/></svg>
        </button>
      </div>
      ${errorHtml}
      <button type="submit" class="authorize">
        <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true"><circle cx="8.2" cy="15.2" r="3.6"/><path d="m11 12 8.6-8.6M16.4 6.4l2.4 2.4M13.6 9.2l2 2"/></svg>
        <span>Authorize</span><span class="zh">授权访问</span>
      </button>
    </form>

    <div class="panel-foot">
      <span>SESSION.TTL 7D · LOCKOUT 10×15M</span>
      <span>CHALLENGE <span class="challenge" id="challenge">············</span></span>
    </div>
  </div>
</main>

<footer class="hud-bottom">
  <span>Unauthorized access is prohibited and logged <span class="cursor">▊</span></span>
  <span>dsh-guard v1.0.0</span>
</footer>

<script>
(function () {
  // ── 3D parallax: panel tilt + depth-layered geometry ────────────────────
  var panel = document.getElementById('panel');
  var decos = document.querySelectorAll('[data-depth]');
  addEventListener('pointermove', function (e) {
    var x = e.clientX / innerWidth - 0.5;
    var y = e.clientY / innerHeight - 0.5;
    panel.style.transform = 'rotateX(' + (7 - y * 9).toFixed(2) + 'deg) rotateY(' + (-5 + x * 11).toFixed(2) + 'deg)';
    for (var i = 0; i < decos.length; i++) {
      var d = Number(decos[i].getAttribute('data-depth'));
      decos[i].style.transform = 'translate3d(' + (-x * d).toFixed(1) + 'px,' + (-y * d).toFixed(1) + 'px,0)';
    }
  });

  // ── UTC clock ───────────────────────────────────────────────────────────
  var clock = document.getElementById('clock');
  function tick() {
    var d = new Date();
    clock.textContent =
      ('0' + d.getUTCHours()).slice(-2) + ':' +
      ('0' + d.getUTCMinutes()).slice(-2) + ':' +
      ('0' + d.getUTCSeconds()).slice(-2) + ' UTC';
  }
  tick(); setInterval(tick, 1000);

  // ── perspective wireframe floor ─────────────────────────────────────────
  var cv = document.getElementById('grid');
  var g = cv.getContext('2d');
  var t = 0;
  function fit() { cv.width = innerWidth; cv.height = Math.floor(innerHeight * 0.62); }
  fit(); addEventListener('resize', fit);
  (function loop() {
    t += 0.0042;
    g.clearRect(0, 0, cv.width, cv.height);
    var horizon = cv.height * 0.16, vp = cv.width / 2;
    g.lineWidth = 1;
    for (var i = -14; i <= 14; i++) {
      var x = vp + i * (cv.width / 28);
      g.strokeStyle = 'rgba(64,180,255,0.09)';
      g.beginPath(); g.moveTo(vp + (x - vp) * 0.10, horizon); g.lineTo(x, cv.height); g.stroke();
    }
    for (var k = 0; k < 16; k++) {
      var z = ((k / 16) + t) % 1;
      var y = horizon + Math.pow(z, 2.1) * (cv.height - horizon);
      g.strokeStyle = 'rgba(64,180,255,' + (0.02 + z * 0.13).toFixed(3) + ')';
      g.beginPath(); g.moveTo(0, y); g.lineTo(cv.width, y); g.stroke();
    }
    requestAnimationFrame(loop);
  })();

  // ── session challenge (cosmetic readout) ────────────────────────────────
  var ch = document.getElementById('challenge');
  var bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  var s = '';
  for (var i = 0; i < bytes.length; i++) s += ('0' + bytes[i].toString(16)).slice(-2);
  ch.textContent = s.toUpperCase();

  // ── password visibility toggle ──────────────────────────────────────────
  var pw = document.getElementById('password');
  var tg = document.getElementById('toggle');
  tg.addEventListener('click', function () {
    var show = pw.type === 'password';
    pw.type = show ? 'text' : 'password';
    tg.classList.toggle('on', show);
    tg.setAttribute('aria-label', show ? '隐藏密码' : '显示密码');
    pw.focus();
  });
})();
</script>
</body>
</html>`;
}

// ─────────────────────────────────────────────────────────────────────────────
// GuardState — credentials, sessions, allowlist, rate limiting
// ─────────────────────────────────────────────────────────────────────────────

export class GuardState {
	constructor(rawConfig, logger) {
		this.logger = logger;
		const env = envOverrides();
		const cfg = { ...GUARD_DEFAULTS, ...(rawConfig ?? {}), ...env };
		if (cfg.mode !== "auto" && cfg.mode !== "off") throw new Error(`dsh-guard: invalid mode ${JSON.stringify(cfg.mode)} (expected "auto" or "off")`);
		for (const key of ["loginPath", "logoutPath", "statusPath"]) {
			if (typeof cfg[key] !== "string" || !cfg[key].startsWith("/")) throw new Error(`dsh-guard: ${key} must be an absolute path, got ${JSON.stringify(cfg[key])}`);
		}
		for (const path of cfg.publicPaths) {
			if (typeof path !== "string" || !path.startsWith("/")) throw new Error(`dsh-guard: publicPaths entries must be absolute paths, got ${JSON.stringify(path)}`);
			if (path === "/api" || path.startsWith("/api/")) throw new Error(`dsh-guard: publicPaths must not expose /api (gateway RCE surface), got ${JSON.stringify(path)}`);
		}
		if (!Number.isInteger(cfg.maxFailedAttempts) || cfg.maxFailedAttempts < 1) throw new Error("dsh-guard: maxFailedAttempts must be a positive integer");
		if (!Number.isInteger(cfg.lockoutSeconds) || cfg.lockoutSeconds < 1) throw new Error("dsh-guard: lockoutSeconds must be a positive integer");
		if (!Number.isInteger(cfg.sessionTtlSeconds) || cfg.sessionTtlSeconds < 1) throw new Error("dsh-guard: sessionTtlSeconds must be a positive integer");
		this.cfg = cfg;

		// Credentials
		this.passwordHash = cfg.passwordHash ?? void 0;
		if (this.passwordHash !== void 0 && typeof this.passwordHash !== "string") throw new Error("dsh-guard: passwordHash must be a string");
		if (cfg.passwordPlain !== void 0 && cfg.passwordPlain !== "") {
			this.passwordHash = hashPasswordSync(cfg.passwordPlain);
			this.logger?.info(`${GUARD_SERVICE_NAME}: password derived from the configured plaintext secret at boot (precompute a hash with dsh-guard-hash and switch to passwordHash to avoid plaintext in the environment)`);
		}
		this.passwordEnabled = this.passwordHash !== void 0 && this.passwordHash !== "";
		if (this.passwordEnabled && !/^scrypt\$/.test(this.passwordHash)) throw new Error("dsh-guard: passwordHash must be a scrypt$... hash string (generate one with dsh-guard-hash)");
		this.tokens = Array.isArray(cfg.tokens) ? cfg.tokens.map(String) : [];
		this.allowlistEntries = (Array.isArray(cfg.allowlist) ? cfg.allowlist : []).map(parseCidr);
		this.allowLoopback = cfg.allowLoopback === true;
		this.proxyIps = Array.isArray(cfg.trustedProxies) ? cfg.trustedProxies.map((entry) => normalizeIp(entry)) : [];
		this.behindProxy = cfg.behindProxy === true;

		// Sessions
		this.secret = typeof cfg.sessionSecret === "string" && cfg.sessionSecret !== "" ? cfg.sessionSecret : randomBytes(32).toString("base64url");
		this.sessionTtlSeconds = cfg.sessionTtlSeconds;

		// Rate limiting state
		this.attempts = new Map(); // ip -> { fails, lockedUntil, lastAttempt, lastLog }
	}

	hasCredentials() {
		return this.passwordEnabled || this.tokens.length > 0 || this.allowlistEntries.length > 0;
	}

	describeMethods() {
		const parts = [];
		if (this.passwordEnabled) parts.push("password");
		if (this.tokens.length > 0) parts.push(`${this.tokens.length} token(s)`);
		if (this.allowlistEntries.length > 0) parts.push(`${this.allowlistEntries.length} allowlist CIDR(s)`);
		if (this.allowLoopback) parts.push("loopback");
		return parts.length > 0 ? parts.join(", ") : "none";
	}

	/** Resolve the effective client IP, honoring trusted reverse proxies. */
	clientIp(req) {
		let ip = normalizeIp(req.socket?.remoteAddress ?? "");
		if (this.behindProxy && this.proxyIps.includes(ip)) {
			const xff = req.headers["x-forwarded-for"];
			if (typeof xff === "string" && xff !== "") {
				const parts = xff.split(",").map((entry) => normalizeIp(entry.trim())).filter(Boolean);
				if (parts.length > 0) ip = parts[parts.length - 1];
			}
		}
		return ip;
	}

	/** Whether this IP is exempt from authentication (loopback / allowlist). */
	isExempt(ip) {
		if (ip === "") return false;
		if (this.allowLoopback && isLoopback(ip)) return true;
		const asBig = ipToBig(ip);
		if (asBig === null) return false;
		const isV4 = ip.includes(".");
		for (const entry of this.allowlistEntries) {
			if (entry.kind === "v4" && isV4 && (asBig & entry.mask) === entry.net) return true;
			if (entry.kind === "v6" && !isV4 && (asBig & entry.mask) === entry.net) return true;
		}
		return false;
	}

	// ── sessions ──────────────────────────────────────────────────────────────

	createSession() {
		const id = randomBytes(16).toString("base64url");
		const exp = Math.floor(Date.now() / 1000) + this.sessionTtlSeconds;
		const payload = `${exp}.${id}`;
		const sig = createHmac("sha256", this.secret).update(payload).digest("base64url");
		return `${payload}.${sig}`;
	}

	checkSession(value) {
		if (typeof value !== "string") return false;
		const firstDot = value.indexOf(".");
		const lastDot = value.lastIndexOf(".");
		if (firstDot === -1 || lastDot === firstDot) return false;
		const payload = value.slice(0, lastDot);
		const sig = value.slice(lastDot + 1);
		const expected = createHmac("sha256", this.secret).update(payload).digest("base64url");
		if (sig.length !== expected.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return false;
		const exp = Number(payload.slice(0, firstDot));
		return Number.isFinite(exp) && exp > Math.floor(Date.now() / 1000);
	}

	// ── tokens ────────────────────────────────────────────────────────────────

	verifyToken(token) {
		if (typeof token !== "string" || token === "") return false;
		for (const entry of this.tokens) {
			if (entry.startsWith("sha256:")) {
				const want = entry.slice(7).toLowerCase();
				if (!/^[0-9a-f]{64}$/.test(want)) continue;
				const got = createHash("sha256").update(token).digest("hex");
				if (safeEqualHex(got, want)) return true;
			} else if (safeEqualStr(token, entry)) {
				return true;
			}
		}
		return false;
	}

	// ── rate limiting ─────────────────────────────────────────────────────────

	loginGate(ip) {
		const entry = this.attempts.get(ip);
		if (entry === void 0) return { ok: true };
		const now = Date.now();
		if (entry.lockedUntil > now) return { ok: false, reason: "locked", retryAfterSeconds: Math.max(1, Math.ceil((entry.lockedUntil - now) / 1000)) };
		if (now - entry.lastAttempt < this.cfg.minLoginIntervalMs) return { ok: false, reason: "too-many-requests", retryAfterSeconds: 1 };
		return { ok: true };
	}

	recordFailure(ip) {
		const now = Date.now();
		let entry = this.attempts.get(ip);
		if (entry === void 0) {
			entry = { fails: 0, lockedUntil: 0, lastAttempt: 0, lastLog: 0 };
			this.attempts.set(ip, entry);
		}
		entry.fails += 1;
		entry.lastAttempt = now;
		let locked = false;
		if (entry.fails >= this.cfg.maxFailedAttempts) {
			entry.lockedUntil = now + this.cfg.lockoutSeconds * 1000;
			entry.fails = 0;
			locked = true;
		}
		this._prune(now);
		return { locked };
	}

	clearFailures(ip) {
		this.attempts.delete(ip);
	}

	_prune(now) {
		if (this.attempts.size < ATTEMPT_PRUNE_THRESHOLD) return;
		for (const [ip, entry] of this.attempts) {
			if (entry.lockedUntil <= now && now - entry.lastAttempt > 3_600_000) this.attempts.delete(ip);
		}
	}

	// ── combined verdict ──────────────────────────────────────────────────────

	/** Full request authorization: allowlist → session → token → mode-off. */
	authorize(req) {
		const ip = this.clientIp(req);
		if (this.isExempt(ip)) return { ok: true, method: "allowlist", ip };
		const cookies = parseCookies(req);
		const session = cookies[this.cfg.cookieName];
		if (this.checkSession(session)) return { ok: true, method: "session", ip };
		const token = this._bearerToken(req) ?? this._queryToken(req);
		if (this.verifyToken(token)) return { ok: true, method: "token", ip };
		if (this.cfg.mode === "off") return { ok: true, method: "mode-off", ip };
		return { ok: false, reason: "unauthorized", ip };
	}

	_bearerToken(req) {
		const header = req.headers.authorization;
		if (typeof header !== "string") return null;
		const match = /^Bearer\s+(.+)$/i.exec(header.trim());
		return match === null ? null : match[1].trim();
	}

	_queryToken(req) {
		try {
			const url = new URL(req.url ?? "/", "http://x");
			return url.searchParams.get("token");
		} catch {
			return null;
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// GuardedWebServer — drop-in replacement for the webserver row
// ─────────────────────────────────────────────────────────────────────────────

export class GuardedWebServer extends WebServer {
	static Config = z.object({
		host: z.union([z.const("127.0.0.1"), z.const("0.0.0.0")]).required(),
		port: z.natural().max(65535).required(),
		guard: GuardConfigSchema.default({}),
	});

	constructor(ctx, config) {
		super(ctx, "webServer");
		this.config = { ...config };
		// Environment-level bind overrides for headless deployments.
		if (process.env.DSH_GUARD_HOST !== void 0 && process.env.DSH_GUARD_HOST !== "") {
			const host = process.env.DSH_GUARD_HOST;
			if (host !== "127.0.0.1" && host !== "0.0.0.0" && host !== "localhost" && host !== "::1") throw new Error(`dsh-guard: DSH_GUARD_HOST must be 127.0.0.1 or 0.0.0.0, got ${JSON.stringify(host)}`);
			this.config.host = host === "localhost" ? "127.0.0.1" : host === "::1" ? "127.0.0.1" : host;
		}
		if (process.env.DSH_GUARD_PORT !== void 0 && process.env.DSH_GUARD_PORT !== "") {
			const port = Number(process.env.DSH_GUARD_PORT);
			if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`dsh-guard: DSH_GUARD_PORT must be an integer 0-65535, got ${JSON.stringify(process.env.DSH_GUARD_PORT)}`);
			this.config.port = port;
		}
		this.guard = new GuardState(this.config.guard, ctx.logger);
		this._publicPaths = new Set([this.guard.cfg.loginPath, this.guard.cfg.logoutPath, this.guard.cfg.statusPath, ...this.guard.cfg.publicPaths]);
		// Wrap the registration surface BEFORE any consumer plugin can register a
		// route: this constructor completes synchronously with service provision, so
		// every later registration — including ones from plugins this package has
		// never heard of — is gated. No activation-order race exists.
		this._wrapRegistrations();
		this._registerAuthRoutes();
	}

	async [Service.init]() {
		const exposed = this.config.host === "0.0.0.0";
		if (exposed && this.guard.cfg.mode !== "off" && !this.guard.hasCredentials()) {
			throw new Error(`${GUARD_SERVICE_NAME}: safety lock — binding ${this.config.host}:${this.config.port} exposes the harness (remote code execution surface) to the network, but no authentication is configured. Configure DSH_GUARD_PASSWORD / DSH_GUARD_PASSWORD_HASH / DSH_GUARD_TOKENS / DSH_GUARD_ALLOWLIST (or a guard config in the profile), or set DSH_GUARD_MODE=off to accept the risk.`);
		}
		await super[Service.init]();
		this.ctx.logger.info(`${GUARD_SERVICE_NAME}: guarding ${this.config.host}:${this.port} — auth: ${this.guard.describeMethods()}${exposed ? " (network-exposed, auth REQUIRED)" : " (loopback)"}${this.guard.cfg.mode === "off" ? " — MODE OFF, NO PROTECTION" : ""}`);
	}

	// ── registration wrapping ─────────────────────────────────────────────────

	_wrapRegistrations() {
		const raw = {
			register: this.register.bind(this),
			registerUpgrade: this.registerUpgrade.bind(this),
			registerFallback: this.registerFallback.bind(this),
		};
		this.register = (route) => raw.register({ ...route, handler: (req, res) => this._guardedHttp(route.handler, req, res) });
		this.registerUpgrade = (route) => raw.registerUpgrade({ ...route, handler: (req, socket, head) => this._guardedUpgrade(route.handler, req, socket, head) });
		this.registerFallback = (handler) => raw.registerFallback((req, res) => this._guardedHttp(handler, req, res));
		this._raw = raw;
	}

	_registerAuthRoutes() {
		const { loginPath, logoutPath, statusPath } = this.guard.cfg;
		this._raw.register({ kind: "exact", path: loginPath, handler: (req, res) => void this._handleLogin(req, res) });
		this._raw.register({ kind: "exact", path: logoutPath, handler: (req, res) => void this._handleLogout(req, res) });
		this._raw.register({ kind: "exact", path: statusPath, handler: (req, res) => void this._handleStatus(req, res) });
	}

	// ── request gates ─────────────────────────────────────────────────────────

	_applySecurityHeaders(res) {
		if (this.guard.cfg.securityHeaders === false) return;
		for (const [name, value] of Object.entries(STANDARD_HEADERS)) res.setHeader(name, value);
		if (this.guard.cfg.hsts) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
	}

	_guardedHttp(handler, req, res) {
		this._applySecurityHeaders(res);
		let path;
		try {
			path = new URL(req.url ?? "/", "http://x").pathname;
		} catch {
			res.writeHead(400);
			res.end();
			return;
		}
		if (this._publicPaths.has(path)) return handler(req, res);
		const verdict = this.guard.authorize(req);
		if (verdict.ok) return handler(req, res);
		this._auditFailure(req, verdict, path);
		// API surface always answers JSON so scripts get a clean 401; browser
		// navigation (GET/HEAD elsewhere) is redirected to the login page.
		if (path === "/api" || path.startsWith("/api/")) {
			res.writeHead(401, { "content-type": "application/json; charset=utf-8" });
			res.end(JSON.stringify({ error: "unauthorized" }));
			return;
		}
		if (req.method === "GET" || req.method === "HEAD") {
			res.writeHead(302, { location: this.guard.cfg.loginPath });
			res.end();
			return;
		}
		res.writeHead(401, { "content-type": "application/json; charset=utf-8" });
		res.end(JSON.stringify({ error: "unauthorized" }));
	}

	_guardedUpgrade(handler, req, socket, head) {
		const verdict = this.guard.authorize(req);
		if (verdict.ok) return handler(req, socket, head);
		this._auditFailure(req, verdict, "upgrade");
		// Reject the upgrade with a body-less 401: socket.end() flushes the
		// response before closing (write+destroy would strand the bytes), and
		// upgrade clients (ws) treat any body after a `Connection: close`
		// handshake rejection as a parse error, so send neither.
		socket.end([
			"HTTP/1.1 401 Unauthorized",
			"Content-Type: application/json; charset=utf-8",
			"Content-Length: 0",
			"",
			""
		].join("\r\n"));
	}

	// ── auth endpoints ────────────────────────────────────────────────────────

	async _handleLogin(req, res) {
		const ip = this.guard.clientIp(req);
		if (!this.guard.passwordEnabled) {
			res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
			res.end("password authentication is not enabled");
			return;
		}
		if (req.method === "GET" || req.method === "HEAD") {
			let next = "/";
			try {
				const value = new URL(req.url ?? "/", "http://x").searchParams.get("next");
				if (value !== null) next = sanitizeNext(value);
			} catch {}
			res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
			res.end(renderLoginPage(this.guard.cfg, null, next));
			return;
		}
		if (req.method !== "POST") {
			res.writeHead(405, { allow: "GET, POST", "content-type": "text/plain; charset=utf-8" });
			res.end("method not allowed");
			return;
		}
		const gate = this.guard.loginGate(ip);
		if (!gate.ok) {
			const message = gate.reason === "locked" ? `尝试次数过多，账户已锁定 ${gate.retryAfterSeconds} 秒 / Too many attempts — locked for ${gate.retryAfterSeconds}s` : "请求过于频繁，请稍后再试 / Too many requests, slow down";
			res.writeHead(429, { "content-type": "text/html; charset=utf-8", "retry-after": String(gate.retryAfterSeconds) });
			res.end(renderLoginPage(this.guard.cfg, message, "/"));
			return;
		}
		let body;
		try {
			body = await readBody(req, LOGIN_BODY_MAX_BYTES);
		} catch {
			res.writeHead(400, { "content-type": "text/html; charset=utf-8" });
			res.end(renderLoginPage(this.guard.cfg, "请求无效 / Bad request", "/"));
			return;
		}
		const password = extractPassword(req, body);
		const next = sanitizeNext(extractNext(req, body));
		if (typeof password !== "string" || password === "") {
			this.guard.recordFailure(ip);
			this._auditLogin(ip, false, "empty");
			res.writeHead(400, { "content-type": "text/html; charset=utf-8" });
			res.end(renderLoginPage(this.guard.cfg, "请输入密码 / Password required", next));
			return;
		}
		if (this.guard.passwordEnabled && verifyPasswordSync(password, this.guard.passwordHash)) {
			this.guard.clearFailures(ip);
			const session = this.guard.createSession();
			res.writeHead(303, {
				location: next,
				"set-cookie": this._sessionCookieHeader(session),
				"content-type": "text/plain; charset=utf-8",
			});
			res.end("ok");
			this._auditLogin(ip, true, "password");
			return;
		}
		const after = this.guard.recordFailure(ip);
		if (after.locked) {
			res.writeHead(429, {
				"content-type": "text/html; charset=utf-8",
				"retry-after": String(this.guard.cfg.lockoutSeconds),
			});
			res.end(renderLoginPage(this.guard.cfg, `尝试次数过多，已锁定 ${this.guard.cfg.lockoutSeconds} 秒 / Too many attempts — locked for ${this.guard.cfg.lockoutSeconds}s`, next));
			this._auditLogin(ip, false, "locked");
			return;
		}
		res.writeHead(401, { "content-type": "text/html; charset=utf-8" });
		res.end(renderLoginPage(this.guard.cfg, "密码错误 / Invalid password", next));
		this._auditLogin(ip, false, "invalid-password");
	}

	_handleLogout(req, res) {
		res.writeHead(302, {
			location: this.guard.cfg.loginPath,
			"set-cookie": this._sessionCookieHeader("", 0),
		});
		res.end();
	}

	_handleStatus(req, res) {
		const verdict = this.guard.authorize(req);
		res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
		res.end(JSON.stringify({ authenticated: verdict.ok, method: verdict.ok ? verdict.method : null }));
	}

	_sessionCookieHeader(value, maxAge = this.guard.sessionTtlSeconds) {
		const parts = [
			`${this.guard.cfg.cookieName}=${value}`,
			"Path=/",
			"HttpOnly",
			"SameSite=Lax",
			`Max-Age=${maxAge}`,
		];
		if (this.guard.cfg.cookieSecure) parts.push("Secure");
		return parts.join("; ");
	}

	// ── audit ─────────────────────────────────────────────────────────────────

	_auditFailure(req, verdict, path) {
		const ip = verdict.ip ?? this.guard.clientIp(req);
		const now = Date.now();
		const entry = this.guard.attempts.get(ip);
		if (entry !== void 0 && now - entry.lastLog < FAILURE_LOG_INTERVAL_MS) return;
		if (entry === void 0) this.guard.attempts.set(ip, { fails: 0, lockedUntil: 0, lastAttempt: 0, lastLog: now });
		else entry.lastLog = now;
		if (this.guard.cfg.audit) this.ctx.logger.info(`${GUARD_SERVICE_NAME}: auth failure ip=${ip} path=${path} method=${req.method}`);
		this._emit("guard/auth-failure", { ip, path, method: req.method, reason: verdict.reason });
	}

	_auditLogin(ip, ok, detail) {
		if (this.guard.cfg.audit) this.ctx.logger.info(`${GUARD_SERVICE_NAME}: login ${ok ? "success" : "failure"} ip=${ip} ${detail}`);
		this._emit("guard/login", { ok, ip, detail });
	}

	_emit(name, payload) {
		try {
			this.ctx.emit(name, payload);
		} catch {}
	}
}

function extractNext(req, body) {
	try {
		const url = new URL(req.url ?? "/", "http://x");
		const fromQuery = url.searchParams.get("next");
		if (fromQuery !== null) return fromQuery;
	} catch {}
	try {
		const params = new URLSearchParams(body);
		if (params.has("next")) return params.get("next");
	} catch {}
	return "/";
}

export default GuardedWebServer;
