#!/usr/bin/env node
/**
 * dsh-guard-hash — generate a scrypt password hash for dsh-guard configuration.
 *
 *   node hash-password.js 'your-password'
 *   echo -n 'your-password' | node hash-password.js
 *
 * The output is a self-describing `scrypt$N$r$p$salt$hash` string meant for
 * DSH_GUARD_PASSWORD_HASH (or the `guard.passwordHash` row config).
 */
import { randomBytes, scryptSync } from "node:crypto";
import { readFileSync } from "node:fs";

const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };
const MAXMEM = 256 * 1024 * 1024;

function readPassword() {
	if (process.argv[2] !== void 0 && process.argv[2] !== "") return process.argv[2];
	if (!process.stdin.isTTY) {
		const raw = readFileSync(0, "utf8");
		return raw.replace(/\r?\n$/, "");
	}
	return null;
}

const password = readPassword();
if (password === null || password === "") {
	process.stderr.write("usage: dsh-guard-hash <password>   (or pipe the password via stdin)\n");
	process.exit(1);
}

const salt = randomBytes(16);
const key = scryptSync(password, salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, maxmem: MAXMEM });
process.stdout.write(`scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString("base64")}$${key.toString("base64")}\n`);
