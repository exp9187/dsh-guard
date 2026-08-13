import { createRequire } from "node:module";
// Resolve the ws package from the harness's own installation (this test file
// has no node_modules of its own).
const require = createRequire("C:/Users/us/AppData/Local/npm-cache/_npx/1e7f6d9597241db0/node_modules/");
const { WebSocket } = require("ws");

const url = process.argv[2] ?? "ws://127.0.0.1:3180/";
// Optional bare IP (no JSON needed — avoids shell quoting hell): adds an
// X-Forwarded-For header with that value.
const xff = process.argv[3];
const headers = xff ? { "X-Forwarded-For": xff } : undefined;
console.log("PROBE:", url, JSON.stringify(headers ?? {}));
const ws = headers ? new WebSocket(url, { headers }) : new WebSocket(url);
ws.on("open", () => { console.log("OPEN"); ws.close(); process.exit(0); });
ws.on("unexpected-response", (req, res) => {
	let body = "";
	res.on("data", (c) => { body += c; });
	res.on("end", () => { console.log("UNEXPECTED", res.statusCode, body.trim()); process.exit(0); });
});
ws.on("error", (e) => { console.log("ERROR", e.code, e.message); process.exit(0); });
setTimeout(() => { console.log("TIMEOUT"); process.exit(1); }, 8000);
