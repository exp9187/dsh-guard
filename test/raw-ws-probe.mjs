import net from "node:net";

// Raw upgrade request probe: dumps exactly what the server sends back.
const [port, host = "127.0.0.1"] = process.argv.slice(2);
const socket = net.connect(Number(port), host, () => {
	const request = [
		"GET /api/host-events HTTP/1.1",
		`Host: ${host}:${port}`,
		"Upgrade: websocket",
		"Connection: Upgrade",
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
		"Sec-WebSocket-Version: 13",
		"",
		""
	].join("\r\n");
	socket.write(request);
});
let buffer = "";
socket.on("data", (chunk) => {
	buffer += chunk.toString("latin1");
	if (buffer.includes("\r\n\r\n")) {
		console.log("=== RESPONSE HEADERS ===");
		console.log(buffer.split("\r\n\r\n")[0]);
		socket.destroy();
		process.exit(0);
	}
});
socket.on("error", (e) => {
	console.log("=== SOCKET ERROR:", e.code, e.message, "===");
	if (buffer.length > 0) console.log("partial buffer:", JSON.stringify(buffer.slice(0, 300)));
	process.exit(0);
});
socket.on("close", () => {
	console.log("=== CONNECTION CLOSED ===");
	if (buffer.length > 0) console.log("received:", JSON.stringify(buffer.slice(0, 300)));
	process.exit(0);
});
setTimeout(() => { console.log("=== TIMEOUT, received:", JSON.stringify(buffer.slice(0, 300))); process.exit(1); }, 8000);
