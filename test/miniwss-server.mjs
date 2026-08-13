import http from "node:http";
import { createRequire } from "node:module";
const require = createRequire("C:/Users/us/AppData/Local/npm-cache/_npx/1e7f6d9597241db0/node_modules/");
const { WebSocketServer } = require("ws");

const srv = http.createServer();
const wss = new WebSocketServer({ noServer: true });
srv.on("upgrade", (req, socket, head) => {
	console.log("SERVER: upgrade request", req.url);
	wss.handleUpgrade(req, socket, head, (ws) => {
		console.log("SERVER: upgraded");
		ws.on("close", () => console.log("SERVER: closed"));
	});
});
srv.listen(3180, "127.0.0.1", () => console.log("SERVER: listening 3180"));
