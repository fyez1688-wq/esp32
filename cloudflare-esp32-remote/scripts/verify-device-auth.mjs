import { createHmac, randomBytes } from "node:crypto";
import WebSocket from "ws";

const secret = process.env.DEVICE_SECRET;
if (!secret) {
  process.stderr.write("DEVICE_SECRET is required\n");
  process.exit(2);
}

const deviceId = "esp32-s3-001";
const protocolVersion = 1;
const timestamp = Math.floor(Date.now() / 1000);
const nonce = randomBytes(16).toString("hex");
const canonical = `${deviceId}|${timestamp}|${nonce}|${protocolVersion}`;
const signature = createHmac("sha256", secret).update(canonical).digest("hex");
const socket = new WebSocket("wss://esp32-device.pzq1688.com/ws/device", {
  headers: { "X-Device-Id": deviceId }
});

let finished = false;
const finish = (result, exitCode) => {
  if (finished) return;
  finished = true;
  clearTimeout(timer);
  process.stdout.write(`${JSON.stringify(result)}\n`);
  process.exitCode = exitCode;
  if (socket.readyState === WebSocket.OPEN) socket.close();
  else if (socket.readyState !== WebSocket.CLOSED) socket.terminate();
};

const timer = setTimeout(() => finish({ authenticated: false, result: "timeout" }, 1), 15_000);
socket.on("open", () => socket.send(JSON.stringify({
  type: "device.auth",
  deviceId,
  timestamp,
  nonce,
  protocolVersion,
  signature
})));
socket.on("message", data => {
  const message = JSON.parse(data.toString());
  finish({
    authenticated: message.type === "device.auth.result" && message.ok === true,
    type: message.type,
    protocolVersion: message.protocolVersion
  }, message.ok === true ? 0 : 1);
});
socket.on("close", (code, reason) => finish({
  authenticated: false,
  result: "closed",
  code,
  reason: reason.toString()
}, 1));
socket.on("error", error => finish({
  authenticated: false,
  result: "error",
  message: error.message
}, 1));
