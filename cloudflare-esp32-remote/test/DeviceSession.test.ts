import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { createDeviceSignature } from "../src/auth";
import type { Env } from "../src/types";

const testEnv = env as unknown as Env;

function nextMessage(socket: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("WebSocket message timeout")), 2_000);
    socket.addEventListener("message", event => {
      clearTimeout(timeout);
      resolve(JSON.parse(String(event.data)) as Record<string, unknown>);
    }, { once: true });
  });
}

async function connect(role: "device" | "browser", deviceId = testEnv.DEVICE_ID): Promise<WebSocket> {
  const stub = testEnv.DEVICE_SESSIONS.get(testEnv.DEVICE_SESSIONS.idFromName(deviceId));
  const response = await stub.fetch("https://device-session/connect", {
    headers: { Upgrade: "websocket", "X-Connection-Role": role, "X-Device-Id": deviceId }
  });
  expect(response.status).toBe(101);
  if (!response.webSocket) throw new Error("Missing WebSocket");
  response.webSocket.accept();
  return response.webSocket;
}

async function authenticate(socket: WebSocket, nonce: string, timestamp = Math.floor(Date.now() / 1000)): Promise<void> {
  const signature = await createDeviceSignature(testEnv.DEVICE_SECRET, testEnv.DEVICE_ID, timestamp, nonce, 1);
  socket.send(JSON.stringify({
    type: "device.auth", deviceId: testEnv.DEVICE_ID, timestamp, nonce,
    protocolVersion: 1, signature
  }));
}

describe("DeviceSession WebSocket relay", () => {
  it("reports offline requests without forwarding", async () => {
    const browser = await connect("browser");
    await nextMessage(browser);
    browser.send(JSON.stringify({
      type: "request", requestId: "req-offline-1", deviceId: testEnv.DEVICE_ID,
      action: "system.status", timestamp: Math.floor(Date.now() / 1000), protocolVersion: 1, payload: {}
    }));
    const response = await nextMessage(browser);
    expect((response.error as { code: string }).code).toBe("DEVICE_OFFLINE");
    browser.close(1000, "done");
  });

  it("authenticates a device and matches requestId responses", async () => {
    const browser = await connect("browser");
    await nextMessage(browser);
    const device = await connect("device");
    const authResult = nextMessage(device);
    await authenticate(device, `nonce_${crypto.randomUUID().replaceAll("-", "")}`);
    expect((await authResult).type).toBe("device.auth.result");
    await nextMessage(browser); // device.online

    const forwarded = nextMessage(device);
    browser.send(JSON.stringify({
      type: "request", requestId: "req-forward-1", deviceId: testEnv.DEVICE_ID,
      action: "system.status", timestamp: Math.floor(Date.now() / 1000), protocolVersion: 1, payload: {}
    }));
    expect((await forwarded).requestId).toBe("req-forward-1");

    const chunk = nextMessage(browser);
    device.send(JSON.stringify({
      type: "event", requestId: "req-forward-1", deviceId: testEnv.DEVICE_ID,
      event: "response.chunk", data: { chunkIndex: 0, final: true, items: [{ ssid: "test" }] }
    }));
    expect((await chunk).event).toBe("response.chunk");

    const reply = nextMessage(browser);
    device.send(JSON.stringify({
      type: "response", requestId: "req-forward-1", deviceId: testEnv.DEVICE_ID,
      ok: true, data: { uptime: 123 }
    }));
    expect((await reply).requestId).toBe("req-forward-1");
    device.close(1000, "done");
    browser.close(1000, "done");
  });

  it("rejects expired authentication timestamps", async () => {
    const device = await connect("device");
    const closed = new Promise<CloseEvent>(resolve => device.addEventListener("close", event => resolve(event), { once: true }));
    await authenticate(device, `nonce_${crypto.randomUUID().replaceAll("-", "")}`, Math.floor(Date.now() / 1000) - 120);
    expect((await closed).code).toBe(4003);
  });
});
