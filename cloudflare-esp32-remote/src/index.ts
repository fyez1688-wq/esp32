import { DeviceSession } from "./DeviceSession";
import {
  createSessionCookie,
  readCookie,
  sessionClearCookie,
  sessionSetCookie,
  verifyPasswordRecord,
  verifySessionCookie
} from "./auth";
import type { Env, SessionClaims } from "./types";

export { DeviceSession };

const SESSION_COOKIE = "esp32_session";
// Bump only when an unauthenticated pre-production Durable Object instance must
// be retired. The previous object and its storage remain intact.
const DEVICE_SESSION_GENERATION = "stage3-20260716c";

function json(data: unknown, status = 200, headers: HeadersInit = {}): Response {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store", ...headers }
  });
}

async function requireBrowserSession(request: Request, env: Env): Promise<SessionClaims | null> {
  const token = readCookie(request, SESSION_COOKIE);
  return token ? verifySessionCookie(token, env.SESSION_SECRET) : null;
}

function isWebSocketUpgrade(request: Request): boolean {
  return request.method === "GET" && request.headers.get("Upgrade")?.toLowerCase() === "websocket";
}

function isExpectedHost(actual: string, expected: string): boolean {
  return actual === expected || actual === "localhost" || actual === "127.0.0.1";
}

function deviceStub(env: Env, deviceId: string): DurableObjectStub {
  return env.DEVICE_SESSIONS.get(
    env.DEVICE_SESSIONS.idFromName(`${DEVICE_SESSION_GENERATION}:${deviceId}`)
  );
}

async function handleLogin(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return json({ error: "METHOD_NOT_ALLOWED" }, 405);
  let body: { username?: string; password?: string };
  try { body = await request.json(); } catch { return json({ error: "INVALID_ARGUMENT" }, 400); }
  if (body.username !== env.ADMIN_USERNAME || typeof body.password !== "string" ||
      !await verifyPasswordRecord(body.password, env.ADMIN_PASSWORD_RECORD)) {
    return json({ ok: false, error: "NOT_AUTHENTICATED" }, 401);
  }
  const ttl = Math.max(300, Math.min(Number(env.SESSION_TTL_SECONDS) || 43_200, 86_400));
  const token = await createSessionCookie(env.ADMIN_USERNAME, env.SESSION_SECRET, ttl);
  return json({ ok: true, username: env.ADMIN_USERNAME }, 200, { "Set-Cookie": sessionSetCookie(token, ttl) });
}

async function handleDeviceWebSocket(request: Request, env: Env): Promise<Response> {
  if (!isWebSocketUpgrade(request)) return json({ error: "WEBSOCKET_REQUIRED" }, 426);
  const deviceId = request.headers.get("X-Device-Id") || "";
  if (deviceId !== env.DEVICE_ID) return json({ error: "FORBIDDEN" }, 403);
  const headers = new Headers(request.headers);
  headers.set("X-Connection-Role", "device");
  headers.set("X-Device-Id", deviceId);
  return deviceStub(env, deviceId).fetch(new Request("https://device-session/connect", { headers }));
}

async function handleBrowserWebSocket(request: Request, env: Env): Promise<Response> {
  if (!isWebSocketUpgrade(request)) return json({ error: "WEBSOCKET_REQUIRED" }, 426);
  if (!await requireBrowserSession(request, env)) return json({ error: "NOT_AUTHENTICATED" }, 401);
  const deviceId = new URL(request.url).searchParams.get("deviceId") || env.DEVICE_ID;
  if (deviceId !== env.DEVICE_ID) return json({ error: "FORBIDDEN" }, 403);
  const headers = new Headers(request.headers);
  headers.set("X-Connection-Role", "browser");
  headers.set("X-Device-Id", deviceId);
  headers.delete("Cookie");
  return deviceStub(env, deviceId).fetch(new Request("https://device-session/connect", { headers }));
}

const worker: ExportedHandler<Env> = {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/ws/device") {
      if (!isExpectedHost(url.hostname, env.DEVICE_HOST)) return json({ error: "NOT_FOUND" }, 404);
      return handleDeviceWebSocket(request, env);
    }
    if (!isExpectedHost(url.hostname, env.BROWSER_HOST)) return json({ error: "NOT_FOUND" }, 404);
    if (url.pathname === "/ws/browser") return handleBrowserWebSocket(request, env);
    if (url.pathname === "/api/auth/login") return handleLogin(request, env);
    if (url.pathname === "/api/auth/status") {
      const claims = await requireBrowserSession(request, env);
      return json({ loggedIn: Boolean(claims), username: claims?.username ?? "" });
    }
    if (url.pathname === "/api/auth/logout") {
      return json({ ok: true }, 200, { "Set-Cookie": sessionClearCookie() });
    }
    if (url.pathname === "/api/device/state") {
      if (!await requireBrowserSession(request, env)) return json({ error: "NOT_AUTHENTICATED" }, 401);
      const deviceId = url.searchParams.get("deviceId") || env.DEVICE_ID;
      if (deviceId !== env.DEVICE_ID) return json({ error: "FORBIDDEN" }, 403);
      return deviceStub(env, deviceId).fetch("https://device-session/state");
    }
    if (url.pathname.startsWith("/api/operations/")) {
      if (!await requireBrowserSession(request, env)) return json({ error: "NOT_AUTHENTICATED" }, 401);
      const operationId = decodeURIComponent(url.pathname.slice("/api/operations/".length));
      return deviceStub(env, env.DEVICE_ID).fetch(`https://device-session/operation/${encodeURIComponent(operationId)}`);
    }
    if (url.pathname.startsWith("/api/")) return json({ error: "NOT_FOUND" }, 404);
    return env.ASSETS.fetch(request);
  }
};

export default worker;
