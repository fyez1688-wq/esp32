import type { DeviceAuthMessage } from "./protocol";
import type { SessionClaims } from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAX_PBKDF2_ITERATIONS = 100_000;

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function fromBase64Url(value: string): Uint8Array {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map(value => value.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(left: string, right: string): boolean {
  const length = Math.max(left.length, right.length);
  let different = left.length ^ right.length;
  for (let index = 0; index < length; index++) {
    different |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
  }
  return different === 0;
}

async function hmacSha256(secret: string, value: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}

export async function createDeviceSignature(
  secret: string,
  deviceId: string,
  timestamp: number,
  nonce: string,
  protocolVersion: number
): Promise<string> {
  const source = `${deviceId}|${timestamp}|${nonce}|${protocolVersion}`;
  return bytesToHex(await hmacSha256(secret, source));
}

export async function verifyDeviceSignature(secret: string, message: DeviceAuthMessage): Promise<boolean> {
  const expected = await createDeviceSignature(
    secret,
    message.deviceId,
    message.timestamp,
    message.nonce,
    message.protocolVersion
  );
  return constantTimeEqual(expected, message.signature.toLowerCase());
}

export async function verifyPasswordRecord(password: string, record: string): Promise<boolean> {
  const [algorithm, iterationsText, saltText, hashText] = record.split("$");
  const iterations = Number(iterationsText);
  if (algorithm !== "pbkdf2-sha256" || !Number.isInteger(iterations) ||
      iterations < 1 || iterations > MAX_PBKDF2_ITERATIONS || !saltText || !hashText) {
    return false;
  }
  let salt: Uint8Array;
  let expected: Uint8Array;
  try {
    salt = fromBase64Url(saltText);
    expected = fromBase64Url(hashText);
  } catch {
    return false;
  }
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const actual = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", iterations, salt: salt as BufferSource },
    key,
    expected.byteLength * 8
  ));
  return constantTimeEqual(bytesToHex(actual), bytesToHex(expected));
}

export async function createSessionCookie(
  username: string,
  secret: string,
  ttlSeconds: number,
  nowMs = Date.now()
): Promise<string> {
  const claims: SessionClaims = {
    username,
    expiresAt: Math.floor(nowMs / 1000) + ttlSeconds,
    nonce: crypto.randomUUID()
  };
  const payload = toBase64Url(encoder.encode(JSON.stringify(claims)));
  const signature = toBase64Url(await hmacSha256(secret, payload));
  return `${payload}.${signature}`;
}

export async function verifySessionCookie(
  token: string,
  secret: string,
  nowMs = Date.now()
): Promise<SessionClaims | null> {
  const [payload, signature, extra] = token.split(".");
  if (!payload || !signature || extra) return null;
  const expected = toBase64Url(await hmacSha256(secret, payload));
  if (!constantTimeEqual(expected, signature)) return null;
  try {
    const claims = JSON.parse(decoder.decode(fromBase64Url(payload))) as SessionClaims;
    if (!claims.username || !claims.nonce || !Number.isInteger(claims.expiresAt)) return null;
    return claims.expiresAt > Math.floor(nowMs / 1000) ? claims : null;
  } catch {
    return null;
  }
}

export function readCookie(request: Request, name: string): string {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return decodeURIComponent(value.join("="));
  }
  return "";
}

export function sessionSetCookie(token: string, ttlSeconds: number): string {
  return `esp32_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${ttlSeconds}`;
}

export function sessionClearCookie(): string {
  return "esp32_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0";
}
