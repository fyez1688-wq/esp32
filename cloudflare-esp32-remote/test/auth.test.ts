import { describe, expect, it } from "vitest";
import {
  createDeviceSignature,
  createSessionCookie,
  verifyDeviceSignature,
  verifyPasswordRecord,
  verifySessionCookie
} from "../src/auth";

async function passwordRecord(password: string): Promise<string> {
  const salt = new TextEncoder().encode("0123456789abcdef");
  const iterations = 1_000;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const hash = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", iterations, salt }, key, 256));
  const base64url = (bytes: Uint8Array) => {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
  };
  return `pbkdf2-sha256$${iterations}$${base64url(salt)}$${base64url(hash)}`;
}

describe("authentication primitives", () => {
  it("matches the device HMAC source format", async () => {
    const signature = await createDeviceSignature("device-secret", "esp32-s3-001", 1000, "nonce_1234567890", 1);
    expect(signature).toMatch(/^[a-f0-9]{64}$/);
    expect(await verifyDeviceSignature("device-secret", {
      type: "device.auth", deviceId: "esp32-s3-001", timestamp: 1000,
      nonce: "nonce_1234567890", protocolVersion: 1, signature
    })).toBe(true);
  });

  it("verifies PBKDF2-SHA256 records", async () => {
    const record = await passwordRecord("correct password");
    expect(await verifyPasswordRecord("correct password", record)).toBe(true);
    expect(await verifyPasswordRecord("wrong password", record)).toBe(false);
  });

  it("rejects PBKDF2 records above the Workers runtime limit without throwing", async () => {
    const record = (await passwordRecord("correct password")).replace("$1000$", "$100001$");
    await expect(verifyPasswordRecord("correct password", record)).resolves.toBe(false);
  });

  it("signs, verifies and expires HttpOnly session content", async () => {
    const token = await createSessionCookie("admin", "session-secret", 60, 1_000_000);
    expect((await verifySessionCookie(token, "session-secret", 1_001_000))?.username).toBe("admin");
    expect(await verifySessionCookie(token, "wrong-secret", 1_001_000)).toBeNull();
    expect(await verifySessionCookie(token, "session-secret", 1_061_000)).toBeNull();
  });
});
