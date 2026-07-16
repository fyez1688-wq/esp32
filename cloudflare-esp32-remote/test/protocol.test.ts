import { describe, expect, it } from "vitest";
import { MAX_MESSAGE_BYTES, isRequestMessage, normalizeDeviceAuthMessage, parseJsonMessage } from "../src/protocol";

describe("cloud protocol", () => {
  it("accepts a valid read request envelope", () => {
    expect(isRequestMessage({
      type: "request",
      requestId: "req-12345678",
      deviceId: "esp32-s3-001",
      action: "system.status",
      timestamp: 1_784_170_000,
      protocolVersion: 1,
      payload: {}
    })).toBe(true);
  });

  it("rejects malformed JSON and oversized messages", () => {
    expect(parseJsonMessage("not-json")).toBeNull();
    expect(parseJsonMessage(JSON.stringify({ value: "x".repeat(MAX_MESSAGE_BYTES) }))).toBeNull();
  });

  it("rejects missing request IDs", () => {
    expect(isRequestMessage({
      type: "request",
      deviceId: "esp32-s3-001",
      action: "system.status",
      timestamp: 1,
      protocolVersion: 1,
      payload: {}
    })).toBe(false);
  });

  it("normalizes compact device authentication with connection-bound identity", () => {
    expect(normalizeDeviceAuthMessage({
      t: "a",
      s: 1_784_210_000,
      n: "0123456789abcdef0123456789abcdef",
      v: 1,
      h: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    }, "esp32-s3-001")).toMatchObject({
      type: "device.auth",
      deviceId: "esp32-s3-001",
      timestamp: 1_784_210_000,
      protocolVersion: 1,
      signature: "0".repeat(64)
    });
  });
});
