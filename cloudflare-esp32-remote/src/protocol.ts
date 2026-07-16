import type { ErrorCode } from "./types";

export const PROTOCOL_VERSION = 1;
export const MAX_MESSAGE_BYTES = 8 * 1024;
export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
export const SCAN_REQUEST_TIMEOUT_MS = 30_000;
export const MAX_PENDING_REQUESTS = 8;

export const READ_ONLY_ACTIONS = new Set([
  "system.status",
  "storage.get",
  "wifi.saved.list",
  "wifi.scan",
  "ble.scan",
  "settings.get"
]);
export const WRITE_ACTIONS = new Set(["wifi.autoConnect.set", "ble.save", "wifi.connect"]);

export interface DeviceAuthMessage {
  type: "device.auth";
  deviceId: string;
  timestamp: number;
  nonce: string;
  protocolVersion: number;
  signature: string;
}

export interface RequestMessage {
  type: "request";
  requestId: string;
  deviceId: string;
  action: string;
  timestamp: number;
  protocolVersion: number;
  payload: Record<string, unknown>;
  operationId?: string;
  clientStartedAt?: number;
  clientDeadline?: number;
}

export interface ResponseMessage {
  type: "response";
  requestId: string;
  deviceId: string;
  ok: boolean;
  data?: unknown;
  error?: { code: ErrorCode; message: string };
}

export function utf8Size(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

export function parseJsonMessage(value: string): Record<string, unknown> | null {
  if (utf8Size(value) > MAX_MESSAGE_BYTES) return null;
  try {
    const parsed: unknown = JSON.parse(value);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function isDeviceAuthMessage(value: Record<string, unknown>): value is Record<string, unknown> & DeviceAuthMessage {
  return value.type === "device.auth" &&
    typeof value.deviceId === "string" && value.deviceId.length > 0 && value.deviceId.length <= 64 &&
    typeof value.timestamp === "number" && Number.isInteger(value.timestamp) &&
    typeof value.nonce === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(value.nonce) &&
    typeof value.protocolVersion === "number" && Number.isInteger(value.protocolVersion) &&
    typeof value.signature === "string" && /^[a-fA-F0-9]{64}$/.test(value.signature);
}

export function normalizeDeviceAuthMessage(
  value: Record<string, unknown>,
  connectionDeviceId: string
): DeviceAuthMessage | null {
  if (isDeviceAuthMessage(value)) return value;
  if (value.t !== "a" || typeof value.s !== "number" || !Number.isInteger(value.s) ||
      typeof value.n !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(value.n) ||
      typeof value.v !== "number" || !Number.isInteger(value.v) ||
      typeof value.h !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.h)) return null;
  try {
    const binary = atob(value.h.replaceAll("-", "+").replaceAll("_", "/") + "=");
    if (binary.length !== 32) return null;
    const signature = [...binary]
      .map(char => char.charCodeAt(0).toString(16).padStart(2, "0"))
      .join("");
    return {
      type: "device.auth",
      deviceId: connectionDeviceId,
      timestamp: value.s,
      nonce: value.n,
      protocolVersion: value.v,
      signature
    };
  } catch {
    return null;
  }
}

export function isRequestMessage(value: Record<string, unknown>): value is Record<string, unknown> & RequestMessage {
  return value.type === "request" &&
    typeof value.requestId === "string" && /^[A-Za-z0-9_-]{8,128}$/.test(value.requestId) &&
    typeof value.deviceId === "string" && value.deviceId.length > 0 &&
    typeof value.action === "string" && value.action.length <= 64 &&
    typeof value.timestamp === "number" && Number.isInteger(value.timestamp) &&
    value.protocolVersion === PROTOCOL_VERSION &&
    value.payload !== null && typeof value.payload === "object" && !Array.isArray(value.payload);
}

export function isValidOperationId(value: unknown): value is string {
  return typeof value === "string" && /^op-[A-Za-z0-9_-]{8,128}$/.test(value);
}

export function errorResponse(
  requestId: string,
  deviceId: string,
  code: ErrorCode,
  message: string
): ResponseMessage {
  return { type: "response", requestId, deviceId, ok: false, error: { code, message } };
}
