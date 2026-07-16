import { DurableObject } from "cloudflare:workers";
import {
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_MESSAGE_BYTES,
  MAX_PENDING_REQUESTS,
  PROTOCOL_VERSION,
  READ_ONLY_ACTIONS,
  WRITE_ACTIONS,
  SCAN_REQUEST_TIMEOUT_MS,
  errorResponse,
  isRequestMessage,
  normalizeDeviceAuthMessage,
  parseJsonMessage,
  type RequestMessage,
  utf8Size
} from "./protocol";
import { verifyDeviceSignature } from "./auth";
import type {
  DeviceStatusRecord,
  Env,
  PendingRequest,
  SocketAttachment,
  OperationRecord
} from "./types";

const STATUS_KEY = "device:status";
const NONCE_KEY = "device:nonces";
const PENDING_PREFIX = "pending:";
const OPERATION_PREFIX = "operation:";
const DEVICE_AUTH_SKEW_SECONDS = 60;
const NONCE_TTL_MS = 2 * 60_000;
const MAX_NONCES = 256;
const RATE_WINDOW_MS = 10_000;
const RATE_LIMIT = 20;

interface NonceEntry { value: string; expiresAt: number }

export class DeviceSession extends DurableObject<Env> {
  private readonly sessions = new Map<WebSocket, SocketAttachment>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    for (const socket of this.ctx.getWebSockets()) {
      const attachment = socket.deserializeAttachment() as SocketAttachment | null;
      if (attachment) this.sessions.set(socket, attachment);
    }
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/state") return this.stateResponse();
    if (url.pathname.startsWith("/operation/")) return this.operationResponse(decodeURIComponent(url.pathname.slice(11)));
    if (url.pathname !== "/connect" || request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }
    const roleHeader = request.headers.get("X-Connection-Role");
    const deviceId = request.headers.get("X-Device-Id") || "";
    if (!deviceId || (roleHeader !== "device" && roleHeader !== "browser")) {
      return new Response("Invalid connection metadata", { status: 400 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const attachment: SocketAttachment = {
      role: roleHeader === "device" ? "pending-device" : "browser",
      connectionId: crypto.randomUUID(),
      deviceId,
      protocolVersion: PROTOCOL_VERSION,
      rateWindowStartedAt: Date.now(),
      rateCount: 0
    };
    this.ctx.acceptWebSocket(server);
    this.updateAttachment(server, attachment);
    if (attachment.role === "browser") this.sendStateToBrowser(server);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(socket: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const attachment = this.getAttachment(socket);
    if (!attachment) return this.close(socket, 4000, "Missing connection state");
    const text = typeof message === "string" ? message : new TextDecoder().decode(message);
    if (utf8Size(text) > MAX_MESSAGE_BYTES) return this.close(socket, 1009, "Message too large");
    const parsed = parseJsonMessage(text);
    if (!parsed) return this.sendProtocolError(socket, "INVALID_ARGUMENT", "消息格式错误");
    if (attachment.role === "pending-device") {
      await this.authenticateDevice(socket, attachment, parsed);
      return;
    }
    if (attachment.role === "device") {
      await this.handleDeviceMessage(socket, attachment, parsed);
      return;
    }
    await this.handleBrowserMessage(socket, attachment, parsed);
  }

  async webSocketClose(socket: WebSocket, code: number, reason: string, wasClean: boolean): Promise<void> {
    const attachment = this.getAttachment(socket);
    console.warn("websocket closed", {
      role: attachment?.role ?? "unknown",
      code,
      reason: reason.slice(0, 80),
      wasClean
    });
    this.sessions.delete(socket);
    if (!attachment) return;
    if (attachment.role === "device") {
      await this.recordOffline();
      await this.failAllPending("DEVICE_OFFLINE", "设备离线");
      this.broadcast({ type: "event", deviceId: attachment.deviceId, event: "device.offline", data: { lastSeen: Date.now() } });
    } else if (attachment.role === "browser") {
      await this.removeBrowserPending(attachment.connectionId);
    }
  }

  webSocketError(socket: WebSocket): void {
    const attachment = this.getAttachment(socket);
    console.warn("websocket error", { role: attachment?.role ?? "unknown" });
    if (attachment?.role === "device") {
      this.ctx.waitUntil(this.recordOffline());
      this.ctx.waitUntil(this.failAllPending("DEVICE_OFFLINE", "设备离线"));
    }
    this.sessions.delete(socket);
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    const pending = await this.ctx.storage.list<PendingRequest>({ prefix: PENDING_PREFIX });
    let nextAlarm = Number.POSITIVE_INFINITY;
    for (const [key, item] of pending) {
      if (item.expiresAt <= now) {
        if (item.state === "cancel_requested") this.sendToConnection(item.browserConnectionId, { type: "request.cancelled", deviceId: this.deviceId(), targetRequestId: item.requestId, ok: false, error: { code: "CANCEL_TIMEOUT", message: "cancel confirmation timed out" } });
        else this.sendToConnection(item.browserConnectionId, errorResponse(item.requestId, this.deviceId(), "REQUEST_TIMEOUT", "设备请求超时"));
        await this.ctx.storage.delete(key);
      } else {
        nextAlarm = Math.min(nextAlarm, item.expiresAt);
      }
    }
    const operations = await this.ctx.storage.list<OperationRecord>({ prefix: OPERATION_PREFIX });
    for (const [key, item] of operations) if (item.expiresAt <= now) await this.ctx.storage.delete(key);
    if (Number.isFinite(nextAlarm)) await this.ctx.storage.setAlarm(nextAlarm);
  }

  private async authenticateDevice(
    socket: WebSocket,
    attachment: SocketAttachment,
    message: Record<string, unknown>
  ): Promise<void> {
    const authMessage = normalizeDeviceAuthMessage(message, attachment.deviceId);
    if (!authMessage || authMessage.deviceId !== attachment.deviceId || authMessage.deviceId !== this.env.DEVICE_ID) {
      console.warn("device authentication rejected", { reason: "message_or_identity" });
      return this.close(socket, 4003, "Device authentication failed");
    }
    const nowSeconds = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSeconds - authMessage.timestamp) > DEVICE_AUTH_SKEW_SECONDS || authMessage.protocolVersion !== Number(this.env.PROTOCOL_VERSION)) {
      console.warn("device authentication rejected", { reason: "time_or_protocol" });
      return this.close(socket, 4003, "Device authentication failed");
    }
    if (!await verifyDeviceSignature(this.env.DEVICE_SECRET, authMessage)) {
      console.warn("device authentication rejected", { reason: "signature" });
      return this.close(socket, 4003, "Device authentication failed");
    }
    if (!await this.consumeNonce(authMessage.nonce)) {
      console.warn("device authentication rejected", { reason: "nonce" });
      return this.close(socket, 4003, "Device authentication failed");
    }
    for (const [existing, existingAttachment] of this.sessions) {
      if (existing !== socket && existingAttachment.role === "device") this.close(existing, 4001, "Replaced by a new device connection");
    }
    const authenticated: SocketAttachment = {
      ...attachment,
      role: "device",
      authenticatedAt: Date.now(),
      protocolVersion: authMessage.protocolVersion
    };
    this.updateAttachment(socket, authenticated);
    const status: DeviceStatusRecord = {
      lastSeen: Date.now(),
      protocolVersion: authMessage.protocolVersion,
      info: {}
    };
    await this.ctx.storage.put(STATUS_KEY, status);
    this.send(socket, { type: "device.auth.result", ok: true, protocolVersion: PROTOCOL_VERSION });
    this.broadcast({ type: "event", deviceId: authMessage.deviceId, event: "device.online", data: { protocolVersion: authMessage.protocolVersion } });
  }

  private async handleDeviceMessage(
    socket: WebSocket,
    attachment: SocketAttachment,
    message: Record<string, unknown>
  ): Promise<void> {
    if (message.deviceId !== attachment.deviceId) return this.close(socket, 4003, "Device identity changed");
    if (message.type === "request.cancelled" && typeof message.targetRequestId === "string") {
      const cancelKey = PENDING_PREFIX + message.targetRequestId;
      const pending = await this.ctx.storage.get<PendingRequest>(cancelKey);
      if (!pending || pending.state !== "cancel_requested") return;
      this.sendToConnection(pending.browserConnectionId, message);
      await this.ctx.storage.delete(cancelKey);
      await this.scheduleNextAlarm();
      return;
    }
    if (message.type === "device.heartbeat") {
      const info = this.safeDeviceInfo(message);
      const status: DeviceStatusRecord = { lastSeen: Date.now(), protocolVersion: attachment.protocolVersion, info };
      await this.ctx.storage.put(STATUS_KEY, status);
      this.broadcast({ type: "event", deviceId: attachment.deviceId, event: "device.status", data: info });
      return;
    }
    if (message.type === "response" && typeof message.requestId === "string") {
      const key = PENDING_PREFIX + message.requestId;
      const pending = await this.ctx.storage.get<PendingRequest>(key);
      if (!pending || pending.state === "cancel_requested" || pending.state === "cancelled") return;
      pending.state = "completed";
      const response = { ...message, ...(pending.operationId ? { operationId: pending.operationId } : {}) } as Record<string, unknown>;
      this.sendToConnection(pending.browserConnectionId, response);
      if (pending.operationId) {
        await this.ctx.storage.put<OperationRecord>(OPERATION_PREFIX + pending.operationId, {
          operationId: pending.operationId, action: pending.action, expiresAt: Date.now() + 10 * 60_000, response
        });
        await this.ctx.storage.setAlarm(Date.now() + 10 * 60_000);
      }
      await this.ctx.storage.delete(key);
      await this.scheduleNextAlarm();
      return;
    }
    if (message.type === "event" && typeof message.event === "string") {
      if (message.event === "response.chunk" && typeof message.requestId === "string") {
        const pending = await this.ctx.storage.get<PendingRequest>(PENDING_PREFIX + message.requestId);
        if (pending) this.sendToConnection(pending.browserConnectionId, message);
        return;
      }
      this.broadcast(message);
      return;
    }
    this.sendProtocolError(socket, "INVALID_ARGUMENT", "设备消息类型错误");
  }

  private async handleBrowserMessage(
    socket: WebSocket,
    attachment: SocketAttachment,
    message: Record<string, unknown>
  ): Promise<void> {
    if (!this.consumeRateLimit(socket, attachment)) {
      return this.sendProtocolError(socket, "DEVICE_BUSY", "请求过于频繁");
    }
    if ((message.type === "request.cancel" && message.deviceId !== attachment.deviceId) || (message.type !== "request.cancel" && (!isRequestMessage(message) || message.deviceId !== attachment.deviceId))) {
      return this.sendProtocolError(socket, "INVALID_ARGUMENT", "请求格式错误");
    }
    if (message.type === "request.cancel") {
      const target = message.targetRequestId;
      if (typeof target !== "string" || !/^req-[A-Za-z0-9_-]{8,128}$/.test(target)) return this.send(socket, { type: "request.cancelled", deviceId: attachment.deviceId, targetRequestId: String(target ?? ""), ok: false, error: { code: "INVALID_ARGUMENT", message: "targetRequestId invalid" } });
      const key = PENDING_PREFIX + target;
      const pending = await this.ctx.storage.get<PendingRequest>(key);
      if (!pending) return this.send(socket, { type: "request.cancelled", deviceId: attachment.deviceId, targetRequestId: target, ok: false, error: { code: "REQUEST_NOT_FOUND", message: "request not found or already finished" } });
      if (pending.browserConnectionId !== attachment.connectionId) return this.send(socket, { type: "request.cancelled", deviceId: attachment.deviceId, targetRequestId: target, ok: false, error: { code: "CANCEL_FORBIDDEN", message: "request belongs to another browser" } });
      if (pending.state !== "pending") return this.send(socket, { type: "request.cancelled", deviceId: attachment.deviceId, targetRequestId: target, ok: false, error: { code: "REQUEST_ALREADY_FINISHED", message: "request already finished" } });
      if (pending.action !== "wifi.scan" && pending.action !== "ble.scan") { await this.ctx.storage.delete(key); return this.send(socket, { type: "request.cancelled", deviceId: attachment.deviceId, targetRequestId: target, ok: true, data: { cancelled: true, operationStopped: false } }); }
      pending.state = "cancel_requested"; pending.expiresAt = Date.now() + 5000; pending.timeoutAt = pending.expiresAt; await this.ctx.storage.put(key, pending); await this.ctx.storage.setAlarm(pending.expiresAt);
      const device = this.deviceSocket();
      if (!device) { await this.ctx.storage.delete(key); return this.send(socket, { type: "request.cancelled", deviceId: attachment.deviceId, targetRequestId: target, ok: false, error: { code: "DEVICE_OFFLINE", message: "device offline" } }); }
      this.send(device, { type: "request.cancel", deviceId: attachment.deviceId, targetRequestId: target, reason: typeof message.reason === "string" ? message.reason.slice(0, 32) : "module_closed" }); return;
    }
    const requestMessage = message as unknown as RequestMessage;
    const isWrite = WRITE_ACTIONS.has(requestMessage.action);
    if (!READ_ONLY_ACTIONS.has(requestMessage.action) && !isWrite) {
      return this.send(socket, errorResponse(requestMessage.requestId, attachment.deviceId, "ACTION_NOT_SUPPORTED", "当前阶段不支持此操作"));
    }
    if (isWrite && (typeof requestMessage.operationId !== "string" || !/^op-[A-Za-z0-9_-]{8,128}$/.test(requestMessage.operationId))) {
      return this.send(socket, errorResponse(requestMessage.requestId, attachment.deviceId, "INVALID_ARGUMENT", "operationId invalid"));
    }
    if (isWrite) {
      const existing = await this.ctx.storage.get<OperationRecord>(OPERATION_PREFIX + requestMessage.operationId);
      if (existing && existing.expiresAt > Date.now()) {
        return this.send(socket, { ...existing.response, requestId: requestMessage.requestId, operationId: requestMessage.operationId });
      }
    }
    const device = this.deviceSocket();
    if (!device) return this.send(socket, errorResponse(requestMessage.requestId, attachment.deviceId, "DEVICE_OFFLINE", "设备离线"));
    const pendingItems = await this.ctx.storage.list<PendingRequest>({ prefix: PENDING_PREFIX, limit: MAX_PENDING_REQUESTS + 1 });
    if (pendingItems.size >= MAX_PENDING_REQUESTS) {
      return this.send(socket, errorResponse(requestMessage.requestId, attachment.deviceId, "DEVICE_BUSY", "等待中的请求过多"));
    }
    const key = PENDING_PREFIX + requestMessage.requestId;
    if (await this.ctx.storage.get(key)) {
      return this.send(socket, errorResponse(requestMessage.requestId, attachment.deviceId, "INVALID_ARGUMENT", "requestId 已存在"));
    }
    const timeout = requestMessage.action.endsWith(".scan") ? SCAN_REQUEST_TIMEOUT_MS : DEFAULT_REQUEST_TIMEOUT_MS;
    const pending: PendingRequest = {
      requestId: requestMessage.requestId,
      browserConnectionId: attachment.connectionId,
      deviceId: attachment.deviceId,
      action: requestMessage.action,
      operationId: isWrite ? requestMessage.operationId : undefined,
      createdAt: Date.now(),
      state: "pending",
      timeoutAt: Date.now() + timeout,
      expiresAt: Date.now() + timeout
    };
    await this.ctx.storage.put(key, pending);
    await this.scheduleNextAlarm();
    this.send(device, requestMessage);
  }

  private async stateResponse(): Promise<Response> {
    const status = await this.ctx.storage.get<DeviceStatusRecord>(STATUS_KEY);
    return Response.json({
      deviceId: this.deviceId(),
      online: Boolean(this.deviceSocket()),
      lastSeen: status?.lastSeen ?? null,
      protocolVersion: this.deviceSocketAttachment()?.protocolVersion ?? status?.protocolVersion ?? null,
      info: status?.info ?? {}
    });
  }

  private async operationResponse(operationId: string): Promise<Response> {
    if (!/^op-[A-Za-z0-9_-]{8,128}$/.test(operationId)) return Response.json({ error: "INVALID_ARGUMENT" }, { status: 400 });
    const record = await this.ctx.storage.get<OperationRecord>(OPERATION_PREFIX + operationId);
    if (!record || record.expiresAt <= Date.now()) return Response.json({ operationId, status: "pending" });
    return Response.json({ operationId, status: (record.response.ok === true ? "committed" : "failed"), response: record.response });
  }

  private async sendStateToBrowser(socket: WebSocket): Promise<void> {
    const status = await this.ctx.storage.get<DeviceStatusRecord>(STATUS_KEY);
    this.send(socket, {
      type: "event",
      deviceId: this.deviceId(),
      event: "device.state",
      data: {
        online: Boolean(this.deviceSocket()),
        lastSeen: status?.lastSeen ?? null,
        protocolVersion: this.deviceSocketAttachment()?.protocolVersion ?? status?.protocolVersion ?? null
      }
    });
  }

  private async consumeNonce(nonce: string): Promise<boolean> {
    const now = Date.now();
    const entries = (await this.ctx.storage.get<NonceEntry[]>(NONCE_KEY) ?? []).filter(item => item.expiresAt > now);
    if (entries.some(item => item.value === nonce)) return false;
    entries.push({ value: nonce, expiresAt: now + NONCE_TTL_MS });
    await this.ctx.storage.put(NONCE_KEY, entries.slice(-MAX_NONCES));
    return true;
  }

  private safeDeviceInfo(message: Record<string, unknown>): Record<string, unknown> {
    const info: Record<string, unknown> = {};
    for (const key of ["uptime", "freeHeap", "wifiRssi", "firmwareVersion", "otaState"]) {
      const value = message[key];
      if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") info[key] = value;
    }
    return info;
  }

  private consumeRateLimit(socket: WebSocket, attachment: SocketAttachment): boolean {
    const now = Date.now();
    if (!attachment.rateWindowStartedAt || now - attachment.rateWindowStartedAt >= RATE_WINDOW_MS) {
      attachment.rateWindowStartedAt = now;
      attachment.rateCount = 0;
    }
    attachment.rateCount = (attachment.rateCount ?? 0) + 1;
    this.updateAttachment(socket, attachment);
    return attachment.rateCount <= RATE_LIMIT;
  }

  private async failAllPending(code: "DEVICE_OFFLINE" | "REQUEST_TIMEOUT", message: string): Promise<void> {
    const pending = await this.ctx.storage.list<PendingRequest>({ prefix: PENDING_PREFIX });
    for (const [key, item] of pending) {
      this.sendToConnection(item.browserConnectionId, errorResponse(item.requestId, this.deviceId(), code, message));
      await this.ctx.storage.delete(key);
    }
    await this.ctx.storage.deleteAlarm();
  }

  private async removeBrowserPending(connectionId: string): Promise<void> {
    const pending = await this.ctx.storage.list<PendingRequest>({ prefix: PENDING_PREFIX });
    for (const [key, item] of pending) if (item.browserConnectionId === connectionId) await this.ctx.storage.delete(key);
    await this.scheduleNextAlarm();
  }

  private async scheduleNextAlarm(): Promise<void> {
    const pending = await this.ctx.storage.list<PendingRequest>({ prefix: PENDING_PREFIX });
    let next = Number.POSITIVE_INFINITY;
    for (const item of pending.values()) next = Math.min(next, item.expiresAt);
    if (Number.isFinite(next)) await this.ctx.storage.setAlarm(next);
    else await this.ctx.storage.deleteAlarm();
  }

  private async recordOffline(): Promise<void> {
    const previous = await this.ctx.storage.get<DeviceStatusRecord>(STATUS_KEY);
    await this.ctx.storage.put<DeviceStatusRecord>(STATUS_KEY, {
      lastSeen: Date.now(),
      protocolVersion: previous?.protocolVersion ?? null,
      info: previous?.info ?? {}
    });
  }

  private deviceId(): string {
    for (const attachment of this.sessions.values()) if (attachment.deviceId) return attachment.deviceId;
    return this.env.DEVICE_ID;
  }

  private deviceSocket(): WebSocket | null {
    for (const [socket, attachment] of this.sessions) {
      if (attachment.role === "device" && socket.readyState === WebSocket.OPEN) return socket;
    }
    return null;
  }

  private deviceSocketAttachment(): SocketAttachment | null {
    for (const [socket, attachment] of this.sessions) {
      if (attachment.role === "device" && socket.readyState === WebSocket.OPEN) return attachment;
    }
    return null;
  }

  private getAttachment(socket: WebSocket): SocketAttachment | null {
    const cached = this.sessions.get(socket);
    if (cached) return cached;
    const restored = socket.deserializeAttachment() as SocketAttachment | null;
    if (restored) this.sessions.set(socket, restored);
    return restored;
  }

  private updateAttachment(socket: WebSocket, attachment: SocketAttachment): void {
    socket.serializeAttachment(attachment);
    this.sessions.set(socket, attachment);
  }

  private broadcast(message: unknown): void {
    for (const [socket, attachment] of this.sessions) if (attachment.role === "browser") this.send(socket, message);
  }

  private sendToConnection(connectionId: string, message: unknown): void {
    for (const [socket, attachment] of this.sessions) {
      if (attachment.role === "browser" && attachment.connectionId === connectionId) {
        this.send(socket, message);
        return;
      }
    }
  }

  private sendProtocolError(socket: WebSocket, code: "INVALID_ARGUMENT" | "DEVICE_BUSY", message: string): void {
    this.send(socket, { type: "error", error: { code, message } });
  }

  private send(socket: WebSocket, message: unknown): void {
    if (socket.readyState !== WebSocket.OPEN) return;
    const encoded = JSON.stringify(message);
    if (utf8Size(encoded) <= MAX_MESSAGE_BYTES) {
      try { socket.send(encoded); } catch { /* connection closed between checks */ }
    }
  }

  private close(socket: WebSocket, code: number, reason: string): void {
    try { socket.close(code, reason); } catch { /* already closed */ }
    this.sessions.delete(socket);
  }
}
