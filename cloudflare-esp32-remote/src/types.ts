export interface Env {
  DEVICE_SESSIONS: DurableObjectNamespace;
  ASSETS: Fetcher;
  FIRMWARE: R2Bucket;
  DEVICE_ID: string;
  PROTOCOL_VERSION: string;
  ADMIN_USERNAME: string;
  BROWSER_HOST: string;
  DEVICE_HOST: string;
  SESSION_TTL_SECONDS: string;
  DEVICE_SECRET: string;
  ADMIN_PASSWORD_RECORD: string;
  SESSION_SECRET: string;
  DOWNLOAD_SIGNING_SECRET: string;
}

export type ConnectionRole = "pending-device" | "device" | "browser";

export interface SocketAttachment {
  role: ConnectionRole;
  connectionId: string;
  deviceId: string;
  protocolVersion: number;
  authenticatedAt?: number;
  rateWindowStartedAt?: number;
  rateCount?: number;
  connectionGeneration?: number;
}

export interface PendingRequest {
  requestId: string;
  browserConnectionId: string;
  deviceId: string;
  action: string;
  operationId?: string;
  createdAt: number;
  state: "pending" | "waiting_reconnect" | "cancel_requested" | "completed" | "cancelled";
  timeoutAt: number;
  expiresAt: number;
}

export interface OperationRecord {
  operationId: string;
  deviceId: string;
  action: string;
  state: "accepted" | "device_accepted" | "connecting_wifi" | "waiting_ip" | "applying" | "device_disconnected" | "waiting_reconnect" | "validating_cloud" | "validation_failed" | "committed" | "rolling_back" | "rolled_back" | "failed" | "timeout";
  targetSsid?: string;
  createdAt: number;
  updatedAt: number;
  startedAt?: number;
  validationDeadline?: number;
  clientStartedAt?: number;
  clientDeadline?: number;
  serverAcceptedAt?: number;
  expectedDisconnect: boolean;
  message?: string;
  result?: Record<string, unknown>;
  expiresAt: number;
  response?: Record<string, unknown>;
}

export interface DeviceStatusRecord {
  lastSeen: number | null;
  protocolVersion: number | null;
  info: Record<string, unknown>;
}

export interface SessionClaims {
  username: string;
  expiresAt: number;
  nonce: string;
}

export type ErrorCode =
  | "DEVICE_OFFLINE"
  | "NOT_AUTHENTICATED"
  | "FORBIDDEN"
  | "INVALID_ARGUMENT"
  | "REQUEST_TIMEOUT"
  | "ACTION_NOT_SUPPORTED"
  | "DEVICE_BUSY"
  | "REQUEST_NOT_FOUND"
  | "REQUEST_ALREADY_FINISHED"
  | "REQUEST_NOT_CANCELLABLE"
  | "REQUEST_CANCELLED"
  | "CANCEL_TIMEOUT"
  | "CANCEL_FORBIDDEN"
  | "OPERATION_DUPLICATE"
  | "OPERATION_TIMEOUT"
  | "OTA_BUSY"
  | "WIFI_SCAN_BUSY"
  | "BLE_SCAN_BUSY"
  | "WIFI_CONNECT_FAILED"
  | "SETTINGS_ROLLED_BACK"
  | "TLS_ERROR"
  | "DOWNLOAD_FAILED"
  | "SIZE_MISMATCH"
  | "HASH_MISMATCH"
  | "UPDATE_FAILED";
