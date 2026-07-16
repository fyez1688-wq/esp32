export interface FirmwareMetadata {
  objectKey: string;
  filename: string;
  size: number;
  sha256: string;
  version: string;
  targetChip: "esp32s3";
  uploadedAt: string;
}

// R2 upload/download is intentionally implemented in stage 5. Firmware bytes
// are never transported over the device WebSocket.
export function remoteFirmwareNotEnabled(): Response {
  return Response.json({ error: "ACTION_NOT_SUPPORTED" }, { status: 501 });
}
