# Recovered cloud protocol notes

These details were recovered from the running application image and the public dashboard JavaScript.

- Default host: `esp32-device.pzq1688.com`
- Default port: `443`
- Default path: `/ws/device`
- Protocol version: `1`
- Device ID: read from NVS, fallback `esp32-s3-001`

## Authentication

After the WSS transport opens, the device sends:

```json
{"t":"a","s":1700000000,"n":"random-hex-nonce","v":1,"h":"hmac-sha256-hex"}
```

The HMAC canonical string is:

```text
deviceId|unixTimestamp|nonce|protocolVersion
```

The HMAC key is the private `cloud_secret` value stored in the `setup` NVS namespace. It must never be committed.

## Heartbeat

After authentication, the device periodically sends `device.heartbeat` with device ID, uptime, free heap, RSSI, firmware version, and protocol version.

## Requests

The Worker forwards browser commands as messages with `type=request`, `requestId`, `action`, `payload`, and protocol metadata. The device answers with a matching `requestId` and either `ok=true,data=...` or an error object.
