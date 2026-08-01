# ESP32-S3 Remote Recovery Firmware

Reconstructed, maintainable firmware for device `esp32-s3-001` after the original Arduino source was lost.

The recovery firmware intentionally keeps the ESP32 configuration access point available whenever station Wi-Fi is disconnected. Station reconnects always run in `WIFI_AP_STA` mode and never call `WiFi.mode(WIFI_STA)` or `WiFi.disconnect(true)`.

## Recovered compatibility

- ESP32-S3, 16 MiB flash
- Existing NVS namespace and keys (`setup`)
- Cloud endpoint stored in NVS, with fallback to `esp32-device.pzq1688.com:443/ws/device`
- Protocol version 1 HMAC device authentication
- Device heartbeat and request/response transport
- System status and storage status
- Wi-Fi scan, saved network listing/detail, add/connect, disconnect, forget, auto-connect, and AP enable control
- Local recovery portal on the AP address (default `192.168.4.1`)

BLE scanning and cloud OTA application are deliberately reported as unsupported in this first recovery version. They are not silently acknowledged.

## Security

No device key, Wi-Fi password, or admin password is committed to this repository. The firmware reads the existing values from the ESP32 NVS partition. Do not add extracted flash/NVS `.bin` files to Git.

The current WebSockets library uses an insecure TLS transport when no CA certificate is supplied. Device authentication still uses HMAC, but server certificate validation should be added before treating this as a production security baseline.

## Build

Required Arduino libraries:

- ArduinoJson 7.4.2
- WebSockets 2.7.2 by Markus Sattler

Example build command:

```powershell
arduino-cli compile --fqbn "esp32:esp32:esp32s3:FlashSize=16M,FlashMode=qio,PSRAM=opi,CDCOnBoot=default" ESP32RemoteRecovery
```

The custom `partitions.csv` table matches the recovered device layout. Keep the private full-flash backup before any upload.

## Recovered partition layout

| Partition | Offset | Size |
|---|---:|---:|
| nvs | `0x9000` | 20 KiB |
| otadata | `0xE000` | 8 KiB |
| app0 | `0x10000` | 1984 KiB |
| app1 | `0x200000` | 1984 KiB |
| coredump | `0x3F0000` | 64 KiB |
