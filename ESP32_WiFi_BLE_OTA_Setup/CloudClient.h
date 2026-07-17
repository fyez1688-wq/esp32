#pragma once

#include <Arduino.h>

#ifndef ENABLE_CLOUD_REMOTE
#define ENABLE_CLOUD_REMOTE 1
#endif

#ifndef CLOUD_ALLOW_INSECURE_TLS
#define CLOUD_ALLOW_INSECURE_TLS 0
#endif

#ifndef CLOUD_RECONNECT_TEST_COUNT
#define CLOUD_RECONNECT_TEST_COUNT 0
#endif

struct CloudClientConfig {
  bool enabled = false;
  String deviceId = "esp32-s3-001";
  String host = "esp32-device.pzq1688.com";
  uint16_t port = 443;
  String path = "/ws/device";
  String deviceSecret;
};

#if ENABLE_CLOUD_REMOTE
class WebSocketsClient;

class CloudClient {
 public:
  using RequestHandler = void (*)(const char *requestId, const char *action, const char *json, size_t length);

  CloudClient();
  ~CloudClient();
  void begin(const CloudClientConfig &config, RequestHandler handler = nullptr);
  void configure(const CloudClientConfig &config);
  void stop();
  void startImmediate();
  void loop();
  bool isTransportConnected() const { return transportConnected_; }
  bool isAuthenticated() const { return authenticated_; }
  uint16_t authenticatedConnectionCount() const { return authenticatedConnectionCount_; }
  uint8_t reconnectAttempt() const { return reconnectAttempt_; }
  uint32_t reconnectRemaining() const { const int32_t remaining = static_cast<int32_t>(reconnectAt_ - millis()); return remaining > 0 ? static_cast<uint32_t>(remaining) : 0; }
  bool isTlsConnecting() const { return socket_ != nullptr && !transportConnected_; }
  const char *statusText() const;
  bool sendJson(const char *json, size_t length);
  bool sendResponse(const char *requestId, bool ok, const String &dataOrError,
                    const char *errorCode = nullptr);
  bool sendResponse(const char *requestId, const char *operationId, bool ok,
                    const String &dataOrError, const char *errorCode = nullptr);
  bool sendChunk(const char *requestId, uint16_t chunkIndex, bool finalChunk,
                 const String &itemsJson);
  bool sendCancelled(const char *targetRequestId, bool ok, bool operationStopped,
                     const char *errorCode = nullptr, const char *errorMessage = nullptr);
  bool sendOperationUpdate(const char *operationId, const char *state, const char *message);

 private:
  WebSocketsClient *socket_ = nullptr;
  CloudClientConfig config_;
  RequestHandler requestHandler_ = nullptr;
  String extraHeaders_;
  bool transportConnected_ = false;
  bool authenticated_ = false;
  bool releasePending_ = false;
  bool ntpStarted_ = false;
  bool ntpTimeLogged_ = false;
  bool firstHeartbeatLogged_ = false;
  bool hadTransportForAttempt_ = false;
  uint8_t reconnectAttempt_ = 0;
  uint32_t reconnectAt_ = 0;
  uint32_t connectionStartedAt_ = 0;
  uint32_t lastHeartbeatAt_ = 0;
  uint32_t lastStableLogAt_ = 0;
  uint32_t authenticatedAt_ = 0;
  uint32_t lastNtpStartAt_ = 0;
  uint16_t authenticatedConnectionCount_ = 0;
#if CLOUD_RECONNECT_TEST_COUNT > 0
  uint16_t reconnectTestDisconnectCount_ = 0;
  uint32_t reconnectTestDisconnectAt_ = 0;
  bool reconnectTestArmed_ = false;
#endif

  bool configReady() const;
  bool timeReady() const;
  void ensureTimeSync();
  void connectNow();
  void releaseSocket();
  void scheduleReconnect(bool authenticationFailure);
  void onSocketEvent(uint8_t type, uint8_t *payload, size_t length);
  void sendAuthentication();
  bool sendHeartbeat();
  void handleText(const char *payload, size_t length);
};
#else
class CloudClient {
 public:
  using RequestHandler = void (*)(const char *, const char *, const char *, size_t);
  void begin(const CloudClientConfig &, RequestHandler = nullptr) {}
  void configure(const CloudClientConfig &) {}
  void stop() {}
  void startImmediate() {}
  void loop() {}
  bool isTransportConnected() const { return false; }
  bool isAuthenticated() const { return false; }
  uint16_t authenticatedConnectionCount() const { return 0; }
  bool isTlsConnecting() const { return false; }
  const char *statusText() const { return "disabled at compile time"; }
  bool sendJson(const char *, size_t) { return false; }
  bool sendResponse(const char *, bool, const String &, const char * = nullptr) { return false; }
  bool sendResponse(const char *, const char *, bool, const String &, const char * = nullptr) { return false; }
  bool sendChunk(const char *, uint16_t, bool, const String &) { return false; }
  bool sendCancelled(const char *, bool, bool, const char * = nullptr, const char * = nullptr) { return false; }
  bool sendOperationUpdate(const char *, const char *, const char *) { return false; }
};
#endif
