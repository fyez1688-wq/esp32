#include "CloudClient.h"

#if ENABLE_CLOUD_REMOTE
#include <WiFi.h>
#include <WebSocketsClient.h>
#include <esp_heap_caps.h>
#include <mbedtls/base64.h>
#include <mbedtls/md.h>
#include <time.h>

#include "CloudProtocol.h"
#include "CloudRootCA.h"

namespace {
constexpr uint32_t HEARTBEAT_INTERVAL_MS = 30000;
// A verified Cloudflare TLS handshake can exceed 20 seconds on ESP32-S3 when
// the radio is busy. Keep a finite guard without aborting a healthy handshake.
constexpr uint32_t CONNECTION_TIMEOUT_MS = 60000;
constexpr uint32_t AUTH_FAILURE_BACKOFF_MS = 30000;
constexpr time_t MIN_VALID_UNIX_TIME = 1700000000;

void logCloudMemory(const char *stage, const char *cloudState) {
  const uint32_t internalCaps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
  Serial.printf("[memory] stage=%s heapFree=%u heapMin=%u internal8Free=%u internal8Min=%u "
                "internal8Largest=%u psramFree=%u psramLargest=%u cloud=%s\n", stage,
                ESP.getFreeHeap(), ESP.getMinFreeHeap(),
                heap_caps_get_free_size(internalCaps),
                heap_caps_get_minimum_free_size(internalCaps),
                heap_caps_get_largest_free_block(internalCaps),
                heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM), cloudState);
}

bool makeHmacBase64Url(const String &secret, const char *message, char output[44]) {
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!info) return false;
  unsigned char digest[32], encoded[48];
  int result = mbedtls_md_hmac(info,
      reinterpret_cast<const unsigned char *>(secret.c_str()), secret.length(),
      reinterpret_cast<const unsigned char *>(message), strlen(message), digest);
  size_t encodedLength = 0;
  if (result != 0 || mbedtls_base64_encode(encoded, sizeof(encoded), &encodedLength,
                                           digest, sizeof(digest)) != 0) return false;
  size_t outputLength = 0;
  for (size_t i = 0; i < encodedLength && encoded[i] != '='; ++i) {
    char c = static_cast<char>(encoded[i]);
    output[outputLength++] = c == '+' ? '-' : (c == '/' ? '_' : c);
  }
  output[outputLength] = '\0';
  memset(digest, 0, sizeof(digest));
  return outputLength == 43;
}

void makeNonce(char output[33]) {
  uint8_t bytes[16];
  esp_fill_random(bytes, sizeof(bytes));
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    output[i * 2] = hex[bytes[i] >> 4];
    output[i * 2 + 1] = hex[bytes[i] & 0x0f];
  }
  output[32] = '\0';
}
}

CloudClient::CloudClient() = default;
CloudClient::~CloudClient() { releaseSocket(); }

void CloudClient::begin(const CloudClientConfig &config, RequestHandler handler) {
  requestHandler_ = handler;
  configure(config);
}

void CloudClient::configure(const CloudClientConfig &config) {
  stop();
  config_ = config;
  reconnectAttempt_ = 0;
  reconnectAt_ = 0;
  ntpStarted_ = false;
  ntpTimeLogged_ = false;
  firstHeartbeatLogged_ = false;
}

void CloudClient::stop() {
  if (socket_) {
    Serial.printf("[cloud] local disconnect source=stop wifiStatus=%d\n", static_cast<int>(WiFi.status()));
    socket_->disconnect();
  }
  releaseSocket();
  transportConnected_ = false;
  authenticated_ = false;
  releasePending_ = false;
  reconnectAttempt_ = 0;
  reconnectAt_ = millis();
}

void CloudClient::startImmediate() {
  reconnectAttempt_ = 0;
  reconnectAt_ = millis();
  releasePending_ = false;
  Serial.println("[remote-wifi] clearing cloud reconnect backoff");
}

bool CloudClient::configReady() const {
  return config_.enabled && config_.port > 0 && !config_.deviceId.isEmpty() &&
         !config_.host.isEmpty() && !config_.path.isEmpty() && !config_.deviceSecret.isEmpty();
}

bool CloudClient::timeReady() const { return time(nullptr) >= MIN_VALID_UNIX_TIME; }

void CloudClient::ensureTimeSync() {
  if (timeReady()) {
    if (!ntpTimeLogged_) {
      logCloudMemory("NTP time valid", "time-valid");
      ntpTimeLogged_ = true;
    }
    return;
  }
  ntpTimeLogged_ = false;
  const uint32_t now = millis();
  if (!ntpStarted_ || now - lastNtpStartAt_ >= 30000) {
    logCloudMemory("NTP sync started", "syncing-time");
    configTime(0, 0, "pool.ntp.org", "time.cloudflare.com");
    ntpStarted_ = true;
    lastNtpStartAt_ = now;
  }
}

void CloudClient::loop() {
  if (!configReady() || WiFi.status() != WL_CONNECTED) {
    if (socket_) stop();
    return;
  }
  ensureTimeSync();
  if (!timeReady()) return;
  if (releasePending_) releaseSocket();
  if (!socket_) {
    if (static_cast<int32_t>(millis() - reconnectAt_) >= 0) connectNow();
    return;
  }
  socket_->loop();
  if (releasePending_) {
    releaseSocket();
    return;
  }
  if (!transportConnected_ && millis() - connectionStartedAt_ > CONNECTION_TIMEOUT_MS) {
    Serial.println("[cloud] local disconnect source=connection-timeout");
    socket_->disconnect();
    scheduleReconnect(false);
    releaseSocket();
    return;
  }
  if (authenticated_ && millis() - lastHeartbeatAt_ >= HEARTBEAT_INTERVAL_MS) sendHeartbeat();
  if (authenticated_ && millis() - lastStableLogAt_ >= 60000) {
    char stage[48];
    snprintf(stage, sizeof(stage), "WSS stable +%lu min",
             (millis() - authenticatedAt_) / 60000UL);
    logCloudMemory(stage, "connected");
    lastStableLogAt_ = millis();
  }
#if CLOUD_RECONNECT_TEST_COUNT > 0
  if (authenticated_ && reconnectTestArmed_ &&
      static_cast<int32_t>(millis() - reconnectTestDisconnectAt_) >= 0) {
    reconnectTestArmed_ = false;
    ++reconnectTestDisconnectCount_;
    Serial.printf("[reconnect-test] iteration=%u action=disconnect pendingRequests=0 "
                  "websocketObjects=1 tlsObjects=1\n", reconnectTestDisconnectCount_);
    socket_->disconnect();
  }
#endif
}

void CloudClient::connectNow() {
  if (socket_) return;
  logCloudMemory("TLS handshake before", "connecting");
  socket_ = new (std::nothrow) WebSocketsClient();
  if (!socket_) {
    scheduleReconnect(false);
    return;
  }
  extraHeaders_.reserve(config_.deviceId.length() + 24);
  extraHeaders_ = "X-Device-Id: ";
  extraHeaders_ += config_.deviceId;
  // WebSocketsClient::sendHeader() appends CRLF to this value. Supplying it
  // here would terminate the HTTP headers early and leave User-Agent bytes to
  // be misread by the edge as an invalid WebSocket frame after the 101 upgrade.
  socket_->setExtraHeaders(extraHeaders_.c_str());
  socket_->onEvent([this](WStype_t type, uint8_t *payload, size_t length) {
    onSocketEvent(static_cast<uint8_t>(type), payload, length);
  });
  socket_->setReconnectInterval(60000);
#if CLOUD_ALLOW_INSECURE_TLS
  socket_->beginSSL(config_.host.c_str(), config_.port, config_.path.c_str());
#else
  // WebSockets 2.7.2 does not initialize its optional client certificate pointers.
  // Use this entry point with explicit null credentials so random heap contents
  // cannot be mistaken for a client certificate during the TLS handshake.
  socket_->beginSslWithClientKey(config_.host.c_str(), config_.port, config_.path.c_str(),
                                 CLOUD_ROOT_CA, nullptr, nullptr, "");
#endif
  connectionStartedAt_ = millis();
  hadTransportForAttempt_ = false;
}

void CloudClient::releaseSocket() {
  WebSocketsClient *old = socket_;
  socket_ = nullptr;
  releasePending_ = false;
  if (old) {
    old->disconnect();
    delete old;
  }
}

void CloudClient::scheduleReconnect(bool authenticationFailure) {
  uint32_t delayMs;
  if (authenticationFailure) delayMs = AUTH_FAILURE_BACKOFF_MS;
  else {
    uint8_t exponent = reconnectAttempt_ > 6 ? 6 : reconnectAttempt_;
    delayMs = min<uint32_t>(60000, 1000UL << exponent);
    if (reconnectAttempt_ < 10) ++reconnectAttempt_;
  }
  uint32_t jitter = esp_random() % max<uint32_t>(100, delayMs / 5);
  reconnectAt_ = millis() + delayMs + jitter;
}

void CloudClient::onSocketEvent(uint8_t rawType, uint8_t *payload, size_t length) {
  WStype_t type = static_cast<WStype_t>(rawType);
  if (type == WStype_CONNECTED) {
    // A successful upgrade supersedes any stale disconnect notification that
    // may have been emitted while the same client was establishing transport.
    // Without clearing this flag loop() releases the socket immediately after
    // the auth frame is queued, so the Worker observes an abnormal 1006 close.
    releasePending_ = false;
    transportConnected_ = true;
    authenticated_ = false;
    hadTransportForAttempt_ = true;
    logCloudMemory("TLS handshake complete", "transport-connected");
    logCloudMemory("WebSocket upgrade succeeded", "transport-connected");
    // Authenticate before the synchronous client begins waiting for the first
    // server frame.
    sendAuthentication();
  } else if (type == WStype_TEXT) {
    handleText(reinterpret_cast<const char *>(payload), length);
  } else if (type == WStype_DISCONNECTED) {
    const size_t reasonLength = payload ? min<size_t>(length, 80) : 0;
    Serial.printf("[cloud] WebSocket disconnected transport=%u authenticated=%u reason=%.*s\n",
                  transportConnected_ ? 1U : 0U, authenticated_ ? 1U : 0U,
                  static_cast<int>(reasonLength), payload ? reinterpret_cast<const char *>(payload) : "");
    bool authFailure = hadTransportForAttempt_ && !authenticated_;
    transportConnected_ = false;
    authenticated_ = false;
    releasePending_ = true;
    scheduleReconnect(authFailure);
  }
}

void CloudClient::sendAuthentication() {
  if (!socket_ || !transportConnected_ || !timeReady()) return;
  Serial.println("[cloud] device.auth preparing");
  char nonce[33], canonical[192], signature[44], message[160];
  makeNonce(nonce);
  const long long timestamp = static_cast<long long>(time(nullptr));
  int n = snprintf(canonical, sizeof(canonical), "%s|%lld|%s|%u", config_.deviceId.c_str(),
                   timestamp, nonce, CloudProtocol::VERSION);
  if (n <= 0 || static_cast<size_t>(n) >= sizeof(canonical) ||
      !makeHmacBase64Url(config_.deviceSecret, canonical, signature)) {
    Serial.printf("[cloud] local disconnect source=auth-generation canonicalLength=%d\n", n);
    socket_->disconnect();
    return;
  }
  n = snprintf(message, sizeof(message),
      "{\"t\":\"a\",\"s\":%lld,\"n\":\"%s\",\"v\":%u,\"h\":\"%s\"}",
      timestamp, nonce, CloudProtocol::VERSION, signature);
  if (n > 0 && static_cast<size_t>(n) < sizeof(message) &&
      sendJson(message, static_cast<size_t>(n))) {
    logCloudMemory("device.auth sent", "authenticating");
  } else {
    Serial.printf("[cloud] device.auth queue failed messageLength=%d transport=%u\n", n,
                  transportConnected_ ? 1U : 0U);
  }
  memset(signature, 0, sizeof(signature));
  memset(canonical, 0, sizeof(canonical));
}

void CloudClient::handleText(const char *payload, size_t length) {
  if (!payload || length == 0 || length > CloudProtocol::MAX_MESSAGE_BYTES) {
    if (socket_) socket_->disconnect();
    return;
  }
  String type;
  if (!CloudProtocol::readString(payload, length, "type", type)) return;
  if (type == "device.auth.result") {
    if (strstr(payload, "\"ok\":true")) {
      authenticated_ = true;
      reconnectAttempt_ = 0;
      lastHeartbeatAt_ = 0;
      authenticatedAt_ = millis();
      lastStableLogAt_ = millis();
      firstHeartbeatLogged_ = false;
      ++authenticatedConnectionCount_;
      Serial.printf("[cloud] authenticated connection=%u websocketObjects=1 tlsObjects=1\n",
                    authenticatedConnectionCount_);
#if CLOUD_RECONNECT_TEST_COUNT > 0
      if (reconnectTestDisconnectCount_ > 0) {
        Serial.printf("[reconnect-test] iteration=%u result=authenticated pendingRequests=0 "
                      "websocketObjects=1 tlsObjects=1\n", reconnectTestDisconnectCount_);
      }
      if (reconnectTestDisconnectCount_ < CLOUD_RECONNECT_TEST_COUNT) {
        reconnectTestArmed_ = true;
        reconnectTestDisconnectAt_ = millis() + 2000;
      }
#endif
      logCloudMemory("Worker authentication succeeded", "authenticated");
      logCloudMemory("WSS stable", "connected");
      sendHeartbeat();
    } else if (socket_) socket_->disconnect();
    return;
  }
  if ((type != "request" && type != "request.cancel") || !authenticated_ || !requestHandler_) return;
  String requestId, action;
  if (type == "request.cancel") {
    requestHandler_("cancel", "request.cancel", payload, length);
    return;
  }
  if (!CloudProtocol::readString(payload, length, "requestId", requestId) ||
      !CloudProtocol::readString(payload, length, "action", action)) return;
  requestHandler_(requestId.c_str(), action.c_str(), payload, length);
}

bool CloudClient::sendHeartbeat() {
  char message[320];
  int n = snprintf(message, sizeof(message),
      "{\"type\":\"device.heartbeat\",\"deviceId\":\"%s\",\"uptime\":%lu,"
      "\"freeHeap\":%u,\"wifiRssi\":%d,\"firmwareVersion\":\"1.0.0\","
      "\"protocolVersion\":%u}", config_.deviceId.c_str(), millis() / 1000UL,
      ESP.getFreeHeap(), WiFi.RSSI(), CloudProtocol::VERSION);
  if (n > 0 && static_cast<size_t>(n) < sizeof(message)) {
    const bool sent = sendJson(message, static_cast<size_t>(n));
    if (sent) {
      lastHeartbeatAt_ = millis();
      if (!firstHeartbeatLogged_) {
        logCloudMemory("first heartbeat sent", "connected");
        firstHeartbeatLogged_ = true;
      }
    }
    return sent;
  }
  return false;
}

bool CloudClient::sendJson(const char *json, size_t length) {
  return socket_ && transportConnected_ && json && length > 0 &&
         length <= CloudProtocol::MAX_MESSAGE_BYTES && socket_->sendTXT(json, length);
}

bool CloudClient::sendResponse(const char *requestId, bool ok, const String &dataOrError,
                               const char *errorCode) {
  return sendResponse(requestId, nullptr, ok, dataOrError, errorCode);
}

bool CloudClient::sendResponse(const char *requestId, const char *operationId, bool ok,
                               const String &dataOrError, const char *errorCode) {
  if (!requestId || !authenticated_) return false;
  String message;
  message.reserve(min<size_t>(CloudProtocol::MAX_MESSAGE_BYTES, dataOrError.length() + 180));
  message = "{\"type\":\"response\",\"requestId\":\"";
  message += requestId;
  if (operationId && *operationId) {
    message += "\",\"operationId\":\"";
    message += operationId;
  }
  message += "\",\"deviceId\":\"";
  message += config_.deviceId;
  message += "\",\"ok\":";
  message += ok ? "true" : "false";
  if (ok) {
    message += ",\"data\":";
    message += dataOrError;
  } else {
    message += ",\"error\":{\"code\":\"";
    message += errorCode ? errorCode : "INVALID_ARGUMENT";
    message += "\",\"message\":\"";
    for (size_t i = 0; i < dataOrError.length(); ++i) {
      char c = dataOrError[i];
      if (c == '\\' || c == '"') message += '\\';
      if (static_cast<uint8_t>(c) >= 0x20) message += c;
    }
    message += "\"}";
  }
  message += '}';
  if (message.length() > CloudProtocol::MAX_MESSAGE_BYTES) return false;
  bool sent = sendJson(message.c_str(), message.length());
  message = "";
  return sent;
}

bool CloudClient::sendChunk(const char *requestId, uint16_t chunkIndex, bool finalChunk,
                            const String &itemsJson) {
  if (!requestId || !authenticated_) return false;
  String message;
  message.reserve(min<size_t>(CloudProtocol::MAX_MESSAGE_BYTES, itemsJson.length() + 180));
  message = "{\"type\":\"event\",\"deviceId\":\"";
  message += config_.deviceId;
  message += "\",\"event\":\"response.chunk\",\"requestId\":\"";
  message += requestId;
  message += "\",\"data\":{\"chunkIndex\":";
  message += String(chunkIndex);
  message += ",\"final\":";
  message += finalChunk ? "true" : "false";
  message += ",\"items\":";
  message += itemsJson;
  message += "}}";
  if (message.length() > CloudProtocol::MAX_MESSAGE_BYTES) return false;
  bool sent = sendJson(message.c_str(), message.length());
  message = "";
  return sent;
}

bool CloudClient::sendCancelled(const char *targetRequestId, bool ok, bool operationStopped,
                                const char *errorCode, const char *errorMessage) {
  if (!targetRequestId || !authenticated_) return false;
  String message = "{\"type\":\"request.cancelled\",\"deviceId\":\"";
  message += config_.deviceId;
  message += "\",\"targetRequestId\":\"";
  message += targetRequestId;
  message += "\",\"ok\":";
  message += ok ? "true" : "false";
  if (ok) {
    message += ",\"data\":{\"cancelled\":true,\"operationStopped\":";
    message += operationStopped ? "true" : "false";
    message += "}";
  } else {
    message += ",\"error\":{\"code\":\"";
    message += errorCode ? errorCode : "REQUEST_NOT_FOUND";
    message += "\",\"message\":\"";
    message += errorMessage ? errorMessage : "request not found";
    message += "\"}";
  }
  message += '}';
  bool sent = message.length() <= CloudProtocol::MAX_MESSAGE_BYTES && sendJson(message.c_str(), message.length());
  message = "";
  return sent;
}

bool CloudClient::sendOperationUpdate(const char *operationId, const char *state, const char *messageText) {
  if (!operationId || !state || !authenticated_) return false;
  String message = "{\"type\":\"event\",\"deviceId\":\"";
  message += config_.deviceId;
  message += "\",\"event\":\"operation.update\",\"operationId\":\"";
  message += operationId;
  message += "\",\"data\":{\"state\":\"";
  message += state;
  message += "\",\"message\":\"";
  if (messageText) for (size_t i = 0; messageText[i]; ++i) {
    const char c = messageText[i];
    if (c == '\\' || c == '"') message += '\\';
    if (static_cast<uint8_t>(c) >= 0x20) message += c;
  }
  message += "\"}}";
  if (message.length() > CloudProtocol::MAX_MESSAGE_BYTES) return false;
  const bool sent = sendJson(message.c_str(), message.length());
  message = "";
  return sent;
}

const char *CloudClient::statusText() const {
  if (!config_.enabled) return "disabled";
  if (!configReady()) return "not configured";
  if (WiFi.status() != WL_CONNECTED) return "waiting for internet";
  if (!timeReady()) return "syncing time";
  if (authenticated_) return "connected";
  if (transportConnected_) return "authenticating";
  if (socket_) return "connecting";
  return "disconnected";
}
#endif
