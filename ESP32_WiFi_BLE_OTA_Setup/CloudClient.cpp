#include "CloudClient.h"

#if ENABLE_CLOUD_REMOTE
#include <WiFi.h>
#include <WebSocketsClient.h>
#include <esp_heap_caps.h>
#include <mbedtls/md.h>
#include <time.h>

#include "CloudProtocol.h"
#include "CloudRootCA.h"

namespace {
constexpr uint32_t HEARTBEAT_INTERVAL_MS = 30000;
constexpr uint32_t CONNECTION_TIMEOUT_MS = 20000;
constexpr uint32_t AUTH_FAILURE_BACKOFF_MS = 30000;
constexpr time_t MIN_VALID_UNIX_TIME = 1700000000;

void logCloudMemory(const char *stage) {
  Serial.printf("[memory] %s heap=%u minHeap=%u largest=%u psram=%u minPsram=%u\n", stage,
                ESP.getFreeHeap(), ESP.getMinFreeHeap(),
                heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),
                ESP.getFreePsram(), ESP.getMinFreePsram());
}

bool makeHmacHex(const String &secret, const char *message, char output[65]) {
  const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!info) return false;
  unsigned char digest[32];
  int result = mbedtls_md_hmac(info,
      reinterpret_cast<const unsigned char *>(secret.c_str()), secret.length(),
      reinterpret_cast<const unsigned char *>(message), strlen(message), digest);
  if (result != 0) return false;
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0; i < sizeof(digest); ++i) {
    output[i * 2] = hex[digest[i] >> 4];
    output[i * 2 + 1] = hex[digest[i] & 0x0f];
  }
  output[64] = '\0';
  return true;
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
}

void CloudClient::stop() {
  if (socket_) socket_->disconnect();
  releaseSocket();
  transportConnected_ = false;
  authenticated_ = false;
  releasePending_ = false;
}

bool CloudClient::configReady() const {
  return config_.enabled && config_.port > 0 && !config_.deviceId.isEmpty() &&
         !config_.host.isEmpty() && !config_.path.isEmpty() && !config_.deviceSecret.isEmpty();
}

bool CloudClient::timeReady() const { return time(nullptr) >= MIN_VALID_UNIX_TIME; }

void CloudClient::ensureTimeSync() {
  if (timeReady()) return;
  const uint32_t now = millis();
  if (!ntpStarted_ || now - lastNtpStartAt_ >= 30000) {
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
    socket_->disconnect();
    scheduleReconnect(false);
    releaseSocket();
    return;
  }
  if (authenticated_ && millis() - lastHeartbeatAt_ >= HEARTBEAT_INTERVAL_MS) sendHeartbeat();
}

void CloudClient::connectNow() {
  if (socket_) return;
  logCloudMemory("TLS before");
  socket_ = new (std::nothrow) WebSocketsClient();
  if (!socket_) {
    scheduleReconnect(false);
    return;
  }
  extraHeaders_.reserve(config_.deviceId.length() + 24);
  extraHeaders_ = "X-Device-Id: ";
  extraHeaders_ += config_.deviceId;
  extraHeaders_ += "\r\n";
  socket_->setExtraHeaders(extraHeaders_.c_str());
  socket_->onEvent([this](WStype_t type, uint8_t *payload, size_t length) {
    onSocketEvent(static_cast<uint8_t>(type), payload, length);
  });
  socket_->setReconnectInterval(60000);
  socket_->enableHeartbeat(15000, 4000, 2);
#if CLOUD_ALLOW_INSECURE_TLS
  socket_->beginSSL(config_.host.c_str(), config_.port, config_.path.c_str());
#else
  socket_->beginSslWithCA(config_.host.c_str(), config_.port, config_.path.c_str(), CLOUD_ROOT_CA, "");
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
    transportConnected_ = true;
    authenticated_ = false;
    hadTransportForAttempt_ = true;
    logCloudMemory("TLS and WSS connected");
    sendAuthentication();
  } else if (type == WStype_TEXT) {
    handleText(reinterpret_cast<const char *>(payload), length);
  } else if (type == WStype_DISCONNECTED) {
    bool authFailure = hadTransportForAttempt_ && !authenticated_;
    transportConnected_ = false;
    authenticated_ = false;
    releasePending_ = true;
    scheduleReconnect(authFailure);
  }
}

void CloudClient::sendAuthentication() {
  if (!socket_ || !transportConnected_ || !timeReady()) return;
  char nonce[33], canonical[192], signature[65], message[512];
  makeNonce(nonce);
  const long long timestamp = static_cast<long long>(time(nullptr));
  int n = snprintf(canonical, sizeof(canonical), "%s|%lld|%s|%u", config_.deviceId.c_str(),
                   timestamp, nonce, CloudProtocol::VERSION);
  if (n <= 0 || static_cast<size_t>(n) >= sizeof(canonical) ||
      !makeHmacHex(config_.deviceSecret, canonical, signature)) {
    socket_->disconnect();
    return;
  }
  n = snprintf(message, sizeof(message),
      "{\"type\":\"device.auth\",\"deviceId\":\"%s\",\"timestamp\":%lld,"
      "\"nonce\":\"%s\",\"protocolVersion\":%u,\"signature\":\"%s\"}",
      config_.deviceId.c_str(), timestamp, nonce, CloudProtocol::VERSION, signature);
  if (n > 0 && static_cast<size_t>(n) < sizeof(message)) sendJson(message, static_cast<size_t>(n));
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
      logCloudMemory("WSS authenticated");
      sendHeartbeat();
    } else if (socket_) socket_->disconnect();
    return;
  }
  if (type != "request" || !authenticated_ || !requestHandler_) return;
  String requestId, action;
  if (!CloudProtocol::readString(payload, length, "requestId", requestId) ||
      !CloudProtocol::readString(payload, length, "action", action)) return;
  requestHandler_(requestId.c_str(), action.c_str(), payload, length);
}

void CloudClient::sendHeartbeat() {
  char message[320];
  int n = snprintf(message, sizeof(message),
      "{\"type\":\"device.heartbeat\",\"deviceId\":\"%s\",\"uptime\":%lu,"
      "\"freeHeap\":%u,\"wifiRssi\":%d,\"firmwareVersion\":\"1.0.0\","
      "\"protocolVersion\":%u}", config_.deviceId.c_str(), millis() / 1000UL,
      ESP.getFreeHeap(), WiFi.RSSI(), CloudProtocol::VERSION);
  if (n > 0 && static_cast<size_t>(n) < sizeof(message)) {
    sendJson(message, static_cast<size_t>(n));
    lastHeartbeatAt_ = millis();
  }
}

bool CloudClient::sendJson(const char *json, size_t length) {
  return socket_ && transportConnected_ && json && length > 0 &&
         length <= CloudProtocol::MAX_MESSAGE_BYTES && socket_->sendTXT(json, length);
}

bool CloudClient::sendResponse(const char *requestId, bool ok, const String &dataOrError,
                               const char *errorCode) {
  if (!requestId || !authenticated_) return false;
  String message;
  message.reserve(min<size_t>(CloudProtocol::MAX_MESSAGE_BYTES, dataOrError.length() + 180));
  message = "{\"type\":\"response\",\"requestId\":\"";
  message += requestId;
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
