#include <Arduino.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <WebServer.h>
#include <WebSocketsClient.h>
#include <WiFi.h>
#include <esp_system.h>
#include <mbedtls/md.h>
#include <time.h>

namespace Config {
constexpr uint32_t kSerialBaud = 115200;
constexpr uint8_t kProtocolVersion = 1;
constexpr char kFirmwareVersion[] = "1.7-recovery";
constexpr char kNvsNamespace[] = "setup";
constexpr char kDefaultDeviceId[] = "esp32-s3-001";
constexpr char kDefaultCloudHost[] = "esp32-device.pzq1688.com";
constexpr uint16_t kDefaultCloudPort = 443;
constexpr char kDefaultCloudPath[] = "/ws/device";
constexpr char kDefaultApSsid[] = "ESP32-Setup";
constexpr char kDefaultApPassword[] = "12345678";
constexpr char kDefaultApIp[] = "192.168.4.1";
constexpr uint8_t kMaxCredentials = 5;
constexpr uint32_t kWifiAttemptMs = 25000;
constexpr uint32_t kHeartbeatMs = 15000;
constexpr uint32_t kCloudRetryMs = 5000;
constexpr time_t kMinimumValidEpoch = 1700000000;
}

struct WifiCredential {
  String ssid;
  String password;
  String security;
  bool autoConnect = true;
};

struct DeviceSettings {
  String deviceId = Config::kDefaultDeviceId;
  String cloudHost = Config::kDefaultCloudHost;
  String cloudPath = Config::kDefaultCloudPath;
  String cloudSecret;
  uint16_t cloudPort = Config::kDefaultCloudPort;
  bool cloudEnabled = true;
  bool wifiEnabled = true;
  bool apUserEnabled = true;
  String apSsid = Config::kDefaultApSsid;
  String apPassword = Config::kDefaultApPassword;
  String apIp = Config::kDefaultApIp;
  String adminUser = "admin";
  WifiCredential credentials[Config::kMaxCredentials];
  uint8_t credentialCount = 0;
};

DeviceSettings settings;
WebServer portal(80);
WebSocketsClient cloudSocket;

bool portalStarted = false;
bool apActive = false;
bool wifiAttemptActive = false;
uint8_t wifiAttemptIndex = 0;
uint32_t wifiAttemptStartedAt = 0;
bool cloudStarted = false;
bool cloudTransportConnected = false;
bool cloudAuthenticated = false;
uint32_t lastHeartbeatAt = 0;
String installedFirmwareVersion;
String scheduledConnectSsid;
uint32_t scheduledConnectAt = 0;

String indexedKey(const char* prefix, uint8_t index, const char* suffix) {
  char key[16];
  snprintf(key, sizeof(key), "%s%u%s", prefix, index, suffix);
  return String(key);
}

void loadSettings() {
  Preferences p;
  if (!p.begin(Config::kNvsNamespace, true)) {
    Serial.println("[settings] NVS unavailable; using safe defaults");
    return;
  }

  settings.deviceId = p.getString("cloud_device_id", Config::kDefaultDeviceId);
  settings.cloudHost = p.getString("cloud_host", Config::kDefaultCloudHost);
  settings.cloudPort = p.getUShort("cloud_port", Config::kDefaultCloudPort);
  settings.cloudPath = p.getString("cloud_path", Config::kDefaultCloudPath);
  settings.cloudSecret = p.getString("cloud_secret", "");
  settings.cloudEnabled = p.getBool("cloud_enabled", true);
  settings.wifiEnabled = p.getBool("wifi_enabled", true);
  settings.apUserEnabled = p.getBool("ap_enabled", true);
  settings.apSsid = p.getString("ap_ssid", Config::kDefaultApSsid);
  settings.apPassword = p.getString("ap_pass", Config::kDefaultApPassword);
  settings.apIp = p.getString("ap_ip", Config::kDefaultApIp);
  settings.adminUser = p.getString("admin_user", "admin");

  uint8_t storedCount = p.getUChar("wifi_count", 0);
  storedCount = min<uint8_t>(storedCount, Config::kMaxCredentials);
  for (uint8_t i = 0; i < storedCount; ++i) {
    WifiCredential c;
    c.ssid = p.getString(indexedKey("wifi_", i, "_ssid").c_str(), "");
    c.password = p.getString(indexedKey("wifi_", i, "_pass").c_str(), "");
    c.security = p.getString(indexedKey("wifi_", i, "_sec").c_str(), "WPA2");
    c.autoConnect = p.getBool(indexedKey("wifi_", i, "_auto").c_str(), true);
    if (!c.ssid.isEmpty()) settings.credentials[settings.credentialCount++] = c;
  }

  if (settings.credentialCount == 0) {
    WifiCredential legacy;
    legacy.ssid = p.getString("wifi_ssid", "");
    legacy.password = p.getString("wifi_pass", "");
    legacy.security = p.getString("wifi_sec", "WPA2");
    legacy.autoConnect = p.getBool("wifi_auto", true);
    if (!legacy.ssid.isEmpty()) settings.credentials[settings.credentialCount++] = legacy;
  }
  p.end();

  Serial.printf("[settings] wifiCount=%u cloudEnabled=%s secretPresent=%s\n",
                settings.credentialCount,
                settings.cloudEnabled ? "true" : "false",
                settings.cloudSecret.isEmpty() ? "false" : "true");
}

bool saveAllCredentials() {
  Preferences p;
  if (!p.begin(Config::kNvsNamespace, false)) return false;
  p.putUChar("wifi_count", settings.credentialCount);
  for (uint8_t i = 0; i < Config::kMaxCredentials; ++i) {
    const String ssidKey = indexedKey("wifi_", i, "_ssid");
    const String passKey = indexedKey("wifi_", i, "_pass");
    const String secKey = indexedKey("wifi_", i, "_sec");
    const String autoKey = indexedKey("wifi_", i, "_auto");
    if (i < settings.credentialCount) {
      p.putString(ssidKey.c_str(), settings.credentials[i].ssid);
      p.putString(passKey.c_str(), settings.credentials[i].password);
      p.putString(secKey.c_str(), settings.credentials[i].security);
      p.putBool(autoKey.c_str(), settings.credentials[i].autoConnect);
    } else {
      p.remove(ssidKey.c_str());
      p.remove(passKey.c_str());
      p.remove(secKey.c_str());
      p.remove(autoKey.c_str());
    }
  }
  if (settings.credentialCount > 0) {
    p.putString("wifi_ssid", settings.credentials[0].ssid);
    p.putString("wifi_pass", settings.credentials[0].password);
    p.putString("wifi_sec", settings.credentials[0].security);
    p.putBool("wifi_auto", settings.credentials[0].autoConnect);
  }
  p.end();
  return true;
}

int findCredential(const String& ssid) {
  for (uint8_t i = 0; i < settings.credentialCount; ++i) {
    if (settings.credentials[i].ssid == ssid) return i;
  }
  return -1;
}

bool upsertCredential(const String& ssid, const String& password, const String& security, bool autoConnect) {
  if (ssid.isEmpty()) return false;
  int index = findCredential(ssid);
  if (index < 0) {
    if (settings.credentialCount >= Config::kMaxCredentials) index = Config::kMaxCredentials - 1;
    else index = settings.credentialCount++;
  }
  settings.credentials[index].ssid = ssid;
  settings.credentials[index].password = password;
  settings.credentials[index].security = security.isEmpty() ? "WPA2" : security;
  settings.credentials[index].autoConnect = autoConnect;
  return saveAllCredentials();
}

bool removeCredential(const String& ssid) {
  int index = findCredential(ssid);
  if (index < 0) return false;
  for (uint8_t i = index; i + 1 < settings.credentialCount; ++i) {
    settings.credentials[i] = settings.credentials[i + 1];
  }
  if (settings.credentialCount > 0) --settings.credentialCount;
  return saveAllCredentials();
}

bool shouldRunAp() {
  return settings.apUserEnabled || WiFi.status() != WL_CONNECTED;
}

bool ensureApRunning() {
  if (!shouldRunAp()) return false;
  if (WiFi.getMode() != WIFI_AP_STA) WiFi.mode(WIFI_AP_STA);
  if (apActive && WiFi.softAPIP() != IPAddress(0, 0, 0, 0)) return true;

  IPAddress ip;
  if (!ip.fromString(settings.apIp)) ip.fromString(Config::kDefaultApIp);
  WiFi.softAPConfig(ip, ip, IPAddress(255, 255, 255, 0));
  bool ok = settings.apPassword.length() >= 8
                ? WiFi.softAP(settings.apSsid.c_str(), settings.apPassword.c_str())
                : WiFi.softAP(settings.apSsid.c_str());
  apActive = ok;
  Serial.printf("[ap] start ok=%s ssidLength=%u ip=%s staStatus=%d\n",
                ok ? "true" : "false",
                settings.apSsid.length(),
                WiFi.softAPIP().toString().c_str(),
                WiFi.status());
  return ok;
}

void applyApPolicy() {
  if (shouldRunAp()) {
    ensureApRunning();
  } else if (apActive) {
    WiFi.softAPdisconnect(false);
    apActive = false;
    Serial.println("[ap] stopped by user policy while STA remains connected");
  }
}

void startWifiAttempt(uint8_t index) {
  ensureApRunning();
  if (!settings.wifiEnabled || index >= settings.credentialCount) return;
  WifiCredential& c = settings.credentials[index];
  if (!c.autoConnect || c.ssid.isEmpty()) return;

  // Critical recovery invariant: never leave AP+STA mode while reconnecting.
  if (WiFi.getMode() != WIFI_AP_STA) WiFi.mode(WIFI_AP_STA);
  WiFi.disconnect(false, false);
  WiFi.begin(c.ssid.c_str(), c.password.c_str());
  wifiAttemptIndex = index;
  wifiAttemptStartedAt = millis();
  wifiAttemptActive = true;
  Serial.printf("[wifi] attempt index=%u ssidLength=%u passwordPresent=%s AP=%s\n",
                index, c.ssid.length(), c.password.isEmpty() ? "false" : "true",
                apActive ? "active" : "inactive");
}

void startNextWifiAttempt() {
  if (settings.credentialCount == 0) {
    wifiAttemptActive = false;
    ensureApRunning();
    return;
  }
  for (uint8_t step = 1; step <= settings.credentialCount; ++step) {
    uint8_t candidate = (wifiAttemptIndex + step) % settings.credentialCount;
    if (settings.credentials[candidate].autoConnect && !settings.credentials[candidate].ssid.isEmpty()) {
      startWifiAttempt(candidate);
      return;
    }
  }
  wifiAttemptActive = false;
  ensureApRunning();
}

void maintainWifi() {
  applyApPolicy();
  if (!settings.wifiEnabled) return;

  if (WiFi.status() == WL_CONNECTED) {
    if (wifiAttemptActive) {
      Serial.printf("[wifi] connected ip=%s rssi=%d AP=%s\n",
                    WiFi.localIP().toString().c_str(), WiFi.RSSI(), apActive ? "active" : "inactive");
      wifiAttemptActive = false;
      applyApPolicy();
    }
    return;
  }

  ensureApRunning();
  if (!wifiAttemptActive) {
    if (settings.credentialCount > 0) startWifiAttempt(wifiAttemptIndex % settings.credentialCount);
    return;
  }

  if (millis() - wifiAttemptStartedAt >= Config::kWifiAttemptMs) {
    Serial.printf("[wifi] timeout index=%u status=%d AP=%s ip=%s\n",
                  wifiAttemptIndex, WiFi.status(), apActive ? "active" : "inactive",
                  WiFi.localIP().toString().c_str());
    startNextWifiAttempt();
  }
}

String htmlEscape(const String& input) {
  String output;
  output.reserve(input.length() + 16);
  for (char c : input) {
    if (c == '&') output += F("&amp;");
    else if (c == '<') output += F("&lt;");
    else if (c == '>') output += F("&gt;");
    else if (c == '\"') output += F("&quot;");
    else output += c;
  }
  return output;
}

String portalPage(const String& notice = "") {
  String page;
  page.reserve(3500);
  page += F("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>");
  page += F("<meta name='viewport' content='width=device-width,initial-scale=1'>");
  page += F("<title>ESP32 配网恢复</title><style>body{font-family:sans-serif;background:#f4f6fa;margin:0;padding:20px;color:#172033}.card{max-width:560px;margin:20px auto;background:white;padding:22px;border-radius:16px;box-shadow:0 4px 20px #0001}input,select,button{box-sizing:border-box;width:100%;padding:12px;margin:7px 0;border:1px solid #ccd3df;border-radius:9px}button{background:#1769d2;color:#fff;border:0;font-size:16px}.ok{background:#e7f7ec;padding:10px;border-radius:8px}.muted{color:#667085}</style></head><body><section class='card'>");
  page += F("<h1>ESP32 配网恢复</h1>");
  if (!notice.isEmpty()) page += "<p class='ok'>" + htmlEscape(notice) + "</p>";
  page += "<p>热点：<b>" + htmlEscape(settings.apSsid) + "</b><br>本地 IP：" + WiFi.softAPIP().toString() + "</p>";
  page += "<p>STA 状态：" + String(WiFi.status() == WL_CONNECTED ? "已连接" : "未连接，热点保持开放") + "<br>STA IP：" + WiFi.localIP().toString() + "</p>";
  page += F("<form method='post' action='/save'><label>2.4 GHz Wi-Fi 名称</label><input name='ssid' required maxlength='32'><label>密码</label><input name='password' type='password' maxlength='64'><label>安全类型</label><select name='security'><option>WPA2</option><option>WPA3</option><option>open</option></select><button type='submit'>保存并连接</button></form>");
  page += F("<h2>已保存网络</h2>");
  if (settings.credentialCount == 0) page += F("<p class='muted'>暂无</p>");
  for (uint8_t i = 0; i < settings.credentialCount; ++i) {
    page += "<p>" + htmlEscape(settings.credentials[i].ssid) + (settings.credentials[i].autoConnect ? " · 自动连接" : " · 已停用") + "</p>";
  }
  page += F("<p class='muted'>ESP32-S3 仅支持 2.4 GHz Wi-Fi。</p></section></body></html>");
  return page;
}

void handlePortalRoot() {
  portal.send(200, "text/html; charset=utf-8", portalPage());
}

void handlePortalSave() {
  const String ssid = portal.arg("ssid");
  const String password = portal.arg("password");
  const String security = portal.arg("security");
  if (ssid.isEmpty()) {
    portal.send(400, "text/html; charset=utf-8", portalPage("Wi-Fi 名称不能为空"));
    return;
  }
  if (security != "open" && password.length() < 8) {
    portal.send(400, "text/html; charset=utf-8", portalPage("加密 Wi-Fi 密码至少 8 位"));
    return;
  }
  if (!upsertCredential(ssid, password, security, true)) {
    portal.send(500, "text/html; charset=utf-8", portalPage("保存失败"));
    return;
  }
  int index = findCredential(ssid);
  if (index >= 0) startWifiAttempt(index);
  portal.send(200, "text/html; charset=utf-8", portalPage("已保存，正在连接；热点在连接完成前不会关闭"));
}

void handlePortalStatus() {
  JsonDocument doc;
  doc["deviceId"] = settings.deviceId;
  doc["staConnected"] = WiFi.status() == WL_CONNECTED;
  doc["staIp"] = WiFi.localIP().toString();
  doc["apActive"] = apActive;
  doc["apIp"] = WiFi.softAPIP().toString();
  doc["cloudConnected"] = cloudAuthenticated;
  String body;
  serializeJson(doc, body);
  portal.send(200, "application/json", body);
}

void beginPortal() {
  if (portalStarted) return;
  portal.on("/", HTTP_GET, handlePortalRoot);
  portal.on("/save", HTTP_POST, handlePortalSave);
  portal.on("/api/status", HTTP_GET, handlePortalStatus);
  portal.onNotFound(handlePortalRoot);
  portal.begin();
  portalStarted = true;
  Serial.printf("[http] portal started AP=%s STA=%s\n",
                WiFi.softAPIP().toString().c_str(), WiFi.localIP().toString().c_str());
}

String randomNonce() {
  uint8_t bytes[16];
  esp_fill_random(bytes, sizeof(bytes));
  static const char hex[] = "0123456789abcdef";
  char output[sizeof(bytes) * 2 + 1];
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    output[i * 2] = hex[bytes[i] >> 4];
    output[i * 2 + 1] = hex[bytes[i] & 0x0f];
  }
  output[sizeof(bytes) * 2] = '\0';
  return String(output);
}

String hmacSha256Hex(const String& key, const String& message) {
  uint8_t digest[32];
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md || mbedtls_md_hmac(md,
                             reinterpret_cast<const unsigned char*>(key.c_str()), key.length(),
                             reinterpret_cast<const unsigned char*>(message.c_str()), message.length(),
                             digest) != 0) {
    return String();
  }
  static const char hex[] = "0123456789abcdef";
  char output[65];
  for (size_t i = 0; i < sizeof(digest); ++i) {
    output[i * 2] = hex[digest[i] >> 4];
    output[i * 2 + 1] = hex[digest[i] & 0x0f];
  }
  output[64] = '\0';
  return String(output);
}

void sendCloudJson(JsonDocument& doc) {
  String output;
  serializeJson(doc, output);
  cloudSocket.sendTXT(output);
}

void sendDeviceAuth() {
  if (settings.cloudSecret.isEmpty()) {
    Serial.println("[cloud] authentication unavailable: cloud_secret missing in NVS");
    return;
  }
  const time_t now = time(nullptr);
  if (now < Config::kMinimumValidEpoch) {
    Serial.println("[cloud] authentication deferred: system time invalid");
    return;
  }
  const String nonce = randomNonce();
  const String canonical = settings.deviceId + "|" + String(static_cast<long long>(now)) + "|" + nonce + "|" + String(Config::kProtocolVersion);
  const String signature = hmacSha256Hex(settings.cloudSecret, canonical);
  if (signature.isEmpty()) {
    Serial.println("[cloud] authentication HMAC generation failed");
    return;
  }
  JsonDocument doc;
  doc["t"] = "a";
  doc["s"] = static_cast<int64_t>(now);
  doc["n"] = nonce;
  doc["v"] = Config::kProtocolVersion;
  doc["h"] = signature;
  sendCloudJson(doc);
  Serial.println("[cloud] device.auth sent");
}

void sendHeartbeat() {
  if (!cloudAuthenticated) return;
  JsonDocument doc;
  doc["type"] = "device.heartbeat";
  doc["deviceId"] = settings.deviceId;
  doc["uptime"] = millis() / 1000;
  doc["freeHeap"] = ESP.getFreeHeap();
  doc["wifiRssi"] = WiFi.status() == WL_CONNECTED ? WiFi.RSSI() : 0;
  doc["firmwareVersion"] = Config::kFirmwareVersion;
  doc["protocolVersion"] = Config::kProtocolVersion;
  sendCloudJson(doc);
  lastHeartbeatAt = millis();
  Serial.println("[cloud] heartbeat sent");
}

void sendResponse(const String& requestId, JsonDocument& data) {
  JsonDocument response;
  response["type"] = "response";
  response["requestId"] = requestId;
  response["ok"] = true;
  response["data"] = data.as<JsonVariant>();
  sendCloudJson(response);
}

void sendError(const String& requestId, const char* code, const char* message, const char* status = "unsupported") {
  JsonDocument response;
  response["type"] = "response";
  response["requestId"] = requestId;
  response["ok"] = false;
  response["error"]["code"] = code;
  response["error"]["message"] = message;
  response["error"]["status"] = status;
  sendCloudJson(response);
}

void fillSystemStatus(JsonDocument& data) {
  data["type"] = "system.status";
  data["schemaVersion"] = 1;
  data["deviceId"] = settings.deviceId;
  data["protocolVersion"] = Config::kProtocolVersion;

  JsonObject wifi = data["wifi"].to<JsonObject>();
  wifi["connected"] = WiFi.status() == WL_CONNECTED;
  wifi["ssid"] = WiFi.status() == WL_CONNECTED ? WiFi.SSID() : "";
  wifi["ip"] = WiFi.localIP().toString();
  wifi["localIp"] = WiFi.softAPIP().toString();
  wifi["rssi"] = WiFi.status() == WL_CONNECTED ? WiFi.RSSI() : 0;
  wifi["scanRunning"] = false;
  wifi["apEnabled"] = settings.apUserEnabled;
  wifi["apActive"] = apActive;

  JsonObject ble = data["ble"].to<JsonObject>();
  ble["scanRunning"] = false;

  JsonObject system = data["system"].to<JsonObject>();
  system["uptimeMs"] = millis();
  system["firmwareVersion"] = Config::kFirmwareVersion;
  system["freeHeap"] = ESP.getFreeHeap();
  system["minFreeHeap"] = ESP.getMinFreeHeap();
  system["largestFreeBlock"] = ESP.getMaxAllocHeap();
  system["freePsram"] = ESP.getFreePsram();

  JsonObject cloud = data["cloud"].to<JsonObject>();
  cloud["transportConnected"] = cloudTransportConnected;
  cloud["authenticated"] = cloudAuthenticated;
}

void handleSystemStatus(const String& requestId) {
  JsonDocument data;
  fillSystemStatus(data);
  sendResponse(requestId, data);
}

void handleStorageGet(const String& requestId) {
  JsonDocument data;
  data["flashSize"] = ESP.getFlashChipSize();
  data["sketchSize"] = ESP.getSketchSize();
  data["freeSketchSpace"] = ESP.getFreeSketchSpace();
  data["freeHeap"] = ESP.getFreeHeap();
  data["minFreeHeap"] = ESP.getMinFreeHeap();
  data["largestFreeBlock"] = ESP.getMaxAllocHeap();
  data["freePsram"] = ESP.getFreePsram();
  sendResponse(requestId, data);
}

void handleSettingsGet(const String& requestId) {
  JsonDocument data;
  data["username"] = settings.adminUser;
  data["hotspotSsid"] = settings.apSsid;
  data["localIp"] = WiFi.softAPIP().toString();
  sendResponse(requestId, data);
}

void handleWifiSavedList(const String& requestId) {
  JsonDocument data;
  JsonArray items = data["items"].to<JsonArray>();
  for (uint8_t i = 0; i < settings.credentialCount; ++i) {
    JsonObject item = items.add<JsonObject>();
    item["ssid"] = settings.credentials[i].ssid;
    item["security"] = settings.credentials[i].security;
    item["autoConnect"] = settings.credentials[i].autoConnect;
    item["connected"] = WiFi.status() == WL_CONNECTED && WiFi.SSID() == settings.credentials[i].ssid;
  }
  sendResponse(requestId, data);
}

void handleWifiSavedDetail(const String& requestId, JsonVariantConst payload) {
  const String ssid = payload["ssid"] | "";
  int index = findCredential(ssid);
  if (index < 0) {
    sendError(requestId, "NOT_FOUND", "saved Wi-Fi not found", "not_found");
    return;
  }
  JsonDocument data;
  data["ssid"] = settings.credentials[index].ssid;
  data["security"] = settings.credentials[index].security;
  data["autoConnect"] = settings.credentials[index].autoConnect;
  data["connected"] = WiFi.status() == WL_CONNECTED && WiFi.SSID() == ssid;
  data["ipv4"] = data["connected"].as<bool>() ? WiFi.localIP().toString() : "";
  sendResponse(requestId, data);
}

void handleWifiScan(const String& requestId) {
  int count = WiFi.scanNetworks(false, true);
  JsonDocument data;
  JsonArray items = data["items"].to<JsonArray>();
  for (int i = 0; i < count && i < 30; ++i) {
    JsonObject item = items.add<JsonObject>();
    item["ssid"] = WiFi.SSID(i);
    item["rssi"] = WiFi.RSSI(i);
    item["channel"] = WiFi.channel(i);
    item["encrypted"] = WiFi.encryptionType(i) != WIFI_AUTH_OPEN;
    item["security"] = WiFi.encryptionType(i) == WIFI_AUTH_OPEN ? "open" : "WPA2";
    item["connected"] = WiFi.status() == WL_CONNECTED && WiFi.SSID() == WiFi.SSID(i);
  }
  WiFi.scanDelete();
  sendResponse(requestId, data);
}

void persistApPolicy() {
  Preferences p;
  if (p.begin(Config::kNvsNamespace, false)) {
    p.putBool("ap_enabled", settings.apUserEnabled);
    p.end();
  }
}

void scheduleSavedConnection(const String& ssid) {
  scheduledConnectSsid = ssid;
  scheduledConnectAt = millis() + 250;
}

void handleWifiWrite(const String& requestId, const String& action, JsonVariantConst payload) {
  if (action == "wifi.ap.enabled") {
    settings.apUserEnabled = payload["enabled"] | true;
    persistApPolicy();
    applyApPolicy();
    JsonDocument data;
    data["enabled"] = settings.apUserEnabled;
    data["active"] = apActive;
    data["forcedFallback"] = !settings.apUserEnabled && WiFi.status() != WL_CONNECTED;
    sendResponse(requestId, data);
    return;
  }

  if (action == "wifi.autoConnect.set") {
    const String ssid = payload["ssid"] | "";
    int index = findCredential(ssid);
    if (index < 0) {
      sendError(requestId, "NOT_FOUND", "saved Wi-Fi not found", "not_found");
      return;
    }
    settings.credentials[index].autoConnect = payload["enabled"] | false;
    saveAllCredentials();
    JsonDocument data;
    data["ssid"] = ssid;
    data["enabled"] = settings.credentials[index].autoConnect;
    sendResponse(requestId, data);
    return;
  }

  if (action == "wifi.forget") {
    const String ssid = payload["ssid"] | "";
    bool wasConnected = WiFi.status() == WL_CONNECTED && WiFi.SSID() == ssid;
    if (!removeCredential(ssid)) {
      sendError(requestId, "NOT_FOUND", "saved Wi-Fi not found", "not_found");
      return;
    }
    JsonDocument data;
    data["ssid"] = ssid;
    data["removed"] = true;
    sendResponse(requestId, data);
    if (wasConnected) scheduleSavedConnection("");
    return;
  }

  if (action == "wifi.disconnect") {
    JsonDocument data;
    data["accepted"] = true;
    sendResponse(requestId, data);
    scheduleSavedConnection("");
    return;
  }

  if (action == "wifi.connect.saved") {
    const String ssid = payload["ssid"] | "";
    if (findCredential(ssid) < 0) {
      sendError(requestId, "NOT_FOUND", "saved Wi-Fi not found", "not_found");
      return;
    }
    JsonDocument data;
    data["accepted"] = true;
    data["ssid"] = ssid;
    sendResponse(requestId, data);
    scheduleSavedConnection(ssid);
    return;
  }

  if (action == "wifi.connect") {
    const String ssid = payload["ssid"] | "";
    const String password = payload["password"] | "";
    const String security = payload["security"] | "WPA2";
    const bool save = payload["save"] | true;
    const bool autoConnect = payload["autoConnect"] | true;
    if (ssid.isEmpty() || (security != "open" && password.length() < 8)) {
      sendError(requestId, "INVALID_ARGUMENT", "invalid Wi-Fi credentials", "invalid_argument");
      return;
    }
    if (save && !upsertCredential(ssid, password, security, autoConnect)) {
      sendError(requestId, "NVS_WRITE_FAILED", "could not save Wi-Fi", "failed");
      return;
    }
    JsonDocument data;
    data["accepted"] = true;
    data["ssid"] = ssid;
    sendResponse(requestId, data);
    scheduleSavedConnection(ssid);
    return;
  }

  sendError(requestId, "UNSUPPORTED_ACTION", "Wi-Fi action is not implemented");
}

void handleCloudRequest(JsonDocument& request) {
  const String requestId = request["requestId"] | "";
  const String action = request["action"] | "";
  if (requestId.isEmpty() || action.isEmpty()) return;
  JsonVariantConst payload = request["payload"];

  if (action == "system.status") handleSystemStatus(requestId);
  else if (action == "storage.get") handleStorageGet(requestId);
  else if (action == "settings.get") handleSettingsGet(requestId);
  else if (action == "wifi.saved.list") handleWifiSavedList(requestId);
  else if (action == "wifi.saved.detail") handleWifiSavedDetail(requestId, payload);
  else if (action == "wifi.scan") handleWifiScan(requestId);
  else if (action.startsWith("wifi.")) handleWifiWrite(requestId, action, payload);
  else if (action == "ble.scan" || action == "ble.save")
    sendError(requestId, "NOT_IMPLEMENTED", "BLE recovery module is not implemented");
  else if (action == "ota.apply")
    sendError(requestId, "NOT_IMPLEMENTED", "cloud OTA recovery module is not implemented");
  else
    sendError(requestId, "UNSUPPORTED_ACTION", "action is not supported");
}

void handleCloudText(uint8_t* payload, size_t length) {
  JsonDocument message;
  DeserializationError error = deserializeJson(message, payload, length);
  if (error) {
    Serial.printf("[cloud] invalid JSON: %s\n", error.c_str());
    return;
  }

  const String type = message["type"] | "";
  if (type == "device.auth.result") {
    cloudAuthenticated = message["ok"] | false;
    installedFirmwareVersion = String(message["installedFirmwareVersion"] | "");
    Serial.printf("[cloud] authenticated=%s installedVersion=%s\n",
                  cloudAuthenticated ? "true" : "false",
                  installedFirmwareVersion.c_str());
    if (cloudAuthenticated) sendHeartbeat();
    return;
  }
  if (type == "request") {
    handleCloudRequest(message);
    return;
  }
  if (type == "request.cancel") {
    Serial.println("[cloud] request cancellation received");
  }
}

void cloudEvent(WStype_t type, uint8_t* payload, size_t length) {
  switch (type) {
    case WStype_CONNECTED:
      cloudTransportConnected = true;
      cloudAuthenticated = false;
      Serial.println("[cloud] WSS connected");
      sendDeviceAuth();
      break;
    case WStype_DISCONNECTED:
      cloudTransportConnected = false;
      cloudAuthenticated = false;
      Serial.println("[cloud] WSS disconnected");
      break;
    case WStype_TEXT:
      handleCloudText(payload, length);
      break;
    case WStype_ERROR:
      Serial.println("[cloud] WSS error");
      break;
    default:
      break;
  }
}

bool systemTimeValid() {
  return time(nullptr) >= Config::kMinimumValidEpoch;
}

void beginCloudWhenReady() {
  if (cloudStarted || !settings.cloudEnabled || WiFi.status() != WL_CONNECTED) return;
  if (settings.cloudHost.isEmpty() || settings.cloudPath.isEmpty() || settings.cloudSecret.isEmpty()) {
    Serial.println("[cloud] configuration incomplete; WSS disabled");
    return;
  }
  if (!systemTimeValid()) {
    static bool ntpStarted = false;
    if (!ntpStarted) {
      configTime(0, 0, "time.cloudflare.com", "pool.ntp.org");
      ntpStarted = true;
      Serial.println("[cloud] NTP sync started");
    }
    return;
  }

  // Empty fingerprint makes WebSockets 2.7.2 use setInsecure(). HMAC still
  // authenticates the device, but a pinned/root CA should be added later.
  cloudSocket.beginSSL(settings.cloudHost.c_str(), settings.cloudPort,
                       settings.cloudPath.c_str(), "", "esp32-device");
  cloudSocket.onEvent(cloudEvent);
  cloudSocket.setReconnectInterval(Config::kCloudRetryMs);
  cloudSocket.enableHeartbeat(15000, 3000, 2);
  cloudStarted = true;
  Serial.printf("[cloud] starting host=%s port=%u path=%s\n",
                settings.cloudHost.c_str(), settings.cloudPort, settings.cloudPath.c_str());
}

void maintainCloud() {
  if (WiFi.status() != WL_CONNECTED) {
    if (cloudTransportConnected) cloudSocket.disconnect();
    cloudTransportConnected = false;
    cloudAuthenticated = false;
    return;
  }
  beginCloudWhenReady();
  if (!cloudStarted) return;
  cloudSocket.loop();
  if (cloudAuthenticated && millis() - lastHeartbeatAt >= Config::kHeartbeatMs) sendHeartbeat();
}

void runScheduledWifiChange() {
  if (scheduledConnectAt == 0 || static_cast<int32_t>(millis() - scheduledConnectAt) < 0) return;
  const String target = scheduledConnectSsid;
  scheduledConnectAt = 0;
  scheduledConnectSsid = "";
  cloudSocket.disconnect();
  cloudTransportConnected = false;
  cloudAuthenticated = false;
  if (target.isEmpty()) {
    WiFi.disconnect(false, false);
    wifiAttemptActive = false;
    ensureApRunning();
    return;
  }
  int index = findCredential(target);
  if (index >= 0) startWifiAttempt(index);
}

void setup() {
  Serial.begin(Config::kSerialBaud);
  delay(300);
  Serial.printf("\n[build] firmware=%s protocol=%u recovery=true\n",
                Config::kFirmwareVersion, Config::kProtocolVersion);
  loadSettings();

  WiFi.persistent(false);
  WiFi.setAutoReconnect(false);
  WiFi.mode(WIFI_AP_STA);
  ensureApRunning();
  beginPortal();

  if (settings.wifiEnabled && settings.credentialCount > 0) startWifiAttempt(0);
  else Serial.println("[wifi] no saved auto-connect network; recovery AP remains active");
}

void loop() {
  portal.handleClient();
  runScheduledWifiChange();
  maintainWifi();
  maintainCloud();
  delay(2);
}
