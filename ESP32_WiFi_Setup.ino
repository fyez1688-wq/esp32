#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>

#define FIRMWARE_VERSION "1.1"

const char* apSSID = "ESP32S3-WiFi-Setup";
const char* apPass = "12345678";

WebServer server(80);
Preferences prefs;
String storedSSID, storedPass;
bool scanning = false;
bool apActive = false;

void startAP() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(apSSID, apPass);
  apActive = true;
  delay(500);
  Serial.print("AP started: ");
  Serial.println(WiFi.softAPIP());
}

void connectWiFi() {
  if (storedSSID.length() == 0) return;
  WiFi.begin(storedSSID.c_str(), storedPass.c_str());
  Serial.print("Connecting to ");
  Serial.println(storedSSID);
  int tries = 0;
  while (WiFi.status() != WL_CONNECTED && tries < 40) {
    delay(500);
    tries++;
    Serial.print(".");
  }
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\nConnected: " + WiFi.localIP().toString());
  } else {
    Serial.println("\nWiFi timeout, staying in AP mode");
    // Stop the failed STA connection attempt so later network scans can run.
    // Keep the access-point interface active and preserve saved credentials.
    WiFi.disconnect(false, false);
  }
}

void handleRoot() {
  String html = R"(
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32-S3 WiFi 配置</title>
<style>
:root{color-scheme:light;font-family:Arial,"Microsoft YaHei",sans-serif}
body{margin:0;background:#f4f6f8;color:#17202a}
main{max-width:760px;margin:0 auto;padding:22px 14px 34px}
header{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}
h1{font-size:22px;margin:0}.hdr-r{display:flex;gap:8px;align-items:center}
button{border:0;border-radius:6px;background:#1266d6;color:#fff;font-size:14px;padding:9px 14px;cursor:pointer;white-space:nowrap}
button:disabled{opacity:.55;cursor:wait}
button.sec{background:#e8ecf1;color:#17202a}
.status{background:#fff;border:1px solid #d8dee6;border-radius:8px;padding:14px;margin-bottom:14px;line-height:1.5}
.net-list{background:#fff;border:1px solid #d8dee6;border-radius:8px;overflow:hidden}
.net{display:grid;grid-template-columns:1fr auto;gap:4px 10px;padding:13px 14px;border-top:1px solid #e6e9ee;cursor:pointer}
.net:first-child{border-top:0}.net:hover,.net.selected{background:#eef6ff}
.ssid{font-weight:700;overflow-wrap:anywhere}
.meta{color:#5d6b7a;font-size:13px}
form{display:none;grid-area:form}
form.show{display:grid;gap:10px;background:#fff;border:1px solid #d8dee6;border-radius:8px;padding:14px;margin-top:14px}
label{font-size:13px;color:#405061}
input{width:100%;box-sizing:border-box;border:1px solid #bcc6d2;border-radius:6px;font-size:16px;padding:10px 11px}
.empty{padding:18px 14px;color:#5d6b7a;text-align:center}
.spin{display:inline-block;animation:spin .8s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}
</style>
</head>
<body>
<main>
<header>
<h1>)" + String(apActive ? "⚙️ " : "✓ ") + R"HTML(ESP32-S3 配置</h1>
<div class="hdr-r">
<button class="sec" id="scanBtn" onclick="scan()">&#x1f50d; 扫描WiFi</button>
<button onclick="location.reload()">&#x21bb;</button>
</div>
</header>
<div class="status" id="status">)HTML";
  if (WiFi.status() == WL_CONNECTED) {
    html += "✓ 已连接: <b>" + WiFi.SSID() + "</b> (" + WiFi.localIP().toString() + ")";
  } else {
    html += "⚡ AP 模式: <b>" + String(apSSID) + "</b> — 选择下方 WiFi 并连接";
  }
  html += R"HTML(</div>
<div id="netList" class="net-list"><div class="empty">点击「扫描WiFi」查找网络</div></div>
<form id="connectForm" class="show" action="/connect" method="POST" onsubmit="return submitForm()">
<div class="row"><label>WiFi 名称</label><input id="ssidInput" name="ssid" readonly></div>
<div class="row"><label>密码</label><input id="passInput" name="password" type="password" placeholder="输入WiFi密码"></div>
<button type="submit">连接</button>
</form>
</main>
<script>
let selectedSSID = '';
function scan(){
  const btn=document.getElementById('scanBtn');
  btn.disabled=true; btn.innerHTML='&#x1f50d; 扫描中...';
  document.getElementById('netList').innerHTML='<div class="empty">&#x1f300; 正在扫描，请稍候...</div>';
  fetch('/scan').then(()=>{
    function poll(){
      fetch('/scan-result').then(r=>r.json()).then(d=>{
        if(d && d.scanning){
          setTimeout(poll,500);
          return;
        }
        if(d && d.error){
          document.getElementById('netList').innerHTML='<div class="empty">扫描失败，请重试</div>';
          btn.disabled=false; btn.innerHTML='&#x1f50d; 扫描WiFi';
          return;
        }
        if(Array.isArray(d) && d.length===0){
          document.getElementById('netList').innerHTML='<div class="empty">未发现 WiFi 网络</div>';
          btn.disabled=false; btn.innerHTML='&#x1f50d; 扫描WiFi';
          return;
        }
        if(Array.isArray(d)&&d.length){
          let h='';
          d.forEach(n=>{
            const locked=n.rssi>-80?'&#x1f512;':'&#x1f513;';
            h+='<div class="net" onclick="select(\''+n.ssid.replace(/'/g,"\\'")+'\','+n.rssi+','+n.enc+',this)"><span class="ssid">'+locked+' '+n.ssid+'</span><span class="rssi">'+n.rssi+'dBm</span><span class="meta" style="grid-column:1">'+(n.enc==0?'开放':'加密')+' &middot; 信道 '+n.ch+'</span></div>';
          });
          document.getElementById('netList').innerHTML=h;
          btn.disabled=false; btn.innerHTML='&#x1f50d; 扫描WiFi';
          return;
        }
        setTimeout(poll,800);
      });
    }
    setTimeout(poll,1500);
  }).catch(()=>{
    document.getElementById('netList').innerHTML='<div class="empty">扫描请求失败</div>';
    btn.disabled=false; btn.innerHTML='&#x1f50d; 扫描WiFi';
  });
}
function select(ssid,rssi,enc,el){
  selectedSSID=ssid;
  document.getElementById('ssidInput').value=ssid;
  document.getElementById('connectForm').classList.add('show');
  document.querySelectorAll('.net').forEach(e=>e.classList.remove('selected'));
  el.classList.add('selected');
}
function submitForm(){
  const btn=document.querySelector('#connectForm button');
  btn.disabled=true; btn.textContent='连接中...';
  return true;
}
</script>
</body></html>
)HTML";
  server.send(200, "text/html; charset=utf-8", html);
}

void handleScan() {
  if (scanning) {
    server.send(200, "application/json", "{\"ok\":true,\"scanning\":true}");
    return;
  }
  scanning = true;
  WiFi.scanDelete();
  WiFi.scanNetworks(true);
  server.send(200, "application/json", "{\"ok\":true,\"scanning\":true}");
}

void handleScanResult() {
  int n = WiFi.scanComplete();
  if (n == WIFI_SCAN_RUNNING) {
    server.send(200, "application/json", "{\"scanning\":true}");
    return;
  }
  if (n < 0) {
    WiFi.scanDelete();
    scanning = false;
    server.send(500, "application/json", "{\"error\":true}");
    return;
  }
  String json = "[";
  for (int i = 0; i < n; i++) {
    if (i > 0) json += ",";
    String ssid = WiFi.SSID(i);
    ssid.replace("\\", "\\\\");
    ssid.replace("\"", "\\\"");
    json += "{\"ssid\":\"" + ssid + "\",\"rssi\":" + WiFi.RSSI(i);
    json += ",\"enc\":" + String(WiFi.encryptionType(i));
    json += ",\"ch\":" + String(WiFi.channel(i)) + "}";
  }
  json += "]";
  WiFi.scanDelete();
  scanning = false;
  server.send(200, "application/json", json);
}

void handleConnect() {
  if (!server.hasArg("ssid")) {
    server.send(400, "text/plain", "Missing SSID");
    return;
  }
  String ssid = server.arg("ssid");
  String pass = server.arg("password");
  ssid.trim();
  if (ssid.length() == 0) {
    server.send(400, "text/plain", "SSID required");
    return;
  }

  prefs.begin("wifi", false);
  prefs.putString("ssid", ssid);
  prefs.putString("pass", pass);
  prefs.end();

  String html = "<!doctype html><html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>连接中</title><body style='font-family:sans-serif;padding:30px;text-align:center'><h2>正在连接 " + ssid + "...</h2><p>设备将尝试连接新网络，连接成功后请通过新 IP 访问。</p><p>如果连接失败，设备会重新开启 AP 热点。</p><a href='/'>返回</a></body></html>";
  html = R"HTML(<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WiFi connection</title></head><body style="font-family:sans-serif;padding:30px;text-align:center"><h2 id="title">Connecting to WiFi...</h2><p id="result">Please wait. This can take up to 20 seconds.</p><p><a id="home" href="/" style="display:none">Open configuration page</a></p><script>const result=document.getElementById('result'),title=document.getElementById('title'),home=document.getElementById('home'),started=Date.now();function check(){fetch('/api/status',{cache:'no-store'}).then(r=>r.json()).then(s=>{if(s.sta&&s.sta!=='0.0.0.0'){title.textContent='WiFi connected';result.textContent='Device IP: '+s.sta;home.href='http://'+s.sta+'/';home.style.display='inline';return;}if(Date.now()-started>30000){title.textContent='Connection failed';result.textContent='Please check the WiFi password and try again.';home.style.display='inline';return;}setTimeout(check,1000);}).catch(()=>setTimeout(check,1000));}setTimeout(check,1000);</script></body></html>)HTML";
  server.send(200, "text/html; charset=utf-8", html);
  delay(100);

  storedSSID = ssid;
  storedPass = pass;
  connectWiFi();
  if (WiFi.status() == WL_CONNECTED) {
    apActive = false;
  }
}

void handleAPIStatus() {
  String json = "{\"sta\":\"" + WiFi.localIP().toString() + "\",\"ap\":\"" + WiFi.softAPIP().toString() + "\",\"ssid\":\"" + WiFi.SSID() + "\",\"rssi\":" + WiFi.RSSI() + ",\"apActive\":" + (apActive ? "true" : "false") + ",\"version\":\"" FIRMWARE_VERSION "\"}";
  server.send(200, "application/json", json);
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n\nESP32-S3 WiFi Setup v" FIRMWARE_VERSION);

  prefs.begin("wifi", true);
  storedSSID = prefs.getString("ssid", "");
  storedPass = prefs.getString("pass", "");
  prefs.end();

  startAP();
  server.on("/", handleRoot);
  server.on("/scan", handleScan);
  server.on("/scan-result", handleScanResult);
  server.on("/connect", HTTP_POST, handleConnect);
  server.on("/api/status", handleAPIStatus);
  server.begin();
  Serial.println("HTTP server started");

  if (storedSSID.length() > 0) {
    connectWiFi();
    if (WiFi.status() == WL_CONNECTED) apActive = false;
  }
}

void loop() {
  server.handleClient();
}
