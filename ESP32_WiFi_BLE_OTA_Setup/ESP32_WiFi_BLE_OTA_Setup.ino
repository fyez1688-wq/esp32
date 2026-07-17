/* ESP32_WiFi_BLE_OTA_Setup - Board: ESP32S3 Dev Module */
#ifndef ENABLE_CLOUD_REMOTE
#define ENABLE_CLOUD_REMOTE 1
#endif

#ifndef CLOUD_ALLOW_INSECURE_TLS
#define CLOUD_ALLOW_INSECURE_TLS 0
#endif

#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>
#include <Update.h>
#include <BLEDevice.h>
#include <BLEUtils.h>
#include <BLEScan.h>
#include <esp_wifi.h>
#include <esp_system.h>
#include <esp_ota_ops.h>
#include <esp_partition.h>
#include <esp_heap_caps.h>
#if ENABLE_CLOUD_REMOTE
#include <WebSocketsClient.h>  // Arduino library discovery for CloudClient.cpp
#endif
#include "CloudClient.h"
#include "CloudProtocol.h"

const char *DEFAULT_AP_SSID="ESP32-Setup", *DEFAULT_AP_PASS="12345678", *DEFAULT_AP_IP="192.168.4.1";
const char *PREF_NAMESPACE="setup", *KEY_ADMIN_USER="admin_user", *KEY_ADMIN_PASS="admin_pass", *KEY_AP_SSID="ap_ssid", *KEY_AP_PASS="ap_pass", *KEY_AP_IP="ap_ip", *KEY_WIFI_ENABLED="wifi_enabled", *KEY_WIFI_COUNT="wifi_count", *KEY_WIFI_SSID="wifi_ssid", *KEY_WIFI_PASS="wifi_pass", *KEY_WIFI_SEC="wifi_sec", *KEY_WIFI_AUTO="wifi_auto", *KEY_BLE_MAC="ble_mac", *KEY_BLE_NAME="ble_name";
const char *KEY_CLOUD_ENABLED="cloud_enabled", *KEY_CLOUD_DEVICE_ID="cloud_device_id", *KEY_CLOUD_HOST="cloud_host", *KEY_CLOUD_PORT="cloud_port", *KEY_CLOUD_PATH="cloud_path", *KEY_CLOUD_SECRET="cloud_secret";
const uint32_t WIFI_JOIN_TIMEOUT_MS=5000, BLE_RETRY_TIMEOUT_MS=300;
const uint32_t OTA_RECEIVE_TIMEOUT_MS=15000;
const uint8_t MAX_RETRIES=3, MAX_BLE_DEVICES=15, MAX_SAVED_WIFI=5;
WebServer server(80); Preferences prefs; BLEScan *bleScan=nullptr; BLEClient *bleClient=nullptr;
String savedBleAddress,savedBleName;
String adminUser="admin",adminPass="123456",authToken,apSsid=DEFAULT_AP_SSID,apPassword=DEFAULT_AP_PASS,apIpString=DEFAULT_AP_IP;
CloudClientConfig cloudConfig; CloudClient cloudClient;
struct SavedWifi{String ssid,password,security="open";bool autoConnect=true;};
SavedWifi savedWifiNetworks[MAX_SAVED_WIFI];uint8_t savedWifiCount=0;int8_t activeSavedWifi=-1;
String bleName[MAX_BLE_DEVICES],bleAddress[MAX_BLE_DEVICES]; int bleRssi[MAX_BLE_DEVICES]; uint8_t bleCount=0;
bool apStarted=false,wifiStaEnabled=true,wifiScanRunning=false;
struct PendingApConfig{bool active=false;String ssid,password,ip;uint32_t applyAt=0;}pendingApConfig;
enum class OtaState{IDLE,RECEIVING,FINALIZING,SUCCESS,ERROR,RESTARTING};
OtaState otaState=OtaState::IDLE;size_t otaBytesReceived=0,otaTotalBytes=0;String otaErrorMessage;uint32_t otaStateChangedAt=0,otaLastChunkAt=0;bool otaRestartPending=false;uint32_t otaRestartAt=0;
uint8_t otaLastMemoryPercent=255;
bool otaUploadAuthorized=false,otaUploadRejected=false;uint16_t otaUploadRejectStatus=0;String otaUploadRejectMessage;
enum class WifiConnectSource{NONE,LEGACY_SAVE,SAVED_AUTO,SAVED_MANUAL,NEARBY_MANUAL};
struct WifiConnectJob{bool active=false;WifiConnectSource source=WifiConnectSource::NONE;String ssid,password,security="open";uint32_t startedAt=0;bool silent=false,saveOnSuccess=false,autoOnSuccess=true;int8_t savedIndex=-1;}wifiConnectJob;
String wifiJoinSsid,wifiJoinState="idle",wifiJoinError;uint32_t wifiJoinStarted=0;
bool autoConnectSavedRunning=false,autoConnectSavedCycleDone=false,autoConnectSuppressed=false;uint8_t autoConnectIndex=0;
bool stationWasConnected=false;uint32_t nextWifiAutoRetryAt=0;
bool bleScanRunning=false,bleResultsReady=false,connectSavedDeviceAfterScan=false,bleConnectPending=false,bleConnecting=false;
volatile bool manualBleConnectRunning=false,manualBleConnectDone=false,manualBleConnectSuccess=false;
String manualBleAddress; uint8_t bleAttempts=0; uint32_t bleAttemptStarted=0; String bleStatus="not configured";
enum class RemoteScanType{NONE,WIFI,BLE};
struct RemoteScanJob{RemoteScanType type=RemoteScanType::NONE;String requestId;uint32_t startedAt=0;bool cancelRequested=false;}remoteScanJob;
enum class RemoteWifiState:uint8_t{IDLE,VALIDATING,WAITING_NETWORK,WAITING_CLOUD,ROLLING_BACK};
struct RemoteWifiOperation{bool active=false;String requestId,operationId,ssid,password,security;RemoteWifiState state=RemoteWifiState::IDLE;uint32_t startedAt=0,deadline=0,switchStartedAt=0,validationDeadline=0,generation=0;uint16_t authBefore=0;bool validationSucceeded=false,rollbackRequired=false,finalResultPending=false,targetIpSeen=false,cloudAuthenticatedSeen=false;bool save=true,autoConnect=true;bool oldWifiEnabled=true;String oldConnectedSsid;SavedWifi oldNetworks[MAX_SAVED_WIFI];uint8_t oldCount=0;int8_t oldActive=-1;}remoteWifiOperation;
uint32_t wifiTransactionGeneration=0;

uint32_t cloudSecretFingerprint(const String &secret){uint32_t hash=2166136261UL;for(size_t i=0;i<secret.length();++i){hash^=(uint8_t)secret[i];hash*=16777619UL;}return hash;}
void logCloudSecretMetadata(const char *stage,const String &secret){Serial.printf("[cloud-secret] stage=%s length=%u fingerprint=%08lx\n",stage,(unsigned)secret.length(),(unsigned long)cloudSecretFingerprint(secret));}

void logMemorySnapshot(const char *stage){
  const uint32_t internalCaps=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
  Serial.printf("[memory] stage=%s heapFree=%u heapMin=%u internal8Free=%u internal8Min=%u internal8Largest=%u psramFree=%u psramLargest=%u cloud=%s\n",
    stage,ESP.getFreeHeap(),ESP.getMinFreeHeap(),
    heap_caps_get_free_size(internalCaps),heap_caps_get_minimum_free_size(internalCaps),
    heap_caps_get_largest_free_block(internalCaps),
    heap_caps_get_free_size(MALLOC_CAP_SPIRAM),heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM),
    cloudClient.statusText());
}

String jsonEscape(const String &in){String o; o.reserve(in.length()+8); for(size_t i=0;i<in.length();i++){char c=in[i]; if(c=='\\')o+="\\\\";else if(c=='\"')o+="\\\"";else if(c=='\n')o+="\\n";else if(c=='\r')o+="\\r";else if(c=='\t')o+="\\t";else if((uint8_t)c>=0x20)o+=c;}return o;}
void logBuildInfo(){const esp_partition_t *p=esp_ota_get_running_partition();Serial.printf("[build] commit=64750e4 date=%s %s cloud=%s firmware=remote-wifi-1 partition=%s partitionAddress=0x%lx partitionSize=%lu flash=%lu sketch=%lu freeSketch=%lu\n",__DATE__,__TIME__,ENABLE_CLOUD_REMOTE?"enabled":"disabled",p?p->label:"unknown",p?(unsigned long)p->address:0UL,p?(unsigned long)p->size:0UL,(unsigned long)ESP.getFlashChipSize(),(unsigned long)ESP.getSketchSize(),(unsigned long)ESP.getFreeSketchSpace());}
void sendJson(int statusCode,const String &json){server.send(statusCode,"application/json; charset=utf-8",json);}
void sendOk(){sendJson(200,"{\"ok\":true}");}
void sendError(int statusCode,const String &message){String json;json.reserve(message.length()+24);json="{\"error\":\"";json+=jsonEscape(message);json+="\"}";sendJson(statusCode,json);}
String wifiPrefKey(uint8_t i,const char *field){return "wifi_"+String(i)+"_"+field;}
int findSavedWifi(const String &ssid){for(uint8_t i=0;i<savedWifiCount;i++)if(savedWifiNetworks[i].ssid==ssid)return i;return -1;}
void selectSavedWifi(int index){activeSavedWifi=index>=0&&index<savedWifiCount?index:-1;}
SavedWifi *activeSavedNetwork(){return activeSavedWifi>=0&&activeSavedWifi<savedWifiCount?&savedWifiNetworks[activeSavedWifi]:nullptr;}
void persistSavedWifiList(){
  prefs.begin(PREF_NAMESPACE,false);prefs.putUChar(KEY_WIFI_COUNT,savedWifiCount);
  for(uint8_t i=0;i<MAX_SAVED_WIFI;i++){
    String ks=wifiPrefKey(i,"ssid"),kp=wifiPrefKey(i,"pass"),kc=wifiPrefKey(i,"sec"),ka=wifiPrefKey(i,"auto");
    if(i<savedWifiCount){prefs.putString(ks.c_str(),savedWifiNetworks[i].ssid);prefs.putString(kp.c_str(),savedWifiNetworks[i].password);prefs.putString(kc.c_str(),savedWifiNetworks[i].security);prefs.putBool(ka.c_str(),savedWifiNetworks[i].autoConnect);}
    else{prefs.remove(ks.c_str());prefs.remove(kp.c_str());prefs.remove(kc.c_str());prefs.remove(ka.c_str());}
  }
  SavedWifi *active=activeSavedNetwork();if(active){prefs.putString(KEY_WIFI_SSID,active->ssid);prefs.putString(KEY_WIFI_PASS,active->password);prefs.putString(KEY_WIFI_SEC,active->security);prefs.putBool(KEY_WIFI_AUTO,active->autoConnect);}else{prefs.remove(KEY_WIFI_SSID);prefs.remove(KEY_WIFI_PASS);prefs.remove(KEY_WIFI_SEC);prefs.remove(KEY_WIFI_AUTO);}
  prefs.remove("wifi_security");prefs.end();
}
int upsertSavedWifi(const String &ssid,const String &password,const String &security,bool autoConnect){
  int index=findSavedWifi(ssid);
  if(index<0){if(savedWifiCount<MAX_SAVED_WIFI)index=savedWifiCount++;else{for(uint8_t i=1;i<MAX_SAVED_WIFI;i++)savedWifiNetworks[i-1]=savedWifiNetworks[i];index=MAX_SAVED_WIFI-1;}}
  savedWifiNetworks[index]={ssid,password,security,autoConnect};selectSavedWifi(index);persistSavedWifiList();return index;
}
void removeSavedWifiAt(uint8_t index){if(index>=savedWifiCount)return;for(uint8_t i=index+1;i<savedWifiCount;i++)savedWifiNetworks[i-1]=savedWifiNetworks[i];savedWifiCount--;selectSavedWifi(savedWifiCount?0:-1);persistSavedWifiList();}
void loadSavedWifiList(){
  prefs.begin(PREF_NAMESPACE,true);savedWifiCount=min((uint8_t)prefs.getUChar(KEY_WIFI_COUNT,0),MAX_SAVED_WIFI);
  for(uint8_t i=0;i<savedWifiCount;i++){String ks=wifiPrefKey(i,"ssid"),kp=wifiPrefKey(i,"pass"),kc=wifiPrefKey(i,"sec"),ka=wifiPrefKey(i,"auto");savedWifiNetworks[i].ssid=prefs.getString(ks.c_str(),"");savedWifiNetworks[i].password=prefs.getString(kp.c_str(),"");savedWifiNetworks[i].security=prefs.getString(kc.c_str(),"open");savedWifiNetworks[i].autoConnect=prefs.getBool(ka.c_str(),true);}
  String legacySsid=prefs.getString(KEY_WIFI_SSID,"");String legacyPass=prefs.getString(KEY_WIFI_PASS,"");String legacySec=prefs.getString(KEY_WIFI_SEC,prefs.getString("wifi_security","open"));bool legacyAuto=prefs.getBool(KEY_WIFI_AUTO,true);prefs.end();
  bool migrated=false;if(savedWifiCount==0&&!legacySsid.isEmpty()){savedWifiNetworks[0]={legacySsid,legacyPass,legacySec,legacyAuto};savedWifiCount=1;migrated=true;}
  selectSavedWifi(savedWifiCount?0:-1);if(savedWifiCount&&!legacySsid.isEmpty()){int i=findSavedWifi(legacySsid);if(i>=0)selectSavedWifi(i);}if(migrated)persistSavedWifiList();
}
String createAuthToken(){String t;for(uint8_t i=0;i<4;i++)t+=String(esp_random(),HEX);return t;}
String requestAuthToken(){if(server.hasArg("token"))return server.arg("token");return server.header("X-Auth-Token");}
bool isAuthorized(){String t=requestAuthToken();return !authToken.isEmpty()&&!t.isEmpty()&&t==authToken;}
void sendForbidden(){sendError(403,"forbidden");}
bool requireAuth(){if(isAuthorized())return true;sendForbidden();return false;}
bool otaBusy(){return otaState==OtaState::RECEIVING||otaState==OtaState::FINALIZING||otaState==OtaState::SUCCESS||otaState==OtaState::RESTARTING;}
bool rejectIfOtaBusy(){if(!otaBusy())return false;sendError(423,"ota in progress");return true;}
void runUnlessOtaBusy(void (*handler)()){if(!rejectIfOtaBusy())handler();}
void runAuthenticated(void (*handler)()){if(requireAuth()&&!rejectIfOtaBusy())handler();}
const char *otaStateName(){switch(otaState){case OtaState::RECEIVING:return "receiving";case OtaState::FINALIZING:return "finalizing";case OtaState::SUCCESS:return "success";case OtaState::ERROR:return "error";case OtaState::RESTARTING:return "restarting";default:return "idle";}}
String otaStateMessage(){switch(otaState){case OtaState::RECEIVING:return "正在上传固件";case OtaState::FINALIZING:return "正在校验固件";case OtaState::SUCCESS:case OtaState::RESTARTING:return "升级完成，设备正在重启";case OtaState::ERROR:return otaErrorMessage;default:return "";}}
void setOtaState(OtaState state){otaState=state;otaStateChangedAt=millis();}
void resetOtaState(){otaBytesReceived=0;otaTotalBytes=0;otaErrorMessage="";otaRestartPending=false;setOtaState(OtaState::IDLE);}
void setOtaError(const String &message){otaErrorMessage=message;otaRestartPending=false;setOtaState(OtaState::ERROR);}
void handleOtaStatus(){uint32_t progress=0;if(otaState==OtaState::SUCCESS||otaState==OtaState::RESTARTING)progress=100;else if(otaTotalBytes)progress=min((uint32_t)100,(uint32_t)((uint64_t)otaBytesReceived*100/otaTotalBytes));String j;j.reserve(180+otaErrorMessage.length());j="{\"state\":\"";j+=otaStateName();j+="\",\"busy\":";j+=otaBusy()?"true":"false";j+=",\"received\":";j+=String(otaBytesReceived);j+=",\"total\":";j+=String(otaTotalBytes);j+=",\"progress\":";j+=String(progress);j+=",\"message\":\"";j+=jsonEscape(otaStateMessage());j+="\"}";server.sendHeader("Cache-Control","no-store");sendJson(200,j);}
bool validApIPv4(const String &s){if(s.length()<7||s.length()>15)return false;uint8_t parts=0,digits=0;uint16_t value=0;for(size_t i=0;i<=s.length();i++){char c=i<s.length()?s[i]:'.';if(c>='0'&&c<='9'){if(++digits>3)return false;value=value*10+(c-'0');if(value>255)return false;}else if(c=='.'){if(!digits||++parts>4)return false;digits=0;value=0;}else return false;}return parts==4&&s!="0.0.0.0"&&s!="255.255.255.255";}
void loadCoreSettings(){
  prefs.begin(PREF_NAMESPACE,false);wifiStaEnabled=prefs.getBool(KEY_WIFI_ENABLED,true);savedBleAddress=prefs.getString(KEY_BLE_MAC,"");savedBleName=prefs.getString(KEY_BLE_NAME,"");adminUser=prefs.getString(KEY_ADMIN_USER,"admin");adminPass=prefs.getString(KEY_ADMIN_PASS,"123456");apSsid=prefs.getString(KEY_AP_SSID,DEFAULT_AP_SSID);apPassword=prefs.getString(KEY_AP_PASS,DEFAULT_AP_PASS);apIpString=prefs.getString(KEY_AP_IP,DEFAULT_AP_IP);
  cloudConfig.enabled=prefs.getBool(KEY_CLOUD_ENABLED,false);cloudConfig.deviceId=prefs.getString(KEY_CLOUD_DEVICE_ID,"esp32-s3-001");cloudConfig.host=prefs.getString(KEY_CLOUD_HOST,"esp32-device.pzq1688.com");cloudConfig.port=prefs.getUShort(KEY_CLOUD_PORT,443);cloudConfig.path=prefs.getString(KEY_CLOUD_PATH,"/ws/device");cloudConfig.deviceSecret=prefs.getString(KEY_CLOUD_SECRET,"");
  if(adminUser.isEmpty()){adminUser="admin";prefs.putString(KEY_ADMIN_USER,adminUser);}if(adminPass.isEmpty()){adminPass="123456";prefs.putString(KEY_ADMIN_PASS,adminPass);}if(apSsid.isEmpty()||apSsid.length()>32){apSsid=DEFAULT_AP_SSID;prefs.putString(KEY_AP_SSID,apSsid);}if(apPassword.length()<8||apPassword.length()>63){apPassword=DEFAULT_AP_PASS;prefs.putString(KEY_AP_PASS,apPassword);}if(!validApIPv4(apIpString)){apIpString=DEFAULT_AP_IP;prefs.putString(KEY_AP_IP,apIpString);}prefs.end();
}
void saveCloudSettings(const CloudClientConfig &next,bool replaceSecret){prefs.begin(PREF_NAMESPACE,false);prefs.putBool(KEY_CLOUD_ENABLED,next.enabled);prefs.putString(KEY_CLOUD_DEVICE_ID,next.deviceId);prefs.putString(KEY_CLOUD_HOST,next.host);prefs.putUShort(KEY_CLOUD_PORT,next.port);prefs.putString(KEY_CLOUD_PATH,next.path);if(replaceSecret)prefs.putString(KEY_CLOUD_SECRET,next.deviceSecret);prefs.end();cloudConfig=next;if(replaceSecret)logCloudSecretMetadata("saved",cloudConfig.deviceSecret);cloudClient.configure(cloudConfig);}
void saveSystemSettings(const String &newUser,const String &newPass,const String &newApSsid,const String &newApPass,const String &newApIp,bool accountChanged,bool hotspotChanged,bool ipChanged){prefs.begin(PREF_NAMESPACE,false);if(accountChanged){prefs.putString(KEY_ADMIN_USER,newUser);prefs.putString(KEY_ADMIN_PASS,newPass);}if(hotspotChanged){prefs.putString(KEY_AP_SSID,newApSsid);prefs.putString(KEY_AP_PASS,newApPass);}if(ipChanged)prefs.putString(KEY_AP_IP,newApIp);prefs.end();if(accountChanged){adminUser=newUser;adminPass=newPass;}}
void saveBleSettings(){prefs.begin(PREF_NAMESPACE,false);prefs.putString(KEY_BLE_MAC,savedBleAddress);prefs.putString(KEY_BLE_NAME,savedBleName);prefs.end();}
void saveWifiEnabledSetting(){prefs.begin(PREF_NAMESPACE,false);prefs.putBool(KEY_WIFI_ENABLED,wifiStaEnabled);prefs.end();}
void configureAndStartAP(){IPAddress ip;if(!validApIPv4(apIpString)||!ip.fromString(apIpString))ip.fromString(DEFAULT_AP_IP);IPAddress subnet(255,255,255,0);WiFi.mode(WIFI_AP_STA);WiFi.softAPConfig(ip,ip,subnet);apStarted=WiFi.softAP(apSsid.c_str(),apPassword.c_str());Serial.printf("AP started: %s\n",WiFi.softAPIP().toString().c_str());}
void startAP(){if(!apStarted)configureAndStartAP();}
void scheduleApReconfigure(const String &ssid,const String &password,const String &ip,uint32_t delayMs=1200){pendingApConfig.active=true;pendingApConfig.ssid=ssid;pendingApConfig.password=password;pendingApConfig.ip=ip;pendingApConfig.applyAt=millis()+delayMs;}
void applyPendingApConfiguration(){apSsid=pendingApConfig.ssid;apPassword=pendingApConfig.password;apIpString=pendingApConfig.ip;pendingApConfig.active=false;WiFi.softAPdisconnect(true);apStarted=false;configureAndStartAP();}
void updateApReconfigure(){if(pendingApConfig.active&&(int32_t)(millis()-pendingApConfig.applyAt)>=0)applyPendingApConfiguration();}
bool stationConnected(){return WiFi.status()==WL_CONNECTED;}
bool stationConnectedTo(const String &ssid){return stationConnected()&&WiFi.SSID()==ssid;}
void startStationAttempt(const String &ssid,const String &password){WiFi.mode(WIFI_AP_STA);WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);WiFi.begin(ssid.c_str(),password.c_str());}
void startRemoteStationAttempt(const String &ssid,const String &password){
  WiFi.mode(WIFI_AP_STA);WiFi.setAutoReconnect(false);const bool staDisconnected=WiFi.disconnect(true,false,1000);
  delay(20);
  Serial.printf("[remote-wifi] +%lums target begin staDisconnect=%s passwordPresent=%s passwordLength=%u ssidLength=%u\n",
    (unsigned long)(millis()-remoteWifiOperation.startedAt),staDisconnected?"true":"false",password.isEmpty()?"false":"true",(unsigned)password.length(),(unsigned)ssid.length());
  WiFi.begin(ssid.c_str(),password.c_str());
}
void reportStationConnected(){if(!apStarted)startAP();Serial.printf("WiFi connected: %s\n",WiFi.localIP().toString().c_str());Serial.printf("AP IP: %s\n",WiFi.softAPIP().toString().c_str());logMemorySnapshot("WiFi connected");}
void stopSavedWifiAutoConnect(){autoConnectSavedRunning=false;}
void clearWifiConnectJob(){wifiConnectJob.active=false;wifiConnectJob.source=WifiConnectSource::NONE;wifiConnectJob.password="";}
void cancelWifiConnectJob(){if(wifiConnectJob.active)WiFi.disconnect(false,false);clearWifiConnectJob();}
bool startWifiConnectJob(WifiConnectSource source,const String &ssid,const String &password,const String &security,bool silent,bool saveOnSuccess,bool autoOnSuccess,int8_t savedIndex=-1){
  if(!wifiStaEnabled||wifiConnectJob.active||ssid.isEmpty())return false;
  wifiConnectJob.active=true;wifiConnectJob.source=source;wifiConnectJob.ssid=ssid;wifiConnectJob.password=password;wifiConnectJob.security=security;wifiConnectJob.startedAt=millis();wifiConnectJob.silent=silent;wifiConnectJob.saveOnSuccess=saveOnSuccess;wifiConnectJob.autoOnSuccess=autoOnSuccess;wifiConnectJob.savedIndex=savedIndex;
  if(!silent){wifiJoinSsid=ssid;wifiJoinState="connecting";wifiJoinError="";wifiJoinStarted=wifiConnectJob.startedAt;}
  startStationAttempt(ssid,password);return true;
}
void beginNextSavedWifiAutoConnect();
void finishWifiConnectSuccess(){
  WifiConnectSource source=wifiConnectJob.source;String ssid=wifiConnectJob.ssid;bool silent=wifiConnectJob.silent,autoOnSuccess=wifiConnectJob.autoOnSuccess,saveOnSuccess=wifiConnectJob.saveOnSuccess;int8_t savedIndex=wifiConnectJob.savedIndex;
  if(saveOnSuccess)upsertSavedWifi(ssid,wifiConnectJob.password,wifiConnectJob.security,autoOnSuccess);else if(savedIndex>=0&&savedIndex<savedWifiCount)selectSavedWifi(savedIndex);
  WiFi.setAutoReconnect(autoOnSuccess);if(!silent){wifiJoinSsid=ssid;wifiJoinState="connected";wifiJoinError="";}clearWifiConnectJob();reportStationConnected();
  if(source==WifiConnectSource::SAVED_AUTO){autoConnectSavedCycleDone=false;stopSavedWifiAutoConnect();}
}
void finishWifiConnectFailure(){
  WifiConnectSource source=wifiConnectJob.source;bool silent=wifiConnectJob.silent;String ssid=wifiConnectJob.ssid;clearWifiConnectJob();WiFi.disconnect(false,false);
  if(!silent){wifiJoinSsid=ssid;wifiJoinState="failed";wifiJoinError="connect failed";}
  if(source==WifiConnectSource::SAVED_AUTO){autoConnectIndex++;beginNextSavedWifiAutoConnect();}
}
void startSavedWifiAutoConnect();
void updateRemoteWifiOperation();
void finalizeRemoteWifiIfAuthenticated();
void updateWifiConnectJob(){finalizeRemoteWifiIfAuthenticated();updateRemoteWifiOperation();
  if(wifiStaEnabled&&savedWifiCount>0){
    bool connected=stationConnected();
    if(connected)stationWasConnected=true;
    else if(stationWasConnected){stationWasConnected=false;if(!wifiConnectJob.active&&!autoConnectSavedRunning)startSavedWifiAutoConnect();}
    else if(!wifiConnectJob.active&&!autoConnectSavedRunning&&autoConnectSavedCycleDone&&(int32_t)(millis()-nextWifiAutoRetryAt)>=0)startSavedWifiAutoConnect();
  }
  if(!wifiStaEnabled||!wifiConnectJob.active)return;if(stationConnected()){finishWifiConnectSuccess();return;}if(millis()-wifiConnectJob.startedAt>=WIFI_JOIN_TIMEOUT_MS)finishWifiConnectFailure();
}
void scheduleWiFiConnection(bool){SavedWifi *network=activeSavedNetwork();if(!network)return;cancelWifiConnectJob();startWifiConnectJob(WifiConnectSource::LEGACY_SAVE,network->ssid,network->password,network->security,true,false,network->autoConnect,activeSavedWifi);}
void beginNextSavedWifiAutoConnect(){
  while(autoConnectIndex<savedWifiCount&&!savedWifiNetworks[autoConnectIndex].autoConnect)autoConnectIndex++;
  if(!wifiStaEnabled||autoConnectIndex>=savedWifiCount){autoConnectSavedCycleDone=true;stopSavedWifiAutoConnect();WiFi.setAutoReconnect(false);return;}
  SavedWifi &network=savedWifiNetworks[autoConnectIndex];startWifiConnectJob(WifiConnectSource::SAVED_AUTO,network.ssid,network.password,network.security,true,false,network.autoConnect,autoConnectIndex);
}
void startSavedWifiAutoConnect(){
  if(remoteWifiOperation.active||autoConnectSuppressed)return;
  cancelWifiConnectJob();wifiJoinState="idle";autoConnectIndex=0;autoConnectSavedCycleDone=false;autoConnectSavedRunning=wifiStaEnabled&&savedWifiCount>0;nextWifiAutoRetryAt=millis()+30000UL;
  if(autoConnectSavedRunning)beginNextSavedWifiAutoConnect();
}
void maintainWifiAutoReconnect(){
  if(!wifiStaEnabled||savedWifiCount==0)return;
  bool connected=stationConnected();
  if(connected){stationWasConnected=true;return;}
  if(stationWasConnected){
    stationWasConnected=false;
    if(!wifiConnectJob.active&&!autoConnectSavedRunning)startSavedWifiAutoConnect();
    return;
  }
  if(!wifiConnectJob.active&&!autoConnectSavedRunning&&autoConnectSavedCycleDone&&
     (int32_t)(millis()-nextWifiAutoRetryAt)>=0)startSavedWifiAutoConnect();
}
bool startWiFiJoin(const String &ssid,const String &password,const String &security,bool autoOnSuccess,bool fromSaved=false){
  if(!wifiStaEnabled)return false;if(wifiConnectJob.active&&wifiConnectJob.source!=WifiConnectSource::SAVED_AUTO&&wifiConnectJob.source!=WifiConnectSource::LEGACY_SAVE)return false;
  stopSavedWifiAutoConnect();cancelWifiConnectJob();int index=findSavedWifi(ssid);WifiConnectSource source=fromSaved?WifiConnectSource::SAVED_MANUAL:WifiConnectSource::NEARBY_MANUAL;
  return startWifiConnectJob(source,ssid,password,security,false,!fromSaved,autoOnSuccess,index);
}

void storeBleResults(BLEScanResults results){bleCount=0;int n=results.getCount();for(int i=0;i<n&&bleCount<MAX_BLE_DEVICES;i++){BLEAdvertisedDevice d=results.getDevice(i);bleName[bleCount]=d.haveName()?String(d.getName().c_str()):"(no name)";bleAddress[bleCount]=String(d.getAddress().toString().c_str());bleRssi[bleCount++]=d.getRSSI();}bleScanRunning=false;bleResultsReady=true;logMemorySnapshot("BLE scan after");if(connectSavedDeviceAfterScan&&!savedBleAddress.isEmpty())for(uint8_t i=0;i<bleCount;i++)if(bleAddress[i].equalsIgnoreCase(savedBleAddress)){bleConnectPending=true;bleStatus="device found; connecting";break;}connectSavedDeviceAfterScan=false;}
void startBleScan(bool connectSaved=false){if(bleScanRunning||!bleScan||otaBusy()||wifiScanRunning||cloudClient.isTlsConnecting())return;logMemorySnapshot("BLE scan before");bleScan->clearResults();bleResultsReady=false;connectSavedDeviceAfterScan=connectSaved;bleScanRunning=true;bleScan->start(3,storeBleResults,false);}
void beginBleConnection(){if(savedBleAddress.isEmpty())return;if(!bleClient)bleClient=BLEDevice::createClient();bleConnecting=true;bleAttemptStarted=millis();bleStatus="connecting";bool ok=bleClient->connect(BLEAddress(savedBleAddress.c_str()),0xFF,BLE_RETRY_TIMEOUT_MS);bleConnecting=false;if(ok)bleStatus="connected";else if(++bleAttempts>=MAX_RETRIES)bleStatus="connection failed";else{bleConnectPending=true;bleAttemptStarted=millis();}}
void updateBleConnection(){if(manualBleConnectDone){manualBleConnectDone=false;bleStatus=manualBleConnectSuccess?"connected":"connection failed";return;}if(manualBleConnectRunning)return;if(bleClient&&bleClient->isConnected()){bleStatus="connected";return;}if(!bleConnectPending||bleConnecting)return;if(bleAttempts>0&&millis()-bleAttemptStarted<BLE_RETRY_TIMEOUT_MS)return;bleConnectPending=false;beginBleConnection();}
void manualBleConnectTask(void*){String a=manualBleAddress;manualBleConnectSuccess=bleClient&&bleClient->connect(BLEAddress(a.c_str()),0xFF,BLE_RETRY_TIMEOUT_MS);manualBleConnectRunning=false;manualBleConnectDone=true;vTaskDelete(nullptr);}
bool startManualBleConnection(){if(manualBleConnectRunning)return false;if(!bleClient)bleClient=BLEDevice::createClient();manualBleAddress=savedBleAddress;manualBleConnectDone=false;if(xTaskCreatePinnedToCore(manualBleConnectTask,"bleConnect",4096,nullptr,1,nullptr,0)!=pdPASS){bleStatus="task create failed";return false;}manualBleConnectRunning=true;bleStatus="connecting";return true;}

String buildSystemStatusJson(bool includeCloud=false){bool connected=stationConnected();String w=!wifiStaEnabled?"disabled":(connected?"connected":(wifiConnectJob.active?"connecting":"not connected"));String networkIp=connected?WiFi.localIP().toString():"未连接",localIp=apStarted?WiFi.softAPIP().toString():"未开启",connectedSsid=connected?WiFi.SSID():"";String json;json.reserve(includeCloud?280:190);json="{\"wifi\":\"";json+=w;json+="\",\"networkIp\":\"";json+=jsonEscape(networkIp);json+="\",\"localIp\":\"";json+=jsonEscape(localIp);json+="\",\"uptime\":";json+=String(millis()/1000);json+=",\"wifiEnabled\":";json+=wifiStaEnabled?"true":"false";json+=",\"connectedSsid\":\"";json+=jsonEscape(connectedSsid);json+='"';if(includeCloud){json+=",\"rssi\":";json+=String(connected?WiFi.RSSI():0);json+=",\"firmwareVersion\":\"1.0.0\",\"cloudConnected\":";json+=cloudClient.isAuthenticated()?"true":"false";}json+='}';return json;}
String buildStorageJson(){const uint32_t internalCaps=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;String json;json.reserve(360);json="{\"flashSize\":";json+=String(ESP.getFlashChipSize());json+=",\"sketchSize\":";json+=String(ESP.getSketchSize());json+=",\"freeSketchSpace\":";json+=String(ESP.getFreeSketchSpace());json+=",\"freeHeap\":";json+=String(ESP.getFreeHeap());json+=",\"minFreeHeap\":";json+=String(ESP.getMinFreeHeap());json+=",\"internalFree\":";json+=String(heap_caps_get_free_size(internalCaps));json+=",\"internalMinFree\":";json+=String(heap_caps_get_minimum_free_size(internalCaps));json+=",\"internalLargestBlock\":";json+=String(heap_caps_get_largest_free_block(internalCaps));json+=",\"largestFreeBlock\":";json+=String(heap_caps_get_largest_free_block(internalCaps));json+=",\"heapSize\":";json+=String(ESP.getHeapSize());json+=",\"psramSize\":";json+=String(ESP.getPsramSize());json+=",\"freePsram\":";json+=String(heap_caps_get_free_size(MALLOC_CAP_SPIRAM));json+=",\"psramLargestBlock\":";json+=String(heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM));json+='}';return json;}
String buildSavedWifiListJson(){String j;j.reserve(24+savedWifiCount*100);j="{\"items\":[";for(uint8_t i=0;i<savedWifiCount;i++){if(i)j+=',';bool connected=stationConnectedTo(savedWifiNetworks[i].ssid);j+="{\"ssid\":\"";j+=jsonEscape(savedWifiNetworks[i].ssid);j+="\",\"connected\":";j+=connected?"true":"false";j+=",\"autoConnect\":";j+=savedWifiNetworks[i].autoConnect?"true":"false";j+='}';}j+="]}";return j;}
void sendStatus(){sendJson(200,buildSystemStatusJson());}
void sendStorage(){sendJson(200,buildStorageJson());}
void handleAuthLogin(){
  if(!server.hasArg("username")||!server.hasArg("password")){sendError(400,"login failed");return;}
  if(server.arg("username")!=adminUser||server.arg("password")!=adminPass){sendError(401,"login failed");return;}
  authToken=createAuthToken();String json;json.reserve(authToken.length()+28);json="{\"ok\":true,\"token\":\"";json+=authToken;json+="\"}";sendJson(200,json);
}
void handleAuthStatus(){bool logged=isAuthorized();String json;json.reserve(80);json="{\"loggedIn\":";json+=logged?"true":"false";if(logged){json+=",\"username\":\"";json+=jsonEscape(adminUser);json+='\"';}json+='}';sendJson(200,json);}
void handleAuthLogout(){authToken="";sendOk();}
void handleSettingsGet(){String json;json.reserve(220);json="{\"ok\":true,\"username\":\"";json+=jsonEscape(adminUser);json+="\",\"password\":\"";json+=jsonEscape(adminPass);json+="\",\"apSsid\":\"";json+=jsonEscape(apSsid);json+="\",\"apPassword\":\"";json+=jsonEscape(apPassword);json+="\",\"apIp\":\"";json+=jsonEscape(apIpString);json+="\"}";sendJson(200,json);}
void handleSettingsChange(){
  if(!server.hasArg("username")||!server.hasArg("password")||!server.hasArg("apSsid")||!server.hasArg("apPassword")||!server.hasArg("apIp")){sendError(400,"missing settings");return;}
  String newUser=server.arg("username"),newPass=server.arg("password"),newApSsid=server.arg("apSsid"),newApPass=server.arg("apPassword"),newApIp=server.arg("apIp");newUser.trim();newApSsid.trim();newApIp.trim();
  if(newUser.isEmpty()||newPass.isEmpty()){sendError(400,"account required");return;}
  if(newApSsid.isEmpty()||newApSsid.length()>32){sendError(400,"invalid hotspot name");return;}
  if(newApPass.length()<8||newApPass.length()>63){sendError(400,"hotspot password length");return;}
  if(!validApIPv4(newApIp)){sendError(400,"invalid ip");return;}
  bool accountChanged=newUser!=adminUser||newPass!=adminPass,hotspotChanged=newApSsid!=apSsid||newApPass!=apPassword,ipChanged=newApIp!=apIpString;
  if(!accountChanged&&!hotspotChanged&&!ipChanged){sendError(400,"nothing changed");return;}
  saveSystemSettings(newUser,newPass,newApSsid,newApPass,newApIp,accountChanged,hotspotChanged,ipChanged);authToken="";
  String j;j.reserve(190);j="{\"ok\":true,\"accountChanged\":";j+=accountChanged?"true":"false";j+=",\"hotspotChanged\":";j+=hotspotChanged?"true":"false";j+=",\"ipChanged\":";j+=ipChanged?"true":"false";j+=",\"newIp\":\"";j+=jsonEscape(newApIp);j+="\",\"newSsid\":\"";j+=jsonEscape(newApSsid);j+="\",\"logout\":true,\"restartAp\":";j+=(hotspotChanged||ipChanged)?"true":"false";j+='}';sendJson(200,j);
  if(hotspotChanged||ipChanged)scheduleApReconfigure(newApSsid,newApPass,newApIp);
}
bool validCloudHost(const String &host){if(host.isEmpty()||host.length()>253||host.indexOf("://")>=0)return false;for(size_t i=0;i<host.length();i++){char c=host[i];if(!(isalnum((unsigned char)c)||c=='.'||c=='-'))return false;}return true;}
void handleCloudSettingsGet(){String j;j.reserve(260);j="{\"ok\":true,\"compiled\":";j+=ENABLE_CLOUD_REMOTE?"true":"false";j+=",\"enabled\":";j+=cloudConfig.enabled?"true":"false";j+=",\"deviceId\":\"";j+=jsonEscape(cloudConfig.deviceId);j+="\",\"host\":\"";j+=jsonEscape(cloudConfig.host);j+="\",\"port\":";j+=String(cloudConfig.port);j+=",\"path\":\"";j+=jsonEscape(cloudConfig.path);j+="\",\"hasDeviceSecret\":";j+=cloudConfig.deviceSecret.isEmpty()?"false":"true";j+=",\"status\":\"";j+=cloudClient.statusText();j+="\"}";sendJson(200,j);}
void handleCloudSettingsSave(){
  if(!server.hasArg("enabled")||!server.hasArg("deviceId")||!server.hasArg("host")||!server.hasArg("port")||!server.hasArg("path")){sendError(400,"missing cloud settings");return;}
  CloudClientConfig next=cloudConfig;next.enabled=server.arg("enabled")=="1";next.deviceId=server.arg("deviceId");next.host=server.arg("host");next.path=server.arg("path");next.deviceId.trim();next.host.trim();next.path.trim();long port=server.arg("port").toInt();
  if(next.deviceId.isEmpty()||next.deviceId.length()>64){sendError(400,"invalid device id");return;}
  if(!validCloudHost(next.host)||port<1||port>65535||next.path.isEmpty()||next.path[0]!='/'||next.path.length()>128){sendError(400,"invalid cloud endpoint");return;}
  next.port=(uint16_t)port;String newSecret=server.arg("deviceSecret");bool replaceSecret=!newSecret.isEmpty();if(replaceSecret){if(newSecret.length()<16||newSecret.length()>128){sendError(400,"invalid device secret");return;}next.deviceSecret=newSecret;}
  if(next.enabled&&next.deviceSecret.isEmpty()){sendError(400,"device secret required");return;}
  saveCloudSettings(next,replaceSecret);newSecret="";sendJson(200,String("{\"ok\":true,\"enabled\":")+(cloudConfig.enabled?"true":"false")+",\"status\":\""+cloudClient.statusText()+"\"}");
}
void handleWiFiScan(){
  if(!wifiStaEnabled){sendError(409,"wifi disabled");return;}
  if(remoteScanJob.type!=RemoteScanType::NONE){sendError(409,"remote scan in progress");return;}
  if(bleScanRunning||cloudClient.isTlsConnecting()){sendError(409,"high memory operation in progress");return;}
  int r=WiFi.scanComplete();
  if(!wifiScanRunning){logMemorySnapshot("WiFi scan before");WiFi.scanDelete();WiFi.scanNetworks(true);wifiScanRunning=true;sendJson(200,"{\"scanning\":true}");return;}
  if(r==WIFI_SCAN_RUNNING){sendJson(200,"{\"scanning\":true}");return;}
  if(r<0){wifiScanRunning=false;WiFi.scanDelete();sendError(500,"scan failed");return;}
  String j;j.reserve(16+max(0,r)*112);j='[';int reconnectIndex=-1;
  for(int i=0;i<r;i++){
    if(i)j+=',';
    bool connected=stationConnected()&&WiFi.SSID(i)==WiFi.SSID();
    if(reconnectIndex<0)for(uint8_t n=0;n<savedWifiCount;n++)if(savedWifiNetworks[n].autoConnect&&WiFi.SSID(i)==savedWifiNetworks[n].ssid){reconnectIndex=n;break;}
    j+="{\"ssid\":\"";j+=jsonEscape(WiFi.SSID(i));j+="\",\"rssi\":";j+=String(WiFi.RSSI(i));j+=",\"encrypted\":";j+=WiFi.encryptionType(i)!=WIFI_AUTH_OPEN?"true":"false";j+=",\"connected\":";j+=connected?"true":"false";j+=",\"channel\":";j+=String(WiFi.channel(i));j+='}';
  }
  j+=']';WiFi.scanDelete();wifiScanRunning=false;logMemorySnapshot("WiFi scan after");
  if(reconnectIndex>=0&&!stationConnected()&&!wifiConnectJob.active&&!autoConnectSavedRunning&&!autoConnectSavedCycleDone)startSavedWifiAutoConnect();
  sendJson(200,j);
}
void handleWiFiSave(){if(!wifiStaEnabled){sendError(409,"wifi disabled");return;}if(!server.hasArg("ssid")){sendError(400,"SSID required");return;}String s=server.arg("ssid"),p=server.arg("password"),sec=server.arg("security");s.trim();if(s.isEmpty()){sendError(400,"SSID required");return;}if(sec!="wep"&&sec!="wpa2"&&sec!="wpa3")sec="open";upsertSavedWifi(s,p,sec,true);WiFi.setAutoReconnect(true);scheduleWiFiConnection(false);sendJson(200,"{\"ok\":true,\"message\":\"saved; connecting\"}");}
void handleWiFiConnect(){
  if(!wifiStaEnabled){sendError(409,"wifi disabled");return;}
  if(!server.hasArg("ssid")){sendError(400,"SSID required");return;}
  String s=server.arg("ssid");s.trim();
  if(s.isEmpty()){sendError(400,"SSID required");return;}
  String security=server.arg("security");
  if(security!="wep"&&security!="wpa2"&&security!="wpa3")security="open";
  String password=security=="open"?"":server.arg("password");
  if(security!="open"&&password.length()<5){sendError(400,"password too short");return;}
  // Security is a UI/password hint; the ESP32 WiFi driver negotiates the actual router security.
  if(!startWiFiJoin(s,password,security,true)){sendError(409,"connection in progress");return;}
  sendJson(200,"{\"connecting\":true}");
}
void handleWiFiConnectStatus(){String j;j.reserve(130);j="{\"state\":\"";j+=wifiJoinState;j+='\"';if(wifiJoinState=="connecting"){j+=",\"elapsed\":";j+=String(millis()-wifiJoinStarted);}else if(wifiJoinState=="connected"){j+=",\"ssid\":\"";j+=jsonEscape(wifiJoinSsid);j+="\",\"ip\":\"";j+=WiFi.localIP().toString();j+='\"';}else if(wifiJoinState=="failed"){j+=",\"ssid\":\"";j+=jsonEscape(wifiJoinSsid);j+="\",\"error\":\"";j+=jsonEscape(wifiJoinError);j+='\"';}j+='}';sendJson(200,j);}
void handleWiFiSavedList(){
  sendJson(200,buildSavedWifiListJson());
}
void handleWiFiConnectSaved(){
  if(!wifiStaEnabled){sendError(409,"wifi disabled");return;}
  if(!server.hasArg("ssid")){sendError(400,"SSID required");return;}
  int index=findSavedWifi(server.arg("ssid"));if(index<0){sendError(404,"saved network not found");return;}
  SavedWifi &network=savedWifiNetworks[index];if(stationConnectedTo(network.ssid)){wifiJoinSsid=network.ssid;wifiJoinState="connected";sendJson(200,"{\"connecting\":true}");return;}
  if(!startWiFiJoin(network.ssid,network.password,network.security,network.autoConnect,true)){sendError(409,"connection in progress");return;}
  sendJson(200,"{\"connecting\":true}");
}
void handleWiFiSaved(){
  if(!server.hasArg("ssid")){sendError(400,"SSID required");return;}
  int index=findSavedWifi(server.arg("ssid"));
  if(index<0){sendJson(404,"{\"saved\":false}");return;}
  SavedWifi &network=savedWifiNetworks[index];bool connected=stationConnectedTo(network.ssid);
  int rssi=connected?WiFi.RSSI():0;
  String signal=connected?(rssi>=-60?"强":(rssi>=-75?"中":"弱")):"未连接";
  String mac=connected?WiFi.BSSIDstr():"无";
  String ipv4=connected?WiFi.localIP().toString():"无";
  // IPv6 availability depends on the network and Arduino ESP32 core support.
  String ipv6="未获取";
  String j;j.reserve(300);j="{\"saved\":true,\"connected\":";j+=connected?"true":"false";j+=",\"ssid\":\"";j+=jsonEscape(network.ssid);j+="\",\"password\":\"";j+=jsonEscape(network.password);j+="\",\"autoConnect\":";j+=network.autoConnect?"true":"false";j+=",\"security\":\"";j+=jsonEscape(network.security);j+="\",\"rssi\":";j+=String(rssi);j+=",\"signal\":\"";j+=jsonEscape(signal);j+="\",\"mac\":\"";j+=jsonEscape(mac);j+="\",\"ipv4\":\"";j+=jsonEscape(ipv4);j+="\",\"ipv6\":\"";j+=jsonEscape(ipv6);j+="\"}";
  sendJson(200,j);
}
void handleWiFiDisconnect(){
  stopSavedWifiAutoConnect();autoConnectSavedCycleDone=true;cancelWifiConnectJob();wifiJoinState="idle";
  WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);startAP();
  sendOk();
}
void handleWiFiForget(){
  int index=server.hasArg("ssid")?findSavedWifi(server.arg("ssid")):-1;if(index<0){sendError(404,"saved network not found");return;}
  bool connected=stationConnectedTo(savedWifiNetworks[index].ssid);
  if(connected){stopSavedWifiAutoConnect();cancelWifiConnectJob();wifiJoinState="idle";WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);}
  removeSavedWifiAt(index);startAP();
  sendOk();
}
void handleWiFiAuto(){
  if(!server.hasArg("ssid")||!server.hasArg("enabled")){sendError(400,"ssid and enabled required");return;}
  int index=findSavedWifi(server.arg("ssid"));if(index<0){sendError(404,"saved network not found");return;}
  savedWifiNetworks[index].autoConnect=server.arg("enabled")=="1";selectSavedWifi(index);persistSavedWifiList();
  if(stationConnectedTo(savedWifiNetworks[index].ssid))WiFi.setAutoReconnect(savedWifiNetworks[index].autoConnect);
  sendJson(200,String("{\"ok\":true,\"autoConnect\":")+(savedWifiNetworks[index].autoConnect?"true":"false")+"}");
}
void handleWiFiEnabled(){
  if(!server.hasArg("enabled")){sendError(400,"enabled required");return;}
  bool enabled=server.arg("enabled")=="1";wifiStaEnabled=enabled;
  saveWifiEnabledSetting();
  if(!wifiStaEnabled){
    stopSavedWifiAutoConnect();cancelWifiConnectJob();wifiJoinState="idle";wifiScanRunning=false;
    esp_wifi_scan_stop();WiFi.scanDelete();WiFi.setAutoReconnect(false);WiFi.disconnect(false,false);startAP();
  }else{
    startAP();if(!stationConnected())startSavedWifiAutoConnect();
  }
  sendJson(200,String("{\"ok\":true,\"enabled\":")+(wifiStaEnabled?"true":"false")+"}");
}
void handleBleScan(){if(manualBleConnectRunning){sendError(409,"BLE connection in progress");return;}if(remoteScanJob.type!=RemoteScanType::NONE){sendError(409,"remote scan in progress");return;}if(wifiScanRunning||cloudClient.isTlsConnecting()){sendError(409,"high memory operation in progress");return;}if(bleScanRunning){sendJson(200,"{\"scanning\":true}");return;}if(!bleResultsReady){startBleScan();if(bleScanRunning)sendJson(200,"{\"scanning\":true}");else sendError(409,"scan unavailable");return;}String j;j.reserve(16+bleCount*110);j='[';for(uint8_t i=0;i<bleCount;i++){if(i)j+=',';j+="{\"name\":\"";j+=jsonEscape(bleName[i]);j+="\",\"mac\":\"";j+=jsonEscape(bleAddress[i]);j+="\",\"rssi\":";j+=String(bleRssi[i]);j+='}';}j+=']';bleResultsReady=false;sendJson(200,j);}
void handleBleSave(){if(!server.hasArg("mac")){sendError(400,"MAC required");return;}savedBleAddress=server.arg("mac");savedBleName=server.arg("name");saveBleSettings();bleAttempts=0;bleConnectPending=false;if(startManualBleConnection())sendJson(200,"{\"ok\":true,\"message\":\"BLE device saved; connecting\"}");else sendError(409,"BLE connection in progress");}

enum class RemoteOperationState:uint8_t{IDLE,VALIDATING,APPLYING,WAITING_NETWORK,WAITING_CLOUD,ROLLING_BACK,SUCCESS,ERROR};
struct RemoteOperation{bool active=false;String requestId;String operationId;String action;RemoteOperationState state=RemoteOperationState::IDLE;uint32_t startedAt=0;uint32_t deadline=0;};
struct RemoteOperationCache{String operationId;String data;String error;String errorCode;uint32_t savedAt=0;bool ok=false;};
RemoteOperation remoteOperation;
RemoteOperationCache remoteOperationCache[8];uint8_t remoteOperationCacheNext=0;
bool readJsonBoolField(const char *json,size_t length,const char *key,bool &value){if(!json||!key)return false;String needle="\"";needle+=key;needle+="\"";const char *p=strstr(json,needle.c_str()),*end=json+length;if(!p||p>=end)return false;p+=needle.length();while(p<end&&isspace((unsigned char)*p))++p;if(p>=end||*p++!=':')return false;while(p<end&&isspace((unsigned char)*p))++p;if(p+4<=end&&strncmp(p,"true",4)==0){value=true;return true;}if(p+5<=end&&strncmp(p,"false",5)==0){value=false;return true;}return false;}
bool validBleAddress(const String &address){if(address.length()!=17)return false;for(uint8_t i=0;i<17;i++){if(i%3==2){if(address[i]!=':')return false;}else if(!isxdigit((unsigned char)address[i]))return false;}return true;}
int findRemoteOperation(const String &operationId){uint32_t now=millis();for(uint8_t i=0;i<8;i++)if(!remoteOperationCache[i].operationId.isEmpty()&&now-remoteOperationCache[i].savedAt<=10UL*60UL*1000UL&&remoteOperationCache[i].operationId==operationId)return i;return -1;}
void cacheRemoteOperation(const String &operationId,bool ok,const String &data,const String &error,const String &errorCode){RemoteOperationCache &entry=remoteOperationCache[remoteOperationCacheNext++%8];entry.operationId=operationId;entry.ok=ok;entry.data=data;entry.error=error;entry.errorCode=errorCode;entry.savedAt=millis();}
String buildRemoteSettingsJson(){String j;j.reserve(320);j="{\"username\":\"";j+=jsonEscape(adminUser);j+="\",\"hotspotSsid\":\"";j+=jsonEscape(apSsid);j+="\",\"localIp\":\"";j+=jsonEscape(apIpString);j+="\",\"wifiEnabled\":";j+=wifiStaEnabled?"true":"false";j+=",\"cloudEnabled\":";j+=cloudConfig.enabled?"true":"false";j+=",\"deviceId\":\"";j+=jsonEscape(cloudConfig.deviceId);j+="\",\"cloudHost\":\"";j+=jsonEscape(cloudConfig.host);j+="\",\"hasLoginPassword\":true,\"hasHotspotPassword\":";j+=apPassword.isEmpty()?"false":"true";j+=",\"hasDeviceSecret\":";j+=cloudConfig.deviceSecret.isEmpty()?"false":"true";j+='}';return j;}
void restoreRemoteWifiSnapshot(){savedWifiCount=remoteWifiOperation.oldCount;for(uint8_t i=0;i<savedWifiCount;i++)savedWifiNetworks[i]=remoteWifiOperation.oldNetworks[i];selectSavedWifi(remoteWifiOperation.oldActive);persistSavedWifiList();wifiStaEnabled=remoteWifiOperation.oldWifiEnabled;saveWifiEnabledSetting();}
String shortRemoteOperationId(const String &id){if(id.length()<=10)return id;return id.substring(0,7)+"…"+id.substring(id.length()-3);}
void sendRemoteWifiUpdate(const char *state,const char *message){cloudClient.sendOperationUpdate(remoteWifiOperation.operationId.c_str(),state,message);}
void finishRemoteWifi(bool ok,const char *code,const char *message);
const char *remoteWifiStateText(RemoteWifiState state){switch(state){case RemoteWifiState::VALIDATING:return "VALIDATING";case RemoteWifiState::WAITING_NETWORK:return "WAITING_NETWORK";case RemoteWifiState::WAITING_CLOUD:return "WAITING_CLOUD";case RemoteWifiState::ROLLING_BACK:return "ROLLING_BACK";default:return "IDLE";}}
void logRemoteWifiPreflight(const String &operationId,const String &targetSsid,const String &password){const uint32_t now=millis();const uint32_t remaining=remoteWifiOperation.active&&((int32_t)(remoteWifiOperation.validationDeadline-now)>0)?remoteWifiOperation.validationDeadline-now:0;Serial.printf("[remote-wifi] preflight operation=%s transactionActive=%s transactionState=%s storedOperationIdPresent=%s finalResultPending=%s validationSucceeded=%s rollbackRequired=%s deadlineRemaining=%lu cloudState=%s cloudAuthenticated=%s cloudReconnectAttempt=%u cloudNextReconnectRemaining=%lu wifiStatus=%d currentSsid=%s targetSsid=%s staConnecting=%s autoConnectSuppressed=%s scanActive=%s bleScanActive=%s pendingCount=0 passwordPresent=%s passwordLength=%u\n",shortRemoteOperationId(operationId).c_str(),remoteWifiOperation.active?"true":"false",remoteWifiStateText(remoteWifiOperation.state),remoteWifiOperation.operationId.isEmpty()?"false":"true",remoteWifiOperation.finalResultPending?"true":"false",remoteWifiOperation.validationSucceeded?"true":"false",remoteWifiOperation.rollbackRequired?"true":"false",(unsigned long)remaining,cloudClient.statusText(),cloudClient.isAuthenticated()?"true":"false",(unsigned)cloudClient.reconnectAttempt(),(unsigned long)cloudClient.reconnectRemaining(),(int)WiFi.status(),WiFi.SSID().c_str(),targetSsid.c_str(),wifiConnectJob.active?"true":"false",autoConnectSuppressed?"true":"false",wifiScanRunning?"true":"false",bleScanRunning?"true":"false",password.isEmpty()?"false":"true",(unsigned)password.length());}
void resetRemoteWifiTransaction(){Serial.printf("[remote-wifi] committed cleanup begin operation=%s\n",shortRemoteOperationId(remoteWifiOperation.operationId).c_str());remoteWifiOperation=RemoteWifiOperation{};autoConnectSuppressed=false;autoConnectSavedRunning=false;autoConnectSavedCycleDone=false;stationWasConnected=stationConnected();Serial.println("[remote-wifi] transaction reset complete");Serial.println("[remote-wifi] auto-connect restored");Serial.println("[remote-wifi] ready for next operation");}
void finalizeRemoteWifiIfAuthenticated(){if(!remoteWifiOperation.active||remoteWifiOperation.state!=RemoteWifiState::WAITING_CLOUD||!cloudClient.isAuthenticated()||cloudClient.authenticatedConnectionCount()<=remoteWifiOperation.authBefore)return;remoteWifiOperation.validationSucceeded=true;remoteWifiOperation.cloudAuthenticatedSeen=true;Serial.printf("[remote-wifi] +%lums cloud authenticated operation=%s\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),shortRemoteOperationId(remoteWifiOperation.operationId).c_str());upsertSavedWifi(remoteWifiOperation.ssid,remoteWifiOperation.password,remoteWifiOperation.security,remoteWifiOperation.autoConnect);finishRemoteWifi(true,nullptr,nullptr);}
void finishRemoteWifi(bool ok,const char *code,const char *message){String operationId=remoteWifiOperation.operationId,requestId=remoteWifiOperation.requestId,ssid=remoteWifiOperation.ssid;String data="{\"status\":\"";data+=ok?"committed":"rolled_back";data+="\",\"ssid\":\"";data+=jsonEscape(ssid);data+="\"}";Serial.printf("[remote-wifi] %s result sent operation=%s\n",ok?"committed":"rolled_back",shortRemoteOperationId(operationId).c_str());if(ok)cloudClient.sendResponse(requestId.c_str(),operationId.c_str(),true,data);else cloudClient.sendResponse(requestId.c_str(),operationId.c_str(),false,message?String(message):String("WiFi change failed"),code?code:"SETTINGS_ROLLED_BACK");resetRemoteWifiTransaction();}
void startRemoteWifiRollback(){Serial.printf("[remote-wifi] +%lums rollback target=%s old=%s generation=%lu\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),remoteWifiOperation.ssid.c_str(),remoteWifiOperation.oldConnectedSsid.c_str(),(unsigned long)remoteWifiOperation.generation);restoreRemoteWifiSnapshot();remoteWifiOperation.state=RemoteWifiState::ROLLING_BACK;remoteWifiOperation.rollbackRequired=true;remoteWifiOperation.deadline=millis()+60000UL;cloudClient.stop();if(!remoteWifiOperation.oldConnectedSsid.isEmpty()){int index=findSavedWifi(remoteWifiOperation.oldConnectedSsid);if(index>=0)startStationAttempt(savedWifiNetworks[index].ssid,savedWifiNetworks[index].password);}}
void updateRemoteWifiOperation(){if(!remoteWifiOperation.active)return;const uint32_t now=millis();if(remoteWifiOperation.state!=RemoteWifiState::ROLLING_BACK&&!remoteWifiOperation.validationSucceeded&&((int32_t)(now-remoteWifiOperation.validationDeadline)>=0)){Serial.printf("[remote-wifi] +%lums validation timeout operation=%s reason=validation_deadline\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),shortRemoteOperationId(remoteWifiOperation.operationId).c_str());startRemoteWifiRollback();return;}if(remoteWifiOperation.state==RemoteWifiState::ROLLING_BACK){if((int32_t)(now-remoteWifiOperation.deadline)>=0){finishRemoteWifi(false,"SETTINGS_ROLLED_BACK","new WiFi unavailable; original network restored");return;}if(cloudClient.isAuthenticated()&&cloudClient.authenticatedConnectionCount()>remoteWifiOperation.authBefore){Serial.printf("[remote-wifi] +%lums rollback cloud authenticated operation=%s\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),shortRemoteOperationId(remoteWifiOperation.operationId).c_str());finishRemoteWifi(false,"SETTINGS_ROLLED_BACK","new WiFi unavailable; original network restored");return;}return;}if(remoteWifiOperation.state==RemoteWifiState::WAITING_NETWORK){if(WiFi.status()==WL_CONNECTED){if(WiFi.SSID()!=remoteWifiOperation.ssid){startRemoteWifiRollback();return;}Serial.printf("[remote-wifi] +%lums target wifi connected operation=%s\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),shortRemoteOperationId(remoteWifiOperation.operationId).c_str());sendRemoteWifiUpdate("waiting_ip","设备正在获取网络IP");if(WiFi.localIP()==IPAddress(0,0,0,0)){return;}remoteWifiOperation.targetIpSeen=true;Serial.printf("[remote-wifi] +%lums target ip acquired operation=%s\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),shortRemoteOperationId(remoteWifiOperation.operationId).c_str());remoteWifiOperation.state=RemoteWifiState::WAITING_CLOUD;remoteWifiOperation.authBefore=cloudClient.authenticatedConnectionCount();sendRemoteWifiUpdate("validating_cloud","正在验证云端连接");cloudClient.stop();return;}}else if(remoteWifiOperation.state==RemoteWifiState::WAITING_CLOUD){if(cloudClient.isAuthenticated()&&cloudClient.authenticatedConnectionCount()>remoteWifiOperation.authBefore){Serial.printf("[remote-wifi] +%lums cloud authenticated operation=%s\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),shortRemoteOperationId(remoteWifiOperation.operationId).c_str());remoteWifiOperation.validationSucceeded=true;remoteWifiOperation.cloudAuthenticatedSeen=true;upsertSavedWifi(remoteWifiOperation.ssid,remoteWifiOperation.password,remoteWifiOperation.security,remoteWifiOperation.autoConnect);finishRemoteWifi(true,nullptr,nullptr);return;}}}

void clearRemoteScanJob(){remoteScanJob.type=RemoteScanType::NONE;remoteScanJob.requestId="";remoteScanJob.startedAt=0;remoteScanJob.cancelRequested=false;}
void sendRemoteWifiChunks(const char *requestId,int count){const uint8_t batchSize=5;uint16_t chunk=0;if(count==0){cloudClient.sendChunk(requestId,0,true,"[]");return;}for(int start=0;start<count;start+=batchSize){String items;items.reserve(32+batchSize*112);items='[';int end=min(count,start+batchSize);for(int i=start;i<end;i++){if(i>start)items+=',';items+="{\"ssid\":\"";items+=jsonEscape(WiFi.SSID(i));items+="\",\"rssi\":";items+=String(WiFi.RSSI(i));items+=",\"encrypted\":";items+=WiFi.encryptionType(i)!=WIFI_AUTH_OPEN?"true":"false";items+=",\"channel\":";items+=String(WiFi.channel(i));items+='}';}items+=']';cloudClient.sendChunk(requestId,chunk++,end>=count,items);items="";}}
void sendRemoteBleChunks(const char *requestId){const uint8_t batchSize=5;uint16_t chunk=0;if(bleCount==0){cloudClient.sendChunk(requestId,0,true,"[]");return;}for(uint8_t start=0;start<bleCount;start+=batchSize){String items;items.reserve(32+batchSize*110);items='[';uint8_t end=min((uint8_t)bleCount,(uint8_t)(start+batchSize));for(uint8_t i=start;i<end;i++){if(i>start)items+=',';items+="{\"name\":\"";items+=jsonEscape(bleName[i]);items+="\",\"mac\":\"";items+=jsonEscape(bleAddress[i]);items+="\",\"rssi\":";items+=String(bleRssi[i]);items+='}';}items+=']';cloudClient.sendChunk(requestId,chunk++,end>=bleCount,items);items="";}}
void handleCloudRequest(const char *requestId,const char *action,const char *json,size_t length){
  if(!action)return;
  if(strcmp(action,"request.cancel")==0){
    String target; if(!CloudProtocol::readString(json,length,"targetRequestId",target)||target.length()<12||target.length()>128){return;}
    if(remoteScanJob.type==RemoteScanType::WIFI&&remoteScanJob.requestId==target){
      remoteScanJob.cancelRequested=true;esp_wifi_scan_stop();WiFi.scanDelete();wifiScanRunning=false;String old=remoteScanJob.requestId;clearRemoteScanJob();cloudClient.sendCancelled(old.c_str(),true,true);return;
    }
    if(remoteScanJob.type==RemoteScanType::BLE&&remoteScanJob.requestId==target){
      remoteScanJob.cancelRequested=true;if(bleScan)bleScan->stop();if(bleScan)bleScan->clearResults();bleScanRunning=false;bleResultsReady=false;String old=remoteScanJob.requestId;clearRemoteScanJob();cloudClient.sendCancelled(old.c_str(),true,true);return;
    }
    cloudClient.sendCancelled(target.c_str(),false,false,"REQUEST_NOT_FOUND","request not found or already finished");return;
  }
  if(otaBusy()){cloudClient.sendResponse(requestId,false,"OTA is in progress","OTA_BUSY");return;}
  String operationId;
  const bool isWrite=!strcmp(action,"wifi.autoConnect.set")||!strcmp(action,"ble.save");
  if(isWrite&&!CloudProtocol::readString(json,length,"operationId",operationId)){cloudClient.sendResponse(requestId,false,"operationId is required","INVALID_ARGUMENT");return;}
  if(isWrite){
    int cached=findRemoteOperation(operationId);
    if(cached>=0){RemoteOperationCache &c=remoteOperationCache[cached];cloudClient.sendResponse(requestId,operationId.c_str(),c.ok,c.ok?c.data:c.error,c.ok?nullptr:c.errorCode.c_str());return;}
    if(remoteOperation.active){cloudClient.sendResponse(requestId,operationId.c_str(),false,"Another modification is in progress","DEVICE_BUSY");return;}
    remoteOperation={true,String(requestId),operationId,String(action),RemoteOperationState::VALIDATING,millis(),millis()+15000};
  }
  auto finishWrite=[&](bool ok,const String &data,const String &error,const char *code){if(isWrite){cacheRemoteOperation(operationId,ok,data,error,code?String(code):String());remoteOperation={};cloudClient.sendResponse(requestId,operationId.c_str(),ok,ok?data:error,ok?nullptr:code);}else cloudClient.sendResponse(requestId,ok,ok?data:error,ok?nullptr:code);};
  if(strcmp(action,"settings.get")==0){cloudClient.sendResponse(requestId,true,buildRemoteSettingsJson());return;}
  if(strcmp(action,"wifi.connect")==0){
    String ssid,password,security,operationId;bool save=true,autoConnect=true;
    if(!CloudProtocol::readString(json,length,"ssid",ssid)||!CloudProtocol::readString(json,length,"password",password)||!CloudProtocol::readString(json,length,"security",security)||!CloudProtocol::readString(json,length,"operationId",operationId)||!readJsonBoolField(json,length,"save",save)||!readJsonBoolField(json,length,"autoConnect",autoConnect)){finishWrite(false,"","Invalid WiFi payload","INVALID_ARGUMENT");return;}
    logRemoteWifiPreflight(operationId,ssid,password);
    if(remoteWifiOperation.active){finishWrite(false,"","Another WiFi operation is in progress","DEVICE_BUSY");return;}
    if(WiFi.status()==WL_CONNECTED&&WiFi.SSID()==ssid&&WiFi.localIP()!=IPAddress(0,0,0,0)&&cloudClient.isAuthenticated()){
      remoteWifiOperation.requestId=requestId;remoteWifiOperation.operationId=operationId;sendRemoteWifiUpdate("device_accepted","设备已收到连接指令");String data="{\"status\":\"committed\",\"reason\":\"already_connected\",\"connectedSsid\":\"";data+=jsonEscape(ssid);data+="\"}";Serial.printf("[remote-wifi] already connected operation=%s\n",shortRemoteOperationId(operationId).c_str());cloudClient.sendResponse(requestId,operationId.c_str(),true,data);resetRemoteWifiTransaction();return;
    }
    const uint32_t commandReceivedAt=millis();Serial.printf("[remote-wifi] +0ms command received operation=%s passwordPresent=%s passwordLength=%u ssidLength=%u\n",shortRemoteOperationId(operationId).c_str(),password.isEmpty()?"false":"true",(unsigned)password.length(),(unsigned)ssid.length());
    remoteWifiOperation.operationId=operationId;sendRemoteWifiUpdate("device_accepted","设备已收到连接指令");
    if(ssid.isEmpty()||ssid.length()>32||password.length()>64){finishWrite(false,"","Invalid WiFi credentials","INVALID_ARGUMENT");return;}
    remoteWifiOperation=RemoteWifiOperation{};remoteWifiOperation.active=true;remoteWifiOperation.requestId=requestId;remoteWifiOperation.operationId=operationId;remoteWifiOperation.ssid=ssid;remoteWifiOperation.password=password;remoteWifiOperation.security=security;remoteWifiOperation.state=RemoteWifiState::VALIDATING;remoteWifiOperation.startedAt=commandReceivedAt;remoteWifiOperation.switchStartedAt=commandReceivedAt;remoteWifiOperation.validationDeadline=remoteWifiOperation.switchStartedAt+10000UL;remoteWifiOperation.deadline=remoteWifiOperation.validationDeadline;remoteWifiOperation.authBefore=cloudClient.authenticatedConnectionCount();remoteWifiOperation.save=save;remoteWifiOperation.autoConnect=autoConnect;remoteWifiOperation.oldWifiEnabled=wifiStaEnabled;remoteWifiOperation.oldConnectedSsid=WiFi.SSID();remoteWifiOperation.oldCount=savedWifiCount;remoteWifiOperation.oldActive=activeSavedWifi;remoteWifiOperation.generation=++wifiTransactionGeneration;autoConnectSuppressed=true;Serial.println("[remote-wifi] auto-connect suppressed");for(uint8_t i=0;i<savedWifiCount;i++)remoteWifiOperation.oldNetworks[i]=savedWifiNetworks[i];
    Serial.printf("[remote-wifi] +%lums transaction started operation=%s generation=%lu\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),shortRemoteOperationId(operationId).c_str(),(unsigned long)remoteWifiOperation.generation);Serial.printf("[remote-wifi] +%lums connecting target ssidLength=%u\n",(unsigned long)(millis()-remoteWifiOperation.startedAt),(unsigned)ssid.length());stopSavedWifiAutoConnect();cancelWifiConnectJob();remoteWifiOperation.state=RemoteWifiState::WAITING_NETWORK;sendRemoteWifiUpdate("connecting_wifi","设备正在连接目标WiFi");startRemoteStationAttempt(ssid,password);return;
  }
  if(strcmp(action,"wifi.autoConnect.set")==0){
    String ssid;bool enabled=false;if(!CloudProtocol::readString(json,length,"ssid",ssid)||!readJsonBoolField(json,length,"enabled",enabled)){finishWrite(false,"","Invalid payload","INVALID_ARGUMENT");return;}
    int index=findSavedWifi(ssid);if(index<0){finishWrite(false,"","Saved network not found","INVALID_ARGUMENT");return;}
    remoteOperation.state=RemoteOperationState::APPLYING;savedWifiNetworks[index].autoConnect=enabled;persistSavedWifiList();if(stationConnectedTo(ssid))WiFi.setAutoReconnect(enabled);
    String data="{\"ssid\":\"";data+=jsonEscape(ssid);data+="\",\"autoConnect\":";data+=enabled?"true":"false";data+='}';finishWrite(true,data,"",nullptr);return;
  }
  if(strcmp(action,"ble.save")==0){
    String address,name;if(!CloudProtocol::readString(json,length,"address",address)||!CloudProtocol::readString(json,length,"name",name)||!validBleAddress(address)){finishWrite(false,"","Invalid BLE address","INVALID_ARGUMENT");return;}
    bool known=false;for(uint8_t i=0;i<bleCount;i++)if(bleAddress[i].equalsIgnoreCase(address)){known=true;break;}if(!known){finishWrite(false,"","BLE address was not found in the latest scan","INVALID_ARGUMENT");return;}
    if(bleScanRunning||manualBleConnectRunning){finishWrite(false,"","BLE is busy","DEVICE_BUSY");return;}
    remoteOperation.state=RemoteOperationState::APPLYING;savedBleAddress=address;savedBleName=name;saveBleSettings();String data="{\"saved\":true,\"address\":\"";data+=jsonEscape(address);data+="\",\"name\":\"";data+=jsonEscape(name);data+='}';finishWrite(true,data,"",nullptr);return;
  }
  if(strcmp(action,"system.status")==0){cloudClient.sendResponse(requestId,true,buildSystemStatusJson(true));return;}
  if(strcmp(action,"storage.get")==0){cloudClient.sendResponse(requestId,true,buildStorageJson());return;}
  if(strcmp(action,"wifi.saved.list")==0){cloudClient.sendResponse(requestId,true,buildSavedWifiListJson());return;}
  if(strcmp(action,"wifi.scan")==0){
    if(!wifiStaEnabled){cloudClient.sendResponse(requestId,false,"WiFi is disabled","INVALID_ARGUMENT");return;}
    if(remoteScanJob.type!=RemoteScanType::NONE||wifiScanRunning||bleScanRunning){cloudClient.sendResponse(requestId,false,"WiFi scan is busy","WIFI_SCAN_BUSY");return;}
    remoteScanJob.type=RemoteScanType::WIFI;remoteScanJob.requestId=requestId;remoteScanJob.startedAt=millis();logMemorySnapshot("WiFi scan before");WiFi.scanDelete();WiFi.scanNetworks(true);wifiScanRunning=true;return;
  }
  if(strcmp(action,"ble.scan")==0){
    if(remoteScanJob.type!=RemoteScanType::NONE||wifiScanRunning||bleScanRunning||manualBleConnectRunning){cloudClient.sendResponse(requestId,false,"BLE scan is busy","BLE_SCAN_BUSY");return;}
    remoteScanJob.type=RemoteScanType::BLE;remoteScanJob.requestId=requestId;remoteScanJob.startedAt=millis();startBleScan();if(!bleScanRunning){clearRemoteScanJob();cloudClient.sendResponse(requestId,false,"BLE scan unavailable","DEVICE_BUSY");}return;
  }
  if(isWrite)finishWrite(false,"","Action is not supported","ACTION_NOT_SUPPORTED");else cloudClient.sendResponse(requestId,false,"Action is not supported","ACTION_NOT_SUPPORTED");
}
void updateCloudRemoteActions(){
  if(remoteScanJob.type==RemoteScanType::NONE)return;
  if(!cloudClient.isAuthenticated()){if(remoteScanJob.type==RemoteScanType::WIFI&&wifiScanRunning){esp_wifi_scan_stop();WiFi.scanDelete();wifiScanRunning=false;}if(remoteScanJob.type==RemoteScanType::BLE&&bleScanRunning&&bleScan){bleScan->stop();bleScanRunning=false;}clearRemoteScanJob();return;}
  if(millis()-remoteScanJob.startedAt>35000){if(remoteScanJob.type==RemoteScanType::WIFI){esp_wifi_scan_stop();WiFi.scanDelete();wifiScanRunning=false;}else if(bleScanRunning&&bleScan){bleScan->stop();bleScanRunning=false;}cloudClient.sendResponse(remoteScanJob.requestId.c_str(),false,"Scan timed out","REQUEST_TIMEOUT");clearRemoteScanJob();return;}
  if(remoteScanJob.type==RemoteScanType::WIFI){int result=WiFi.scanComplete();if(result==WIFI_SCAN_RUNNING)return;if(result<0){wifiScanRunning=false;WiFi.scanDelete();cloudClient.sendResponse(remoteScanJob.requestId.c_str(),false,"WiFi scan failed","WIFI_SCAN_BUSY");clearRemoteScanJob();return;}sendRemoteWifiChunks(remoteScanJob.requestId.c_str(),result);String summary=String("{\"chunked\":true,\"total\":")+result+'}';WiFi.scanDelete();wifiScanRunning=false;logMemorySnapshot("WiFi scan after");cloudClient.sendResponse(remoteScanJob.requestId.c_str(),true,summary);clearRemoteScanJob();return;}
  if(remoteScanJob.type==RemoteScanType::BLE&&!bleScanRunning&&bleResultsReady){sendRemoteBleChunks(remoteScanJob.requestId.c_str());String summary=String("{\"chunked\":true,\"total\":")+bleCount+'}';bleResultsReady=false;cloudClient.sendResponse(remoteScanJob.requestId.c_str(),true,summary);clearRemoteScanJob();}
}

void handleOtaPage(){server.sendHeader("Location","/");server.send(302,"text/plain","");}
void handleUpdateUpload(){
  HTTPUpload &u=server.upload();
  if(u.status==UPLOAD_FILE_START){
    otaUploadAuthorized=isAuthorized();otaUploadRejected=false;otaUploadRejectStatus=0;otaUploadRejectMessage="";
    if(!otaUploadAuthorized){otaUploadRejected=true;otaUploadRejectStatus=403;otaUploadRejectMessage="forbidden";return;}
    if(otaBusy()){otaUploadRejected=true;otaUploadRejectStatus=423;otaUploadRejectMessage="ota in progress";return;}
    if(bleScanRunning&&bleScan){bleScan->stop();bleScanRunning=false;}if(wifiScanRunning){esp_wifi_scan_stop();WiFi.scanDelete();wifiScanRunning=false;}cloudClient.stop();logMemorySnapshot("OTA before");
    resetOtaState();otaLastMemoryPercent=255;otaTotalBytes=(size_t)server.header("Content-Length").toInt();setOtaState(OtaState::RECEIVING);otaLastChunkAt=millis();
    if(!Update.begin(UPDATE_SIZE_UNKNOWN)){String reason=Update.errorString();setOtaError("无法开始固件升级："+reason);}
  }else if(u.status==UPLOAD_FILE_WRITE){
    if(otaUploadRejected||!otaUploadAuthorized||otaState!=OtaState::RECEIVING)return;
    size_t written=Update.write(u.buf,u.currentSize);
    if(written!=u.currentSize){String reason=Update.errorString();Update.abort();setOtaError("固件写入失败："+reason);return;}
    otaBytesReceived+=written;otaLastChunkAt=millis();if(otaTotalBytes){uint8_t p=min((size_t)100,otaBytesReceived*100/otaTotalBytes);if(otaLastMemoryPercent==255||p>=otaLastMemoryPercent+10){otaLastMemoryPercent=p;logMemorySnapshot("OTA progress");}}
  }else if(u.status==UPLOAD_FILE_END){
    if(otaUploadRejected||!otaUploadAuthorized||otaState!=OtaState::RECEIVING)return;
    setOtaState(OtaState::FINALIZING);otaTotalBytes=otaBytesReceived;
    if(Update.end(true)){otaErrorMessage="";setOtaState(OtaState::SUCCESS);logMemorySnapshot("OTA complete");}
    else{String reason=Update.errorString();setOtaError("固件校验失败："+reason);logMemorySnapshot("OTA failed");}
  }else if(u.status==UPLOAD_FILE_ABORTED){
    if(otaUploadAuthorized&&!otaUploadRejected&&(otaState==OtaState::RECEIVING||otaState==OtaState::FINALIZING)){Update.abort();setOtaError("固件上传中断");logMemorySnapshot("OTA aborted");}
  }
}
void handleUpdateFinished(){
  if(otaUploadRejected){uint16_t code=otaUploadRejectStatus?otaUploadRejectStatus:423;sendError(code,otaUploadRejectMessage);otaUploadAuthorized=false;otaUploadRejected=false;return;}
  if(!otaUploadAuthorized){sendForbidden();return;}
  bool ok=otaState==OtaState::SUCCESS;
  if(!ok){String message=otaErrorMessage.isEmpty()?"升级失败":otaErrorMessage;server.send(500,"text/plain; charset=utf-8",message);otaUploadAuthorized=false;return;}
  server.send(200,"text/plain; charset=utf-8","升级完成，设备正在重启");
  setOtaState(OtaState::RESTARTING);otaRestartPending=true;otaRestartAt=millis()+1500;otaUploadAuthorized=false;
}

void handleRoot(){server.sendHeader("Cache-Control","no-store, no-cache, must-revalidate");server.sendHeader("Pragma","no-cache");server.send(200,"text/html; charset=utf-8",R"HTML(
<!doctype html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ESP32 设置</title><style>
*{box-sizing:border-box}body{font:15px Arial,sans-serif;background:#f4f6f8;color:#18212b;margin:0}main{max-width:520px;margin:auto;padding:16px}.card{background:#fff;border:1px solid #dfe4ea;border-radius:10px;padding:13px;margin:10px 0}h2,h3{margin:0 0 12px}.topbar{display:flex;align-items:flex-start;justify-content:space-between;min-height:42px}.user-menu{position:relative;display:inline-block}.user-menu>button,.user-dropdown button{min-width:64px;width:auto;padding:7px 11px;margin:0;font-size:13px}.user-dropdown{position:absolute;right:0;top:calc(100% + 4px);z-index:10;width:auto;min-width:72px;padding:4px;background:#fff;border:1px solid #dfe4ea;border-radius:7px;box-shadow:0 3px 12px #0002}.user-dropdown button{width:auto}.user-dropdown.hide{display:none}.back-link{background:transparent!important;color:#1769d1!important;border:0!important;padding:4px 8px;margin:0 0 8px;font-size:22px;line-height:1;width:auto}.back-link:active,.back-link.working{background:transparent!important;color:#0f55ad!important;border:0!important}.muted{color:#647281;font-size:13px}.error{color:#d93025;min-height:18px;margin:7px 0}input,select{width:100%;padding:11px;border:1px solid #b9c3cf;border-radius:7px;font-size:16px;background:#fff;margin:5px 0}.password-wrap{position:relative}.password-wrap input{padding-right:62px}.eye-btn{position:absolute;right:6px;top:50%;transform:translateY(-50%);padding:5px 8px;margin:0;font-size:12px}.row,.wifi-head{display:flex;align-items:center;justify-content:space-between}.wifi-head{margin-bottom:8px}.detailRow{display:flex;justify-content:space-between;gap:16px;padding:11px 0;border-top:1px solid #e8ecf0}.detailRow span:last-child{text-align:right;word-break:break-all}.modal{position:fixed;inset:0;background:#0006;display:flex;align-items:center;justify-content:center;padding:18px}.modal .box{background:#fff;border-radius:10px;padding:18px;width:min(330px,100%)}.hide{display:none}#contentBox{min-height:120px}.ota-lock-overlay{position:fixed;inset:0;background:rgba(0,0,0,.35);display:none;align-items:center;justify-content:center;z-index:9999}.ota-lock-card{width:min(320px,calc(100% - 32px));background:#fff;border-radius:10px;padding:18px;text-align:center}.ota-progress{height:8px;background:#e5e9ef;border-radius:8px;overflow:hidden;margin:12px 0}#otaProgressBar{width:0;height:100%;background:#1769d1}.ota-global-message{color:#d93025}body.ota-locked{overflow:hidden}
button,.btn{background:#1769d1;color:#fff;border:1px solid #1769d1;border-radius:6px;padding:10px 13px;margin:4px 3px;font-size:15px}button.active,button.working,button:active,.btn.active,.btn.working{background:transparent;color:#1769d1;border-color:#1769d1}.plain{background:#1769d1;color:#fff;border-color:#1769d1}.danger{background:#d93025;color:#fff;border-color:#d93025}.danger.active,.danger.working,.danger:active{background:transparent;color:#d93025;border-color:#d93025}.item{width:100%;text-align:left;margin:4px 0;padding:10px;border:1px solid #e1e6eb;border-radius:6px;background:#fff;color:#18212b}.item .muted{color:#647281}button.item.active,button.item.working,button.item:active{background:#f7f9fb;color:#1769d1;border-color:#b8c5d2}.refresh-btn.refreshing{background:transparent;color:#1769d1;border-color:#1769d1}.switch{width:46px;height:25px;padding:2px;border-radius:14px}.switch i{display:block;width:19px;height:19px;border-radius:50%;background:#fff;margin-left:20px}.switch.off{background:transparent;color:#1769d1;border-color:#1769d1}.switch.off i{margin-left:0;background:#1769d1}.switch.working i,.switch.active i,.switch:active i{background:#1769d1}button:disabled,button:disabled.active,button:disabled.working{background:#c8ced6;color:#fff;border-color:#c8ced6;pointer-events:none}#otaUploadButton.working:disabled{background:transparent;color:#1769d1;border-color:#1769d1}
</style></head><body><main><div class="topbar"><h2>ESP32 状态</h2><div id="userMenu" class="user-menu hide"></div></div><div class="card" id="status">读取状态…</div><div class="card" id="authBox">正在检查登录状态…</div><div class="card hide" id="featureBox"></div><div id="otaGlobalMessage" class="card ota-global-message hide"></div><div id="contentBox"></div></main><div id="modal" class="modal hide"><div class="box" id="modalBox"></div></div><div id="otaLockOverlay" class="ota-lock-overlay"><div class="ota-lock-card"><b id="otaLockTitle">正在上传并升级</b><div id="otaProgressText">0%</div><div class="ota-progress"><div id="otaProgressBar"></div></div><div id="otaLockMessage">请勿关闭页面或断开设备电源</div></div></div>
<script>
const contentBox=document.getElementById('contentBox'),featureBox=document.getElementById('featureBox'),statusBox=document.getElementById('status'),authBox=document.getElementById('authBox'),userMenu=document.getElementById('userMenu'),modal=document.getElementById('modal'),modalBox=document.getElementById('modalBox'),otaOverlay=document.getElementById('otaLockOverlay'),otaTitle=document.getElementById('otaLockTitle'),otaProgressText=document.getElementById('otaProgressText'),otaProgressBar=document.getElementById('otaProgressBar'),otaLockMessage=document.getElementById('otaLockMessage'),otaGlobalMessage=document.getElementById('otaGlobalMessage');
const appState={auth:{checked:false,loggedIn:false,token:localStorage.getItem('esp32Token')||'',username:''},status:{wifi:'',networkIp:'',localIp:'',uptime:0,wifiEnabled:true,connectedSsid:'',updatedAt:0},wifi:{enabled:true,nearby:[],saved:[],connectedSsid:'',scanning:false,hasResult:false,savedLoaded:false,lastScanAt:0,savedUpdatedAt:0},storage:{data:null,updatedAt:0},ota:{state:'idle',busy:false,progress:0,message:'',locked:false},activeModule:null,moduleRequestId:0};
appState.ble={items:[],scanning:false};
const timers={status:null,wifiAuto:null,wifiScan:null,wifiConnect:null,bleScan:null,storage:null,cloudStatus:null,otaStatus:null,message:null,redirect:null},pendingRequests=new Map();
let loginBusy=false,originalSettings={username:'',password:'',apSsid:'',apPassword:'',apIp:''},originalCloudSettings=null,pendingSettings=null,currentAbortController=null,wifiToggleBusy=false,wifiRefreshToken=0,currentDetailSsid='',selectedWifi=null,manualConnectSeq=0,activeManualConnect=null,otaUploadActive=false,otaCurrentXhr=null,otaAllowReload=false,pageInitialized=false,otaAwaitingRestart=false;
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function clearTimer(name){const timer=timers[name];if(!timer)return;clearInterval(timer);clearTimeout(timer);timers[name]=null}
function clearModuleTimers(){['wifiAuto','wifiScan','wifiConnect','bleScan','storage','cloudStatus'].forEach(clearTimer);wifiRefreshToken++;appState.wifi.scanning=false;appState.ble.scanning=false;cancelManualConnectRequest()}
function setButtonState(button,state){if(!button)return;button.classList.toggle('working',state==='working');button.classList.toggle('active',state==='active');if(state==='disabled')button.disabled=true;else if(state==='normal')button.disabled=false}
function setBtnWorking(button,working){if(button)button.classList.toggle('working',!!working)}
function flashBtn(button){if(!button||button.disabled)return;setButtonState(button,'active');clearTimeout(button._flashTimer);button._flashTimer=setTimeout(()=>button.classList.remove('active'),150)}
function showTemporaryMessage(element,message,duration=3000){if(!element)return;clearTimer('message');element.textContent=message;element.style.display='block';timers.message=setTimeout(()=>{element.textContent='';element.style.display='none';timers.message=null},duration)}
async function apiRequest(url,options={}){const auth=options.auth!==false,allowDuringOta=options.allowDuringOta===true,fetchOptions=Object.assign({},options);delete fetchOptions.auth;delete fetchOptions.allowDuringOta;if(appState.ota.locked&&!allowDuringOta)throw new Error('ota locked');const headers=Object.assign({},fetchOptions.headers||{});if(auth&&appState.auth.token)headers['X-Auth-Token']=appState.auth.token;fetchOptions.headers=headers;const response=await fetch(url,fetchOptions),text=await response.text();let data={};if(text){try{data=JSON.parse(text)}catch{data={error:text}}}if(!response.ok){if(response.status===403&&auth){clearAuth();renderLoggedOutHome()}const error=new Error(data.error||'请求失败');error.status=response.status;error.data=data;throw error}return data}
function requestOnce(key,requestFn){if(pendingRequests.has(key))return pendingRequests.get(key);const promise=Promise.resolve().then(requestFn).finally(()=>pendingRequests.delete(key));pendingRequests.set(key,promise);return promise}
function formBody(values){return Object.keys(values).map(key=>encodeURIComponent(key)+'='+encodeURIComponent(values[key])).join('&')}
function isModuleRequestValid(name,id){return appState.auth.loggedIn&&appState.activeModule===name&&appState.moduleRequestId===id}
function moduleSignal(){return currentAbortController?currentAbortController.signal:undefined}
document.addEventListener('click',e=>{if(appState.ota.locked&&!e.target.closest('#otaLockOverlay')){e.preventDefault();e.stopImmediatePropagation();return}const b=e.target.closest('button');if(b)flashBtn(b)},true);document.addEventListener('submit',e=>{if(appState.ota.locked){e.preventDefault();e.stopImmediatePropagation()}},true);
const moduleHandlers={wifi:{open:id=>showWifiPage(id)},ble:{open:id=>bleScan(null,id)},storage:{open:id=>showStorage(null,id)},account:{open:id=>showAccountPage(null,id)},ota:{open:id=>openOta(null,id)}};
function resetFeatureButtons(){document.querySelectorAll('[data-module]').forEach(button=>setButtonState(button,'normal'))}
function setActiveFeatureButton(name){document.querySelectorAll('[data-module]').forEach(button=>button.dataset.module===name?setButtonState(button,'working'):setButtonState(button,'normal'))}
function destroyModule(){clearModuleTimers();if(currentAbortController){currentAbortController.abort();currentAbortController=null}closeModal()}
function closeModule(){appState.moduleRequestId++;destroyModule();appState.activeModule=null;resetFeatureButtons();contentBox.innerHTML=''}
function toggleModule(name){if(appState.ota.locked)return;if(!appState.auth.loggedIn){renderLoggedOutHome();return}if(appState.activeModule===name){closeModule();return}closeModule();appState.activeModule=name;const id=++appState.moduleRequestId;setActiveFeatureButton(name);if(typeof AbortController!=='undefined')currentAbortController=new AbortController();const handler=moduleHandlers[name];if(handler)handler.open(id)}
function clearAuth(){appState.auth={checked:true,loggedIn:false,token:'',username:''};localStorage.removeItem('esp32Token')}
function renderLoggedOutHome(){closeModule();appState.auth.loggedIn=false;userMenu.classList.add('hide');userMenu.innerHTML='';featureBox.classList.add('hide');featureBox.innerHTML='';authBox.classList.remove('hide');authBox.innerHTML='<h3>登录</h3><form onsubmit="login(event,this.querySelector(\'button\'))"><input id="loginUser" autocomplete="username" placeholder="账号"><input id="loginPass" type="password" autocomplete="current-password" placeholder="密码"><p id="loginError" class="error"></p><button type="submit">登录</button></form>'}
function renderLoggedInHome(){closeModule();appState.auth.loggedIn=true;authBox.classList.add('hide');authBox.innerHTML='';userMenu.classList.remove('hide');userMenu.innerHTML='<button id="userBtn" class="user-btn" onclick="toggleUserMenu()">'+esc(appState.auth.username)+'</button><div id="userDropdown" class="user-dropdown hide"><button onclick="logout(this)">登出</button></div>';featureBox.classList.remove('hide');featureBox.innerHTML='<button data-module="wifi" onclick="toggleModule(\'wifi\')">WiFi 扫描</button><button data-module="ble" onclick="toggleModule(\'ble\')">蓝牙扫描</button><button data-module="storage" onclick="toggleModule(\'storage\')">存储状态</button><button data-module="account" onclick="toggleModule(\'account\')">账号修改</button><button data-module="ota" onclick="toggleModule(\'ota\')">OTA 升级</button>'}
function toggleUserMenu(){if(appState.ota.locked)return;const d=document.getElementById('userDropdown');if(d)d.classList.toggle('hide')}
function showLoginError(){showTemporaryMessage(document.getElementById('loginError'),'登录失败')}
async function login(event,btn){event.preventDefault();if(appState.ota.locked||loginBusy)return;const username=document.getElementById('loginUser').value,password=document.getElementById('loginPass').value;loginBusy=true;setBtnWorking(btn,true);try{const data=await apiRequest('/api/auth/login',{method:'POST',auth:false,headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({username,password})});appState.auth={checked:true,loggedIn:true,token:data.token,username};localStorage.setItem('esp32Token',data.token);renderLoggedInHome()}catch{showLoginError()}finally{loginBusy=false;setBtnWorking(btn,false)}}
async function checkLogin(){if(!appState.auth.token){appState.auth.checked=true;renderLoggedOutHome();return}try{const data=await requestOnce('authStatus',()=>apiRequest('/api/auth/status?token='+encodeURIComponent(appState.auth.token),{auth:false}));appState.auth.checked=true;if(!data.loggedIn){clearAuth();renderLoggedOutHome();return}appState.auth.loggedIn=true;appState.auth.username=data.username||'';renderLoggedInHome()}catch{clearAuth();renderLoggedOutHome()}}
async function logout(btn){if(appState.ota.locked)return;setBtnWorking(btn,true);try{await apiRequest('/api/auth/logout',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({token:appState.auth.token})})}catch{}clearModuleTimers();clearAuth();renderLoggedOutHome()}
function showSettingsError(message){showTemporaryMessage(document.getElementById('settingsError'),message)}
function hasValue(value){return String(value).trim().length>0}
function isValidPasswordPair(password,confirmation){return password===confirmation}
function isValidApPassword(value){return value.length>=8&&value.length<=63}
function isValidIpv4(value){const parts=value.split('.');return parts.length===4&&parts.every(x=>/^(0|[1-9]\d{0,2})$/.test(x)&&Number(x)<=255)&&value!=='0.0.0.0'&&value!=='255.255.255.255'}
function isValidWifiPassword(value,encrypted){return !encrypted||value.length>=5}
function getSecurityLabel(value){return({open:'开放',wep:'WEP',wpa2:'WPA/WPA2 PSK',wpa3:'WPA3-Personal'}[value]||value)}
function showAccountPage(btn,id=appState.moduleRequestId){
  if(!isModuleRequestValid('account',id))return;
  contentBox.innerHTML='<div class="card">正在读取设置…</div>';
  requestOnce('settings',()=>apiRequest('/api/settings')).then(d=>{
    if(!isModuleRequestValid('account',id)||!d.ok)return;
    originalSettings={username:d.username,password:d.password,apSsid:d.apSsid,apPassword:d.apPassword,apIp:d.apIp};
    appState.auth.username=d.username;
    contentBox.innerHTML='<div class="card settings-card"><h2>登录账号</h2><input id="settingsUser" placeholder="账号名称" oninput="updateSettingsChangeButton()"><div class="password-wrap"><input id="settingsPass" type="password" placeholder="新密码" oninput="updateSettingsChangeButton()"><button type="button" class="eye-btn" onclick="toggleSettingsPassword(\'settingsPass\',this)">显示</button></div><div class="password-wrap"><input id="settingsPass2" type="password" placeholder="确认密码" oninput="updateSettingsChangeButton()"><button type="button" class="eye-btn" onclick="toggleSettingsPassword(\'settingsPass2\',this)">显示</button></div></div><div class="card settings-card"><h2>热点</h2><input id="settingsApSsid" placeholder="热点名称" oninput="updateSettingsChangeButton()"><div class="password-wrap"><input id="settingsApPass" type="password" placeholder="热点密码" oninput="updateSettingsChangeButton()"><button type="button" class="eye-btn" onclick="toggleSettingsPassword(\'settingsApPass\',this)">显示</button></div><div class="password-wrap"><input id="settingsApPass2" type="password" placeholder="确认热点密码" oninput="updateSettingsChangeButton()"><button type="button" class="eye-btn" onclick="toggleSettingsPassword(\'settingsApPass2\',this)">显示</button></div></div><div class="card settings-card"><h2>IP 设置</h2><input id="settingsApIp" placeholder="本地 IP" inputmode="decimal" oninput="updateSettingsChangeButton()"></div><p id="settingsError" class="error"></p><button id="changeSettingsBtn" onclick="showSettingsConfirmModal(this)" disabled>变更</button>';
    document.getElementById('settingsUser').value=d.username;
    document.getElementById('settingsPass').value=d.password;
    document.getElementById('settingsPass2').value=d.password;
    document.getElementById('settingsApSsid').value=d.apSsid;
    document.getElementById('settingsApPass').value=d.apPassword;
    document.getElementById('settingsApPass2').value=d.apPassword;
    document.getElementById('settingsApIp').value=d.apIp;
    updateSettingsChangeButton();
    loadCloudSettings(id);
  }).catch(()=>{})
}
function loadCloudSettings(id){requestOnce('cloudSettings',()=>apiRequest('/api/cloud/settings')).then(d=>{if(!isModuleRequestValid('account',id)||!d.ok)return;originalCloudSettings={enabled:!!d.enabled,deviceId:d.deviceId||'',host:d.host||'',port:Number(d.port)||443,path:d.path||'/ws/device',hasDeviceSecret:!!d.hasDeviceSecret};const card=document.createElement('div');card.className='card settings-card';card.id='cloudSettingsCard';card.innerHTML='<h2>云端连接</h2><div class="wifi-head"><span>云端连接</span><button id="cloudEnabledBtn" class="switch" onclick="toggleCloudSettingEnabled()"><i></i></button></div><input id="cloudDeviceId" placeholder="设备 ID"><input id="cloudHost" placeholder="WSS 主机"><input id="cloudPort" type="number" min="1" max="65535" placeholder="端口"><input id="cloudPath" placeholder="WSS 路径"><div class="password-wrap"><input id="cloudSecret" type="password" autocomplete="new-password"><button type="button" class="eye-btn" onclick="toggleSettingsPassword(\'cloudSecret\',this)">显示</button></div><p id="cloudStatus" class="muted"></p><button onclick="saveCloudSettingsFromPage(this,false)">保存云端设置</button><button onclick="saveCloudSettingsFromPage(this,true)">测试连接</button>';contentBox.appendChild(card);document.getElementById('cloudDeviceId').value=d.deviceId||'';document.getElementById('cloudHost').value=d.host||'';document.getElementById('cloudPort').value=d.port||443;document.getElementById('cloudPath').value=d.path||'/ws/device';document.getElementById('cloudSecret').placeholder=d.hasDeviceSecret?'********':'设备密钥';setCloudEnabledButton(!!d.enabled);document.getElementById('cloudStatus').textContent='状态：'+(d.status||'unknown')}).catch(()=>{})}
function setCloudEnabledButton(enabled){const b=document.getElementById('cloudEnabledBtn');if(!b)return;b.dataset.enabled=enabled?'1':'0';b.classList.toggle('off',!enabled);b.setAttribute('aria-label',enabled?'关闭云端连接':'开启云端连接')}
function toggleCloudSettingEnabled(){if(appState.ota.locked)return;const b=document.getElementById('cloudEnabledBtn');if(b)setCloudEnabledButton(b.dataset.enabled!=='1')}
async function saveCloudSettingsFromPage(btn,test){if(appState.ota.locked||appState.activeModule!=='account')return;const get=id=>{const e=document.getElementById(id);return e?e.value.trim():''},enabled=document.getElementById('cloudEnabledBtn').dataset.enabled==='1',secret=document.getElementById('cloudSecret').value,body={enabled:enabled?1:0,deviceId:get('cloudDeviceId'),host:get('cloudHost'),port:get('cloudPort'),path:get('cloudPath'),deviceSecret:secret};if(!body.deviceId||!body.host||!body.path||!body.port){showSettingsError('云端设置不能为空');return}if(enabled&&!secret&&originalCloudSettings&&!originalCloudSettings.hasDeviceSecret){showSettingsError('请设置设备密钥');return}setBtnWorking(btn,true);try{const d=await apiRequest('/api/cloud/settings',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody(body)});if(!isModuleRequestValid('account',appState.moduleRequestId))return;originalCloudSettings={enabled,deviceId:body.deviceId,host:body.host,port:Number(body.port),path:body.path,hasDeviceSecret:!!secret||(originalCloudSettings&&originalCloudSettings.hasDeviceSecret)};document.getElementById('cloudSecret').value='';document.getElementById('cloudSecret').placeholder=originalCloudSettings.hasDeviceSecret?'********':'设备密钥';const s=document.getElementById('cloudStatus');if(s)s.textContent='状态：'+(test?'正在连接':d.status);if(test){clearTimer('cloudStatus');timers.cloudStatus=setTimeout(()=>{timers.cloudStatus=null;if(appState.activeModule==='account')loadCloudStatus()},1500)}}catch(e){showSettingsError(e.message||'云端设置保存失败')}finally{setBtnWorking(btn,false)}}
function loadCloudStatus(){apiRequest('/api/cloud/settings').then(d=>{const s=document.getElementById('cloudStatus');if(s)s.textContent='状态：'+(d.status||'unknown')}).catch(()=>{})}
function toggleSettingsPassword(id,btn){const p=document.getElementById(id);if(!p)return;const show=p.type==='password';p.type=show?'text':'password';btn.textContent=show?'隐藏':'显示'}
function readSettings(){const get=id=>{const e=document.getElementById(id);return e?e.value:''},v={username:get('settingsUser').trim(),password:get('settingsPass'),password2:get('settingsPass2'),apSsid:get('settingsApSsid').trim(),apPassword:get('settingsApPass'),apPassword2:get('settingsApPass2'),apIp:get('settingsApIp').trim()};return{v,c:{accountChanged:v.username!==originalSettings.username||v.password!==originalSettings.password,hotspotChanged:v.apSsid!==originalSettings.apSsid||v.apPassword!==originalSettings.apPassword,ipChanged:v.apIp!==originalSettings.apIp}}}
function updateSettingsChangeButton(){const x=readSettings(),b=document.getElementById('changeSettingsBtn');if(b)b.disabled=!(x.c.accountChanged||x.c.hotspotChanged||x.c.ipChanged)}
function showSettingsConfirmModal(btn){
  const x=readSettings(),v=x.v,c=x.c;
  if(!hasValue(v.username)||!hasValue(v.password)||!hasValue(v.password2)){showSettingsError('账号和密码不能为空');return}
  if(!isValidPasswordPair(v.password,v.password2)){showSettingsError('密码不一致');return}
  if(!hasValue(v.apSsid)){showSettingsError('热点名称不能为空');return}
  if(!isValidPasswordPair(v.apPassword,v.apPassword2)){showSettingsError('热点密码不一致');return}
  if(!isValidApPassword(v.apPassword)){showSettingsError('热点密码长度必须为8到63位');return}
  if(!isValidIpv4(v.apIp)){showSettingsError('IP地址格式错误');return}
  if(!(c.accountChanged||c.hotspotChanged||c.ipChanged))return;
  pendingSettings=x;
  let title='',notice='';
  if(c.accountChanged&&!c.hotspotChanged&&!c.ipChanged)title='确认变更登录账号？';
  else if(!c.accountChanged&&c.hotspotChanged&&!c.ipChanged){title='确认变更热点设置？';notice='变更后当前热点连接将断开，需要重新连接。'}
  else if(!c.accountChanged&&!c.hotspotChanged&&c.ipChanged){title='确认变更本地IP？';notice='变更后后台地址将切换到新的IP。'}
  else if(c.accountChanged&&c.hotspotChanged&&!c.ipChanged){title='确认变更登录账号和热点设置？';notice='变更后当前热点连接将断开，需要重新连接。'}
  else if(c.accountChanged&&!c.hotspotChanged&&c.ipChanged){title='确认变更登录账号和本地IP？';notice='变更后将退出登录并跳转到新的IP。'}
  else if(!c.accountChanged&&c.hotspotChanged&&c.ipChanged){title='确认变更热点和本地IP？';notice='变更后热点会断开，需要重新连接新热点并访问新的IP。'}
  else{title='确认变更登录账号、热点和本地IP？';notice='变更后热点会断开，需要重新连接新热点并访问新的IP。'}
  openModal('<h3>'+title+'</h3>'+(notice?'<p>'+notice+'</p>':'')+'<button onclick="submitSettingsChange(this)">确认变更</button><button class="plain" onclick="closeModal()">取消</button>')
}
async function submitSettingsChange(btn){
  if(!pendingSettings)return;
  const v=pendingSettings.v,c=pendingSettings.c;
  setBtnWorking(btn,true);
  try{
    const d=await apiRequest('/api/settings/change',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({token:appState.auth.token,username:v.username,password:v.password,apSsid:v.apSsid,apPassword:v.apPassword,apIp:v.apIp,accountChanged:c.accountChanged?1:0,hotspotChanged:c.hotspotChanged?1:0,ipChanged:c.ipChanged?1:0})}),target='http://'+d.newIp+'/';
    pendingSettings=null;
    clearAuth();
    renderLoggedOutHome();
    if(d.ipChanged){contentBox.innerHTML='<div class="card">正在切换到新的IP…</div>';clearTimer('redirect');timers.redirect=setTimeout(()=>{location.href=target},1800)}
  }catch{setBtnWorking(btn,false);closeModal();showSettingsError('变更失败')}
}
function beginManualConnectRequest(ssid,fromSaved,btn){if(!isModuleRequestValid('wifi',appState.moduleRequestId)||activeManualConnect&&!activeManualConnect.handled)return 0;const id=++manualConnectSeq;activeManualConnect={id,ssid,fromSaved,btn,moduleId:appState.moduleRequestId,handled:false,pollStarted:false};setBtnWorking(btn,true);return id}
function manualConnectIsActive(id){return !!activeManualConnect&&activeManualConnect.id===id&&!activeManualConnect.handled&&isModuleRequestValid('wifi',activeManualConnect.moduleId)}
function cancelManualConnectRequest(){const request=activeManualConnect;if(!request)return;request.handled=true;clearTimer('wifiConnect');setBtnWorking(request.btn,false);activeManualConnect=null}
function consumeManualConnectResult(id,success){if(!manualConnectIsActive(id))return;const request=activeManualConnect;request.handled=true;clearTimer('wifiConnect');setBtnWorking(request.btn,false);activeManualConnect=null;hideConnectingModal();if(success){if(request.fromSaved)markSavedWifiConnected(request.ssid);else showWifiPage(request.moduleId,true)}else showJoinFailedModal(request.ssid)}
function stopWifiAutoRefresh(){clearTimer('wifiAuto');clearTimer('wifiScan');wifiRefreshToken++;appState.wifi.scanning=false}
function startWifiAutoRefresh(id=appState.moduleRequestId){stopWifiAutoRefresh();if(!appState.wifi.enabled||!isModuleRequestValid('wifi',id))return;refreshWifiList(false,null,id);timers.wifiAuto=setInterval(()=>refreshWifiList(true,null,id),5000)}
function wifiListShell(){return '<div class="wifi-head"><b>附近网络</b><button id="wifiRefreshBtn" class="refresh-btn" onclick="manualWifiRefresh()">刷新</button></div><div id="wifiRows"></div>'}
function showWifiPage(id=appState.moduleRequestId,reloadSaved=false){if(!isModuleRequestValid('wifi',id))return;stopOther();contentBox.innerHTML='<div class="card"><div class="row"><h2>WiFi</h2><button class="switch'+(appState.wifi.enabled?'':' off')+'" id="wifiSwitch" onclick="toggleWifi()"><i></i></button></div></div><div class="card" id="savedWifiCard"></div><div class="card" id="wifiList">'+(appState.wifi.enabled?wifiListShell():'WiFi 已关闭')+'</div>';if(appState.wifi.savedLoaded)renderSavedWifiList(appState.wifi.saved);else loadSavedWifiList(false,id);if(reloadSaved&&appState.wifi.savedLoaded)loadSavedWifiList(true,id);if(appState.wifi.enabled){if(appState.wifi.hasResult)renderWifiList(appState.wifi.nearby);startWifiAutoRefresh(id)}getStatus().then(status=>{if(isModuleRequestValid('wifi',id))applyWifiEnabledUi(status.wifiEnabled)}).catch(()=>{})}
function loadSavedWifiList(silent=false,id=appState.moduleRequestId){const box=document.getElementById('savedWifiCard');if(!silent&&!appState.wifi.savedLoaded&&box)box.innerHTML='<h3>已保存网络</h3><span class="muted">正在读取…</span>';requestOnce('savedWifiList',()=>apiRequest('/api/wifi/saved-list')).then(data=>{if(!isModuleRequestValid('wifi',id))return;appState.wifi.saved=data.items||[];appState.wifi.savedLoaded=true;appState.wifi.savedUpdatedAt=Date.now();renderSavedWifiList(appState.wifi.saved)}).catch(()=>{if(isModuleRequestValid('wifi',id)&&!silent&&!appState.wifi.savedLoaded&&box)box.innerHTML='<h3>已保存网络</h3><span class="muted">读取失败</span>'})}
function renderSavedWifiList(items){const c=document.getElementById('savedWifiCard');if(!c)return;c.innerHTML='<h3>已保存网络</h3>'+(items.length?items.map((x,i)=>'<button class="item" onclick="handleSavedWifiClick('+i+',this)"><b>'+esc(x.ssid)+'</b><br><span class="muted">'+(x.connected?'已连接':(x.autoConnect?'已保存':'自动连接已关闭'))+'</span></button>').join(''):'<span class="muted">暂无已保存网络</span>')}
function markSavedWifiConnected(ssid){appState.wifi.connectedSsid=ssid;appState.status.connectedSsid=ssid;const savedChanged=appState.wifi.saved.some(x=>x.connected!==(x.ssid===ssid)),nearbyChanged=appState.wifi.nearby.some(x=>x.connected!==(x.ssid===ssid));if(savedChanged){appState.wifi.saved=appState.wifi.saved.map(x=>({...x,connected:x.ssid===ssid}));renderSavedWifiList(appState.wifi.saved)}if(nearbyChanged){appState.wifi.nearby=appState.wifi.nearby.map(x=>({...x,connected:x.ssid===ssid}));renderWifiList(appState.wifi.nearby)}}
function markSavedWifiAuto(ssid,enabled){appState.wifi.saved=appState.wifi.saved.map(x=>x.ssid===ssid?{...x,autoConnect:enabled}:x)}
function handleSavedWifiClick(i,btn){const item=appState.wifi.saved[i];if(!item)return;if(!appState.wifi.enabled){openModal('<h3>WiFi 已关闭</h3><button onclick="closeModal()">我知道了</button>');return}if(item.connected)showWifiDetail(item.ssid);else connectSavedWifi(item.ssid,btn)}
async function connectSavedWifi(ssid,btn){const id=beginManualConnectRequest(ssid,true,btn);if(!id)return;try{await apiRequest('/api/wifi/connect-saved',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({ssid}),signal:moduleSignal()});if(manualConnectIsActive(id))startJoinPolling(id)}catch{consumeManualConnectResult(id,false)}}
function showWifiDetail(ssid,id=appState.moduleRequestId){if(!isModuleRequestValid('wifi',id))return;stopWifiAutoRefresh();currentDetailSsid=ssid;contentBox.innerHTML='<div class="card">正在读取网络详情…</div>';apiRequest('/api/wifi/detail?ssid='+encodeURIComponent(ssid),{signal:moduleSignal()}).then(data=>{if(!isModuleRequestValid('wifi',id))return;data.saved?renderWifiDetail(data):showWifiPage(id)}).catch(()=>{if(isModuleRequestValid('wifi',id))contentBox.innerHTML='<div class="card"><button onclick="showWifiPage()">&lt;</button><p>无法读取网络详情</p></div>'})}
function renderWifiDetail(data){contentBox.innerHTML='<div class="card"><button class="back-link" onclick="showWifiPage()">&lt;</button><h2>'+esc(data.ssid)+'</h2><div class="detailRow"><span>自动连接</span><button class="switch'+(data.autoConnect?'':' off')+'" onclick="toggleWifiAutoConnect('+(!data.autoConnect)+',this)"><i></i></button></div><div class="detailRow"><span>密码</span><span>'+esc(data.password||'(无)')+'</span></div><div class="detailRow"><span>信号强度</span><span>'+esc(data.signal)+'</span></div><div class="detailRow"><span>安全性</span><span>'+esc(getSecurityLabel(data.security))+'</span></div><div class="detailRow"><span>MAC 地址</span><span>'+esc(data.mac)+'</span></div><div class="detailRow"><span>IPv4 地址</span><span>'+esc(data.ipv4)+'</span></div><div class="detailRow"><span>IPv6 地址</span><span>'+esc(data.ipv6)+'</span></div></div><div class="card"><button onclick="confirmDisconnectWifi()">断开网络</button><button class="danger" onclick="confirmForgetWifi()">删除网络</button></div>'}
function confirmDisconnectWifi(){openModal('<h3>确定断开当前网络？</h3><button class="danger" onclick="disconnectWifi(this)">断开</button><button class="plain" onclick="closeModal()">取消</button>')}
async function disconnectWifi(btn){const id=appState.moduleRequestId;setBtnWorking(btn,true);try{await apiRequest('/api/wifi/disconnect',{method:'POST',signal:moduleSignal()});if(!isModuleRequestValid('wifi',id))return;markSavedWifiConnected('');closeModal();showWifiPage(id)}catch{}finally{if(isModuleRequestValid('wifi',id))setBtnWorking(btn,false)}}
function confirmForgetWifi(){openModal('<h3>删除网络</h3><button class="danger" onclick="forgetWifi(this)">删除</button><button class="plain" onclick="closeModal()">取消</button>')}
async function forgetWifi(btn){const id=appState.moduleRequestId,ssid=currentDetailSsid;setBtnWorking(btn,true);try{await apiRequest('/api/wifi/forget',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({ssid}),signal:moduleSignal()});if(!isModuleRequestValid('wifi',id))return;appState.wifi.saved=appState.wifi.saved.filter(x=>x.ssid!==ssid);appState.wifi.savedLoaded=false;closeModal();showWifiPage(id)}catch{if(isModuleRequestValid('wifi',id)){closeModal();showWifiPage(id)}}finally{if(isModuleRequestValid('wifi',id))setBtnWorking(btn,false)}}
async function toggleWifiAutoConnect(enabled,btn){const id=appState.moduleRequestId;setBtnWorking(btn,true);try{await apiRequest('/api/wifi/auto',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({ssid:currentDetailSsid,enabled:enabled?1:0}),signal:moduleSignal()});if(!isModuleRequestValid('wifi',id))return;markSavedWifiAuto(currentDetailSsid,enabled);showWifiDetail(currentDetailSsid,id)}catch{}finally{if(isModuleRequestValid('wifi',id))setBtnWorking(btn,false)}}
function applyWifiEnabledUi(enabled){const was=appState.wifi.enabled;appState.wifi.enabled=!!enabled;appState.status.wifiEnabled=appState.wifi.enabled;const list=document.getElementById('wifiList'),button=document.getElementById('wifiSwitch');if(button)button.className='switch'+(appState.wifi.enabled?'':' off');if(!appState.wifi.enabled){stopWifiAutoRefresh();cancelManualConnectRequest();hideConnectingModal();markSavedWifiConnected('');if(list)list.innerHTML='WiFi 已关闭';return}if(list&&(!was||!document.getElementById('wifiRows'))){list.innerHTML=wifiListShell();if(appState.wifi.hasResult)renderWifiList(appState.wifi.nearby);startWifiAutoRefresh()}}
async function toggleWifi(){if(wifiToggleBusy||appState.activeModule!=='wifi')return;const id=appState.moduleRequestId,target=!appState.wifi.enabled,previous=appState.wifi.enabled,button=document.getElementById('wifiSwitch');wifiToggleBusy=true;if(!target)applyWifiEnabledUi(false);setBtnWorking(button,true);try{const data=await apiRequest('/api/wifi/enabled',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({enabled:target?1:0}),signal:moduleSignal()});if(isModuleRequestValid('wifi',id))applyWifiEnabledUi(data.enabled)}catch{if(isModuleRequestValid('wifi',id))applyWifiEnabledUi(previous)}finally{if(isModuleRequestValid('wifi',id))setBtnWorking(document.getElementById('wifiSwitch'),false);wifiToggleBusy=false}}
function manualWifiRefresh(){if(appState.wifi.scanning||!appState.wifi.enabled||appState.activeModule!=='wifi')return;const id=appState.moduleRequestId,button=document.getElementById('wifiRefreshBtn');if(button)button.classList.add('refreshing');setBtnWorking(button,true);refreshWifiList(true,()=>{if(!isModuleRequestValid('wifi',id))return;const current=document.getElementById('wifiRefreshBtn');if(current){current.classList.remove('refreshing');setBtnWorking(current,false)}},id)}
function refreshWifiList(background,done,id=appState.moduleRequestId){const rows=document.getElementById('wifiRows');if(!isModuleRequestValid('wifi',id)||appState.wifi.scanning||!appState.wifi.enabled||!rows){if(done)done();return}appState.wifi.scanning=true;const token=++wifiRefreshToken;if(!background&&!appState.wifi.hasResult)rows.innerHTML='<span class="muted">正在搜索网络…</span>';scanWifi(token,done,id)}
function finishWifiRefresh(token,done,id){if(token!==wifiRefreshToken||!isModuleRequestValid('wifi',id))return;appState.wifi.scanning=false;if(done)done()}
function scanWifi(token,done,id){if(!isModuleRequestValid('wifi',id))return;requestOnce('wifiScan',()=>apiRequest('/api/wifi/scan',{signal:moduleSignal()})).then(data=>{if(token!==wifiRefreshToken||!isModuleRequestValid('wifi',id)||!appState.wifi.enabled||!document.getElementById('wifiRows'))return;if(data.scanning){timers.wifiScan=setTimeout(()=>scanWifi(token,done,id),500);return}if(!Array.isArray(data)){finishWifiRefresh(token,done,id);return}appState.wifi.nearby=data;appState.wifi.hasResult=true;appState.wifi.lastScanAt=Date.now();finishWifiRefresh(token,done,id);renderWifiList(data)}).catch(()=>finishWifiRefresh(token,done,id))}
function renderWifiList(items){const rows=document.getElementById('wifiRows');if(appState.activeModule!=='wifi'||!rows||!appState.wifi.enabled)return;let html=items.length?items.map((x,i)=>'<button class="item" onclick="showJoinNetwork('+i+')"><b>'+esc(x.ssid||'(隐藏网络)')+'</b><br><span class="muted">'+(x.connected?'已连接 · ':'')+x.rssi+' dBm · '+(x.encrypted?'加密':'开放')+' · 信道 '+x.channel+'</span></button>').join(''):'<p class="muted">未发现 WiFi</p>';rows.innerHTML=html+'<button class="item" onclick="showAddNetwork()"><b>添加网络</b></button>'}
function showJoinNetwork(i){if(appState.activeModule!=='wifi')return;selectedWifi=appState.wifi.nearby[i];stopWifiAutoRefresh();contentBox.innerHTML='<div class="card"><button class="plain" onclick="showWifiPage()">&lt;</button><h2>加入网络</h2><p>网络：<b>'+esc(selectedWifi.ssid||'(隐藏网络)')+'</b></p><input id="wifiPass" type="password" placeholder="请输入密码" oninput="updateJoinButton()"><p><button id="joinBtn" onclick="connectSelectedWifi(this)">连接</button></p></div>';updateJoinButton()}
function updateJoinButton(){const button=document.getElementById('joinBtn'),password=document.getElementById('wifiPass');if(button&&password)button.disabled=!isValidWifiPassword(password.value,selectedWifi.encrypted)}
function showAddNetwork(){if(appState.activeModule!=='wifi')return;stopWifiAutoRefresh();selectedWifi=null;contentBox.innerHTML='<div class="card"><button class="plain" onclick="showWifiPage()">&lt;</button><h2>添加网络</h2><p class="muted">网络名称</p><input id="addSsid" placeholder="网络名称" oninput="updateAddNetworkSaveButton()"><p class="muted">安全性</p><select id="addSecurity" onchange="updateAddNetworkSecurity()"><option value="open">开放</option><option value="wep">WEP</option><option value="wpa2">WPA/WPA2 PSK</option><option value="wpa3">WPA3-Personal</option></select><div id="addPasswordRow" class="hide"><p class="muted">密码</p><input id="wifiPass" type="password" placeholder="密码" oninput="updateAddNetworkSaveButton()"></div><p><button id="addSaveBtn" onclick="connectManualNetwork(this)" disabled>保存</button></p></div>';updateAddNetworkSaveButton()}
function updateAddNetworkSecurity(){const secure=document.getElementById('addSecurity').value!=='open',p=document.getElementById('wifiPass');document.getElementById('addPasswordRow').classList.toggle('hide',!secure);if(!secure&&p)p.value='';updateAddNetworkSaveButton()}
function updateAddNetworkSaveButton(){const button=document.getElementById('addSaveBtn'),ssid=document.getElementById('addSsid'),security=document.getElementById('addSecurity'),password=document.getElementById('wifiPass');if(button&&ssid&&security)button.disabled=!hasValue(ssid.value)||!isValidWifiPassword(password?password.value:'',security.value!=='open')}
function connectManualNetwork(btn){const s=document.getElementById('addSsid'),sec=document.getElementById('addSecurity'),b=document.getElementById('addSaveBtn');if(!s||!sec||!b||b.disabled)return;selectedWifi={ssid:s.value.trim(),encrypted:sec.value!=='open',security:sec.value};connectSelectedWifi(btn)}
function openModal(h){modalBox.innerHTML=h;modal.classList.remove('hide')}function closeModal(){modal.classList.add('hide')}
function showConnectingModal(){openModal('<h3>正在连接…</h3><p class="muted">请稍候</p>')}function hideConnectingModal(){closeModal()}function showJoinFailedModal(ssid){openModal('<h3>无法加入网络</h3><p>"'+esc(ssid)+'" 密码错误</p><button onclick="hideJoinFailedModal()">我知道了</button>')}function hideJoinFailedModal(){closeModal()}
function startJoinPolling(id){if(!manualConnectIsActive(id)||activeManualConnect.pollStarted)return;activeManualConnect.pollStarted=true;showConnectingModal();let attempts=0;const poll=()=>{if(!manualConnectIsActive(id))return;attempts++;requestOnce('wifiConnectStatus',()=>apiRequest('/api/wifi/connect/status',{signal:moduleSignal()})).then(data=>{if(!manualConnectIsActive(id))return;if(data.state==='connected'){consumeManualConnectResult(id,true);return}if(data.state==='failed'||attempts>=10){consumeManualConnectResult(id,false);return}timers.wifiConnect=setTimeout(poll,500)}).catch(()=>{if(!manualConnectIsActive(id))return;if(attempts>=10)consumeManualConnectResult(id,false);else timers.wifiConnect=setTimeout(poll,500)})};timers.wifiConnect=setTimeout(poll,500)}
function currentWifiPassword(){const sec=document.getElementById('addSecurity'),p=document.getElementById('wifiPass');return sec&&sec.value==='open'?'':(p?p.value:'')}function wifiConnectBody(){return'ssid='+encodeURIComponent(selectedWifi.ssid)+'&password='+encodeURIComponent(currentWifiPassword())+'&encrypted='+selectedWifi.encrypted+'&security='+encodeURIComponent(selectedWifi.security||(selectedWifi.encrypted?'wpa2':'open'))}
async function connectSelectedWifi(btn){if(appState.activeModule!=='wifi'||!selectedWifi||!isValidWifiPassword(currentWifiPassword(),selectedWifi.encrypted))return;const id=beginManualConnectRequest(selectedWifi.ssid,false,btn);if(!id||!manualConnectIsActive(id))return;try{await apiRequest('/api/wifi/connect',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:wifiConnectBody(),signal:moduleSignal()});if(manualConnectIsActive(id))startJoinPolling(id)}catch{consumeManualConnectResult(id,false)}}
function bleScan(btn,id=appState.moduleRequestId){if(!isModuleRequestValid('ble',id))return;contentBox.innerHTML='<div class="card" id="bleList">正在扫描蓝牙…</div>';appState.ble.scanning=true;const poll=()=>{if(!isModuleRequestValid('ble',id))return;requestOnce('bleScan',()=>apiRequest('/api/ble/scan',{signal:moduleSignal()})).then(data=>{if(!isModuleRequestValid('ble',id))return;if(data.scanning){timers.bleScan=setTimeout(poll,500);return}appState.ble.scanning=false;appState.ble.items=Array.isArray(data)?data:[];const box=document.getElementById('bleList');if(!box)return;box.innerHTML=appState.ble.items.length?appState.ble.items.map((x,i)=>'<div class="item"><b>'+esc(x.name)+'</b><br><span class="muted">'+esc(x.mac)+' · '+x.rssi+' dBm</span><br><button onclick="saveBle('+i+',this)">保存设备</button></div>').join(''):'未发现 BLE 设备'}).catch(()=>{appState.ble.scanning=false;if(isModuleRequestValid('ble',id)&&document.getElementById('bleList'))document.getElementById('bleList').textContent='扫描失败'})};poll()}
async function saveBle(i,btn){if(appState.activeModule!=='ble')return;const id=appState.moduleRequestId,device=appState.ble.items[i];if(!device)return;setBtnWorking(btn,true);try{const data=await apiRequest('/api/ble/save',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:formBody({mac:device.mac,name:device.name}),signal:moduleSignal()});if(isModuleRequestValid('ble',id))document.getElementById('bleList').textContent=data.message||data.error}catch{}finally{if(isModuleRequestValid('ble',id))setBtnWorking(btn,false)}}
function bytes(n){return n<1024?n+' B':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(2)+' MB'}
function renderStorage(data){const box=document.getElementById('storage');if(box)box.innerHTML='<h3>存储状态</h3>Flash：'+bytes(data.flashSize)+'<br>程序：'+bytes(data.sketchSize)+'<br>OTA 可用：'+bytes(data.freeSketchSpace)+'<br>RAM：'+bytes(data.freeHeap)+' / '+bytes(data.heapSize)+'<br>PSRAM：'+bytes(data.freePsram)+' / '+bytes(data.psramSize)}
function showStorage(btn,id=appState.moduleRequestId){if(!isModuleRequestValid('storage',id))return;contentBox.innerHTML='<div class="card" id="storage">读取存储状态…</div>';if(appState.storage.data&&Date.now()-appState.storage.updatedAt<5000)renderStorage(appState.storage.data);requestOnce('storage',()=>apiRequest('/api/storage')).then(data=>{if(!isModuleRequestValid('storage',id))return;appState.storage.data=data;appState.storage.updatedAt=Date.now();renderStorage(data)}).catch(()=>{})}
function setOtaLock(locked){
  const changed=appState.ota.locked!==locked;appState.ota.locked=locked;document.body.classList.toggle('ota-locked',locked);
  if(locked)clearTimer('status');else if(pageInitialized&&!timers.status)scheduleStatusRefresh();
  if(changed)document.querySelectorAll('button,input,select,textarea').forEach(el=>{if(el.id==='otaUploadButton'||el.id==='otaFileInput')return;if(locked){el.dataset.otaWasDisabled=el.disabled?'1':'0';el.disabled=true}else if(Object.prototype.hasOwnProperty.call(el.dataset,'otaWasDisabled')){el.disabled=el.dataset.otaWasDisabled==='1';delete el.dataset.otaWasDisabled}});
  if(otaOverlay)otaOverlay.style.display=locked?'flex':'none';
}
function updateOtaProgress(percent){percent=Math.max(0,Math.min(100,Number(percent)||0));otaProgressText.textContent=percent+'%';otaProgressBar.style.width=percent+'%'}
function showOtaGlobalMessage(message){if(!message){otaGlobalMessage.textContent='';otaGlobalMessage.classList.add('hide');return}otaGlobalMessage.textContent=message;otaGlobalMessage.classList.remove('hide')}
function restoreOtaButton(){const b=document.getElementById('otaUploadButton'),f=document.getElementById('otaFileInput');if(b){b.classList.remove('working');b.disabled=false}if(f)f.disabled=false}
function unlockOtaAfterFailure(message){otaUploadActive=false;otaCurrentXhr=null;otaAwaitingRestart=false;clearTimer('otaStatus');restoreOtaButton();setOtaLock(false);showOtaGlobalMessage(message||'升级失败');const s=document.getElementById('otaStatus');if(s)s.textContent=message||'升级失败'}
function showOtaRestarting(message='升级完成，设备正在重启'){otaAwaitingRestart=true;setOtaLock(true);otaTitle.textContent='升级完成';updateOtaProgress(100);otaLockMessage.textContent=message;pollOtaStatus(700)}
function applyOtaStatus(d){
  appState.ota={state:d.state||'idle',busy:!!d.busy,progress:Number(d.progress)||0,message:d.message||'',locked:appState.ota.locked};
  if(d.busy){setOtaLock(true);showOtaGlobalMessage('');updateOtaProgress(d.progress||0);otaTitle.textContent=d.state==='receiving'?'正在上传并升级':(d.state==='finalizing'?'正在校验固件':'升级完成');otaLockMessage.textContent=d.message||'请勿关闭页面或断开设备电源';if(d.state==='success'||d.state==='restarting')otaAwaitingRestart=true;pollOtaStatus(d.state==='restarting'?1000:700);return}
  if(d.state==='error'){unlockOtaAfterFailure(d.message||'升级失败');startNormalPage();return}
  setOtaLock(false);if(otaAwaitingRestart){otaAllowReload=true;location.reload();return}startNormalPage();
}
function requestOtaStatus(){return requestOnce('otaStatus',()=>apiRequest('/api/ota/status',{auth:false,allowDuringOta:true,cache:'no-store'}))}
function pollOtaStatus(delay=700){clearTimer('otaStatus');timers.otaStatus=setTimeout(()=>{requestOtaStatus().then(applyOtaStatus).catch(()=>{setOtaLock(true);otaTitle.textContent='正在等待设备重新启动…';otaLockMessage.textContent='设备恢复后页面将自动重新加载';pollOtaStatus(2000)})},delay)}
function checkOtaStatus(){requestOtaStatus().then(applyOtaStatus).catch(()=>{setOtaLock(true);otaTitle.textContent='正在等待设备重新启动…';otaLockMessage.textContent='正在重新连接设备';pollOtaStatus(2000)})}
function handleOtaTransportLoss(message){otaUploadActive=false;otaCurrentXhr=null;restoreOtaButton();otaTitle.textContent='正在确认升级状态';otaLockMessage.textContent=message;pollOtaStatus(800)}
function startOtaUpload(file,btn){
  if(appState.ota.locked||otaUploadActive)return;
  otaUploadActive=true;showOtaGlobalMessage('');clearModuleTimers();if(currentAbortController){currentAbortController.abort();currentAbortController=null}closeModal();
  btn.classList.add('working');btn.disabled=true;const input=document.getElementById('otaFileInput');if(input)input.disabled=true;setOtaLock(true);otaTitle.textContent='正在上传并升级';otaLockMessage.textContent='请勿关闭页面或断开设备电源';updateOtaProgress(0);
  const data=new FormData();data.append('firmware',file);const xhr=new XMLHttpRequest();otaCurrentXhr=xhr;xhr.open('POST','/update?token='+encodeURIComponent(appState.auth.token));
  xhr.upload.onprogress=e=>{if(e.lengthComputable)updateOtaProgress(Math.round(e.loaded/e.total*100))};
  xhr.onload=()=>{otaUploadActive=false;otaCurrentXhr=null;restoreOtaButton();if(xhr.status>=200&&xhr.status<300)showOtaRestarting(xhr.responseText||'升级完成，设备正在重启');else unlockOtaAfterFailure(xhr.responseText||'升级失败')};
  xhr.onerror=()=>handleOtaTransportLoss('网络连接中断，正在确认固件状态');
  xhr.onabort=()=>handleOtaTransportLoss('固件上传已中断，正在确认设备状态');
  xhr.send(data);
}
function openOta(btn,id=appState.moduleRequestId){if(appState.ota.locked||!isModuleRequestValid('ota',id))return;contentBox.innerHTML='<div class="card"><h2>ESP32 固件升级</h2><form id="otaForm" onsubmit="uploadOta(event,document.getElementById(\'otaUploadButton\'))"><input id="otaFileInput" type="file" name="firmware" accept=".bin" required><button id="otaUploadButton" type="submit">上传并升级</button></form><p id="otaStatus"></p></div>'}
function uploadOta(event,btn){event.preventDefault();if(appState.ota.locked||otaUploadActive||appState.activeModule!=='ota')return;const input=document.getElementById('otaFileInput'),s=document.getElementById('otaStatus'),file=input&&input.files?input.files[0]:null;if(!file||!file.name.toLowerCase().endsWith('.bin')){if(s)s.textContent='请选择 .bin 固件文件';return}if(s)s.textContent='正在上传，请勿断电…';startOtaUpload(file,btn)}
function stopOther(){stopWifiAutoRefresh();cancelManualConnectRequest()}
function getStatus(force=false){if(!force&&appState.status.updatedAt&&Date.now()-appState.status.updatedAt<1000)return Promise.resolve(appState.status);return requestOnce('status',()=>apiRequest('/api/status',{auth:false,allowDuringOta:true}).then(data=>{Object.assign(appState.status,data,{updatedAt:Date.now()});appState.wifi.enabled=!!data.wifiEnabled;appState.wifi.connectedSsid=data.connectedSsid||'';return appState.status}))}
function renderStatus(s){statusBox.innerHTML='<div class="detailRow"><span>WiFi</span><span>'+esc(s.wifi)+'</span></div><div class="detailRow"><span>网络IP</span><span>'+esc(s.networkIp)+'</span></div><div class="detailRow"><span>本地IP</span><span>'+esc(s.localIp)+'</span></div><div class="detailRow"><span>运行时间</span><span>'+s.uptime+' 秒</span></div>';if(!wifiToggleBusy&&document.getElementById('wifiSwitch'))applyWifiEnabledUi(s.wifiEnabled);markSavedWifiConnected(s.connectedSsid||'')}
function updateStatus(){return getStatus(true).then(renderStatus).catch(()=>{})}
function scheduleStatusRefresh(delay=3000){if(appState.ota.locked)return;clearTimer('status');timers.status=setTimeout(()=>{timers.status=null;updateStatus().finally(()=>scheduleStatusRefresh())},delay)}
function startNormalPage(){if(pageInitialized)return;pageInitialized=true;updateStatus().finally(()=>scheduleStatusRefresh());checkLogin()}
window.addEventListener('beforeunload',e=>{if(!appState.ota.locked||otaAllowReload)return;e.preventDefault();e.returnValue=''})
checkOtaStatus()
</script></body></html>)HTML");}

void setup(){
  Serial.begin(115200);delay(100);
  logBuildInfo();loadCoreSettings();loadSavedWifiList();
  logCloudSecretMetadata("loaded",cloudConfig.deviceSecret);
  // Keep the setup AP available at all times, even while STA is connected.
  startAP();if(wifiStaEnabled)startSavedWifiAutoConnect();else WiFi.setAutoReconnect(false);
  BLEDevice::init("");bleScan=BLEDevice::getScan();bleScan->setActiveScan(true);bleScan->setInterval(100);bleScan->setWindow(80);
  if(!savedBleAddress.isEmpty())bleStatus="saved device; scanning";startBleScan(true);
  const char *headers[]={"X-Auth-Token","Content-Length"};server.collectHeaders(headers,2);
  server.on("/",HTTP_GET,handleRoot);server.on("/api/status",HTTP_GET,sendStatus);server.on("/api/ota/status",HTTP_GET,handleOtaStatus);
  server.on("/api/storage",HTTP_GET,[]{runUnlessOtaBusy(sendStorage);});
  server.on("/api/auth/login",HTTP_POST,[]{runUnlessOtaBusy(handleAuthLogin);});server.on("/api/auth/status",HTTP_GET,[]{runUnlessOtaBusy(handleAuthStatus);});server.on("/api/auth/logout",HTTP_POST,[]{runAuthenticated(handleAuthLogout);});server.on("/api/settings",HTTP_GET,[]{runAuthenticated(handleSettingsGet);});server.on("/api/settings/change",HTTP_POST,[]{runAuthenticated(handleSettingsChange);});
  server.on("/api/cloud/settings",HTTP_GET,[]{runAuthenticated(handleCloudSettingsGet);});server.on("/api/cloud/settings",HTTP_POST,[]{runAuthenticated(handleCloudSettingsSave);});
  server.on("/api/wifi/scan",HTTP_GET,[]{runAuthenticated(handleWiFiScan);});server.on("/api/wifi/save",HTTP_POST,[]{runAuthenticated(handleWiFiSave);});
  server.on("/api/wifi/connect",HTTP_POST,[]{runAuthenticated(handleWiFiConnect);});server.on("/api/wifi/connect/status",HTTP_GET,[]{runAuthenticated(handleWiFiConnectStatus);});
  server.on("/api/wifi/saved",HTTP_GET,[]{runAuthenticated(handleWiFiSaved);});server.on("/api/wifi/detail",HTTP_GET,[]{runAuthenticated(handleWiFiSaved);});
  server.on("/api/wifi/saved-list",HTTP_GET,[]{runAuthenticated(handleWiFiSavedList);});
  server.on("/api/wifi/connect-saved",HTTP_POST,[]{runAuthenticated(handleWiFiConnectSaved);});server.on("/api/wifi/disconnect",HTTP_POST,[]{runAuthenticated(handleWiFiDisconnect);});
  server.on("/api/wifi/forget",HTTP_POST,[]{runAuthenticated(handleWiFiForget);});server.on("/api/wifi/auto",HTTP_POST,[]{runAuthenticated(handleWiFiAuto);});
  server.on("/api/wifi/enabled",HTTP_POST,[]{runAuthenticated(handleWiFiEnabled);});
  server.on("/api/ble/scan",HTTP_GET,[]{runAuthenticated(handleBleScan);});server.on("/api/ble/save",HTTP_POST,[]{runAuthenticated(handleBleSave);});
  server.on("/ota",HTTP_GET,[]{runAuthenticated(handleOtaPage);});server.on("/update",HTTP_POST,handleUpdateFinished,handleUpdateUpload);server.begin();Serial.printf("WebServer started: http://%s:80\n",WiFi.softAPIP().toString().c_str());cloudClient.begin(cloudConfig,handleCloudRequest);logMemorySnapshot("startup complete");
}
void loop(){server.handleClient();updateBleConnection();if(!otaBusy()&&(cloudClient.isTransportConnected()||(!bleScanRunning&&!wifiScanRunning)))cloudClient.loop();updateWifiConnectJob();updateCloudRemoteActions();if(otaState==OtaState::RECEIVING&&millis()-otaLastChunkAt>OTA_RECEIVE_TIMEOUT_MS){Update.abort();setOtaError("固件上传超时");logMemorySnapshot("OTA timeout");}updateApReconfigure();if(otaRestartPending&&(int32_t)(millis()-otaRestartAt)>=0){otaRestartPending=false;ESP.restart();}}
