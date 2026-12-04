/*
 *  无线安全哨兵 Sentinel WiFi
 *  一个按键：短按消警 / 长按2秒学习 / 长按5秒清空
 *  OLED 显示 + RGB灯带告警 + 手机网页看板
 *
 *  接线:
 *    OLED  SDA=21  SCL=22  VCC=3V3  GND=GND
 *    WS2812B DIN=14  VCC=5V  GND=GND
 *    按键 一脚=GPIO13 一脚=GND
 */

#include <WiFi.h>
#include <WebServer.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <FastLED.h>
#include <Preferences.h>
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>

// ---------- 引脚 ----------
#define OLED_SDA    21
#define OLED_SCL    22
#define LED_PIN     14
#define NUM_LEDS    8
#define BTN_PIN     13

// ---------- OLED ----------
#define OLED_W 128
#define OLED_H 64
Adafruit_SSD1306 oled(OLED_W, OLED_H, &Wire, -1);

// ---------- RGB ----------
CRGB leds[NUM_LEDS];

// ---------- Web ----------
WebServer server(80);

// ---------- 白名单 ----------
Preferences prefs;
#define MAX_WHITE  30
String whiteList[MAX_WHITE];
int    whiteCount = 0;

// ---------- 扫描结果 ----------
struct ApInfo {
  String ssid;
  String bssid;
  int16_t rssi;
};
#define MAX_AP  40
ApInfo apList[MAX_AP];
int    apCount = 0;
int    bleCount = 0;

// ---------- BLE 扫描 ----------
BLEScan* pBLEScan;

class MyAdvertisedDeviceCallbacks : public BLEAdvertisedDeviceCallbacks {
  void onResult(BLEAdvertisedDevice advertisedDevice) {
    bleCount++;
  }
};

// ---------- 状态 ----------
int    alertLevel = 0;     // 0安全 1新设备 2疑似钓鱼
String threatMsg = "All Clear";
bool   learningMode = false;
bool   alarmCleared = false;
String clearedThreat = "";  // 记录消警前的威胁，不重复告警

// ============================================================
//  工具函数
// ============================================================
int levenshtein(String s1, String s2) {
  int len1 = s1.length(), len2 = s2.length();
  int d[len1 + 1][len2 + 1];
  for (int i = 0; i <= len1; i++) d[i][0] = i;
  for (int j = 0; j <= len2; j++) d[0][j] = j;
  for (int i = 1; i <= len1; i++) {
    for (int j = 1; j <= len2; j++) {
      int cost = (s1[i-1] == s2[j-1]) ? 0 : 1;
      d[i][j] = min(min(d[i-1][j] + 1, d[i][j-1] + 1), d[i-1][j-1] + cost);
    }
  }
  return d[len1][len2];
}

bool inWhitelist(String ssid) {
  for (int i = 0; i < whiteCount; i++) {
    if (whiteList[i] == ssid) return true;
  }
  return false;
}

// ============================================================
//  扫描WiFi
// ============================================================
void scanWiFi() {
  apCount = WiFi.scanNetworks();
  if (apCount > MAX_AP) apCount = MAX_AP;

  for (int i = 0; i < apCount; i++) {
    apList[i].ssid = WiFi.SSID(i);
    apList[i].rssi = WiFi.RSSI(i);
    uint8_t* bssid = WiFi.BSSID(i);
    char buf[18];
    sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
            bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]);
    apList[i].bssid = String(buf);
  }

  // 按信号强度排序
  for (int i = 0; i < apCount - 1; i++) {
    for (int j = i + 1; j < apCount; j++) {
      if (apList[j].rssi > apList[i].rssi) {
        ApInfo tmp = apList[i];
        apList[i] = apList[j];
        apList[j] = tmp;
      }
    }
  }
}

// ============================================================
//  威胁检测
// ============================================================
void detectThreats() {
  String newThreat = "";
  int newLevel = 0;

  // 规则1：同名多MAC（Evil Twin）
  for (int i = 0; i < apCount; i++) {
    for (int j = i + 1; j < apCount; j++) {
      if (apList[i].ssid == apList[j].ssid && apList[i].ssid.length() > 0) {
        newLevel = 2;
        newThreat = "Evil Twin: " + apList[i].ssid;
        goto checkThreat;
      }
    }
  }

  // 规则2：近似名仿冒（1~2个字符差异）
  for (int i = 0; i < apCount; i++) {
    for (int j = i + 1; j < apCount; j++) {
      if (apList[i].ssid.length() >= 5 && apList[j].ssid.length() >= 5) {
        int dist = levenshtein(apList[i].ssid, apList[j].ssid);
        if (dist >= 1 && dist <= 2) {
          newLevel = 2;
          newThreat = "Spoof: " + apList[i].ssid + "~" + apList[j].ssid;
          goto checkThreat;
        }
      }
    }
  }

  // 规则3：白名单外新设备
  if (whiteCount > 0) {
    for (int i = 0; i < apCount; i++) {
      if (!inWhitelist(apList[i].ssid)) {
        newLevel = 1;
        newThreat = "New AP: " + apList[i].ssid;
        goto checkThreat;
      }
    }
  }

checkThreat:
  // 消警后：同一个威胁不重复告警，新威胁才告警
  if (alarmCleared) {
    if (newThreat == clearedThreat || newThreat == "") {
      alertLevel = 0;
      threatMsg = "All Clear";
      return;
    } else {
      // 发现新威胁，重新告警
      alarmCleared = false;
    }
  }

  alertLevel = newLevel;
  threatMsg = newThreat;
  if (threatMsg == "") threatMsg = "All Clear";
}

// ============================================================
//  OLED 显示
// ============================================================
void drawOled() {
  oled.clearDisplay();

  if (alertLevel == 2) {
    oled.setTextColor(WHITE, BLACK);
    oled.fillRect(0, 0, OLED_W, 14, WHITE);
    oled.setTextColor(BLACK, WHITE);
    oled.setCursor(2, 2);
    oled.print("!! ALERT !!");
    oled.setTextColor(WHITE);
    oled.setCursor(0, 18);
    oled.print(threatMsg);
  } else if (alertLevel == 1) {
    oled.setCursor(0, 0);
    oled.print("> New Device");
    oled.setCursor(0, 12);
    oled.print(threatMsg);
  } else if (learningMode) {
    oled.setCursor(0, 0);
    oled.print("Learning...");
  } else {
    oled.setCursor(0, 0);
    oled.print(threatMsg);
  }

  oled.setCursor(0, 32);
  oled.printf("AP: %d   BLE: %d", apCount, bleCount);
  oled.setCursor(0, 44);
  oled.printf("WL: %d", whiteCount);
  if (apCount > 0) {
    oled.setCursor(0, 54);
    oled.printf("RSSI: %d dBm", apList[0].rssi);
  }
  oled.display();
}

// ============================================================
//  RGB 灯效
// ============================================================
void updateLeds() {
  if (learningMode) {
    fill_solid(leds, NUM_LEDS, CRGB::Blue);
  } else if (alertLevel == 2) {
    fill_solid(leds, NUM_LEDS, CRGB::Red);
  } else if (alertLevel == 1) {
    fill_solid(leds, NUM_LEDS, CRGB::Yellow);
  } else {
    fill_solid(leds, NUM_LEDS, CRGB::Green);
  }
  FastLED.show();
}

// ============================================================
//  外接按键：短按消警，长按2~5秒松手学习，长按5秒清空
// ============================================================
void handleButton() {
  static unsigned long pressStart = 0;
  static bool pressed = false;
  static bool long5Done = false;

  if (digitalRead(BTN_PIN) == LOW) {
    if (!pressed) {
      pressed = true;
      pressStart = millis();
      long5Done = false;
    }
    unsigned long hold = millis() - pressStart;

    // 一直按到5秒：直接清空
    if (hold > 5000 && !long5Done) {
      long5Done = true;
      whiteCount = 0;
      saveWhitelist();
      threatMsg = "Whitelist Cleared!";
      alarmCleared = false;
      clearedThreat = "";
    }
  } else {
    if (pressed) {
      unsigned long hold = millis() - pressStart;
      // 短按（<2秒）：消警
      if (hold < 2000 && alertLevel > 0) {
        alarmCleared = true;
        clearedThreat = threatMsg;   // 记住这个威胁，不重复告警
      }
      // 长按2~5秒松手：学习
      if (hold >= 2000 && hold < 5000 && !learningMode) {
        learningMode = true;
      }
      pressed = false;
      pressStart = 0;
    }
  }
}

// ============================================================
//  白名单掉电保存
// ============================================================
void saveWhitelist() {
  prefs.begin("sentinel", false);
  prefs.putInt("wc", whiteCount);
  String all = "";
  for (int i = 0; i < whiteCount; i++) {
    all += whiteList[i] + ",";
  }
  prefs.putString("wl", all);
  prefs.end();
}

void loadWhitelist() {
  prefs.begin("sentinel", true);
  whiteCount = prefs.getInt("wc", 0);
  String all = prefs.getString("wl", "");
  prefs.end();

  int start = 0;
  for (int i = 0; i < whiteCount; i++) {
    int idx = all.indexOf(',', start);
    if (idx < 0) break;
    whiteList[i] = all.substring(start, idx);
    start = idx + 1;
  }
}

// ============================================================
//  网页
// ============================================================
void handleRoot() {
  String html = "<html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'>";
  html += "<meta http-equiv='refresh' content='3'>";   // 每3秒自动刷新
  html += "<title>无线安全哨兵</title>";
  html += "<style>";
  html += "body{font-family:sans-serif;background:#111;color:#eee;padding:16px;}";
  html += ".box{background:#222;border-radius:12px;padding:16px;margin-bottom:12px;}";
  html += ".ok{border-left:6px solid #0c6;}";
  html += ".warn{border-left:6px solid #fc0;}";
  html += ".danger{border-left:6px solid #f33;}";
  html += "h1{font-size:20px;} h2{font-size:16px;margin:0 0 8px;}";
  html += "table{width:100%;font-size:13px;border-collapse:collapse;}";
  html += "td{padding:4px;border-bottom:1px solid #333;}";
  html += ".bar{background:#333;height:14px;border-radius:4px;margin:2px 0;}";
  html += ".fill{background:#09f;height:14px;border-radius:4px;}";
  html += "</style></head><body>";

  String cls = alertLevel == 2 ? "danger" : (alertLevel == 1 ? "warn" : "ok");
  html += "<div class='box " + cls + "'><h1>状态: " + threatMsg + "</h1>";
  html += "<p>AP数: " + String(apCount) + "  BLE数: " + String(bleCount) + "  白名单: " + String(whiteCount) + "</p></div>";

  html += "<div class='box'><h2>信号强度</h2>";
  for (int i = 0; i < apCount && i < 15; i++) {
    int width = map(apList[i].rssi, -90, -30, 5, 100);
    if (width < 5) width = 5;
    html += "<div style='font-size:11px'>" + apList[i].ssid + "</div>";
    html += "<div class='bar'><div class='fill' style='width:" + String(width) + "%'></div></div>";
  }
  html += "</div>";

  html += "<div class='box'><h2>AP 列表</h2><table>";
  html += "<tr><th>SSID</th><th>BSSID</th><th>RSSI</th></tr>";
  for (int i = 0; i < apCount && i < 20; i++) {
    html += "<tr><td>" + apList[i].ssid + "</td><td>" + apList[i].bssid + "</td><td>" + String(apList[i].rssi) + "</td></tr>";
  }
  html += "</table></div>";

  html += "<p style='font-size:11px;color:#888'>长按按键 2 秒可学习白名单</p>";
  html += "</body></html>";
  server.send(200, "text/html", html);
}

// ============================================================
//  setup
// ============================================================
void setup() {
  Serial.begin(115200);

  // OLED
  Wire.begin(OLED_SDA, OLED_SCL);
  oled.begin(SSD1306_SWITCHCAPVCC, 0x3C);
  oled.clearDisplay();
  oled.setTextColor(WHITE);
  oled.setCursor(0, 0);
  oled.print("Sentinel Boot...");
  oled.display();

  // RGB
  FastLED.addLeds<WS2812B, LED_PIN, GRB>(leds, NUM_LEDS);
  fill_solid(leds, NUM_LEDS, CRGB::Green);
  FastLED.show();

  // 按键
  pinMode(BTN_PIN, INPUT_PULLUP);

  // WiFi 热点模式
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP("Sentinel-Setup", "12345678");

  // 网页
  server.on("/", handleRoot);
  server.begin();

  // BLE 初始化
  BLEDevice::init("");
  pBLEScan = BLEDevice::getScan();
  pBLEScan->setAdvertisedDeviceCallbacks(new MyAdvertisedDeviceCallbacks());
  pBLEScan->setActiveScan(true);
  pBLEScan->setInterval(100);
  pBLEScan->setWindow(99);

  // 读白名单
  loadWhitelist();

  oled.clearDisplay();
  oled.display();
}

// ============================================================
//  loop
// ============================================================
void loop() {
  handleButton();

  // 学习模式：把当前所有AP加入白名单
  if (learningMode) {
    scanWiFi();
    whiteCount = 0;
    for (int i = 0; i < apCount && whiteCount < MAX_WHITE; i++) {
      if (apList[i].ssid.length() > 0) {
        whiteList[whiteCount++] = apList[i].ssid;
      }
    }
    saveWhitelist();
    learningMode = false;
    alarmCleared = false;
    clearedThreat = "";
    threatMsg = "Learned " + String(whiteCount) + " APs";
  }

  // 交替扫描：WiFi -> BLE -> WiFi -> BLE
  static unsigned long lastScan = 0;
  static int scanStep = 0;
  if (millis() - lastScan > 4000) {
    lastScan = millis();

    if (scanStep == 0) {
      // 扫WiFi
      scanWiFi();
      detectThreats();
      scanStep = 1;
    } else {
      // 扫蓝牙
      bleCount = 0;
      pBLEScan->start(1);   // 扫1秒
      pBLEScan->clearResults();
      scanStep = 0;
    }

    drawOled();
    updateLeds();
  }

  // 处理网页请求
  server.handleClient();
}
