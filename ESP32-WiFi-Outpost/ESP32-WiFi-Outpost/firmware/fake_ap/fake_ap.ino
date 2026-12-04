/**************************************************************************
 *  智能钓鱼热点发生器（4模式 + 强制门户警告页）
 *  板子 B 专用：短按 GPIO5 按钮切换攻击模式
 *
 *  ⚠️ 仅用于毕设演示 / 安全教学，禁止未经授权使用
 *
 *  连到假热点后，手机自动弹出警告页：
 *  "你正在连接钓鱼WiFi，你的数据可能已泄露"
 **************************************************************************/

#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>

// ====== 默认开机模式（0-3） ======
int attackMode = 0;
// =================================

#define BTN_PIN   0    // 板载BOOT按钮（GPIO0，USB口右边那个）
#define LED_PIN   2    // 板载LED

const char* corpName = "CMCC-Demo";

const char* randomNames[] = {
  "Free-WiFi-123",
  "Guest-Network",
  "Public-Free",
  "Coffee-WiFi"
};

String fakeSSID = "";

// 强制门户：DNS + Web服务器
DNSServer dnsServer;
WebServer server(80);

// 前置声明
void runCurrentMode();
void startAP();
void blinkLED(int times);
void modeEvilTwin();
void modeOpenCorp();
void modeNewDevice();
void modeSpoofName();
String warningPage();

void setup() {
  Serial.begin(115200);
  delay(200);

  pinMode(BTN_PIN, INPUT_PULLUP);
  pinMode(LED_PIN, OUTPUT);

  Serial.println("============================");
  Serial.println("  钓鱼热点发生器（含警告页）");
  Serial.println("============================");

  runCurrentMode();
}

void loop() {
  // 按钮切换模式
  static bool lastBtn = HIGH;
  static unsigned long pressStart = 0;

  bool btn = digitalRead(BTN_PIN);
  if (lastBtn == HIGH && btn == LOW) pressStart = millis();
  if (lastBtn == LOW && btn == HIGH && millis() - pressStart < 1000) {
    attackMode = (attackMode + 1) % 4;
    Serial.println("\n>>> 按钮按下，切换到模式 " + String(attackMode));
    runCurrentMode();
  }
  lastBtn = btn;

  // 处理 DNS 和 Web 请求（必须一直跑）
  dnsServer.processNextRequest();
  server.handleClient();

  delay(10);
}

// ============================================================
//  跑当前模式 + 开热点 + 起强制门户
// ============================================================
void runCurrentMode() {
  WiFi.softAPdisconnect(true);
  dnsServer.stop();
  server.stop();
  delay(100);

  switch (attackMode) {
    case 0:  Serial.println(">>> 模式0：EVIL_TWIN（同名钓鱼）");   modeEvilTwin();  break;
    case 1:  Serial.println(">>> 模式1：OPEN_CORP（企业名开放）"); modeOpenCorp();  break;
    case 2:  Serial.println(">>> 模式2：NEW_DEVICE（随机新设备）"); modeNewDevice(); break;
    case 3:  Serial.println(">>> 模式3：SPOOF_NAME（近似名仿冒）");  modeSpoofName(); break;
  }

  startAP();
  blinkLED(attackMode + 1);
}

void startAP() {
  // 开AP
  WiFi.mode(WIFI_AP);
  delay(200);
  WiFi.softAP(fakeSSID.c_str(), "");
  delay(200);

  // 启动DNS：所有域名都解析到ESP32自己（192.168.4.1）
  dnsServer.start(53, "*", WiFi.softAPIP());

  // 启动Web服务器
  server.on("/", []() {
    server.send(200, "text/html", warningPage());
  });
  // 任何路径都返回警告页（防止手机探测其他地址）
  server.onNotFound([]() {
    server.send(200, "text/html", warningPage());
  });
  server.begin();

  Serial.println("----------------------------");
  Serial.println("假热点已启动: " + fakeSSID);
  Serial.println("IP 地址: " + WiFi.softAPIP().toString());
  Serial.println("连上后自动弹出警告页");
}

// ============================================================
//  警告网页（手机连上来自动弹）
// ============================================================
String warningPage() {
  String html = R"(
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>安全警告</title>
<style>
  body { margin:0; font-family:Arial; background:#1a1a1a; color:#fff; }
  .box { max-width:500px; margin:40px auto; padding:30px;
         background:#2a2a2a; border-radius:12px; text-align:center; }
  .warn { font-size:64px; color:#ff3333; }
  h1 { color:#ff3333; font-size:24px; margin:20px 0; }
  p { font-size:16px; line-height:1.8; color:#ccc; text-align:left; }
  .danger { color:#ff6666; font-weight:bold; }
  .btn { display:inline-block; margin-top:20px; padding:12px 30px;
         background:#ff3333; color:#fff; border-radius:6px;
         text-decoration:none; font-weight:bold; }
</style>
</head>
<body>
<div class="box">
  <div class="warn">⚠</div>
  <h1>安全警告！</h1>
  <p>你正在连接的 WiFi：<span class="danger">)" + fakeSSID + R"(</span></p>
  <p><span class="danger">这是一个钓鱼热点（Evil Twin）。</span></p>
  <p>攻击者可以：</p>
  <p>• 窃取你输入的账号密码<br>
     • 查看你浏览的所有网页<br>
     • 劫持你的微信、支付宝会话<br>
     • 往你的手机植入恶意代码</p>
  <p style="margin-top:20px">本页面由 <b>卫网哨</b> 安全检测系统触发。<br>
     请立即断开此 WiFi！</p>
  <a class="btn" href="http://192.168.4.1">我已了解，断开网络</a>
</div>
</body>
</html>
)";
  return html;
}

// ============================================================
//  板载LED闪N下
// ============================================================
void blinkLED(int times) {
  for (int i = 0; i < times; i++) {
    digitalWrite(LED_PIN, HIGH); delay(150);
    digitalWrite(LED_PIN, LOW);  delay(150);
  }
}

// ============================================================
//  模式0：同名钓鱼
// ============================================================
void modeEvilTwin() {
  WiFi.mode(WIFI_STA); delay(100);
  int n = WiFi.scanNetworks();
  Serial.printf("扫到 %d 个 AP\n", n);
  if (n == 0) { fakeSSID = "Free-WiFi"; return; }
  int bestRssi = -120, bestIdx = 0;
  for (int i = 0; i < n; i++)
    if (WiFi.RSSI(i) > bestRssi) { bestRssi = WiFi.RSSI(i); bestIdx = i; }
  fakeSSID = WiFi.SSID(bestIdx);
  Serial.println(">>> 复制目标: " + fakeSSID);
  Serial.println(">>> 哨兵应触发：红灯 疑似钓鱼");
}

// ============================================================
//  模式1：企业名开放
// ============================================================
void modeOpenCorp() {
  fakeSSID = corpName;
  Serial.println(">>> 仿冒企业名: " + fakeSSID);
  Serial.println(">>> 哨兵应触发：红灯 开放可疑");
}

// ============================================================
//  模式2：随机新设备
// ============================================================
void modeNewDevice() {
  int idx = random(0, 4);
  fakeSSID = randomNames[idx];
  Serial.println(">>> 随机新热点: " + fakeSSID);
  Serial.println(">>> 哨兵应触发：黄灯 新设备");
}

// ============================================================
//  模式3：近似名仿冒
// ============================================================
String spoofName(String original) {
  String s = original;
  int idx = s.indexOf('l'); if (idx >= 0) { s[idx] = '1'; return s; }
  idx = s.indexOf('o');     if (idx >= 0) { s[idx] = '0'; return s; }
  idx = s.indexOf('I');     if (idx >= 0) { s[idx] = '1'; return s; }
  s += " "; return s;
}

void modeSpoofName() {
  WiFi.mode(WIFI_STA); delay(100);
  int n = WiFi.scanNetworks();
  Serial.printf("扫到 %d 个 AP\n", n);
  if (n == 0) { fakeSSID = "Free-WiFi"; return; }
  int bestRssi = -120, bestIdx = 0;
  for (int i = 0; i < n; i++)
    if (WiFi.RSSI(i) > bestRssi && WiFi.SSID(i).length() > 3) {
      bestRssi = WiFi.RSSI(i); bestIdx = i;
    }
  String target = WiFi.SSID(bestIdx);
  fakeSSID = spoofName(target);
  Serial.println(">>> 学习到目标: " + target);
  Serial.println(">>> 仿冒成:     " + fakeSSID);
  Serial.println(">>> 哨兵应触发：红灯 疑似仿冒");
}
