/*
 * HashCYD 2.0 — Target Node
 *
 * Hardware  : ESP32-2432S028R (CYD) — ILI9341 TFT 320x240 landscape + XPT2046 touch
 *
 * Level system:
 *   On each tap the challenge level increments (capped at 5).
 *   The challenge value is picked from [0, levelMax[level]].
 *   Level is embedded in the vendor IE alongside the SHA1 hash.
 *
 * Animated display: equalizer bars + pulse wave + scrolling hash ticker
 */

#include <Arduino.h>
#include <SPI.h>
#include <WiFi.h>
#include <WiFiAP.h>
#include <HTTPClient.h>
#include <WebServer.h>
#include <Arduino_GFX_Library.h>
#include <XPT2046_Touchscreen.h>
#include "mbedtls/sha1.h"
#include "esp_wifi.h"
#include <math.h>

// ── TFT pins ──────────────────────────────────────────────────────────────────
#define TFT_DC    2
#define TFT_CS   15
#define TFT_SCK  14
#define TFT_MOSI 13
#define TFT_MISO 12
#define TFT_BL   21

// ── Touch pins ────────────────────────────────────────────────────────────────
#define TOUCH_CS   33
#define TOUCH_IRQ  36
#define TOUCH_CLK  25
#define TOUCH_MISO 39
#define TOUCH_MOSI 32

// ── AP config ─────────────────────────────────────────────────────────────────
#define TARGET_SSID "HashTarget"
#define TARGET_CH   6

// ── Level system ──────────────────────────────────────────────────────────────
#define MAX_LEVEL 5
static const uint32_t LEVEL_MAX[MAX_LEVEL+1] = {
    9999UL, 99999UL, 999999UL, 9999999UL, 99999999UL, 999999999UL
};
static const char* LEVEL_LABEL[MAX_LEVEL+1] = {
    "10K", "100K", "1M", "10M", "100M", "1B"
};

// ── Vendor IE — OUI=48:54:00  Type=0x01  Payload: level(1) + hash(40) ────────
#define VIE_OUI0     0x48
#define VIE_OUI1     0x54
#define VIE_OUI2     0x00
#define VIE_TYPE     0x01
#define VIE_HASH_LEN 40

// ── Colors ────────────────────────────────────────────────────────────────────
#define C(r,g,b) ((uint16_t)(((uint16_t)((r)&0xF8)<<8)|((uint16_t)((g)&0xFC)<<3)|((b)>>3)))
#define COL_BG       C(  0,  0,  0)
#define COL_HDR      C(  0, 40,120)
#define COL_WHITE    C(255,255,255)
#define COL_CYAN     C(  0,200,220)
#define COL_GREEN    C(  0,200, 60)
#define COL_YELLOW   C(255,200,  0)
#define COL_GRAY     C( 60, 60, 60)
#define COL_DARKGRAY C( 20, 20, 20)
#define COL_ORANGE   C(255,140,  0)
#define COL_NAVY     C(  0,  0, 30)
#define COL_DIM_GRN  C(  0, 70, 20)

// ── Display layout — landscape 320x240 ───────────────────────────────────────
#define SCR_W 320
#define SCR_H 240

#define HDR_Y    0
#define HDR_H   18
#define SIG_Y   18
#define SIG_H   90
#define WAVE_Y 108
#define WAVE_H  44
#define TICK_Y 152
#define TICK_H  14
#define INFO_Y 166
#define INFO_H  74

#define SIG_BARS     9
#define SIG_BAR_W   10
#define SIG_BAR_GAP  4
#define SIG_ORIGIN_X 12
#define SIG_BASE_Y  (SIG_Y + SIG_H - 8)
#define SIG_MAX_H   76

#define VAL_X  200
#define VAL_Y  (SIG_Y + 8)

#define WAVE_BUF 310
#define WAVE_X     5
#define WAVE_W   310

// ── Peripherals ───────────────────────────────────────────────────────────────
static SPIClass            touchSPI(VSPI);
static XPT2046_Touchscreen touch(TOUCH_CS, TOUCH_IRQ);
static Arduino_DataBus*    tftBus =
    new Arduino_ESP32SPI(TFT_DC, TFT_CS, TFT_SCK, TFT_MOSI, TFT_MISO);
static Arduino_GFX*        gfx = new Arduino_ILI9341(tftBus, -1, 1);

// ── State ─────────────────────────────────────────────────────────────────────
static uint8_t  currentLevel  = 0;
static uint32_t challengeValue = 0;
static char     challengeHash[41] = "";
static char     macStr[18]        = "";
static unsigned long touchDebounce = 0;

// ── Vendor IE ─────────────────────────────────────────────────────────────────
struct __attribute__((packed)) HashVendorIE {
    uint8_t element_id = 0xDD;
    uint8_t length     = 3 + 1 + 1 + VIE_HASH_LEN;  // OUI+type+level+hash = 45
    uint8_t oui[3]     = { VIE_OUI0, VIE_OUI1, VIE_OUI2 };
    uint8_t oui_type   = VIE_TYPE;
    uint8_t level      = 0;
    uint8_t hash[VIE_HASH_LEN];
};
static HashVendorIE vendorIE;

// ── Animation state ───────────────────────────────────────────────────────────
static float   sigPhase    = 0.0f;
static float   wavePhase   = 0.0f;
static int8_t  waveBuf[WAVE_BUF];
static int     waveBufHead = 0;
static bool    waveBufFull = false;
static int     tickOffset  = 0;
static int     tickCounter = 0;
static unsigned long lastAnimMs = 0;
static const int ANIM_MS = 35;

// ── Auto-advance HTTP server (STA side) ───────────────────────────────────────
#define CMD_SSID  "HashCluster"
#define CMD_PASS  "cluster123"
#define CMD_IP    "192.168.5.1"
#define CMD_PORT  80

static WebServer targetServer(81);
static bool      staConnected  = false;
static bool      registered    = false;
static unsigned long lastStaCheck = 0;

// ── SHA1 ──────────────────────────────────────────────────────────────────────
static void sha1ToHex(const char* input, char* hexOut41) {
    uint8_t digest[20];
    mbedtls_sha1((const uint8_t*)input, strlen(input), digest);
    for (int i = 0; i < 20; i++) snprintf(hexOut41 + i*2, 3, "%02x", digest[i]);
}

// ── Vendor IE ─────────────────────────────────────────────────────────────────
static void applyVendorIE() {
    esp_wifi_set_vendor_ie(false, WIFI_VND_IE_TYPE_BEACON, WIFI_VND_IE_ID_0, nullptr);
    vendorIE.level = currentLevel;
    memcpy(vendorIE.hash, challengeHash, VIE_HASH_LEN);
    esp_wifi_set_vendor_ie(true, WIFI_VND_IE_TYPE_BEACON, WIFI_VND_IE_ID_0, &vendorIE);
}

static void generateChallenge() {
    challengeValue = esp_random() % (LEVEL_MAX[currentLevel] + 1);
    char buf[12];
    snprintf(buf, sizeof(buf), "%u", challengeValue);
    sha1ToHex(buf, challengeHash);
    sigPhase = 0; wavePhase = 0; tickOffset = 0; tickCounter = 0;
    waveBufHead = 0; waveBufFull = false;
    memset(waveBuf, 0, sizeof(waveBuf));
    Serial.printf("[TARGET] L%d  value=%u  hash=%s\n",
                  currentLevel, challengeValue, challengeHash);
    applyVendorIE();
}

// ── Static chrome ─────────────────────────────────────────────────────────────
static void drawStatic() {
    gfx->fillScreen(COL_BG);

    // Header
    gfx->fillRect(0, HDR_Y, SCR_W, HDR_H, COL_HDR);
    gfx->setTextSize(1);
    gfx->setTextColor(COL_WHITE, COL_HDR);
    gfx->setCursor(4, HDR_Y + 5);
    gfx->print("HashCYD TARGET");
    gfx->setTextColor(COL_YELLOW, COL_HDR);
    gfx->setCursor(110, HDR_Y + 5);
    char lbl[16];
    snprintf(lbl, sizeof(lbl), "LVL %d  [%s]", currentLevel, LEVEL_LABEL[currentLevel]);
    gfx->print(lbl);
    gfx->setTextColor(COL_CYAN, COL_HDR);
    gfx->setCursor(220, HDR_Y + 5);
    gfx->print(macStr);

    // Dividers
    gfx->drawFastHLine(0, WAVE_Y - 1, SCR_W, COL_GRAY);
    gfx->drawFastHLine(0, TICK_Y - 1, SCR_W, COL_GRAY);
    gfx->drawFastHLine(0, INFO_Y - 1, SCR_W, COL_GRAY);
    gfx->drawFastVLine(VAL_X - 8, SIG_Y, SIG_H, COL_GRAY);

    // Right panel labels
    gfx->setTextColor(COL_YELLOW, COL_BG);
    gfx->setCursor(VAL_X, VAL_Y);
    gfx->print("CHALLENGE");
    gfx->setTextColor(COL_GRAY, COL_BG);
    gfx->setCursor(VAL_X, VAL_Y + 60);
    char info[28];
    snprintf(info, sizeof(info), "SSID: %s", TARGET_SSID);
    gfx->print(info);
    gfx->setCursor(VAL_X, VAL_Y + 70);
    snprintf(info, sizeof(info), "CH%d  Space: %s", TARGET_CH, LEVEL_LABEL[currentLevel]);
    gfx->print(info);

    // Left panel label
    gfx->setTextColor(COL_GRAY, COL_BG);
    gfx->setCursor(SIG_ORIGIN_X, SIG_BASE_Y - 2);
    gfx->print("TX");

    // Ticker bg
    gfx->fillRect(0, TICK_Y, SCR_W, TICK_H, COL_NAVY);

    // Info area
    gfx->fillRect(0, INFO_Y + INFO_H - 20, SCR_W, 20, C(0, 0, 40));
    gfx->setTextColor(COL_GRAY, C(0, 0, 40));
    gfx->setCursor(74, INFO_Y + INFO_H - 14);
    gfx->print("Tap = new challenge (next level)");

    gfx->setTextColor(COL_GREEN, COL_BG);
    gfx->setCursor(4, INFO_Y + 6);
    gfx->print("BROADCASTING vendor IE beacon");
}

// ── Challenge value ───────────────────────────────────────────────────────────
static void drawChallengeValue() {
    gfx->fillRect(VAL_X, VAL_Y + 12, 118, 44, COL_BG);
    gfx->setTextSize(3);
    gfx->setTextColor(COL_ORANGE, COL_BG);
    gfx->setCursor(VAL_X, VAL_Y + 14);
    char valStr[12];
    snprintf(valStr, sizeof(valStr), "%u", challengeValue);
    gfx->print(valStr);
}

// ── Signal bars ───────────────────────────────────────────────────────────────
static void drawSignalBars() {
    for (int i = 0; i < SIG_BARS; i++) {
        int x = SIG_ORIGIN_X + i * (SIG_BAR_W + SIG_BAR_GAP);
        float s = sinf(sigPhase + (float)i * 0.55f);
        int h = (int)(SIG_MAX_H * (0.15f + 0.85f * (s * 0.5f + 0.5f)));
        h = constrain(h, 4, SIG_MAX_H);
        gfx->fillRect(x, SIG_Y + 2, SIG_BAR_W, SIG_H - 12, COL_BG);
        float pct = (float)h / SIG_MAX_H;
        uint16_t col = (pct > 0.72f) ? COL_GREEN : (pct > 0.40f) ? COL_YELLOW : COL_DIM_GRN;
        gfx->fillRect(x, SIG_BASE_Y - h, SIG_BAR_W, h, col);
        gfx->drawFastHLine(x, SIG_BASE_Y - h - 1, SIG_BAR_W, COL_WHITE);
    }
}

// ── Pulse wave ────────────────────────────────────────────────────────────────
static void drawPulseWave() {
    gfx->fillRect(WAVE_X, WAVE_Y, WAVE_W, WAVE_H, COL_BG);
    int midY = WAVE_Y + WAVE_H / 2;
    gfx->drawFastHLine(WAVE_X, midY, WAVE_W, COL_DARKGRAY);
    for (int col = 0; col < WAVE_W; col++) {
        int idx;
        if (waveBufFull)
            idx = (waveBufHead + col - WAVE_W + WAVE_BUF) % WAVE_BUF;
        else {
            int off = col - (WAVE_W - waveBufHead);
            if (off < 0) continue;
            idx = off;
        }
        int py = midY + waveBuf[idx];
        py = constrain(py, WAVE_Y + 1, WAVE_Y + WAVE_H - 2);
        gfx->drawPixel(WAVE_X + col, py,     COL_GREEN);
        gfx->drawPixel(WAVE_X + col, py + 1, COL_DIM_GRN);
    }
}

// ── Hash ticker ───────────────────────────────────────────────────────────────
static void drawHashTicker() {
    gfx->fillRect(0, TICK_Y, SCR_W, TICK_H, COL_NAVY);
    if (challengeHash[0] == '\0') return;
    gfx->setTextSize(1);
    gfx->setTextColor(COL_CYAN, COL_NAVY);
    char window[55];
    int start = tickOffset % 40;
    for (int i = 0; i < 53; i++) window[i] = challengeHash[(start + i) % 40];
    window[53] = '\0';
    gfx->setCursor(2, TICK_Y + 3);
    gfx->print(window);
}

// ── Setup ─────────────────────────────────────────────────────────────────────
// ── HTTP endpoint: advance level (called by CommandNode after solve) ──────────
static void handleAdvance() {
    targetServer.send(200, "application/json", "{\"ok\":true}");
    if (currentLevel < MAX_LEVEL) currentLevel++;
    generateChallenge();
    drawStatic();
    drawChallengeValue();
    Serial.printf("[TARGET] /advance -> L%d\n", currentLevel);
}

void setup() {
    Serial.begin(115200);
    delay(200);
    Serial.println("\n[TARGET] HashCYD 2.0 Target Node booting...");

    pinMode(TFT_BL, OUTPUT);
    digitalWrite(TFT_BL, HIGH);
    gfx->begin();
    gfx->invertDisplay(true);  // inverted panel
    gfx->fillScreen(COL_BG);
    gfx->setTextColor(COL_CYAN, COL_BG);
    gfx->setTextSize(2);
    gfx->setCursor(20, 100);
    gfx->print("HashCYD Target");
    gfx->setTextSize(1);
    gfx->setCursor(60, 125);
    gfx->print("starting AP...");

    touchSPI.begin(TOUCH_CLK, TOUCH_MISO, TOUCH_MOSI, TOUCH_CS);
    touch.begin(touchSPI);

    WiFi.mode(WIFI_AP_STA);
    WiFi.softAP(TARGET_SSID, nullptr, TARGET_CH);
    WiFi.begin(CMD_SSID, CMD_PASS);  // STA side — connects to CommandNode AP
    esp_wifi_set_ps(WIFI_PS_NONE);

    uint8_t mac[6];
    esp_wifi_get_mac(WIFI_IF_AP, mac);
    snprintf(macStr, sizeof(macStr), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    targetServer.on("/advance", HTTP_POST, handleAdvance);
    targetServer.begin();
    Serial.println("[TARGET] Advance server listening on :81");

    generateChallenge();
    drawStatic();
    drawChallengeValue();
}

// ── Loop ──────────────────────────────────────────────────────────────────────
void loop() {
    unsigned long now = millis();

    // ── STA: maintain connection to HashCluster and register with CommandNode ──
    if (now - lastStaCheck > 5000) {
        lastStaCheck = now;
        if (WiFi.status() == WL_CONNECTED) {
            if (!staConnected) {
                staConnected = true;
                registered   = false;
                Serial.printf("[TARGET] STA up  IP=%s\n", WiFi.localIP().toString().c_str());
            }
            if (!registered) {
                HTTPClient http;
                char url[48];
                snprintf(url, sizeof(url), "http://" CMD_IP ":%d/register_target", CMD_PORT);
                http.begin(url);
                http.addHeader("Content-Type", "application/json");
                char body[64];
                snprintf(body, sizeof(body), "{\"ip\":\"%s\",\"port\":81}",
                         WiFi.localIP().toString().c_str());
                int code = http.POST(body);
                http.end();
                if (code == 200) {
                    registered = true;
                    Serial.printf("[TARGET] Registered with CommandNode\n");
                }
            }
        } else {
            staConnected = false;
            registered   = false;
        }
    }

    targetServer.handleClient();

    if (now - lastAnimMs >= ANIM_MS) {
        lastAnimMs = now;
        sigPhase += 0.22f;
        float y = -18.0f * sinf(wavePhase)
                  -  7.0f * sinf(wavePhase * 2.73f + 1.1f)
                  -  4.0f * sinf(wavePhase * 5.51f + 2.3f);
        wavePhase += 0.28f;
        waveBuf[waveBufHead] = (int8_t)constrain((int)y, -20, 20);
        waveBufHead = (waveBufHead + 1) % WAVE_BUF;
        if (waveBufHead == 0) waveBufFull = true;
        if (++tickCounter >= 4) { tickCounter = 0; tickOffset++; }
        drawSignalBars();
        drawPulseWave();
        drawHashTicker();
    }

    if (touch.tirqTouched() && touch.touched()) {
        touch.getPoint();
        if (now - touchDebounce > 1200) {
            touchDebounce = now;
            if (currentLevel < MAX_LEVEL) currentLevel++;
            generateChallenge();
            drawStatic();
            drawChallengeValue();
        }
    }
}
