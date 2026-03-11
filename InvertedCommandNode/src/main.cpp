/*
 * HashCYD 2.0 — Command Node  (sniffer + distributor)
 *
 * Hardware  : ESP32-2432S028R (CYD) — ILI9341 TFT 320x240 landscape + XPT2046 touch
 *
 * Level system:
 *   Level 0 : search  0-9 999        (10K   values)
 *   Level 1 : search  0-99 999       (100K  values)
 *   Level 2 : search  0-999 999      (1M    values)
 *   Level 3 : search  0-9 999 999    (10M   values)
 *   Level 4 : search  0-99 999 999   (100M  values)
 *   Level 5 : search  0-999 999 999  (1B    values)
 *
 * Always 100 equal chunks regardless of level.
 * Level is embedded by the TargetNode in the vendor IE; CommandNode reads it.
 *
 * Display:
 *   Normal  — sniffer bar chart, dot chart, target strip, worker rows, stats
 *   SOLVED  — matrix rain animation (intensity scales with level) + overlay
 */

#include <Arduino.h>
#include <SPI.h>
#include <WiFi.h>
#include <WiFiAP.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <Arduino_GFX_Library.h>
#include <XPT2046_Touchscreen.h>
#include <ArduinoJson.h>
#include "esp_wifi.h"

// ── TFT pins (CYD HSPI) ───────────────────────────────────────────────────────
#define TFT_DC    2
#define TFT_CS   15
#define TFT_SCK  14
#define TFT_MOSI 13
#define TFT_MISO 12
#define TFT_BL   21

// ── Touch pins (CYD VSPI) ─────────────────────────────────────────────────────
#define TOUCH_CS   33
#define TOUCH_IRQ  36
#define TOUCH_CLK  25
#define TOUCH_MISO 39
#define TOUCH_MOSI 32

// ── Network ───────────────────────────────────────────────────────────────────
#define AP_SSID    "HashCluster"
#define AP_PASS    "cluster123"
#define AP_CHANNEL 6
#define AP_PORT    80
#define CC_IP      "192.168.5.1"

// ── Target beacon ─────────────────────────────────────────────────────────────
#define TARGET_SSID "HashTarget"

// ── Vendor IE identifiers ─────────────────────────────────────────────────────
// OUI 48:54:00 ('H','T','\0')  Type=0x01
// SHA1 payload: level(1) + hash(40) = 41 bytes  →  elen = OUI(3)+type(1)+level(1)+hash(40) = 45
// PMKID payload: level(1)+client_mac(6)+pmkid(16)+ssid_len(1)+ssid(N)  → elen = 28+N
#define VIE_OUI0       0x48
#define VIE_OUI1       0x54
#define VIE_OUI2       0x00
#define VIE_TYPE_SHA1  0x01
#define VIE_TYPE_PMKID 0x02
#define VIE_HASH_LEN   40

// ── Level system ──────────────────────────────────────────────────────────────
#define MAX_LEVEL 5
static const uint32_t LEVEL_MAX[MAX_LEVEL+1]   = {
    9999UL, 99999UL, 999999UL, 9999999UL, 99999999UL, 999999999UL
};
static const uint32_t LEVEL_CHUNK[MAX_LEVEL+1] = {
    100UL, 1000UL, 10000UL, 100000UL, 1000000UL, 10000000UL
};

// ── Cluster config ────────────────────────────────────────────────────────────
#define MAX_WORKERS      8
#define TASK_TIMEOUT_MS  120000UL  // 2 min covers level-5 chunks
#define MAX_CHUNKS       100

// ── History ring-buffer width ─────────────────────────────────────────────────
#define HIST_W  310

// ── Display layout — landscape 320x240 ───────────────────────────────────────
#define SCR_W    320
#define SCR_H    240
#define HDR_Y      0
#define HDR_H     16
#define BAR_Y     16
#define BAR_H     52
#define DOT_Y     68
#define DOT_H     34
#define DIV1_Y   102
#define TGT_Y    103
#define TGT_H     32
#define DIV2_Y   135
#define WORK_Y   136
#define WORK_ROW  9      // 8 x 9 = 72 px
#define STATS_Y  214
#define STATS_H   26
#define UNITS_W   10
#define CHART_X   UNITS_W
#define CHART_W   (SCR_W - UNITS_W)   // 310

// ── Matrix rain ───────────────────────────────────────────────────────────────
#define RAIN_CW   6    // char pixel width
#define RAIN_CH   8    // char pixel height
#define RAIN_COLS (SCR_W / RAIN_CW)   // 53
#define RAIN_ROWS (SCR_H / RAIN_CH)   // 30

static const uint8_t RAIN_N[MAX_LEVEL+1]    = {  6, 11, 18, 28, 40, 53 };
static const float   RAIN_SMIN[MAX_LEVEL+1] = {0.30f,0.50f,0.70f,1.00f,1.50f,2.00f};
static const float   RAIN_SMAX[MAX_LEVEL+1] = {0.70f,1.00f,1.40f,2.00f,3.00f,4.50f};
static const uint8_t RAIN_TRL[MAX_LEVEL+1]  = {  3,   4,   5,   6,   7,   9 };

// Overlay box (clear of rain, centered)
#define OVL_X  50
#define OVL_Y  60
#define OVL_W  220
#define OVL_H  120

// ── Colors ────────────────────────────────────────────────────────────────────
#define RGB(r,g,b) ((uint16_t)(((uint16_t)((r)&0xF8)<<8)|((uint16_t)((g)&0xFC)<<3)|((b)>>3)))
#define COL_BG        RGB(  0,  0,  0)
#define COL_HDR       RGB(  0, 40,120)
#define COL_HDR_SOLVE RGB(  0,100,  0)
#define COL_WHITE     RGB(255,255,255)
#define COL_CYAN      RGB(  0,200,220)
#define COL_GREEN     RGB(  0,200, 60)
#define COL_YELLOW    RGB(255,200,  0)
#define COL_RED       RGB(255, 60, 60)
#define COL_GRAY      RGB( 60, 60, 60)
#define COL_DARKGRAY  RGB( 20, 20, 20)
#define COL_DIVIDER   RGB(  0, 60,  0)
#define COL_BAR_BG    RGB( 20, 20, 20)
#define COL_BAR_FG    RGB(  0,160, 60)
#define COL_NAVY      RGB(  0,  0, 24)
// Matrix rain colors
#define COL_RHEAD     RGB(210,255,200)  // bright white-green (head)
#define COL_RBODY     RGB(  0,200, 60)  // bright green (upper trail)
#define COL_RDIM      RGB(  0, 70, 20)  // dim green (lower trail)
#define COL_OVL_BG    RGB(  0, 18,  0)  // very dark green overlay bg

// ── Data structures ───────────────────────────────────────────────────────────
struct Worker {
    bool     active         = false;
    int      id             = 0;
    char     ip[20]         = "";
    uint32_t chunkStart     = 0;
    uint32_t chunkEnd       = 0;
    unsigned long assignedAt = 0;
    enum WState { IDLE, WORKING } wstate = IDLE;
    int      chunksComplete = 0;
};
struct Chunk {
    uint32_t start, end;
    bool     assigned, completed;
};
enum ClusterPhase {
    PH_SNIFFING,
    PH_LOCKED,
    PH_RUNNING,
    PH_SOLVED,
    PH_EXHAUSTED
};

// ── ISR-shared state ──────────────────────────────────────────────────────────
static portMUX_TYPE      sniffMux        = portMUX_INITIALIZER_UNLOCKED;
static volatile uint32_t isrPktAcc       = 0;
static volatile int32_t  isrRssiAcc      = 0;
static volatile uint32_t isrPktN         = 0;
static volatile bool     isrTargetSeen   = false;
static volatile bool     pendingMACValid  = false;
static uint8_t           pendingMAC[6]   = {};
// SHA1 pending
static volatile bool     pendingHashValid = false;
static char              pendingHashBuf[41] = {};
static volatile uint8_t  pendingLevel     = 0;
// PMKID pending
static volatile bool     pendingPMKIDValid = false;
static uint8_t           pendingPMKIDBuf[16]       = {};
static uint8_t           pendingClientMACBuf[6]    = {};
static char              pendingPMKIDSsid[33]       = {};
static volatile uint8_t  pendingPMKIDLevel          = 0;

// ── Target state ──────────────────────────────────────────────────────────────
static bool    targetKnown   = false;
static uint8_t targetMAC[6]  = {};
static char    targetMACStr[18] = "??:??:??:??:??:??";
static volatile int8_t targetRSSI = 0;

// ── Cluster state ─────────────────────────────────────────────────────────────
enum ChallengeMode { CM_SHA1, CM_PMKID };
static Worker       workers[MAX_WORKERS];
static int          workerCount    = 0;
static int          nextWorkerID   = 1;
static Chunk        chunks[MAX_CHUNKS];
static int          totalChunks    = 0;
static int          completedChunks = 0;
static char         challengeHash[41] = "";  // SHA1 hex  OR  PMKID hex (32 chars)
static ClusterPhase phase           = PH_SNIFFING;
static ClusterPhase prevPhase       = PH_SNIFFING;
static uint32_t     foundValue      = 0;    // integer (SHA1) or word index (PMKID)
static char         foundPassphrase[64] = ""; // PMKID: passphrase reported by winning worker
static int          foundByWorker   = -1;
static unsigned long clusterStart   = 0;
static uint8_t      clusterLevel    = 0;
static ChallengeMode clusterMode    = CM_SHA1;
// PMKID challenge details (passed through to workers in /task)
static char         challengeClientMACStr[18] = "";
static char         challengeAPMACStr[18]     = "";
static char         challengeSSID[33]         = "";
// PMKID chunk size (word indices)
#define PMKID_CHUNK_WORDS 10
static const uint16_t PMKID_LEVEL_WORDS[6] = { 50, 100, 150, 200, 250, 300 };

// ── Custom wordlist (uploaded via /upload_wordlist) ───────────────────────────
#define CUSTOM_MAX_WORDS  500
#define CUSTOM_MAX_WORD_LEN 33
static bool customWordlistActive          = false;
static int  customWordCount               = 0;
static char customWordBuf[CUSTOM_MAX_WORDS][CUSTOM_MAX_WORD_LEN];

// ── History ring-buffers ──────────────────────────────────────────────────────
static uint32_t histPkts[HIST_W];
static int8_t   histRSSI[HIST_W];
static uint8_t  histTarget[HIST_W];
static int      histHead     = 0;
static bool     histFull     = false;
static unsigned long lastSecTick = 0;

// ── Display state ─────────────────────────────────────────────────────────────
static bool          needFullRedraw = true;
static unsigned long lastRedraw     = 0;
static unsigned long touchDebounce  = 0;

// ── Matrix rain state ─────────────────────────────────────────────────────────
static float   rainHead[RAIN_COLS];
static float   rainSpd[RAIN_COLS];
static bool    rainOn[RAIN_COLS];
static int     matrixFrame        = 0;
static unsigned long matrixMs     = 0;
static unsigned long matrixShowStart = 0;  // set to 'now' BEFORE initMatrix to avoid unsigned underflow
static const int MATRIX_MS        = 50;    // 20fps
static const unsigned long MATRIX_SHOW_MS = 30000UL; // 30s display
static const char hexChars[]   = "0123456789abcdef";

// ── Auto-advance + solved tracking ───────────────────────────────────────────
static char  targetNodeURL[64] = "";   // http://<targetIP>:81/advance
static bool  advanceSent       = false;
static int   solvedCount       = 0;

// ── Peripherals ───────────────────────────────────────────────────────────────
static SPIClass            touchSPI(VSPI);
static XPT2046_Touchscreen touch(TOUCH_CS, TOUCH_IRQ);
static Arduino_DataBus*    tftBus =
    new Arduino_ESP32SPI(TFT_DC, TFT_CS, TFT_SCK, TFT_MOSI, TFT_MISO);
static Arduino_GFX*        gfx    = new Arduino_ILI9341(tftBus, -1, 1);
static WebServer           server(AP_PORT);

// ── Sniffer ISR ───────────────────────────────────────────────────────────────
static void IRAM_ATTR onPromisc(void* buf, wifi_promiscuous_pkt_type_t ptype) {
    const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
    portENTER_CRITICAL_ISR(&sniffMux);
    isrPktAcc++;
    isrRssiAcc += pkt->rx_ctrl.rssi;
    isrPktN++;
    portEXIT_CRITICAL_ISR(&sniffMux);

    if (ptype != WIFI_PKT_MGMT) return;
    const uint8_t* f = pkt->payload;
    uint32_t sig_len = pkt->rx_ctrl.sig_len;
    if (sig_len >= 4) sig_len -= 4;
    if (sig_len < 38) return;
    if ((f[0] & 0x0C) != 0x00) return;
    if ((f[0] >> 4) != 8)       return;

    const uint8_t* bssid = &f[16];

    // Discover TargetNode by SSID before MAC is known
    if (!targetKnown && !pendingMACValid) {
        uint8_t ssid_len = f[37];
        if (ssid_len == 10 && sig_len >= 48) {
            if (f[38]=='H'&&f[39]=='a'&&f[40]=='s'&&f[41]=='h'&&
                f[42]=='T'&&f[43]=='a'&&f[44]=='r'&&f[45]=='g'&&
                f[46]=='e'&&f[47]=='t') {
                portENTER_CRITICAL_ISR(&sniffMux);
                memcpy(pendingMAC, bssid, 6);
                pendingMACValid = true;
                portEXIT_CRITICAL_ISR(&sniffMux);
            }
        }
        return;
    }
    if (!targetKnown) return;
    if (memcmp(bssid, targetMAC, 6) != 0) return;

    targetRSSI    = (int8_t)pkt->rx_ctrl.rssi;
    isrTargetSeen = true;
    if (pendingHashValid || pendingPMKIDValid) return;

    // Walk IEs: look for vendor IE with our OUI+type
    uint32_t off = 36;
    while (off + 1 < sig_len) {
        uint8_t tag  = f[off];
        uint8_t elen = f[off + 1];
        if (off + 2 + (uint32_t)elen > sig_len) break;

        if (tag == 0xDD && elen >= 5 &&
            f[off+2]==VIE_OUI0 && f[off+3]==VIE_OUI1 && f[off+4]==VIE_OUI2) {

            uint8_t vie_type = f[off+5];

            if (vie_type == VIE_TYPE_SHA1 && elen >= 45 &&
                !pendingHashValid && !pendingPMKIDValid) {
                // SHA1 challenge: off+6=level, off+7..+46=hash(40)
                portENTER_CRITICAL_ISR(&sniffMux);
                pendingLevel = f[off+6];
                memcpy(pendingHashBuf, &f[off+7], VIE_HASH_LEN);
                pendingHashBuf[VIE_HASH_LEN] = '\0';
                pendingHashValid = true;
                portEXIT_CRITICAL_ISR(&sniffMux);
                break;

            } else if (vie_type == VIE_TYPE_PMKID && elen >= 30 &&
                       !pendingHashValid && !pendingPMKIDValid) {
                // PMKID challenge: off+6=level, off+7..+12=client_mac,
                //                  off+13..+28=pmkid, off+29=ssid_len, off+30..=ssid
                uint8_t slen = f[off+29];
                if (off + 30 + (uint32_t)slen > sig_len) break;
                if (slen > 32) slen = 32;
                portENTER_CRITICAL_ISR(&sniffMux);
                pendingPMKIDLevel = f[off+6];
                memcpy(pendingClientMACBuf, &f[off+7],  6);
                memcpy(pendingPMKIDBuf,     &f[off+13], 16);
                memcpy(pendingPMKIDSsid,    &f[off+30], slen);
                pendingPMKIDSsid[slen] = '\0';
                pendingPMKIDValid = true;
                portEXIT_CRITICAL_ISR(&sniffMux);
                break;
            }
        }
        off += 2 + elen;
    }
}

static void enablePromisc() {
    wifi_promiscuous_filter_t filt;
    filt.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL;
    esp_wifi_set_promiscuous_filter(&filt);
    esp_wifi_set_promiscuous_rx_cb(&onPromisc);
    esp_wifi_set_promiscuous(true);
}

// ── History ───────────────────────────────────────────────────────────────────
static void pushHistory() {
    uint32_t pkts; int32_t rssiSum; uint32_t n; bool tgt;
    portENTER_CRITICAL(&sniffMux);
    pkts    = isrPktAcc;  isrPktAcc  = 0;
    rssiSum = isrRssiAcc; isrRssiAcc = 0;
    n       = isrPktN;    isrPktN    = 0;
    tgt     = isrTargetSeen; isrTargetSeen = false;
    portEXIT_CRITICAL(&sniffMux);
    histPkts[histHead]   = pkts;
    histRSSI[histHead]   = (n > 0) ? (int8_t)(rssiSum / (int32_t)n) : 0;
    histTarget[histHead] = tgt ? 1 : 0;
    histHead = (histHead + 1) % HIST_W;
    if (histHead == 0) histFull = true;
}

// ── Chunk management ──────────────────────────────────────────────────────────
static void buildChunks() {
    totalChunks = 0; completedChunks = 0;
    if (clusterMode == CM_SHA1) {
        uint32_t searchMax = LEVEL_MAX[clusterLevel];
        uint32_t chunkSize = LEVEL_CHUNK[clusterLevel];
        uint32_t cur = 0;
        while (totalChunks < MAX_CHUNKS) {
            uint32_t end = cur + chunkSize - 1;
            if (end > searchMax) end = searchMax;
            chunks[totalChunks++] = { cur, end, false, false };
            if (end >= searchMax) break;
            cur += chunkSize;
        }
    } else {
        // PMKID: chunks are word-index ranges
        uint16_t poolSize = customWordlistActive
            ? (uint16_t)customWordCount
            : PMKID_LEVEL_WORDS[clusterLevel];
        uint32_t cur = 0;
        while (totalChunks < MAX_CHUNKS && cur < poolSize) {
            uint32_t end = cur + PMKID_CHUNK_WORDS - 1;
            if (end >= poolSize) end = poolSize - 1;
            chunks[totalChunks++] = { cur, end, false, false };
            cur += PMKID_CHUNK_WORDS;
        }
    }
}

static int getNextChunk() {
    unsigned long now = millis();
    for (int i = 0; i < totalChunks; i++)
        if (!chunks[i].assigned && !chunks[i].completed) return i;
    // Fall back to timed-out assigned chunks
    for (int i = 0; i < totalChunks; i++) {
        if (!chunks[i].assigned || chunks[i].completed) continue;
        for (int w = 0; w < MAX_WORKERS; w++) {
            if (workers[w].active && workers[w].wstate == Worker::WORKING
                && workers[w].chunkStart == chunks[i].start
                && now - workers[w].assignedAt >= TASK_TIMEOUT_MS) {
                workers[w].wstate  = Worker::IDLE;
                chunks[i].assigned = false;
                return i;
            }
        }
    }
    return -1;
}

static Worker* findWorker(int id) {
    for (int i = 0; i < MAX_WORKERS; i++)
        if (workers[i].active && workers[i].id == id) return &workers[i];
    return nullptr;
}

static void clusterReset() {
    for (int i = 0; i < MAX_WORKERS; i++)
        if (workers[i].active) workers[i].wstate = Worker::IDLE;
    foundByWorker = -1; foundValue = 0; foundPassphrase[0] = '\0';
    totalChunks = 0; completedChunks = 0;
    portENTER_CRITICAL(&sniffMux);
    pendingHashValid  = false;
    pendingPMKIDValid = false;
    portEXIT_CRITICAL(&sniffMux);
    phase = targetKnown ? PH_LOCKED : PH_SNIFFING;
    needFullRedraw = true;
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────
static void handleRegister() {
    if (!server.hasArg("plain")) { server.send(400); return; }
    StaticJsonDocument<128> req;
    if (deserializeJson(req, server.arg("plain"))) { server.send(400); return; }
    int slot = -1;
    for (int i = 0; i < MAX_WORKERS; i++)
        if (!workers[i].active) { slot = i; break; }
    if (slot < 0) { server.send(503, "application/json", "{\"error\":\"full\"}"); return; }
    workers[slot].active         = true;
    workers[slot].id             = nextWorkerID++;
    workers[slot].wstate         = Worker::IDLE;
    workers[slot].chunksComplete = 0;
    strlcpy(workers[slot].ip, req["ip"] | "?", sizeof(workers[slot].ip));
    workerCount++;
    char resp[48];
    snprintf(resp, sizeof(resp), "{\"worker_id\":%d}", workers[slot].id);
    server.send(200, "application/json", resp);
    Serial.printf("[CC] W%d registered  ip=%s\n", workers[slot].id, workers[slot].ip);
    needFullRedraw = true;
}

static void handleTask() {
    int wid = server.arg("worker_id").toInt();
    Worker* w = findWorker(wid);
    if (!w) { server.send(404); return; }
    if (phase != PH_RUNNING) {
        server.send(200, "application/json", "{\"done\":true}");
        return;
    }
    int ci = getNextChunk();
    if (ci < 0) {
        server.send(200, "application/json", "{\"done\":true}");
        return;
    }
    chunks[ci].assigned = true;
    w->chunkStart   = chunks[ci].start;
    w->chunkEnd     = chunks[ci].end;
    w->assignedAt   = millis();
    w->wstate       = Worker::WORKING;

    char resp[768];
    if (clusterMode == CM_SHA1) {
        snprintf(resp, sizeof(resp),
            "{\"mode\":\"sha1\",\"start\":%u,\"end\":%u,"
            "\"target_hash\":\"%s\",\"done\":false}",
            chunks[ci].start, chunks[ci].end, challengeHash);
    } else if (!customWordlistActive) {
        // Standard PMKID — workers look up words by index in their hardcoded list
        snprintf(resp, sizeof(resp),
            "{\"mode\":\"pmkid\",\"start\":%u,\"end\":%u,"
            "\"ssid\":\"%s\",\"ap_mac\":\"%s\","
            "\"client_mac\":\"%s\",\"target_pmkid\":\"%s\",\"done\":false}",
            chunks[ci].start, chunks[ci].end,
            challengeSSID, challengeAPMACStr,
            challengeClientMACStr, challengeHash);
    } else {
        // Custom wordlist PMKID — embed words[] array so workers use them directly
        char wordsJson[520];
        int  wpos = 0;
        wordsJson[wpos++] = '[';
        for (uint32_t wi = chunks[ci].start;
             wi <= chunks[ci].end && wi < (uint32_t)customWordCount; wi++) {
            if (wi > chunks[ci].start) wordsJson[wpos++] = ',';
            wordsJson[wpos++] = '"';
            const char* w = customWordBuf[wi];
            int wlen = strlen(w);
            memcpy(wordsJson + wpos, w, wlen);
            wpos += wlen;
            wordsJson[wpos++] = '"';
        }
        wordsJson[wpos++] = ']';
        wordsJson[wpos]   = '\0';
        snprintf(resp, sizeof(resp),
            "{\"mode\":\"pmkid\",\"start\":%u,\"end\":%u,"
            "\"words\":%s,"
            "\"ssid\":\"%s\",\"ap_mac\":\"%s\","
            "\"client_mac\":\"%s\",\"target_pmkid\":\"%s\",\"done\":false}",
            chunks[ci].start, chunks[ci].end, wordsJson,
            challengeSSID, challengeAPMACStr,
            challengeClientMACStr, challengeHash);
    }
    server.send(200, "application/json", resp);
}

static void handleResult() {
    if (!server.hasArg("plain")) { server.send(400); return; }
    StaticJsonDocument<192> req;
    if (deserializeJson(req, server.arg("plain"))) { server.send(400); return; }
    int      wid   = req["worker_id"] | -1;
    bool     found = req["found"]     | false;
    uint32_t val   = req["value"]     | (uint32_t)0;
    Worker* w = findWorker(wid);
    if (!w) { server.send(404); return; }
    for (int i = 0; i < totalChunks; i++) {
        if (chunks[i].start == w->chunkStart && chunks[i].assigned && !chunks[i].completed) {
            chunks[i].completed = true; completedChunks++; break;
        }
    }
    w->chunksComplete++;
    w->wstate = Worker::IDLE;
    if (found && phase == PH_RUNNING) {
        phase = PH_SOLVED; foundValue = val; foundByWorker = wid;
        if (clusterMode == CM_PMKID)
            strlcpy(foundPassphrase, req["passphrase"] | "?", sizeof(foundPassphrase));
        Serial.printf("[CC] SOLVED! W%d value=%u mode=%s\n",
                      wid, val, clusterMode==CM_PMKID ? "PMKID" : "SHA1");
    } else if (!found && completedChunks >= totalChunks && phase == PH_RUNNING) {
        phase = PH_EXHAUSTED;
        Serial.printf("[CC] EXHAUSTED mode=%s level=%d\n",
                      clusterMode==CM_PMKID ? "PMKID" : "SHA1", clusterLevel);
    }
    server.send(200, "application/json", "{\"ok\":true}");
    needFullRedraw = true;
}

// ── Custom wordlist upload ─────────────────────────────────────────────────────
// POST /upload_wordlist  body: plain text, one word per line (max 500 words)
static void handleUploadWordlist() {
    if (!server.hasArg("plain")) {
        server.send(400, "application/json", "{\"error\":\"no body\"}");
        return;
    }
    const String& body = server.arg("plain");
    customWordCount = 0;
    int start = 0;
    int blen  = (int)body.length();
    for (int i = 0; i <= blen && customWordCount < CUSTOM_MAX_WORDS; i++) {
        if (i == blen || body[i] == '\n' || body[i] == '\r') {
            // Trim trailing \r / \n
            int end = i;
            while (end > start && (body[end-1] == '\r' || body[end-1] == '\n')) end--;
            int len = end - start;
            if (len > 0) {
                if (len >= CUSTOM_MAX_WORD_LEN) len = CUSTOM_MAX_WORD_LEN - 1;
                memcpy(customWordBuf[customWordCount], body.c_str() + start, len);
                customWordBuf[customWordCount][len] = '\0';
                customWordCount++;
            }
            start = i + 1;
        }
    }
    customWordlistActive = (customWordCount > 0);
    // Reset any running cluster so the new wordlist takes effect immediately
    if (phase == PH_RUNNING || phase == PH_SOLVED || phase == PH_EXHAUSTED)
        clusterReset();
    char resp[64];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"count\":%d}", customWordCount);
    server.send(200, "application/json", resp);
    Serial.printf("[CC] Custom wordlist loaded: %d words\n", customWordCount);
    needFullRedraw = true;
}

// ── TargetNode registration (APSTA auto-advance) ──────────────────────────────
static void handleRegisterTarget() {
    if (!server.hasArg("plain")) { server.send(400); return; }
    StaticJsonDocument<128> req;
    if (deserializeJson(req, server.arg("plain"))) { server.send(400); return; }
    const char* ip   = req["ip"]   | "";
    int         port = req["port"] | 81;
    if (ip[0]) {
        snprintf(targetNodeURL, sizeof(targetNodeURL),
                 "http://%s:%d/advance", ip, (int)port);
        Serial.printf("[CC] TargetNode registered: %s\n", targetNodeURL);
    }
    server.send(200, "application/json", "{\"ok\":true}");
}

// ── Normal display functions ──────────────────────────────────────────────────
static void drawHeader() {
    uint16_t bg = (phase == PH_SOLVED) ? COL_HDR_SOLVE : COL_HDR;
    gfx->fillRect(0, HDR_Y, SCR_W, HDR_H, bg);
    gfx->setTextSize(1);
    gfx->setTextColor(COL_WHITE, bg);
    gfx->setCursor(4, HDR_Y + 4);
    const char* ps = "SNIFFING";
    if      (phase==PH_LOCKED)    ps = "LOCKED  ";
    else if (phase==PH_RUNNING)   ps = "RUNNING ";
    else if (phase==PH_SOLVED)    ps = "SOLVED! ";
    else if (phase==PH_EXHAUSTED) ps = "EXHAUST ";
    gfx->print(ps);
    gfx->setTextColor(COL_CYAN, bg);
    gfx->setCursor(76, HDR_Y + 4);
    char buf[36];
    const char* modeStr = (clusterMode==CM_PMKID) ? "PMKID" : "SHA1";
    snprintf(buf, sizeof(buf), "%s L%d W:%d S:%d", modeStr, clusterLevel, workerCount, solvedCount);
    gfx->print(buf);
    gfx->setTextColor(COL_GRAY, bg);
    gfx->setCursor(200, HDR_Y + 4);
    gfx->print(targetMACStr);
}

static void drawBarChart() {
    gfx->fillRect(0, BAR_Y, UNITS_W, BAR_H, COL_BG);
    int histLen = histFull ? HIST_W : histHead;
    uint32_t maxPkt = 1;
    for (int i = 0; i < histLen; i++) if (histPkts[i] > maxPkt) maxPkt = histPkts[i];
    uint32_t scaledMax = ((maxPkt / 10) + 1) * 10;
    float mult = (float)BAR_H / (float)scaledMax;
    gfx->setTextSize(1); gfx->setTextColor(COL_GRAY, COL_BG);
    for (int s = 0; s <= 3; s++) {
        uint32_t v = scaledMax * s / 3;
        int y = BAR_Y + BAR_H - (int)(v * mult) - 8;
        if (y < BAR_Y) y = BAR_Y;
        char b[6]; snprintf(b, sizeof(b), "%4u", (unsigned int)v);
        gfx->setCursor(0, y); gfx->print(b);
    }
    for (int col = 0; col < CHART_W; col++) {
        int bx = CHART_X + col;
        gfx->drawFastVLine(bx, BAR_Y, BAR_H, COL_BG);
        int histIdx;
        if (histFull)  histIdx = (histHead + col - CHART_W + HIST_W) % HIST_W;
        else { int off = col - (CHART_W - histHead); if (off < 0) continue; histIdx = off; }
        int barH = (int)(histPkts[histIdx] * mult);
        barH = constrain(barH, 0, BAR_H);
        if (barH > 0) gfx->drawFastVLine(bx, BAR_Y + BAR_H - barH, barH, COL_GREEN);
    }
    gfx->drawFastHLine(0, BAR_Y + BAR_H, SCR_W, COL_DIVIDER);
}

static void drawDotChart() {
    gfx->fillRect(0, DOT_Y, SCR_W, DOT_H, COL_BG);
    for (int col = 0; col < CHART_W; col++) {
        int histIdx;
        if (histFull)  histIdx = (histHead + col - CHART_W + HIST_W) % HIST_W;
        else { int off = col - (CHART_W - histHead); if (off < 0) continue; histIdx = off; }
        int cx = CHART_X + col;
        if ((CHART_W - 1 - col) % 10 == 0)
            gfx->drawFastVLine(cx, DOT_Y, DOT_H, COL_NAVY);
        int8_t rssi = histRSSI[histIdx];
        if (rssi < 0) {
            int ry = constrain((-rssi - 30) * DOT_H / 70, 0, DOT_H - 2);
            gfx->drawPixel(cx, DOT_Y + ry,     COL_YELLOW);
            gfx->drawPixel(cx, DOT_Y + ry + 1, COL_YELLOW);
        }
        if (histTarget[histIdx])
            gfx->drawFastVLine(cx, DOT_Y + DOT_H - 8, 8, COL_GREEN);
    }
    gfx->setTextSize(1);
    gfx->setTextColor(COL_YELLOW, COL_BG); gfx->setCursor(0, DOT_Y + 2);
    char b[6]; snprintf(b, sizeof(b), "%4d", (int)targetRSSI); gfx->print(b);
    gfx->setTextColor(COL_GREEN,  COL_BG); gfx->setCursor(0, DOT_Y + 14); gfx->print("tgt ");
    gfx->drawFastHLine(0, DOT_Y + DOT_H, SCR_W, COL_DIVIDER);
}

static void drawTargetStrip() {
    gfx->fillRect(0, TGT_Y, SCR_W, TGT_H, COL_BG);
    gfx->setTextSize(1);
    char line[52];
    if (targetKnown)
        snprintf(line, sizeof(line), "%s  %ddBm", targetMACStr, (int)targetRSSI);
    else
        snprintf(line, sizeof(line), "Scanning for '%s'...", TARGET_SSID);
    gfx->setTextColor(COL_CYAN, COL_BG);
    gfx->setCursor(2, TGT_Y + 2); gfx->print(line);
    if (challengeHash[0]) {
        gfx->setTextColor(clusterMode==CM_PMKID ? COL_YELLOW : COL_GREEN, COL_BG);
        gfx->setCursor(2, TGT_Y + 12);
        if (clusterMode == CM_PMKID) {
            // Show "PMKID:" + first 24 hex chars
            char pmkSnip[32];
            snprintf(pmkSnip, sizeof(pmkSnip), "PMKID:%.24s", challengeHash);
            gfx->print(pmkSnip);
        } else {
            gfx->print(challengeHash);
        }
    } else {
        gfx->setTextColor(COL_GRAY, COL_BG);
        gfx->setCursor(2, TGT_Y + 12); gfx->print("Waiting for vendor IE...");
    }
    gfx->setCursor(2, TGT_Y + 22);
    switch (phase) {
        case PH_SNIFFING:   gfx->setTextColor(COL_GRAY,   COL_BG); gfx->print("SNIFFING  tap=reset"); break;
        case PH_LOCKED:     gfx->setTextColor(COL_YELLOW, COL_BG); gfx->print("LOCKED  waiting for challenge..."); break;
        case PH_RUNNING: {
            int pct = totalChunks ? completedChunks * 100 / totalChunks : 0;
            const char* modeStr = (clusterMode==CM_PMKID) ? "PMKID" : "SHA1";
            snprintf(line, sizeof(line), "%s RUNNING %d%%  tap=reset", modeStr, pct);
            gfx->setTextColor(COL_GREEN, COL_BG); gfx->print(line); break;
        }
        case PH_SOLVED:
            if (clusterMode == CM_PMKID)
                snprintf(line, sizeof(line), "SOLVED pass=%s W%d  tap=reset", foundPassphrase, foundByWorker);
            else
                snprintf(line, sizeof(line), "SOLVED val=%u W%d  tap=reset", foundValue, foundByWorker);
            gfx->setTextColor(COL_GREEN, COL_BG); gfx->print(line); break;
        case PH_EXHAUSTED:  gfx->setTextColor(COL_RED, COL_BG); gfx->print("EXHAUSTED  tap=reset"); break;
    }
    gfx->drawFastHLine(0, DIV2_Y, SCR_W, COL_DIVIDER);
}

static void drawWorkerRow(int slot) {
    int y = WORK_Y + slot * WORK_ROW;
    gfx->fillRect(0, y, SCR_W, WORK_ROW - 1, COL_BG);
    gfx->setTextSize(1);
    if (!workers[slot].active) {
        gfx->setTextColor(COL_DARKGRAY, COL_BG);
        gfx->setCursor(4, y + 2);
        char b[20]; snprintf(b, sizeof(b), "slot%d empty", slot + 1);
        gfx->print(b);
    } else {
        Worker& w = workers[slot];
        gfx->setTextColor((w.wstate==Worker::WORKING) ? COL_GREEN : COL_YELLOW, COL_BG);
        gfx->setCursor(4, y + 2);
        char b[48];
        snprintf(b, sizeof(b), "W%-2d %-15s %s #%d",
            w.id, w.ip,
            (w.wstate==Worker::WORKING) ? "WORK" : "IDLE",
            w.chunksComplete);
        gfx->print(b);
        // No per-worker progress bar at WORK_ROW=9 — overall bar shown in stats
    }
    gfx->drawFastHLine(0, y + WORK_ROW - 1, SCR_W, COL_DARKGRAY);
}

static void drawStats() {
    gfx->fillRect(0, STATS_Y, SCR_W, STATS_H, COL_DARKGRAY);
    gfx->setTextSize(1);
    gfx->setTextColor(COL_WHITE, COL_DARKGRAY);
    gfx->setCursor(4, STATS_Y + 4);
    unsigned long elapsed = (phase==PH_RUNNING||phase==PH_SOLVED||phase==PH_EXHAUSTED)
                            ? (millis() - clusterStart) / 1000 : 0;
    int pct = totalChunks ? completedChunks * 100 / totalChunks : 0;
    char buf[64];
    const char* wlLabel = (clusterMode==CM_PMKID && customWordlistActive) ? "CUST" : "";
    snprintf(buf, sizeof(buf), "%s%sL%d  %d/%d chunks  %d%%  %dW  %lus  192.168.5.1",
             (clusterMode==CM_PMKID ? "PMKID" : "SHA1"),
             customWordlistActive ? "-CUST " : " ",
             clusterLevel, completedChunks, totalChunks, pct, workerCount, elapsed);
    gfx->print(buf);
}

static void fullRedraw() {
    drawHeader();
    drawBarChart();
    drawDotChart();
    gfx->drawFastHLine(0, DIV1_Y, SCR_W, COL_DIVIDER);
    drawTargetStrip();
    for (int i = 0; i < MAX_WORKERS; i++) drawWorkerRow(i);
    drawStats();
    needFullRedraw = false;
}

// ── Matrix rain ───────────────────────────────────────────────────────────────
// Returns true if pixel (px,py) falls inside the overlay safe zone
static bool inOverlay(int px, int py) {
    return (px >= OVL_X && px < OVL_X + OVL_W &&
            py >= OVL_Y && py < OVL_Y + OVL_H);
}

static void drawSolvedOverlay() {
    uint16_t bg = COL_OVL_BG;
    gfx->fillRect(OVL_X,   OVL_Y,   OVL_W,   OVL_H,   bg);
    gfx->drawRect(OVL_X,   OVL_Y,   OVL_W,   OVL_H,   COL_GREEN);
    gfx->drawRect(OVL_X+1, OVL_Y+1, OVL_W-2, OVL_H-2, RGB(0,80,0));

    // "SOLVED!" — large
    gfx->setTextSize(3);
    gfx->setTextColor(COL_WHITE, bg);
    gfx->setCursor(OVL_X + 22, OVL_Y + 8);
    gfx->print("SOLVED!");

    // Level + value / passphrase
    gfx->setTextSize(1);
    gfx->setTextColor(COL_YELLOW, bg);
    gfx->setCursor(OVL_X + 8, OVL_Y + 44);
    char buf[48];
    if (clusterMode == CM_PMKID)
        snprintf(buf, sizeof(buf), "PMKID L%d  pass = %s", clusterLevel, foundPassphrase);
    else
        snprintf(buf, sizeof(buf), "SHA1 L%d  value = %u", clusterLevel, foundValue);
    gfx->print(buf);

    // Worker credit
    gfx->setTextColor(COL_CYAN, bg);
    gfx->setCursor(OVL_X + 8, OVL_Y + 56);
    snprintf(buf, sizeof(buf), "W%d cracked it!", foundByWorker);
    gfx->print(buf);

    // Hash snippet
    gfx->setTextColor(RGB(0,120,40), bg);
    gfx->setCursor(OVL_X + 8, OVL_Y + 68);
    char snippet[22]; snprintf(snippet, sizeof(snippet), "%.20s", challengeHash);
    gfx->print(snippet);
    gfx->setCursor(OVL_X + 8, OVL_Y + 78);
    snprintf(snippet, sizeof(snippet), "%.20s", challengeHash+20);
    gfx->print(snippet);

    // Countdown + instruction
    gfx->setTextColor(COL_GRAY, bg);
    gfx->setCursor(OVL_X + 8, OVL_Y + 96);
    unsigned long elapsed = millis() - matrixShowStart;
    int secsLeft = (int)((MATRIX_SHOW_MS - min(elapsed, MATRIX_SHOW_MS)) / 1000) + 1;
    char countdown[48];
    if (clusterLevel < MAX_LEVEL)
        snprintf(countdown, sizeof(countdown), "Tap target: next level  [%ds]", secsLeft);
    else
        snprintf(countdown, sizeof(countdown), "MAX LEVEL! Tap to replay  [%ds]", secsLeft);
    gfx->print(countdown);
}

static void initMatrix() {
    gfx->fillScreen(COL_BG);
    uint8_t n = RAIN_N[clusterLevel];
    for (int i = 0; i < RAIN_COLS; i++) rainOn[i] = false;
    for (int j = 0; j < n; j++) {
        int i = (j * RAIN_COLS) / n;
        rainOn[i]   = true;
        rainHead[i] = -(float)(RAIN_TRL[clusterLevel] + 1)
                      - (float)(rand() % RAIN_ROWS);
        float rng   = RAIN_SMAX[clusterLevel] - RAIN_SMIN[clusterLevel];
        rainSpd[i]  = RAIN_SMIN[clusterLevel] + rng * (rand() % 100) / 100.0f;
    }
    matrixFrame = 0;
    // matrixShowStart is set by the caller (loop) using 'now' before this
    // function is called, to avoid unsigned underflow from SPI display latency.
    drawSolvedOverlay();
}

static void matrixTick() {
    uint8_t trl = RAIN_TRL[clusterLevel];
    gfx->setTextSize(1);

    for (int i = 0; i < RAIN_COLS; i++) {
        if (!rainOn[i]) continue;
        int x  = i * RAIN_CW;
        int hy = (int)rainHead[i];

        // Erase one row below the trail
        int ey = hy - (int)trl - 1;
        if (ey >= 0 && ey < RAIN_ROWS) {
            int py = ey * RAIN_CH;
            if (!inOverlay(x, py))
                gfx->fillRect(x, py, RAIN_CW, RAIN_CH, COL_BG);
        }

        // Draw trail (dim → bright toward head)
        for (int t = (int)trl; t >= 1; t--) {
            int ty = hy - t;
            if (ty < 0 || ty >= RAIN_ROWS) continue;
            int py = ty * RAIN_CH;
            if (inOverlay(x, py)) continue;
            uint16_t col = (t == 1) ? COL_RBODY : COL_RDIM;
            gfx->setTextColor(col, COL_BG);
            gfx->setCursor(x, py);
            gfx->print(hexChars[rand() % 16]);
        }

        // Draw bright head
        if (hy >= 0 && hy < RAIN_ROWS) {
            int py = hy * RAIN_CH;
            if (!inOverlay(x, py)) {
                gfx->setTextColor(COL_RHEAD, COL_BG);
                gfx->setCursor(x, py);
                gfx->print(hexChars[rand() % 16]);
            }
        }

        // Advance head
        rainHead[i] += rainSpd[i];
        if (rainHead[i] >= RAIN_ROWS + trl + 2) {
            rainHead[i] = -(float)(trl + 1) - (float)(rand() % RAIN_ROWS);
            float rng   = RAIN_SMAX[clusterLevel] - RAIN_SMIN[clusterLevel];
            rainSpd[i]  = RAIN_SMIN[clusterLevel] + rng * (rand() % 100) / 100.0f;
        }
    }

    // Redraw overlay every 5 frames so rain doesn't permanently overwrite it
    if (++matrixFrame % 5 == 0) drawSolvedOverlay();
}

// ── Setup ─────────────────────────────────────────────────────────────────────
void setup() {
    Serial.begin(115200);
    delay(200);
    Serial.println("\n[CC] HashCYD 2.0 Command Node booting...");

    pinMode(TFT_BL, OUTPUT);
    digitalWrite(TFT_BL, HIGH);
    gfx->begin();
    gfx->invertDisplay(true);   // inverted panel variant
    gfx->fillScreen(COL_BG);
    gfx->setTextColor(RGB(0,200,220), COL_BG);
    gfx->setTextSize(2);
    gfx->setCursor(40, 100);
    gfx->print("HashCYD 2.0");
    gfx->setTextSize(1);
    gfx->setCursor(60, 125);
    gfx->print("Command Node starting...");

    touchSPI.begin(TOUCH_CLK, TOUCH_MISO, TOUCH_MOSI, TOUCH_CS);
    touch.begin(touchSPI);

    WiFi.mode(WIFI_AP);
    WiFi.softAPConfig(
        IPAddress(192,168,5,1),
        IPAddress(192,168,5,1),
        IPAddress(255,255,255,0));
    WiFi.softAP(AP_SSID, AP_PASS, AP_CHANNEL, 0, 10);  // max 10 stations
    esp_wifi_set_ps(WIFI_PS_NONE);

    server.on("/register",        HTTP_POST, handleRegister);
    server.on("/task",            HTTP_GET,  handleTask);
    server.on("/result",          HTTP_POST, handleResult);
    server.on("/upload_wordlist", HTTP_POST, handleUploadWordlist);
    server.on("/register_target", HTTP_POST, handleRegisterTarget);
    server.begin();

    enablePromisc();
    Serial.println("[CC] Sniffer active — hunting for HashTarget beacon...");

    memset(histPkts,   0, sizeof(histPkts));
    memset(histRSSI,   0, sizeof(histRSSI));
    memset(histTarget, 0, sizeof(histTarget));
    lastSecTick = millis();
    needFullRedraw = true;
}

// ── Loop ──────────────────────────────────────────────────────────────────────
void loop() {
    server.handleClient();
    unsigned long now = millis();

    // Per-second history tick
    if (now - lastSecTick >= 1000) {
        lastSecTick += 1000;
        pushHistory();
        if (phase != PH_SOLVED) lastRedraw = 0;
    }

    // Process pending target MAC from ISR
    if (!targetKnown && pendingMACValid) {
        uint8_t tmp[6];
        portENTER_CRITICAL(&sniffMux);
        memcpy(tmp, pendingMAC, 6);
        pendingMACValid = false;
        portEXIT_CRITICAL(&sniffMux);
        memcpy(targetMAC, tmp, 6);
        targetKnown = true;
        snprintf(targetMACStr, sizeof(targetMACStr),
                 "%02x:%02x:%02x:%02x:%02x:%02x",
                 tmp[0],tmp[1],tmp[2],tmp[3],tmp[4],tmp[5]);
        phase = PH_LOCKED;
        Serial.printf("[CC] Target locked: %s\n", targetMACStr);
        needFullRedraw = true;
    }

    // Process pending hash from ISR (SHA1 mode)
    if (targetKnown && pendingHashValid) {
        char tmpHash[41];
        uint8_t tmpLevel;
        portENTER_CRITICAL(&sniffMux);
        memcpy(tmpHash, pendingHashBuf, 41);
        tmpLevel = pendingLevel;
        pendingHashValid = false;
        portEXIT_CRITICAL(&sniffMux);
        if (strcmp(tmpHash, challengeHash) != 0 && phase == PH_LOCKED) {
            clusterMode  = CM_SHA1;
            clusterLevel = (tmpLevel <= MAX_LEVEL) ? tmpLevel : MAX_LEVEL;
            memcpy(challengeHash, tmpHash, 41);
            for (int i = 0; i < MAX_WORKERS; i++)
                if (workers[i].active) workers[i].wstate = Worker::IDLE;
            buildChunks();
            phase = PH_RUNNING; clusterStart = millis();
            foundValue = 0; foundByWorker = -1;
            Serial.printf("[CC] SHA1 L%d  hash: %s\n", clusterLevel, challengeHash);
            needFullRedraw = true;
        }
    }

    // Process pending PMKID from ISR (PMKID mode)
    if (targetKnown && pendingPMKIDValid) {
        uint8_t  tmpPMKID[16], tmpClientMAC[6], tmpLevel;
        char     tmpSSID[33];
        portENTER_CRITICAL(&sniffMux);
        memcpy(tmpPMKID,     pendingPMKIDBuf,     16);
        memcpy(tmpClientMAC, pendingClientMACBuf,  6);
        memcpy(tmpSSID,      pendingPMKIDSsid,    33);
        tmpLevel = pendingPMKIDLevel;
        pendingPMKIDValid = false;
        portEXIT_CRITICAL(&sniffMux);
        // Build hex string of PMKID for comparison and display
        char newHex[33];
        for (int i = 0; i < 16; i++) snprintf(newHex + i*2, 3, "%02x", tmpPMKID[i]);
        newHex[32] = '\0';
        if (strcmp(newHex, challengeHash) != 0 && phase == PH_LOCKED) {
            clusterMode  = CM_PMKID;
            clusterLevel = (tmpLevel <= MAX_LEVEL) ? tmpLevel : MAX_LEVEL;
            memcpy(challengeHash, newHex, 33);
            // Store details for /task responses
            strlcpy(challengeSSID, tmpSSID, sizeof(challengeSSID));
            snprintf(challengeClientMACStr, sizeof(challengeClientMACStr),
                     "%02x:%02x:%02x:%02x:%02x:%02x",
                     tmpClientMAC[0],tmpClientMAC[1],tmpClientMAC[2],
                     tmpClientMAC[3],tmpClientMAC[4],tmpClientMAC[5]);
            snprintf(challengeAPMACStr, sizeof(challengeAPMACStr),
                     "%02x:%02x:%02x:%02x:%02x:%02x",
                     targetMAC[0],targetMAC[1],targetMAC[2],
                     targetMAC[3],targetMAC[4],targetMAC[5]);
            for (int i = 0; i < MAX_WORKERS; i++)
                if (workers[i].active) workers[i].wstate = Worker::IDLE;
            buildChunks();
            phase = PH_RUNNING; clusterStart = millis();
            foundValue = 0; foundByWorker = -1; foundPassphrase[0] = '\0';
            Serial.printf("[CC] PMKID L%d  ssid=%s  pmkid=%s\n",
                          clusterLevel, challengeSSID, challengeHash);
            needFullRedraw = true;
        }
    }

    // ── Matrix rain when SOLVED ───────────────────────────────────────────────
    if (phase == PH_SOLVED) {
        if (prevPhase != PH_SOLVED) {
            matrixShowStart = now;   // capture BEFORE initMatrix (display ops advance millis())
            advanceSent     = false;
            solvedCount++;
            initMatrix();
        }
        // Signal TargetNode to generate next-level challenge (once per solve)
        if (!advanceSent && targetNodeURL[0]) {
            HTTPClient http;
            http.begin(targetNodeURL);
            http.addHeader("Content-Type", "application/json");
            http.POST("{\"advance\":true}");
            http.end();
            advanceSent = true;
            Serial.printf("[CC] Sent /advance to TargetNode  solved=%d\n", solvedCount);
        }
        if (now - matrixMs >= MATRIX_MS) {
            matrixMs = now;
            matrixTick();
        }
        // Auto-dismiss after 30s, or tap to dismiss early
        bool timeout = (now - matrixShowStart >= MATRIX_SHOW_MS);
        if (timeout) {
            clusterReset();
        } else if (touch.tirqTouched() && touch.touched()) {
            touch.getPoint();
            if (now - touchDebounce > 1200) {
                touchDebounce = now;
                clusterReset();
            }
        }
        prevPhase = phase;
        return;
    }
    prevPhase = phase;

    // ── Normal touch (reset) ──────────────────────────────────────────────────
    if (touch.tirqTouched() && touch.touched()) {
        touch.getPoint();
        if (now - touchDebounce > 1200) {
            touchDebounce = now;
            Serial.println("[CC] Touch — reset");
            clusterReset();
        }
    }

    // ── Normal display update ─────────────────────────────────────────────────
    if (needFullRedraw || now - lastRedraw >= 500) {
        lastRedraw = now;
        if (needFullRedraw) fullRedraw();
        else {
            drawHeader();
            drawBarChart();
            drawDotChart();
            drawTargetStrip();
            for (int i = 0; i < MAX_WORKERS; i++) drawWorkerRow(i);
            drawStats();
        }
    }
}
