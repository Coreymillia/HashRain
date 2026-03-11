/*
 * HashCYD 2.0 — Worker Node (C3)
 *
 * Hardware  : ESP32-C3 DevKitM-1
 *             Onboard LED = GPIO 8, active-LOW
 *
 * Behaviour :
 *   1. Connect to "HashCluster" WiFi AP
 *   2. Register with Command Node → receive worker_id
 *   3. Fetch a chunk (GET /task) → {start, end, target_hash}
 *   4. SHA1-brute-force every number in [start, end]
 *   5. POST /result with {worker_id, found, value}
 *   6. Repeat until cluster is done
 *
 * LED state :
 *   Fast blink  — connecting / registering
 *   Slow blink  — idle / fetching next chunk
 *   Solid ON    — actively hashing
 *   Solid OFF   — cluster solved or exhausted
 *
 * Re-registers automatically if the Command Node resets (404 on /task).
 */

#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include "mbedtls/sha1.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/md.h"

// ── Network ───────────────────────────────────────────────────────────────────
#define AP_SSID  "HashCluster"
#define AP_PASS  "cluster123"
#define CC_IP    "192.168.5.1"
#define CC_PORT  80

// ── LED (GPIO8 active-LOW on C3 DevKitM-1) ───────────────────────────────────
#define LED_PIN  8
#define LED_ON   LOW
#define LED_OFF  HIGH

// ── Timing ────────────────────────────────────────────────────────────────────
#define RECONNECT_MS   5000UL
#define RETRY_MS       2000UL
#define BLINK_FAST_MS   150UL
#define BLINK_SLOW_MS   600UL

// ── Worker state machine ──────────────────────────────────────────────────────
enum WorkerState { WS_CONNECTING, WS_REGISTERING, WS_FETCHING, WS_WORKING, WS_DONE };

static WorkerState   state       = WS_CONNECTING;
static int           workerID    = -1;
static uint32_t      chunkStart  = 0;
static uint32_t      chunkEnd    = 0;
static char          targetHash[42];   // SHA1 hex (40) or PMKID hex (32)

// Task mode
enum TaskMode { TM_SHA1, TM_PMKID };
static TaskMode      taskMode    = TM_SHA1;
// PMKID task fields
static char          pmkidSSID[33]      = "";
static char          pmkidAPMac[18]     = "";
static char          pmkidClientMac[18] = "";
static char          pmkidTarget[33]    = "";  // 32-char hex of 16-byte PMKID
// Custom words delivered inline in task (used when CommandNode has a custom wordlist)
#define MAX_CHUNK_WORDS 12
static bool          useCustomWords   = false;
static int           customWordCount  = 0;
static char          customWords[MAX_CHUNK_WORDS][33];

// ── Wordlist — MUST be identical to TargetNode ────────────────────────────────
static const char* const WORDLIST[300] = {
    /* 0-49 : PMKID level-0 pool */
    "password","123456","password1","12345678","qwerty","abc123","monkey",
    "1234567","letmein","dragon","111111","baseball","iloveyou","master",
    "sunshine","shadow","princess","welcome","computer","football",
    "batman","superman","trustno1","ranger","mustang","michael","jessica",
    "charlie","cheese","hunter","jordan","buster","secret","butter",
    "hockey","george","daniel","andrew","summer","joshua","winter",
    "thomas","purple","orange","coffee","flower","guitar","soccer","tennis",
    "admin",
    /* 50-99 : PMKID level-1 pool */
    "hello","testing","killer","cowboys","raiders","eagles","tigers",
    "pirates","wizard","ninja","merlin","robert","silver","golden",
    "driver","united","packers","vikings","broncos","steelers","yankees",
    "monkey1","turkey","magnum","dragon1","iloveyou1","password2","pass",
    "guest","login","user","root","testtest","demo","admin123",
    "password123","qwerty123","football1","michael1","jessica1","jennifer",
    "corvette","thunder","america","freedom","liberty","justice",
    "diamond","crystal","bronze",
    /* 100-149 : PMKID level-2 pool */
    "network","server","router","switch","gateway","packet","signal",
    "cipher","hacker","matrix","system","kernel","thread","socket",
    "python","java123","linux","windows","android","laptop","tablet",
    "cloud","email","github","gitlab","docker","mysql","mongodb",
    "nginx","apache","ubuntu","debian","centos","fedora","morning",
    "evening","sunday","monday","january","december","birthday","holiday",
    "weekend","christmas","swimming","running","cycling","fishing",
    "hiking","camping",
    /* 150-199 : PMKID level-3 pool */
    "cooking","reading","writing","drawing","painting","violin","trumpet",
    "boxing","karate","william","richard","charles","edward","arthur",
    "walter","phoenix","warrior","shadow1","ghost","phantom","spirit",
    "legend","galaxy","cosmos","nebula","horizon","sunrise","sunset",
    "rainbow","lightning","tornado","cyclone","typhoon","tsunami",
    "volcano","mountain","valley","desert","forest","jungle","river",
    "ocean","beach","island","harbor","castle","palace","temple",
    "church","school",
    /* 200-249 : PMKID level-4 pool */
    "college","office","project","mission","captain","colonel","general",
    "admiral","pilot","mechanic","engineer","manager","director",
    "president","einstein","newton","darwin","galileo","tesla","edison",
    "feynman","hawking","turing","curie","venus","mars","saturn",
    "jupiter","neptune","mercury","apollo","aurora","eclipse","comet",
    "falcon","condor","hawk","raven","tiger","panther","cheetah",
    "jaguar","leopard","cougar","dolphin","shark","whale","cobra",
    "viper","mamba",
    /* 250-299 : PMKID level-5 pool */
    "cellar","anchor","bottle","candle","dagger","empire","frozen",
    "goblin","herald","inferno","jester","knight","lancer","mermaid",
    "nimbus","oracle","pilgrim","quarry","rescue","summit","tundra",
    "umbra","vortex","walrus","xenon","zephyr","abacus","beacon",
    "cipher1","delta","enigma","fusion","glacier","igloo","kelvin",
    "labyrinth","meteor","nexus","prism","quantum","radius","spiral",
    "torque","vector","warden","zenith","alpha","bravo","echo","foxtrot"
};

static unsigned long lastAction  = 0;
static unsigned long ledLast     = 0;
static bool          ledState    = false;

// ── LED helpers ───────────────────────────────────────────────────────────────
static void ledSet(bool on) {
    digitalWrite(LED_PIN, on ? LED_ON : LED_OFF);
    ledState = on;
}

static void ledBlink(unsigned long interval) {
    if (millis() - ledLast >= interval) {
        ledLast = millis();
        ledSet(!ledState);
    }
}

// ── SHA1 of the decimal string of n ──────────────────────────────────────────
static void sha1Hex(uint32_t n, char* out41) {
    char buf[12];
    snprintf(buf, sizeof(buf), "%u", n);
    uint8_t digest[20];
    mbedtls_sha1((const uint8_t*)buf, strlen(buf), digest);
    for (int i = 0; i < 20; i++) snprintf(out41 + i * 2, 3, "%02x", digest[i]);
}

// ── PMKID computation ─────────────────────────────────────────────────────────
// Parses colon-separated hex MAC string into 6-byte array.
static void parseMACStr(const char* macStr, uint8_t* out6) {
    unsigned int b[6] = {0,0,0,0,0,0};
    sscanf(macStr, "%02x:%02x:%02x:%02x:%02x:%02x",
           &b[0],&b[1],&b[2],&b[3],&b[4],&b[5]);
    for (int i = 0; i < 6; i++) out6[i] = (uint8_t)b[i];
}

// Computes PMKID into pmkid_out (16 bytes). Returns 0 on success.
static int computePMKID(const char* passphrase, const char* ssid,
                        const uint8_t* ap_mac, const uint8_t* client_mac,
                        uint8_t* pmkid_out) {
    uint8_t pmk[32];
    mbedtls_md_context_t ctx;
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, info, 1);
    int ret = mbedtls_pkcs5_pbkdf2_hmac(&ctx,
        (const uint8_t*)passphrase, strlen(passphrase),
        (const uint8_t*)ssid,       strlen(ssid),
        4096, 32, pmk);
    mbedtls_md_free(&ctx);
    if (ret != 0) return ret;
    uint8_t data[20];
    memcpy(data,      "PMK Name", 8);
    memcpy(data +  8, ap_mac,     6);
    memcpy(data + 14, client_mac, 6);
    uint8_t hmac_out[20];
    mbedtls_md_hmac(info, pmk, 32, data, 20, hmac_out);
    memcpy(pmkid_out, hmac_out, 16);
    return 0;
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────
static String ccURL(const char* path) {
    char url[80];
    snprintf(url, sizeof(url), "http://%s:%d%s", CC_IP, CC_PORT, path);
    return String(url);
}

// Returns HTTP response code; body written to 'response' on 200.
static int httpPOST(const char* path, const char* body, String& response) {
    HTTPClient http;
    http.begin(ccURL(path));
    http.addHeader("Content-Type", "application/json");
    int code = http.POST(body);
    if (code == 200) response = http.getString();
    http.end();
    return code;
}

// Returns HTTP response code; body written to 'response' on 200.
static int httpGET(const char* path, String& response) {
    HTTPClient http;
    char url[96];
    snprintf(url, sizeof(url), "http://%s:%d%s?worker_id=%d", CC_IP, CC_PORT, path, workerID);
    http.begin(url);
    int code = http.GET();
    if (code == 200) response = http.getString();
    http.end();
    return code;
}

// ── Setup ─────────────────────────────────────────────────────────────────────
void setup() {
    Serial.begin(115200);
    pinMode(LED_PIN, OUTPUT);
    ledSet(false);
    delay(200);
    Serial.println("\n[WORKER] HashCYD 2.0 Worker Node starting...");
    WiFi.mode(WIFI_STA);
    WiFi.begin(AP_SSID, AP_PASS);
    Serial.printf("[WORKER] Connecting to %s...\n", AP_SSID);
    lastAction = millis();
}

// ── Loop ──────────────────────────────────────────────────────────────────────
void loop() {
    unsigned long now = millis();

    switch (state) {

        // ── Connect to AP ──────────────────────────────────────────────────
        case WS_CONNECTING:
            ledBlink(BLINK_FAST_MS);
            if (WiFi.status() == WL_CONNECTED) {
                Serial.printf("[WORKER] Connected  IP=%s\n", WiFi.localIP().toString().c_str());
                state      = WS_REGISTERING;
                lastAction = now;
            } else if (now - lastAction >= RECONNECT_MS) {
                lastAction = now;
                WiFi.disconnect();
                delay(100);
                WiFi.begin(AP_SSID, AP_PASS);
                Serial.println("[WORKER] Retrying WiFi...");
            }
            break;

        // ── Register with Command Node ─────────────────────────────────────
        case WS_REGISTERING: {
            ledBlink(BLINK_FAST_MS);
            if (now - lastAction < 1000) break;   // brief settle delay
            lastAction = now;

            char body[48];
            snprintf(body, sizeof(body), "{\"ip\":\"%s\"}", WiFi.localIP().toString().c_str());
            String resp;
            int code = httpPOST("/register", body, resp);
            if (code == 200) {
                StaticJsonDocument<128> doc;
                if (!deserializeJson(doc, resp) && doc.containsKey("worker_id")) {
                    workerID = doc["worker_id"].as<int>();
                    Serial.printf("[WORKER] Registered as W%d\n", workerID);
                    state = WS_FETCHING;
                } else {
                    Serial.println("[WORKER] Bad register response — retrying");
                }
            } else {
                Serial.printf("[WORKER] /register returned %d — retrying\n", code);
            }
            break;
        }

        // ── Fetch a work chunk ─────────────────────────────────────────────
        case WS_FETCHING: {
            ledBlink(BLINK_SLOW_MS);
            if (now - lastAction < RETRY_MS) break;
            lastAction = now;

            String resp;
            int code = httpGET("/task", resp);

            if (code == 200) {
                StaticJsonDocument<768> doc;
                if (deserializeJson(doc, resp)) break;

                if (doc["done"].as<bool>()) {
                    Serial.println("[WORKER] Cluster done — going idle");
                    state = WS_DONE;
                    ledSet(false);
                    break;
                }

                chunkStart = doc["start"].as<uint32_t>();
                chunkEnd   = doc["end"].as<uint32_t>();

                const char* mode = doc["mode"] | "sha1";
                if (strcmp(mode, "pmkid") == 0) {
                    taskMode = TM_PMKID;
                    strlcpy(pmkidSSID,      doc["ssid"]         | "", sizeof(pmkidSSID));
                    strlcpy(pmkidAPMac,     doc["ap_mac"]        | "", sizeof(pmkidAPMac));
                    strlcpy(pmkidClientMac, doc["client_mac"]    | "", sizeof(pmkidClientMac));
                    strlcpy(pmkidTarget,    doc["target_pmkid"]  | "", sizeof(pmkidTarget));
                    // Parse optional inline words array (custom wordlist mode)
                    JsonArray wordsArr = doc["words"].as<JsonArray>();
                    if (!wordsArr.isNull() && wordsArr.size() > 0) {
                        useCustomWords  = true;
                        customWordCount = 0;
                        for (JsonVariant wv : wordsArr) {
                            if (customWordCount >= MAX_CHUNK_WORDS) break;
                            strlcpy(customWords[customWordCount],
                                    wv.as<const char*>(), sizeof(customWords[0]));
                            customWordCount++;
                        }
                    } else {
                        useCustomWords = false;
                    }
                    Serial.printf("[WORKER] PMKID chunk %u-%u  ssid=%s  custom=%d\n",
                                  chunkStart, chunkEnd, pmkidSSID, useCustomWords);
                } else {
                    taskMode = TM_SHA1;
                    strlcpy(targetHash, doc["target_hash"] | "", sizeof(targetHash));
                    Serial.printf("[WORKER] SHA1 chunk %u-%u  target=%s\n",
                                  chunkStart, chunkEnd, targetHash);
                }
                state = WS_WORKING;

            } else if (code == 404) {
                Serial.println("[WORKER] 404 on /task — Command Node reset? Re-registering...");
                workerID = -1;
                state    = WS_REGISTERING;
                lastAction = now;
            } else {
                Serial.printf("[WORKER] /task returned %d — retrying\n", code);
            }
            break;
        }

        // ── Hash the chunk ────────────────────────────────────────────────
        case WS_WORKING: {
            ledSet(true);

            if (taskMode == TM_SHA1) {
                // ── SHA1 brute-force ──────────────────────────────────────
                char hash[42];
                for (uint32_t n = chunkStart; n <= chunkEnd; n++) {
                    sha1Hex(n, hash);
                    if (strcmp(hash, targetHash) == 0) {
                        Serial.printf("[WORKER] SHA1 FOUND! value=%u\n", n);
                        char body[80];
                        snprintf(body, sizeof(body),
                                 "{\"worker_id\":%d,\"found\":true,\"value\":%u}",
                                 workerID, n);
                        String resp;
                        httpPOST("/result", body, resp);
                        state = WS_DONE; ledSet(true); return;
                    }
                    if ((n & 0x1FF) == 0) {
                        delay(1);
                        if (WiFi.status() != WL_CONNECTED) {
                            Serial.println("[WORKER] WiFi lost — reconnecting");
                            state = WS_CONNECTING; lastAction = millis();
                            WiFi.begin(AP_SSID, AP_PASS); return;
                        }
                    }
                }
                // Chunk exhausted
                char body[64];
                snprintf(body, sizeof(body),
                         "{\"worker_id\":%d,\"found\":false,\"value\":0}", workerID);
                String resp;
                int code = httpPOST("/result", body, resp);
                if (code == 404) { workerID = -1; state = WS_REGISTERING; }
                else              { state = WS_FETCHING; }
                lastAction = millis();

            } else {
                // ── PMKID passphrase recovery ─────────────────────────────
                // Parse AP MAC and client MAC once before the loop
                uint8_t apMAC[6], clientMAC[6];
                parseMACStr(pmkidAPMac,     apMAC);
                parseMACStr(pmkidClientMac, clientMAC);

                // Convert hex target PMKID to bytes for fast memcmp
                uint8_t targetBytes[16];
                for (int i = 0; i < 16; i++) {
                    unsigned int b = 0;
                    sscanf(pmkidTarget + i*2, "%02x", &b);
                    targetBytes[i] = (uint8_t)b;
                }

                for (uint32_t idx = chunkStart; idx <= chunkEnd; idx++) {
                    const char* passphrase;
                    if (useCustomWords) {
                        uint32_t localIdx = idx - chunkStart;
                        if (localIdx >= (uint32_t)customWordCount) break;
                        passphrase = customWords[localIdx];
                    } else {
                        if (idx >= 300) break;  // hardcoded wordlist bounds guard
                        passphrase = WORDLIST[idx];
                    }
                    uint8_t pmkid[16];
                    computePMKID(passphrase, pmkidSSID, apMAC, clientMAC, pmkid);

                    if (memcmp(pmkid, targetBytes, 16) == 0) {
                        Serial.printf("[WORKER] PMKID FOUND! idx=%u pass=%s\n",
                                      idx, passphrase);
                        char body[128];
                        snprintf(body, sizeof(body),
                                 "{\"worker_id\":%d,\"found\":true,"
                                 "\"value\":%u,\"passphrase\":\"%s\"}",
                                 workerID, idx, passphrase);
                        String resp;
                        httpPOST("/result", body, resp);
                        state = WS_DONE; ledSet(true); return;
                    }
                    // Yield briefly — PBKDF2 is slow enough that WiFi stack stays healthy
                    delay(2);
                    if (WiFi.status() != WL_CONNECTED) {
                        Serial.println("[WORKER] WiFi lost mid-PMKID — reconnecting");
                        state = WS_CONNECTING; lastAction = millis();
                        WiFi.begin(AP_SSID, AP_PASS); return;
                    }
                }
                // Chunk exhausted
                char body[64];
                snprintf(body, sizeof(body),
                         "{\"worker_id\":%d,\"found\":false,\"value\":0}", workerID);
                String resp;
                int code = httpPOST("/result", body, resp);
                if (code == 404) { workerID = -1; state = WS_REGISTERING; }
                else              { state = WS_FETCHING; }
                lastAction = millis();
            }
            break;
        }

        // ── Cluster finished ──────────────────────────────────────────────
        case WS_DONE:
            ledSet(true);
            delay(5000);
            // Re-enter fetch loop — handles Command Node generating a new challenge
            Serial.println("[WORKER] Checking for new challenge...");
            state      = WS_FETCHING;
            lastAction = millis();
            break;
    }
}
