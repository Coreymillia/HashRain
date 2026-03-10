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
static char          targetHash[42];   // 40-char hex SHA1 + null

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
                StaticJsonDocument<256> doc;
                if (deserializeJson(doc, resp)) break;

                if (doc["done"].as<bool>()) {
                    Serial.println("[WORKER] Cluster done — going idle");
                    state = WS_DONE;
                    ledSet(false);
                    break;
                }

                chunkStart = doc["start"].as<uint32_t>();
                chunkEnd   = doc["end"].as<uint32_t>();
                strlcpy(targetHash, doc["target_hash"] | "", sizeof(targetHash));
                Serial.printf("[WORKER] Chunk %u–%u  target=%s\n", chunkStart, chunkEnd, targetHash);
                state = WS_WORKING;

            } else if (code == 404) {
                // Command Node was reset — re-register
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
            char hash[42];

            for (uint32_t n = chunkStart; n <= chunkEnd; n++) {
                sha1Hex(n, hash);

                if (strcmp(hash, targetHash) == 0) {
                    Serial.printf("[WORKER] FOUND! value=%u  hash=%s\n", n, hash);
                    char body[80];
                    snprintf(body, sizeof(body),
                             "{\"worker_id\":%d,\"found\":true,\"value\":%u}", workerID, n);
                    String resp;
                    httpPOST("/result", body, resp);
                    state = WS_DONE;
                    ledSet(true);
                    return;
                }

                // Yield every 512 iterations to keep WiFi stack healthy
                if ((n & 0x1FF) == 0) {
                    delay(1);
                    if (WiFi.status() != WL_CONNECTED) {
                        Serial.println("[WORKER] WiFi lost mid-chunk — reconnecting");
                        state      = WS_CONNECTING;
                        lastAction = millis();
                        WiFi.begin(AP_SSID, AP_PASS);
                        return;
                    }
                }
            }

            // Chunk exhausted, no match
            Serial.printf("[WORKER] Chunk %u–%u done — no match\n", chunkStart, chunkEnd);
            char body[64];
            snprintf(body, sizeof(body),
                     "{\"worker_id\":%d,\"found\":false,\"value\":0}", workerID);
            String resp;
            int code = httpPOST("/result", body, resp);
            if (code == 404) {
                // Cluster reset mid-work
                workerID = -1;
                state    = WS_REGISTERING;
            } else {
                state = WS_FETCHING;
            }
            lastAction = millis();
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
