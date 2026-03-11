# HashRain

> *A distributed hash-cracking game cluster built on ESP32 hardware.*

![CommandNode running](IMG_20260310_160646.jpg)
![TargetNode broadcasting](IMG_20260310_160913.jpg)

---

## What Is This?

HashRain is a self-contained distributed computing game that runs entirely on cheap ESP32 hardware — no PC required. A **TargetNode** broadcasts an encoded challenge over WiFi. A **CommandNode** sniffs the beacon, extracts the challenge, and splits the search space across any number of **WorkerC3** nodes that race to crack it. When the answer is found, a matrix rain victory screen erupts on the CommandNode and the system automatically escalates to a harder level.

Two challenge types are built in:

- **SHA1 mode (L0–L5)** — workers brute-force a random integer whose SHA1 hash was embedded in the beacon. Fast, satisfying, hardware-accelerated.
- **WPA2 PMKID mode (L6–L11)** — the TargetNode picks a passphrase from a shared wordlist, derives a real WPA2 PMKID using PBKDF2-HMAC-SHA1, and broadcasts it. Workers recover the passphrase the same way `hashcat` would — just much slower and on a $3 chip.

It's part hacker demo, part game, part distributed systems experiment — all running on $10 boards.

---

## Hardware

| Role | Board | Display |
|---|---|---|
| **CommandNode** | ESP32-2432S028R (CYD) | ILI9341 320×240 TFT (landscape) |
| **TargetNode** | ESP32-2432S028R (CYD) | ILI9341 320×240 TFT (landscape) |
| **WorkerC3** | ESP32-C3 DevKit | None |

**CYD** = "Cheap Yellow Display" — an ESP32 with a built-in 2.8" TFT and XPT2046 touch controller, available for ~$10.

Inverted display variants (`InvertedCommandNode`, `InvertedTargetNode`) are included for CYD boards with a different panel polarization. They are fully in sync with the main variants — the only code difference is `gfx->invertDisplay(true)` in setup.

---

## How It Works

### SHA1 Mode (Levels 0–5)

#### 1 — TargetNode broadcasts a challenge
The TargetNode picks a random integer within a level-defined search space and computes its SHA1 hash. It embeds the hash + current level into every WiFi beacon frame using a custom **Vendor Information Element** (OUI `48:54:00`, type `0x01`). The display shows animated equalizer bars, a scrolling pulse wave, and the live hash ticker.

#### 2 — CommandNode sniffs and locks
The CommandNode runs its own WiFi AP (`HashCluster`) for workers while simultaneously running the WiFi radio in promiscuous mode on channel 6. When it detects a beacon from a `HashTarget` SSID, it locks onto that MAC address and extracts the hash + level from the vendor IE.

#### 3 — Workers crack in parallel
ESP32-C3 worker nodes connect to `HashCluster`, register, and receive work chunks via HTTP. Each worker brute-forces its assigned integer range — computing SHA1 of every integer and comparing to the target hash. The hardware SHA1 accelerator on the C3 makes this fast. Results are POSTed back. Up to **9 workers** can connect simultaneously.

#### 4 — Victory: matrix rain
When a worker finds the matching value, the CommandNode enters `PH_SOLVED`. A matrix rain animation fills the screen — intensity scales with level. The overlay shows what was cracked, which worker found it, and a 30-second countdown before the system auto-advances.

---

### WPA2 PMKID Mode (Levels 6–11)

#### How the PMKID is computed
```
PMK   = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)
PMKID = HMAC-SHA1(PMK, "PMK Name" || AP_MAC || STA_MAC)[0:16]
```
This is the real WPA2 PMKID formula — identical to what `hashcat -m 22000` attacks.

#### 1 — TargetNode picks a passphrase and derives the PMKID
The TargetNode selects a passphrase at random from a shared 300-word list (ordered most-common first). It derives the PMK via PBKDF2 and computes the PMKID using its own AP MAC and a randomly generated fake client MAC. The PMKID (16 bytes) + client MAC are broadcast in a new vendor IE type `0x02`. **The passphrase is never displayed** — that's the challenge.

#### 2 — CommandNode extracts and distributes word-index chunks
The sniffer ISR detects the `0x02` vendor IE type, extracts the client MAC, PMKID bytes, and SSID. The CommandNode distributes chunks of **10 word indices** to workers, along with the AP MAC, client MAC, SSID, and target PMKID hex.

If a **custom wordlist** has been uploaded (see below), the CommandNode embeds the actual words inline in each task response — workers use those directly instead of looking up by index.

#### 3 — Workers try each passphrase
For each word in their assigned range, workers recompute the full PBKDF2 key derivation + HMAC-SHA1 and compare the result to the target PMKID. When a match is found, the worker reports the passphrase back. The CommandNode displays it on the solved overlay.

> **Performance note:** PBKDF2 with 4096 iterations is intentionally slow — that's the point of it in WPA2. Expect ~1–8 seconds per candidate on an ESP32-C3 depending on passphrase length. A 50-word Level-6 pool with 4 workers takes a few minutes at most.

---

## Level System

### SHA1 Levels (L0–L5)

| Level | Search Space | Chunk Size | ~Time (2x C3) |
|---|---|---|---|
| L0 | 0 - 9,999 | 100 | < 1 second |
| L1 | 0 - 99,999 | 1,000 | seconds |
| L2 | 0 - 999,999 | 10,000 | seconds |
| L3 | 0 - 9,999,999 | 100,000 | < 1 minute |
| L4 | 0 - 99,999,999 | 1,000,000 | minutes |
| L5 | 0 - 999,999,999 | 10,000,000 | 10-90 minutes |

### PMKID Levels (L6–L11)

| Level | Word Pool | Chunk Size | ~Time (4x C3) |
|---|---|---|---|
| L6  | 50 words  | 10 | 1-5 minutes |
| L7  | 100 words | 10 | 2-10 minutes |
| L8  | 150 words | 10 | 3-15 minutes |
| L9  | 200 words | 10 | 5-20 minutes |
| L10 | 250 words | 10 | 6-25 minutes |
| L11 | 300 words | 10 | 8-30 minutes |

Levels advance automatically after each solve. Tap the TargetNode display to manually advance. After L11 the cycle wraps back to L0.

---

## Firmware Directory

```
HashCYD2.0/
├── CommandNode/          # CYD — sniffer, work distributor, matrix rain
├── TargetNode/           # CYD — challenge broadcaster, animated display
├── WorkerC3node/         # ESP32-C3 — SHA1 + PMKID cracker
├── InvertedCommandNode/  # CommandNode for inverted-panel CYD boards
└── InvertedTargetNode/   # TargetNode for inverted-panel CYD boards
```

All firmware built with [PlatformIO](https://platformio.org/).

---

## Building & Flashing

**Requirements:**
- PlatformIO CLI or VS Code PlatformIO extension
- `GFX Library for Arduino` — pinned to exactly `@1.4.7` (newer versions require a HAL header not present in the current framework)

```bash
# Build and flash CommandNode (adjust port)
cd CommandNode && pio run --target upload --upload-port /dev/ttyUSB0

# Build and flash TargetNode
cd TargetNode && pio run --target upload --upload-port /dev/ttyUSB0

# Build and flash a worker
cd WorkerC3node && pio run --target upload --upload-port /dev/ttyUSB0
```

Use `InvertedCommandNode` / `InvertedTargetNode` instead of the base variants if your CYD panel shows washed-out colours with the defaults.

---

## Network Layout

```
[ TargetNode ]
  └─ SoftAP: "HashTarget" (ch6)   ← broadcasts beacon vendor IE (SHA1 or PMKID)
  └─ STA: connects to "HashCluster" → registers IP with CommandNode

[ CommandNode ]
  └─ SoftAP: "HashCluster" (ch6, 192.168.5.1)  ← workers + TargetNode connect here
  └─ Promiscuous on ch6  ← sniffs HashTarget beacons (VIE type 0x01 / 0x02)
  └─ HTTP :80  (see API below)

[ WorkerC3 x N ]
  └─ STA: connects to "HashCluster"
  └─ HTTP client → GET /task, POST /result
```

**Default credentials:** SSID `HashCluster` / password `cluster123`

### HTTP API (CommandNode)

| Method | Path | Description |
|---|---|---|
| `POST` | `/register` | Worker self-registers, receives a worker ID |
| `GET`  | `/task` | Worker fetches next chunk (`mode: sha1` or `pmkid`) |
| `POST` | `/result` | Worker reports found value or passphrase |
| `POST` | `/register_target` | TargetNode registers its IP for auto-advance |
| `POST` | `/upload_wordlist` | Upload a custom wordlist (plain text, one word per line, max 500 words x 32 chars) |

#### Custom Wordlist Upload
When a custom wordlist is active the CommandNode uses it in place of the built-in 300-word list for PMKID mode. The stats bar shows **PMKID-CUST** to confirm. Uploading resets any in-progress run so the new list takes effect immediately.

```bash
curl -X POST http://192.168.5.1/upload_wordlist \
     -H "Content-Type: text/plain" \
     --data-binary @mywords.txt
# → {"ok":true,"count":47}
```

---

## Vendor IE Format

| Type | OUI | Payload |
|---|---|---|
| `0x01` SHA1 | `48:54:00` | `level(1)` + `sha1_hex(40)` |
| `0x02` PMKID | `48:54:00` | `level(1)` + `client_mac(6)` + `pmkid(16)` + `ssid_len(1)` + `ssid(N)` |

---

## Display Layout

### CommandNode
- **Header:** mode (SHA1 / PMKID / PMKID-CUST) · phase · level · worker count · solve count · target MAC
- **Bar chart:** scrolling packet-rate bars from beacon sniff
- **Dot chart:** RSSI scatter + target-seen indicator
- **Target strip:** locked MAC · signal · extracted hash/PMKID hex · run status
- **Worker rows:** per-worker IP, state (WORK/IDLE), chunks completed
- **Stats bar:** overall progress (chunks · % · workers · elapsed · IP)
- **Victory:** matrix rain fills screen; overlay shows cracked value or passphrase + countdown

### TargetNode
- **Header:** mode (SHA1/PMKID) · level · pool size · own MAC
- **Equalizer bars:** 9 animated signal-strength bars
- **Pulse wave:** 3-frequency composite sine scroll
- **Hash/PMKID ticker:** scrolling hash hex (SHA1) or PMKID hex (PMKID mode)
- **Right panel:** CHALLENGE / WPA2-PMKID label + challenge value or PMKID bytes
- **Footer:** tap to advance hint

---

## Scaling

| Workers | SHA1 L5 estimate | PMKID L11 estimate |
|---|---|---|
| 2 | 30-90 min | 15-60 min |
| 4 | 15-45 min | 8-30 min |
| 8-9 | 10-25 min | 4-15 min |

C3 SHA1 throughput: ~200,000–500,000 hashes/sec per node.  
C3 PMKID throughput: ~1–8 candidates/sec per node (PBKDF2 bottleneck by design).  
Max workers: **9** (ESP32 softAP `max_connection=10`, 1 slot reserved for the TargetNode STA).

---

## What's Next

Ideas for future development:

- **Leaderboard display** — track which worker has found the most solutions across sessions
- **Multi-target mode** — multiple TargetNodes on different channels, CommandNode hunts all of them
- **Harder hash modes** — SHA256, double-SHA1, salted hashes for longer challenges
- **Web dashboard** — CommandNode serves a live status page over WiFi
- **Sound** — piezo buzzer on CommandNode for victory fanfare
- **CYD Worker variant** — WorkerC3 port with a display showing its own hash rate and personal solve count

---

*Built on ESP32 · PlatformIO · Arduino framework · mbedTLS SHA1 · mbedTLS PBKDF2/HMAC*
