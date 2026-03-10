# HashRain

> *A distributed SHA1 hash-cracking game cluster built on ESP32 hardware.*

![CommandNode running](IMG_20260310_160646.jpg)
![TargetNode broadcasting](IMG_20260310_160913.jpg)

---

## What Is This?

HashRain is a self-contained distributed computing game that runs entirely on cheap ESP32 hardware — no PC required. A **TargetNode** broadcasts an encoded hash challenge over WiFi. A **CommandNode** sniffs the beacon, extracts the challenge, and splits the search space across any number of **WorkerC3** nodes that race to crack it. When the answer is found, a matrix rain victory screen erupts on the CommandNode and the system automatically escalates to a harder level.

It's part hacker demo, part game, part distributed systems experiment — all running on $10 boards.

---

## Hardware

| Role | Board | Display |
|---|---|---|
| **CommandNode** | ESP32-2432S028R (CYD) | ILI9341 320×240 TFT (landscape) |
| **TargetNode** | ESP32-2432S028R (CYD) | ILI9341 320×240 TFT (landscape) |
| **WorkerC3** | ESP32-C3 DevKit | None |

**CYD** = "Cheap Yellow Display" — an ESP32 with a built-in 2.8" TFT and XPT2046 touch controller, available for ~$10.

Inverted display variants (`InvertedCommandNode`, `InvertedTargetNode`) are included for CYD boards with a different panel polarization.

---

## How It Works

### 1 — Target Node broadcasts a challenge
The TargetNode picks a random integer within a level-defined search space and computes its SHA1 hash. It embeds the hash + current level into every WiFi beacon frame using a custom **Vendor Information Element** (OUI `48:54:00`). The display shows animated equalizer bars, a scrolling pulse wave, and the live hash ticker — it looks like it's emitting something, because it is.

### 2 — Command Node sniffs and locks
The CommandNode runs its own WiFi AP (`HashCluster`) for workers while simultaneously running the WiFi radio in promiscuous mode on channel 6. When it detects a beacon from a `HashTarget` SSID, it locks onto that MAC address and extracts the hash + level from the vendor IE. The beacon signal chart and dot graph update in real time.

### 3 — Workers crack in parallel
ESP32-C3 worker nodes connect to `HashCluster`, register themselves, and receive work chunks via HTTP. Each worker brute-forces its assigned range — computing SHA1 of every integer and comparing to the target hash. The hardware SHA1 accelerator on the C3 makes this fast. Results are POSTed back to the CommandNode. Up to **9 workers** can connect simultaneously.

### 4 — Victory: matrix rain
When a worker finds the matching value, the CommandNode enters `PH_SOLVED`. A matrix rain animation fills the screen — intensity scales with the level (sparse at L0, full-screen cascade at L5). The overlay shows what was cracked, which worker found it, and a 30-second countdown. The CommandNode automatically sends an `/advance` request to the TargetNode, which generates a new harder challenge. The cycle continues.

---

## Level System

| Level | Search Space | Chunk Size | ~Time (2× C3) |
|---|---|---|---|
| L0 | 0 – 9,999 | 100 | < 1 second |
| L1 | 0 – 99,999 | 1,000 | seconds |
| L2 | 0 – 999,999 | 10,000 | seconds |
| L3 | 0 – 9,999,999 | 100,000 | < 1 minute |
| L4 | 0 – 99,999,999 | 1,000,000 | minutes |
| L5 | 0 – 999,999,999 | 10,000,000 | 10–90 minutes |

Levels advance automatically after each solve. Tap the TargetNode display to manually advance to the next level.

---

## Firmware Directory

```
HashCYD2.0/
├── CommandNode/          # CYD — sniffer, work distributor, matrix rain
├── TargetNode/           # CYD — challenge broadcaster, animated display
├── WorkerC3node/         # ESP32-C3 — SHA1 brute-forcer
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
# Build CommandNode
cd CommandNode && pio run

# Flash CommandNode (adjust port)
cd CommandNode && pio run --target upload --upload-port /dev/ttyUSB0
```

Repeat for `TargetNode` and `WorkerC3node`.

---

## Network Layout

```
[ TargetNode ]
  └─ SoftAP: "HashTarget" (ch6)   ← broadcasts beacon vendor IE with hash
  └─ STA: connects to "HashCluster" → registers IP with CommandNode

[ CommandNode ]
  └─ SoftAP: "HashCluster" (ch6, 192.168.5.1)  ← workers connect here
  └─ Promiscuous on ch6  ← sniffs HashTarget beacons
  └─ HTTP :80  /register /task /result /register_target

[ WorkerC3 × N ]
  └─ STA: connects to "HashCluster"
  └─ HTTP client → GET /task, POST /result
```

**Default credentials:** SSID `HashCluster` / password `cluster123`

---

## Display Layout

### CommandNode
- **Header:** phase · level · worker count · solve count · target MAC
- **Bar chart:** scrolling RSSI bars from beacon sniff
- **Dot chart:** signal scatter
- **Target strip:** locked MAC · signal · extracted hash
- **Worker rows:** per-worker IP, state (WORK/IDLE), chunks completed
- **Stats bar:** overall progress (X/100 chunks · % · workers · elapsed · IP)
- **Victory:** matrix rain fills screen, overlay shows solved value + countdown

### TargetNode
- **Header:** level · search space size · own MAC
- **Equalizer bars:** 9 animated signal-strength bars
- **Pulse wave:** 3-frequency composite sine scroll
- **Hash ticker:** scrolling 40-char SHA1 hash
- **Right panel:** CHALLENGE label + current challenge value (large)
- **Footer:** tap hint

---

## Scaling

| Workers | L5 estimate |
|---|---|
| 2 | 30–90 min |
| 4 | 15–45 min |
| 8–9 | 10–25 min |

C3 hardware SHA1 throughput: ~200,000–500,000 hashes/sec per node.  
Max workers: **9** (ESP32 softAP `max_connection=10`, 1 slot used by TargetNode STA).

---

## What's Next

Ideas for future development:

- **Leaderboard display** — track which worker has found the most solutions
- **Multi-target mode** — multiple TargetNodes on different channels, CommandNode hunts all of them
- **Harder hash modes** — SHA256, double-SHA1, salted hashes for longer L6+ challenges  
- **WPA2 PMKID challenge** — TargetNode emits a real PMKID, workers attempt passphrase recovery  
- **Web dashboard** — CommandNode serves a live status page over WiFi  
- **Sound** — piezo buzzer on CommandNode for victory fanfare  
- **CYD Worker variant** — WorkerC3 port with a display showing its own hash rate and personal solve count

---

*Built on ESP32 · PlatformIO · Arduino framework · mbedTLS SHA1*
