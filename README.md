# DPI Engine - Deep Packet Inspection System

> **CS Networks Project – Semester 6**  
> Built as part of my computer networks coursework to understand how packet inspection actually works under the hood.

I made this project to learn more about how network traffic analysis works. I had heard about tools like Wireshark but never really understood what was happening at the packet level, so I decided to build something from scratch. It's not perfect but it works and I learned a lot making it.

---

## Table of Contents

1. [What is DPI?](#1-what-is-dpi)
2. [Networking Background](#2-networking-background)
3. [Project Overview](#3-project-overview)
4. [File Structure](#4-file-structure)
5. [How a Packet Flows Through the System (Simple Version)](#5-how-a-packet-flows-through-the-system-simple-version)
6. [How a Packet Flows Through the System (Multi-threaded Version)](#6-how-a-packet-flows-through-the-system-multi-threaded-version)
7. [Component Breakdown](#7-component-breakdown)
8. [SNI Extraction](#8-sni-extraction)
9. [Blocking Logic](#9-blocking-logic)
10. [How to Build and Run](#10-how-to-build-and-run)
11. [Understanding the Output](#11-understanding-the-output)

---

## 1. What is DPI?

**Deep Packet Inspection (DPI)** is basically a way to look *inside* network packets, not just at where they're going. Normal firewalls only check the source/destination IP address, but DPI goes deeper and reads the actual content of the packet.

I didn't fully understand this before starting the project. The main "aha moment" for me was realizing that even HTTPS traffic (which is encrypted) still leaks the domain name in the first packet of the handshake. More on that below.

### Real-World Uses:
- **ISPs** use this to throttle BitTorrent or other bandwidth-heavy apps
- **Companies** use it to block social media on office networks
- **Parental controls** use it to filter websites
- **Security tools** use it to detect malware

### What My DPI Engine Does:
```
User Traffic (PCAP) → [DPI Engine] → Filtered Traffic (PCAP)
                           ↓
                    - Identifies apps (YouTube, Facebook, etc.)
                    - Blocks based on rules
                    - Generates a report
```

---

## 2. Networking Background



### The Network Stack (Layers)

When you visit a website, your data passes through multiple layers. Each layer adds its own header:

```
┌─────────────────────────────────────────────────────────┐
│ Layer 7: Application    │ HTTP, TLS, DNS               │
├─────────────────────────────────────────────────────────┤
│ Layer 4: Transport      │ TCP (reliable), UDP (fast)   │
├─────────────────────────────────────────────────────────┤
│ Layer 3: Network        │ IP addresses (routing)       │
├─────────────────────────────────────────────────────────┤
│ Layer 2: Data Link      │ MAC addresses (local network)│
└─────────────────────────────────────────────────────────┘
```

### A Packet's Structure

Think of a packet like a Russian nesting doll — headers inside headers:

```
┌──────────────────────────────────────────────────────────────────┐
│ Ethernet Header (14 bytes)                                       │
│ ┌──────────────────────────────────────────────────────────────┐ │
│ │ IP Header (20 bytes)                                         │ │
│ │ ┌──────────────────────────────────────────────────────────┐ │ │
│ │ │ TCP Header (20 bytes)                                    │ │ │
│ │ │ ┌──────────────────────────────────────────────────────┐ │ │ │
│ │ │ │ Payload (Application Data)                           │ │ │ │
│ │ │ │ e.g., TLS Client Hello with SNI                      │ │ │ │
│ │ │ └──────────────────────────────────────────────────────┘ │ │ │
│ │ └──────────────────────────────────────────────────────────┘ │ │
│ └──────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────┘
```

### The Five-Tuple

A network connection/flow is uniquely identified by these 5 values (I kept confusing myself on this early on):

| Field | Example | Purpose |
|-------|---------|---------|
| Source IP | 192.168.1.100 | Who is sending |
| Destination IP | 172.217.14.206 | Where it's going |
| Source Port | 54321 | Sender's application identifier |
| Destination Port | 443 | Service (443 = HTTPS) |
| Protocol | TCP (6) | TCP or UDP |

All packets with the same five-tuple belong to the same connection. This is how I track conversations between hosts.

### What is SNI?

**Server Name Indication (SNI)** is the part of the TLS handshake where your browser tells the server which domain it's trying to reach — and this part is actually **not encrypted yet**!

```
TLS Client Hello:
├── Version: TLS 1.2
├── Random: [32 bytes]
├── Cipher Suites: [list]
└── Extensions:
    └── SNI Extension:
        └── Server Name: "www.youtube.com"  ← I extract THIS
```

This is the core trick that makes the whole project work. Even though HTTPS encrypts your actual data, the domain name is visible in the very first packet.

---

## 3. Project Overview

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│ Wireshark   │     │ DPI Engine  │     │ Output      │
│ Capture     │ ──► │             │ ──► │ PCAP        │
│ (input.pcap)│     │ - Parse     │     │ (filtered)  │
└─────────────┘     │ - Classify  │     └─────────────┘
                    │ - Block     │
                    │ - Report    │
                    └─────────────┘
```

I built two versions — a simple single-threaded one first to get the logic right, then a multi-threaded version as an extension:

| Version | File | When to use |
|---------|------|-------------|
| Simple (Single-threaded) | `src/main_working.cpp` | Learning, small captures |
| Multi-threaded | `src/dpi_mt.cpp` | Larger captures, faster processing |

---

## 4. File Structure

```
packet_analyzer/
├── include/                    # Header files
│   ├── pcap_reader.h          # PCAP file reading
│   ├── packet_parser.h        # Network protocol parsing
│   ├── sni_extractor.h        # TLS/HTTP inspection
│   ├── types.h                # Data structures (FiveTuple, AppType, etc.)
│   ├── rule_manager.h         # Blocking rules (multi-threaded version)
│   ├── connection_tracker.h   # Flow tracking (multi-threaded version)
│   ├── load_balancer.h        # LB thread (multi-threaded version)
│   ├── fast_path.h            # FP thread (multi-threaded version)
│   ├── thread_safe_queue.h    # Thread-safe queue
│   └── dpi_engine.h           # Main orchestrator
│
├── src/                        # Implementation files
│   ├── pcap_reader.cpp        # PCAP file handling
│   ├── packet_parser.cpp      # Protocol parsing
│   ├── sni_extractor.cpp      # SNI/Host extraction
│   ├── types.cpp              # Helper functions
│   ├── main_working.cpp       # ★ SIMPLE VERSION ★
│   ├── dpi_mt.cpp             # ★ MULTI-THREADED VERSION ★
│   └── [other files]
│
├── generate_test_pcap.py      # Script to create test data
├── test_dpi.pcap              # Sample capture file I use for testing
└── README.md                  # You're reading it!
```

---

## 5. How a Packet Flows Through the System (Simple Version)

This traces what happens to a single packet in `main_working.cpp`. I found it helpful to think step by step:

### Step 1: Read PCAP File

```cpp
PcapReader reader;
reader.open("capture.pcap");
```

PCAP files have a simple structure — a global header at the top, then repeated blocks of (packet header + packet data):

```
┌────────────────────────────┐
│ Global Header (24 bytes)   │  ← Read once at start
├────────────────────────────┤
│ Packet Header (16 bytes)   │  ← Timestamp, length
│ Packet Data (variable)     │  ← Actual bytes
├────────────────────────────┤
│ Packet Header (16 bytes)   │
│ Packet Data (variable)     │
├────────────────────────────┤
│ ... more packets ...       │
└────────────────────────────┘
```

### Step 2: Read Each Packet

```cpp
while (reader.readNextPacket(raw)) {
    // raw.data contains the packet bytes
    // raw.header contains timestamp and length
}
```

### Step 3: Parse Protocol Headers

```cpp
PacketParser::parse(raw, parsed);
```

This takes raw bytes and figures out all the addresses and ports:

```
raw.data bytes:
[0-13]   Ethernet Header
[14-33]  IP Header  
[34-53]  TCP Header
[54+]    Payload

After parsing:
parsed.src_ip    = "192.168.1.100"
parsed.dest_ip   = "172.217.14.206"
parsed.src_port  = 54321
parsed.dest_port = 443
parsed.protocol  = 6 (TCP)
```

The Ethernet header format (I had to look this up):
```
Bytes 0-5:   Destination MAC
Bytes 6-11:  Source MAC
Bytes 12-13: EtherType (0x0800 = IPv4)
```

---

## 6. How a Packet Flows Through the System (Multi-threaded Version)

The multi-threaded version uses a Load Balancer → Fast Path pipeline. Packets get distributed across worker threads by hashing the five-tuple, which keeps all packets from the same connection on the same thread.

```
Reader Thread
     │
     ▼
┌─────────────┐     ┌─────────────┐
│ LB Thread 0 │────►│ FP Thread 0 │
│             │     │ FP Thread 1 │
├─────────────┤     ├─────────────┤
│ LB Thread 1 │────►│ FP Thread 2 │
│             │     │ FP Thread 3 │
└─────────────┘     └─────────────┘
                          │
                          ▼
                    Output Writer
```

---

## 7. Component Breakdown

### PcapReader
Opens and reads `.pcap` files packet by packet. Returns raw bytes.

### PacketParser
Parses Ethernet → IP → TCP/UDP headers. Extracts the five-tuple and the payload.

### SNIExtractor
The most interesting part. Tries to find the SNI in TLS Client Hello packets, or the Host header in plain HTTP. See section 8.

### ConnectionTracker
Keeps a map of `FiveTuple → FlowState`. Once a flow is identified as YouTube (for example), all future packets from that flow are automatically flagged.

### RuleManager
Holds the blocking rules. Checks whether a given packet should be dropped.

### DPIEngine / LoadBalancer / FastPath
Orchestrates everything in the multi-threaded version.

---

## 8. SNI Extraction

This took me the longest to figure out. The TLS Client Hello has a specific byte structure and I had to parse it manually.

```
TLS Record:
  [0]     Content Type (0x16 = Handshake)
  [1-2]   Version
  [3-4]   Length
  [5]     Handshake Type (0x01 = Client Hello)
  [6-8]   Handshake Length
  [9-10]  Client Version
  [11-42] Random (32 bytes)
  [43]    Session ID Length
  [44+]   Session ID
  ...
  Extensions:
    Extension Type (2 bytes)
    Extension Length (2 bytes)
    Extension Data
      └── If type == 0x0000 (SNI):
          └── Server Name List
              └── Name Type (0x00 = hostname)
              └── Name Length
              └── Name  ← This is what I want!
```

I basically seek through the extensions until I find type `0x0000`, then read the string at the right offset. If I can't find SNI, I fall back to looking for the HTTP `Host:` header for plain HTTP traffic.

---

## 9. Blocking Logic

### Rule Types

| Rule Type | Example | What it Blocks |
|-----------|---------|----------------|
| IP | `192.168.1.50` | All traffic from this IP |
| App | `YouTube` | All YouTube connections |
| Domain | `tiktok` | Any SNI containing "tiktok" |

### Decision Flow

```
Packet arrives
      │
      ▼
Is source IP blocked? ──Yes──► DROP
      │No
      ▼
Is app type blocked? ──Yes──► DROP
      │No
      ▼
Does SNI match blocked domain? ──Yes──► DROP
      │No
      ▼
   FORWARD
```

### Why Flow-Based Blocking?

One thing I ran into: you can't block YouTube from the very first packet because the SNI doesn't appear until the Client Hello (packet 4 in the handshake). My solution is to let the early packets through and mark the entire flow as blocked once the SNI is identified:

```
Packet 1 (SYN)           → No SNI yet → FORWARD
Packet 2 (SYN-ACK)       → No SNI yet → FORWARD
Packet 3 (ACK)           → No SNI yet → FORWARD
Packet 4 (Client Hello)  → SNI found: www.youtube.com
                         → Mark flow as BLOCKED → DROP
Packet 5+                → Flow already blocked → DROP
```

The client-side connection will just time out, which is the expected behavior.

---

## 10. How to Build and Run

### Prerequisites

- Linux or macOS with a C++17 compiler (`g++` or `clang++`)
- No external libraries needed — I deliberately avoided dependencies to keep it simple

### Build

**Simple version:**
```bash
g++ -std=c++17 -O2 -I include -o dpi_simple \
    src/main_working.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp
```

**Multi-threaded version:**
```bash
g++ -std=c++17 -pthread -O2 -I include -o dpi_engine \
    src/dpi_mt.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/types.cpp
```

### Run

**Basic:**
```bash
./dpi_engine test_dpi.pcap output.pcap
```

**With blocking rules:**
```bash
./dpi_engine test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

**Configure threads (multi-threaded only):**
```bash
./dpi_engine input.pcap output.pcap --lbs 4 --fps 4
# 4 LB threads × 4 FP threads = 16 processing threads total
```

### Generate Test Data

```bash
python3 generate_test_pcap.py
# Creates test_dpi.pcap with some sample traffic
```

---

## 11. Understanding the Output

```
╔══════════════════════════════════════════════════════════════╗
║              DPI ENGINE v2.0 (Multi-threaded)                 ║
╠══════════════════════════════════════════════════════════════╣
║ Load Balancers:  2    FPs per LB:  2    Total FPs:  4        ║
╚══════════════════════════════════════════════════════════════╝

[Rules] Blocked app: YouTube
[Rules] Blocked IP: 192.168.1.50

[Reader] Processing packets...
[Reader] Done reading 77 packets

╔══════════════════════════════════════════════════════════════╗
║                      PROCESSING REPORT                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Packets:                77                              ║
║ Total Bytes:                5738                              ║
║ TCP Packets:                  73                              ║
║ UDP Packets:                   4                              ║
╠══════════════════════════════════════════════════════════════╣
║ Forwarded:                    69                              ║
║ Dropped:                       8                              ║
╠══════════════════════════════════════════════════════════════╣
║ THREAD STATISTICS                                             ║
║   LB0 dispatched:             53                              ║
║   LB1 dispatched:             24                              ║
║   FP0 processed:              53                              ║
║   FP3 processed:              24                              ║
╠══════════════════════════════════════════════════════════════╣
║                   APPLICATION BREAKDOWN                       ║
╠══════════════════════════════════════════════════════════════╣
║ HTTPS                39  50.6% ##########                     ║
║ Unknown              16  20.8% ####                           ║
║ YouTube               4   5.2% # (BLOCKED)                    ║
║ DNS                   4   5.2% #                              ║
║ Facebook              3   3.9%                                ║
╚══════════════════════════════════════════════════════════════╝

[Detected Domains/SNIs]
  - www.youtube.com -> YouTube
  - www.facebook.com -> Facebook
  - www.google.com -> Google
  - github.com -> GitHub
```

| Section | What it means |
|---------|---------------|
| Configuration | Thread setup |
| Rules | Active blocking rules |
| Total Packets | Packets read from the input file |
| Forwarded | Packets passed through to output |
| Dropped | Packets that were blocked |
| Thread Statistics | How work was spread across threads |
| Application Breakdown | Traffic breakdown by app/protocol |
| Detected SNIs | Actual domain names found in packets |

---


## Summary

To summarize what I learned from this project:

1. **Packet structure** — how Ethernet/IP/TCP headers are laid out in raw bytes
2. **TLS handshake** — specifically how SNI works and why it's visible in plaintext
3. **Flow tracking** — maintaining state across packets that belong to the same connection
4. **Multi-threading** — using a producer-consumer pattern with thread-safe queues
5. **PCAP format** — how Wireshark captures are stored on disk

The main insight I'll take away: HTTPS hides your *data*, but not the *domain name* you're connecting to. That's a much weaker form of privacy than most people assume.

---

*Feel free to open an issue or reach out if anything is unclear — I'm still learning too!*
