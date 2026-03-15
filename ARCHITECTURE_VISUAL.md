# Packet Analyzer - Architecture & Visual Guide

## 🏗️ Thread Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    PACKET ANALYZER ENGINE                       │
│                   (Multi-threaded DPI System)                   │
└─────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────────┐
│                   STAGE 1: INPUT READER                             │
├──────────────────────────────────────────────────────────────────────┤
│  ┌────────────────────────────────────────────────────────────┐     │
│  │ PCAPReader Thread (1 thread)                              │     │
│  │  • Opens "test_dpi.pcap"                                  │     │
│  │  • Reads packet by packet                                 │     │
│  │  • Extracts: Ethernet, IP, TCP/UDP, Payload              │     │
│  │  • Creates PacketJob { raw_bytes, timestamp, length }    │     │
│  │  • Distributes round-robin to LB threads                 │     │
│  └────────────────────────────────────────────────────────────┘     │
└────────────────────┬─────────────────────────────────────────────────┘
                     │ round-robin distribution
         ┌───────────┴───────────┐
         │                       │
         ▼                       ▼
┌──────────────────────┐  ┌──────────────────────┐
│   LB InputQueue 0    │  │   LB InputQueue 1    │
│  [■ ■ ■ ■ ...]      │  │  [■ ■ ■ ■ ...]      │
└──────────────────────┘  └──────────────────────┘

┌──────────────────────────────────────────────────────────────────────┐
│         STAGE 2: LOAD BALANCER (Route Packets to FPs)               │
├──────────────────────────────────────────────────────────────────────┤
│  LB Thread 0                          │  LB Thread 1               │
│  ┌─────────────────────────────────┐  │  ┌──────────────────────┐ │
│  │ • Read packet from input queue  │  │  │ • Read from queue    │ │
│  │ • Extract five-tuple:           │  │  │ • Extract 5-tuple    │ │
│  │   (src_ip, dst_ip,              │  │  │ • Compute hash       │ │
│  │    src_port, dst_port,          │  │  │ • Route to FP2 or 3  │ │
│  │    protocol)                    │  │  │                      │ │
│  │ • Compute hash of 5-tuple       │  │  │ Statistics:          │ │
│  │ • Route based on hash:          │  │  │ - packets_received   │ │
│  │   hash % 2 determines FP:       │  │  │ - per_fp routing     │ │
│  │   0 or 1 → FP0 or FP1          │  │  │                      │ │
│  │                                 │  │  └──────────────────────┘ │
│  │ Statistics:                     │  │                            │
│  │ - packets_received              │  │                            │
│  │ - packets_dispatched            │  │                            │
│  │ - per_fp_packet_counts          │  │                            │
│  └─────────────────────────────────┘  │                            │
└──────────────────────────────────────────────────────────────────────┘

  Routing: Hash of 5-tuple determines output
    
    Five-Tuple Hash Result:
    ┌─────────────┬─────────────┬─────────────┬─────────────┐
    │  hash%4=0   │  hash%4=1   │  hash%4=2   │  hash%4=3   │
    │  → FP0      │  → FP1      │  → FP2      │  → FP3      │
    └─────────────┴─────────────┴─────────────┴─────────────┘
         ↓             ↓             ↓             ↓
    ┌──────────────────────────────────────────────────────┐
    │    STAGE 3: PACKET PROCESSING (Fast Path Pool)      │
    ├──────────────────────────────────────────────────────┤
    │
    │  FP0         FP1         FP2         FP3
    │  ┌──────┐   ┌──────┐    ┌──────┐   ┌──────┐
    │  │ Input│   │Input │    │Input │   │Input │
    │  │Queue │   │Queue │    │Queue │   │Queue │
    │  │ ■ ■  │   │ ■ ■  │    │ ■ ■  │   │ ■ ■  │
    │  └──┬───┘   └──┬───┘    └──┬───┘   └──┬───┘
    │     │         │           │         │
    │     ▼         ▼           ▼         ▼
    │  ┌─────────────────────────────────────┐
    │  │ Fast Path Processing (Per-Thread)   │
    │  ├─────────────────────────────────────┤
    │  │ 1. CONNECTION TRACKING               │
    │  │    ├─ Extract five-tuple from pkt  │
    │  │    ├─ Lookup in connection map     │
    │  │    └─ Update flow state (if new)   │
    │  │                                     │
    │  │ 2. DEEP PACKET INSPECTION           │
    │  │    ├─ Check: Is this TLS?          │
    │  │    ├─ If yes: Extract SNI          │
    │  │    │  ┌──────────────────────────┐ │
    │  │    │  │ TLS Parser:              │ │
    │  │    │  │ - Validate handshake     │ │
    │  │    │  │ - Find extensions        │ │
    │  │    │  │ - Extract SNI value      │ │
    │  │    │  │ Result: "youtube.com"   │ │
    │  │    │  └──────────────────────────┘ │
    │  │    └─ Classify app: AppType::YOUTUBE
    │  │                                     │
    │  │ 3. RULE MATCHING                   │
    │  │    ├─ Check: Is YouTube blocked?   │
    │  │    ├─ Lookup rule manager          │
    │  │    └─ Decision: DROP or FORWARD    │
    │  │                                     │
    │  │ 4. STATISTICS                      │
    │  │    ├─ packets_processed++          │
    │  │    ├─ if forward: packets_fwd++    │
    │  │    ├─ if drop: packets_drop++      │
    │  │    └─ if SNI: sni_extractions++    │
    │  │                                     │
    │  │ 5. OUTPUT                          │
    │  │    └─ Emit PacketAction:           │
    │  │       {packet, FORWARD or DROP}    │
    │  └─────────────────────────────────────┘
    │     │         │           │         │
    │     └─────────┴───────────┴─────────┘
    │           (all routes converge)
    └───────────────┬──────────────────────────────┘
                    │
         ┌──────────▼──────────┐
         │  Output Queue       │
         │  (Thread-safe)      │
         │  ┌────────────────┐ │
         │  │ FWD packets:   │ │
         │  │ • Packet 1     │ │
         │  │ • Packet 3     │ │
         │  │ • Packet 5     │ │
         │  │ • ...          │ │
         │  └────────────────┘ │
         └──────────┬──────────┘
                    │
         ┌──────────▼──────────┐
         │  Output Writer      │
         │  (1 thread)         │
         │  - Opens output.pcap│
         │  - Writes PCAP hdr  │
         │  - Writes packets   │
         │  - Closes file      │
         └──────────┬──────────┘
                    │
                    ▼
            ┌──────────────────┐
            │  output.pcap     │
            │  (6,165 bytes)   │
            └──────────────────┘
```

---

## 📊 Connection Flow Example: Google HTTPS Request

```
User Browser Request: "https://google.com"

[Step 1] Browser initiates TLS connection
  Packet 1: TCP SYN (192.168.1.10 → 142.251.10.46:443)
    
    Reader Thread:
    ┌─────────────────────────┐
    │ Extract 5-tuple:        │
    │ (192.168.1.10,          │
    │  142.251.10.46,         │
    │  54321, 443, TCP)       │
    └────────────┬────────────┘
                 │
    Load Balancer (LB0 or LB1):
    ├─ Hash 5-tuple
    ├─ Result: 0x12345678
    ├─ hash % 4 = 0
    └─ Route to FP0
                 │
    Fast Path 0:
    ├─ New connection: create tracking state
    ├─ No SNI yet (SYN packet has no payload)
    ├─ Check rules: TCP:443 allowed? → YES
    └─ Decision: FORWARD

[Step 2] Browser sends TLS Client Hello
  Packet 2: TCP PSH (same 5-tuple)
           Payload: TLS Client Hello with SNI="google.com"
    
    Reader → LB (same 5-tuple, same hash)
         → FP0 (same FP due to consistent hash)
    
    Fast Path 0:
    ├─ Lookup connection: FOUND (from Step 1)
    ├─ Extract SNI:
    │  ┌──────────────────────────────────────┐
    │  │ TLS Client Hello Parser:             │
    │  │ • Verify 0x16 (handshake)            │
    │  │ • Parse extensions                   │
    │  │ • Find extension type 0x0000 (SNI)   │
    │  │ • Read: "google.com"                 │
    │  └──────────────────────────────────────┘
    ├─ Classify app by SNI:
    │  ├─ "google.com" → AppType::GOOGLE
    ├─ Check rule: Allow GOOGLE? → YES
    └─ Decision: FORWARD + Update Connection (app=GOOGLE, sni=google.com)

[Step 3] Server responds with TLS Server Hello, Cert, etc.
  Packets 3-5: (142.251.10.46 → 192.168.1.10)
              Same 5-tuple (reversed), same FP
    
    Fast Path 0:
    ├─ Lookup connection: FOUND
    ├─ Connection marked: app=GOOGLE, sni=google.com
    ├─ Check rule: Block GOOGLE? → NO
    └─ Decision: FORWARD (for all remaining packets)

[Step 4] Encrypted Application Data Exchange
  Packets 6+: (Bidirectional traffic for google.com)
            All packets have same 5-tuple/reversed 5-tuple
            All go to same FP
    
    Fast Path 0:
    ├─ Connection state cached
    ├─ App already identified: GOOGLE
    ├─ No need to re-extract SNI
    ├─ Rule check: Allow GOOGLE? → YES
    └─ Decision: FORWARD

Result Output:
  output.pcap contains: Packets 1, 2, 3, 4, 5, 6, ...
  (All Google traffic forwarded)
```

---

## 🔐 Comparison: YouTube (Blocked) vs Google (Allowed)

Assume rules:
- `block_app("YOUTUBE")`
- `allow_app("GOOGLE")`

```
SCENARIO 1: YouTube Traffic
────────────────────────────
Packet Flow:
  1. Reader → LB0 → FP1 (hash determines)
  2. FP1 extracts SNI: "youtube.com"
  3. Classify: AppType::YOUTUBE
  4. Rule check: YOUTUBE in block list? → YES
  5. Decision: DROP
  
Result: Packet discarded, not in output.pcap
Statistics: packets_dropped++


SCENARIO 2: Google Traffic
───────────────────────────
Packet Flow:
  1. Reader → LB1 → FP2 (hash determines)
  2. FP2 extracts SNI: "google.com"
  3. Classify: AppType::GOOGLE
  4. Rule check: GOOGLE in block list? → NO
  5. Decision: FORWARD
  
Result: Packet included in output.pcap
Statistics: packets_forwarded++
```

---

## 🧮 Hash Distribution Example

Connection Examples and their distribution:

```
Connection 1: Google Search
  5-tuple: (192.168.1.10, 142.251.10.46, 54321, 443, TCP)
  hash(5-tuple) = 0xA1B2C3D4
  hash % 4 = 0 → FP0
  
Connection 2: YouTube
  5-tuple: (192.168.1.10, 142.251.41.1, 54322, 443, TCP)
  hash(5-tuple) = 0x1E2D3C4B
  hash % 4 = 3 → FP3

Connection 3: Facebook
  5-tuple: (192.168.1.10, 102.132.192.86, 54323, 443, TCP)
  hash(5-tuple) = 0x9F8E7D6C
  hash % 4 = 0 → FP0 (same FP as Google, different connection)

Connection 4: DNS Query
  5-tuple: (192.168.1.10, 8.8.8.8, 53412, 53, UDP)
  hash(5-tuple) = 0x5A4B3C2D
  hash % 4 = 1 → FP1

Distribution Result:
  FP0: 2 connections (Google, Facebook)
  FP1: 1 connection (DNS)
  FP2: 0 connections
  FP3: 1 connection (YouTube)
  
Load Balance: Good - connections distributed across FPs
Benefit: No locks needed, each FP has independent connection tracker
```

---

## 📈 Performance: Queue Filling Over Time

```
As packets are processed:

Time 0s: Empty
  FP0_Queue: [empty]
  FP1_Queue: [empty]
  FP2_Queue: [empty]
  FP3_Queue: [empty]

Time 10ms: Reader has queued some packets
  FP0_Queue: [pkt1, pkt2, pkt4, pkt7]           (4 packets)
  FP1_Queue: [pkt3, pkt8]                       (2 packets)
  FP2_Queue: [pkt5, pkt6, pkt9, pkt10]          (4 packets)
  FP3_Queue: [pkt11]                            (1 packet)
  
  FP threads processing:
    FP0 is busy (processing pkt2)
    FP1 is busy (processing pkt3)
    FP2 is busy (processing pkt6)
    FP3 is busy (processing pkt11)

Time 50ms: All processing complete
  All queues: [empty]
  Output: All decisions made, packets written to output.pcap
  
Statistics:
  Total packets: 11
  Forwarded: 8
  Dropped: 3
  Processing time: 50ms
  Throughput: 220 packets/sec (test data is small)
```

---

## 🔍 Memory Layout

```
Per Fast Path Thread (FP0-FP3):

┌─────────────────────────────────────────┐
│ FastPathProcessor Instance              │ ~500 KB
├─────────────────────────────────────────┤
│ Input Queue                             │
│  std::queue<PacketJob>                  │ ~2 MB (10K capacity)
│  ├─ PacketJob: {raw bytes, metadata}    │
│  └─ Each ~200 bytes → 10K * 200 = 2MB  │
├─────────────────────────────────────────┤
│ Connection Tracker                      │ ~3-5 MB
│  std::unordered_map<FiveTuple, State>   │
│  ├─ Typical: 1K-10K active connections │
│  ├─ Per connection: ~300-500 bytes      │
│  └─ 10K conn * 400 bytes = 4 MB         │
├─────────────────────────────────────────┤
│ Rule Manager (SHARED, not per FP)       │ ~100 KB
├─────────────────────────────────────────┤
│ SNI Buffer (temp per packet)            │ ~256 bytes
└─────────────────────────────────────────┘

Total Per FP: ~6-8 MB
Total All 4 FPs: ~25-30 MB
Plus Queues: ~10 MB
Total System: ~40-50 MB (with default config)

Memory scaling:
  - Increase FP threads: ×N memory
  - Increase queue size: ×M memory
  - Increase active connections: ×K memory
  
Recommendation: ~50 MB for typical use, scale based on actual loads
```

---

## 🔄 Connection State Machine

```
                    ┌─────────────────────┐
                    │ NEW CONNECTION      │
                    │ (5-tuple seen)      │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │ TRACKING            │
                    │ • sni: nil          │
                    │ • app: UNKNOWN      │
                    │ • blocked: false    │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │ SNI EXTRACTED       │
                    │ • sni: "google.com" │
                    │ • app: GOOGLE       │
                    │ • blocked: false    │
                    └──────────┬──────────┘
                               │
                    ┌──────────▼──────────┐
                    │ ESTABLISHED         │
                    │ • Connection active │
                    │ • App identified    │
                    │ • Rules evaluated   │
                    └──────────┬──────────┘
                               │
                    ┌────┬─────▼────┬────┐
                    │    │          │    │
           ┌────────▼──┐ │ ┌────────▼─┐ │
           │FORWARDING │ │ │ BLOCKING │ │
           │• pkt→out  │ │ │ • drop   │ │
           └────────┬──┘ │ └────────┬─┘ │
                    │    │         │    │
                    │    └──┬┬┬┬───┘    │
                    │       ││││        │
              ┌────────────┬──▼▼────────┴───┐
              │            No more packets  │
              │      (connection timeout)   │
              │                             │
              └─────────────┬────────────────┘
                            │
                  ┌─────────▼────────────┐
                  │ AGED OUT / CLOSED    │
                  │ • Remove from map    │
                  │ • Free resources     │
                  └─────────────────────┘
```

---

## 🎯 Classification Decision Tree

```
                        Packet Received
                              │
                              ▼
                    ┌─────────────────────┐
                    │ Extract 5-tuple     │
                    │ Lookup in conn_map  │
                    └─────────┬───────────┘
                              │
                    ┌─────────▼───────────┐
                    │ Connection known?   │
                    └──┬─────────────┬────┘
                       │             │
                    YES│             │NO
                       │             │
                ┌──────▼──┐   ┌──────▼────────┐
                │ Known   │   │ NEW conntion  │
                │ app?    │   │ App: UNKNOWN  │
                └──┬──┬───┘   │ sni: nil      │
                   │  │       └──────┬────────┘
             UNKNOWN│ │app_known     │
                    │ │              │
                ┌───▼─▼──────────────▼───┐
                │ Is TCP port 443?       │
                └───┬──────────────┬──────┘
                    │              │
                   YES             NO
                    │              │
            ┌───────▼┐      ┌──────▼──────┐
            │ TLS    │      │ Not TLS     │
            │ traffic│      │ Check: HTTP?│
            └───┬────┘      │ DNS? Other? │
                │           └──────┬──────┘
    ┌───────────▼─────────────┐    │
    │ Extract SNI from        │    │
    │ TLS Client Hello        │    │
    └───┬─────────────────────┘    │
        │                          │
        ├─ "youtube.com"   → YOUTUBE
        ├─ "facebook.com"  → FACEBOOK
        ├─ "google.com"    → GOOGLE
        ├─ "twitter.com"   → TWITTER
        └─ unknown SNI     → HTTPS
                          │
         ┌────────────────┴─────────────┐
         │ App Classification Complete  │
         └────────────┬────────────────┘
                      │
         ┌────────────▼──────────┐
         │ Check Rule Manager:   │
         │ • blocked_apps?       │
         │ • blocked_ips?        │
         │ • allowed_apps?       │
         └────────────┬──────────┘
                      │
         ┌────────────▼───────────┐
         │ Decision:              │
         │ • FORWARD or DROP      │
         └──────────────────────┘
```

---

## 📡 Packet Journey Timeline

```
Timeline for processing 100 packets:

0ms    └─ Load test_dpi.pcap
       └─ Create threads: LB0, LB1, FP0-3, OutputWriter
       └─ Start reader

1ms    └─ Reader: Read packet 1-10, distribute to LBs
       └─ LB distributes to FP queues
       
2ms    └─ Reader: Continue reading
       └─ FPs: Start processing packets from queues
       
5ms    └─ Reader: Finished reading all 100 packets
       └─ FPs: Still processing (deep packet inspection takes time)
       └─ Output writer: Queue filling with results
       
10ms   └─ LBs: All packets distributed
       └─ FPs: Processing backlog
       
50ms   └─ All FPs: Done processing
       └─ All queues drain
       
55ms   └─ Output writer: Writes final packets to output.pcap
       └─ All threads ready to stop
       
Total Time: ~55ms for 100 packets = 1,818 packets/sec

With optimization (SIMD SNI, better hashing):
  Potential: 50,000-100,000+ packets/sec on modern hardware
```

---

## 🧪 Testing Scenarios

```
Test 1: Simple Forward All
  Rules: (none)
  Input: test_dpi.pcap (100 packets)
  Expected: output.pcap = 100 packets (all forwarded)
  
Test 2: Block YouTube
  Rules: block_app("YOUTUBE")
  Input: test_dpi.pcap (100 packets, 20 YouTube)
  Expected: output.pcap = 80 packets (YouTube dropped)
  
Test 3: Block Multiple Apps
  Rules: block_app("YOUTUBE")
          block_app("FACEBOOK")
  Input: test_dpi.pcap (100 packets, 20 YouTube, 15 Facebook)
  Expected: output.pcap = 65 packets
  
Test 4: Block IP Range
  Rules: block_ip("142.251.0.0/16")  # YouTube IPs
  Expected: Any connection to YouTube IPs blocked
  
Test 5: Allow Only Google
  Rules: allow_app("GOOGLE")
  (All others implicitly blocked)
  Input: test_dpi.pcap (100 packets, 30 Google, 70 other)
  Expected: output.pcap = 30 packets (only Google)
```

---

*Visual Guide Generated: March 13, 2026*
