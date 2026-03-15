# Packet Analyzer - Code Walkthrough & Component Guide

## 📖 Complete Code Structure Overview

This guide walks through each component and shows how data flows through the system.

---

## 🔑 Core Components (9 Main Files)

### 1️⃣ `types.h` / `types.cpp` - Core Data Structures

**Purpose**: Defines all fundamental types used throughout the system

**Key Types:**
```cpp
// Five-Tuple: Uniquely identifies a connection
struct FiveTuple {
    uint32_t src_ip;       // Source IP
    uint32_t dst_ip;       // Destination IP
    uint16_t src_port;     // Source port
    uint16_t dst_port;     // Destination port
    uint8_t  protocol;     // TCP=6, UDP=17
    
    // Hash function for load balancing
    size_t hash() const; // returns consistent hash
};

// Application types (classified by DPI)
enum class AppType {
    UNKNOWN, HTTP, HTTPS, DNS, TLS, QUIC,
    GOOGLE, FACEBOOK, YOUTUBE, TWITTER, ...
};

// Packet representation during processing
struct PacketJob {
    std::vector<uint8_t> raw_bytes;  // Raw packet data
    uint32_t timestamp_sec;          // When captured
    uint32_t timestamp_usec;
    size_t packet_len;
    // Plus other metadata
};

// Rules/actions
enum class PacketAction {
    FORWARD,  // Allow packet through
    DROP      // Block packet
};
```

**Usage Pattern:**
```cpp
// Creating a 5-tuple from packet
FiveTuple flow = {
    .src_ip = 0xc0a80101,      // 192.168.1.1
    .dst_ip = 0x8e8ec906,      // 142.142.201.6
    .src_port = 54321,
    .dst_port = 443,
    .protocol = 6              // TCP
};

// Use hash for load balancing
size_t hash = flow.hash();
int fp_index = hash % 4;    // Routes to FP 0-3
```

---

### 2️⃣ `pcap_reader.h` / `pcap_reader.cpp` - File I/O

**Purpose**: Reads PCAP files, provides raw packets

**PCAP File Format:**
```
Global Header (24 bytes)
  ├─ Magic: 0xa1b2c3d4 (identifies as PCAP)
  ├─ Version: 2.4
  ├─ Timezone: 0
  ├─ Snaplen: 65535 (max packet size)
  └─ Linktype: 1 (Ethernet)

Packet 1:
  ├─ Packet Header (16 bytes)
  │  ├─ Timestamp sec: 1700000000
  │  ├─ Timestamp usec: 123456
  │  ├─ Captured length: 100
  │  └─ Original length: 100
  └─ Packet Data (100 bytes)
     └─ Raw Ethernet + IP + TCP/UDP + Payload

Packet 2:
  ├─ Packet Header
  └─ Packet Data
  
... more packets ...
```

**Key Classes:**
```cpp
class PCAPReader {
public:
    // Open a PCAP file
    bool open(const std::string& filename);
    
    // Read next packet
    bool readNextPacket(RawPacket& packet);
    
    // Get total packet count
    uint64_t getPacketCount() const;
    
private:
    FILE* file_;
    std::vector<uint8_t> buffer_;  // Reusable buffer
};

struct RawPacket {
    std::vector<uint8_t> data;     // Raw bytes
    uint32_t timestamp_sec;
    uint32_t timestamp_usec;
};
```

**Usage in Reader Thread:**
```cpp
PCAPReader reader;
reader.open("test_dpi.pcap");

RawPacket pkt;
while (reader.readNextPacket(pkt)) {
    // pkt now contains raw bytes
    // Send to load balancer
    lb_queue.push(pkt);
}
reader.close();
```

---

### 3️⃣ `packet_parser.h` / `packet_parser.cpp` - Protocol Parsing

**Purpose**: Converts raw bytes into structured packet information

**Protocol Stack Parsing:**
```
Input: Raw Bytes
  [14 bytes Ethernet Header]
  [20+ bytes IP Header]
  [20+ bytes TCP/UDP Header]
  [Variable payload]

Output: ParsedPacket with:
  - Ethernet info (src_mac, dst_mac)
  - IP info (src_ip, dst_ip, protocol, TTL)
  - TCP/UDP info (src_port, dst_port, flags)
  - Payload data pointer
```

**Key Classes:**
```cpp
struct ParsedPacket {
    // Layer 2: Ethernet
    std::string src_mac;      // "aa:bb:cc:dd:ee:ff"
    std::string dest_mac;
    
    // Layer 3: IP
    bool has_ip;
    std::string src_ip;       // "192.168.1.1"
    std::string dest_ip;
    uint8_t protocol;         // TCP=6, UDP=17
    
    // Layer 4: Transport
    bool has_tcp, has_udp;
    uint16_t src_port;
    uint16_t dest_port;
    uint32_t seq_number;
    uint32_t ack_number;
    uint8_t tcp_flags;
    
    // Payload
    const uint8_t* payload_data;
    size_t payload_length;
};

class PacketParser {
public:
    // Parse raw packet into structured form
    static bool parse(const RawPacket& raw, 
                     ParsedPacket& parsed);
    
    // Helper conversions
    static std::string macToString(const uint8_t* mac);
    static std::string ipToString(uint32_t ip_bytes);
    static std::string tcpFlagsToString(uint8_t flags);
};
```

**Parsing Example:**
```cpp
RawPacket raw;  // From PCAPReader
ParsedPacket parsed;

if (PacketParser::parse(raw, parsed)) {
    // Now can read structured data
    std::cout << "Source IP: " << parsed.src_ip << "\n";
    std::cout << "Dest Port: " << parsed.dest_port << "\n";
    std::cout << "Payload: " << parsed.payload_length << " bytes\n";
}
```

---

### 4️⃣ `sni_extractor.h` / `sni_extractor.cpp` - TLS SNI Extraction

**Purpose**: Extracts Server Name Indication (hostname) from TLS handshakes

**TLS Handshake Structure:**
```
Byte 0:              0x16 (Content Type: Handshake)
Byte 1-2:            0x0303 (Version: TLS 1.2)
Byte 3-4:            Length (big-endian)
Byte 5:              0x01 (Handshake Type: Client Hello)
Byte 6-8:            Client Hello Length (3 bytes)
...
Extensions:
  ├─ Type: 0x0000 (SNI)
  ├─ Length: LL LL (big-endian)
  ├─ SNI List Length: LL LL
  ├─ SNI Type: 0x00 (hostname)
  ├─ SNI Length: LL LL
  └─ SNI Value: "youtube.com"  ← THIS IS WHAT WE WANT
```

**Key Classes:**
```cpp
class SNIExtractor {
public:
    // Extract SNI from TLS Client Hello
    // Returns: std::optional<std::string>
    //   - Has value: SNI extracted ("youtube.com")
    //   - nullopt: Not a TLS handshake or no SNI
    static std::optional<std::string> extract(
        const uint8_t* payload, 
        size_t payload_len);
    
    // Check if this looks like TLS Client Hello
    static bool isTLSClientHello(
        const uint8_t* payload, 
        size_t length);
};
```

**SNI Extraction Walkthrough:**
```cpp
// In Fast Path processor:
const uint8_t* payload = parsed_packet.payload_data;
size_t payload_len = parsed_packet.payload_length;

// Try to extract SNI
auto sni = SNIExtractor::extract(payload, payload_len);

if (sni.has_value()) {
    // Extraction successful!
    std::string hostname = sni.value();
    
    if (hostname == "youtube.com") {
        app_type = AppType::YOUTUBE;
    } else if (hostname == "facebook.com") {
        app_type = AppType::FACEBOOK;
    } else if (hostname == "google.com") {
        app_type = AppType::GOOGLE;
    } else {
        app_type = AppType::HTTPS;
    }
    
    // Update connection state with extracted SNI
    connection_state.sni = hostname;
    connection_state.app = app_type;
} else {
    // Not TLS or other issue
    app_type = AppType::UNKNOWN;
}
```

---

### 5️⃣ `connection_tracker.h` / `connection_tracker.cpp` - Flow State

**Purpose**: Maintains state for active connections

**What is Tracked:**
```cpp
struct ConnectionState {
    FiveTuple flow;              // The 5-tuple identifier
    AppType app;                 // Detected application
    std::string sni;            // Extracted hostname
    bool is_blocked;            // Should this connection be blocked?
    
    uint32_t first_packet_time;  // When connection started
    uint32_t last_packet_time;   // Last activity
    uint64_t bytes_seen;         // Total bytes transferred
    uint32_t packet_count;       // Total packets
};

class ConnectionTracker {
public:
    // Get or create connection state
    ConnectionState& getOrCreate(const FiveTuple& flow);
    
    // Lookup existing connection
    ConnectionState* lookup(const FiveTuple& flow);
    
    // Clean up old connections (inactive > timeout)
    void ageOutConnections(uint32_t current_time,
                          uint32_t timeout_sec);
    
    // Get statistics
    uint64_t getActiveConnectionCount() const;
    
private:
    std::unordered_map<FiveTuple, ConnectionState, 
                       FiveTupleHash> connections_;
};
```

**Usage in Fast Path:**
```cpp
// In FP thread processing loop:
ConnectionState& state = conn_tracker_.getOrCreate(five_tuple);

// Update state
state.last_packet_time = current_time;
state.bytes_seen += packet.length;
state.packet_count++;

// If first time seeing this flow, try SNI extraction
if (state.packet_count == 1) {
    auto sni = SNIExtractor::extract(payload, payload_len);
    if (sni.has_value()) {
        state.sni = sni.value();
        // Classify based on SNI
        state.app = classifyApp(sni.value());
    }
}

// All future packets from this connection have state already set
// No need to extract SNI again!
```

---

### 6️⃣ `rule_manager.h` / `rule_manager.cpp` - Rule Evaluation

**Purpose**: Stores and evaluates blocking/allowing rules

**Rule Types:**
```cpp
enum class RuleAction {
    FORWARD,   // Allow packet
    DROP       // Block packet
};

struct Rule {
    RuleAction action;
    RuleType type;    // IP, PORT, APP, etc.
    std::string value;
};

class RuleManager {
public:
    // Add rules
    void blockApp(AppType app);
    void blockIP(const std::string& ip);
    void blockPort(uint16_t port);
    
    void allowApp(AppType app);
    void allowIP(const std::string& ip);
    void allowPort(uint16_t port);
    
    // Evaluate packet against rules
    PacketAction evaluate(const FiveTuple& flow,
                         const ConnectionState& conn_state);
    
private:
    std::unordered_set<AppType> blocked_apps_;
    std::unordered_set<AppType> allowed_apps_;
    std::unordered_set<uint32_t> blocked_ips_;
    std::unordered_set<uint16_t> blocked_ports_;
};
```

**Rule Evaluation Logic:**
```cpp
// In Fast Path processor:
PacketAction action = rule_manager_->evaluate(five_tuple, 
                                              connection_state);

// Rule evaluation (inside RuleManager):
// 1. Check if IP is blocked
if (is_blocked_ip(flow.src_ip) || 
    is_blocked_ip(flow.dst_ip)) {
    return PacketAction::DROP;
}

// 2. Check if port is blocked
if (is_blocked_port(flow.src_port) || 
    is_blocked_port(flow.dst_port)) {
    return PacketAction::DROP;
}

// 3. Check if app is blocked
if (is_blocked_app(conn_state.app)) {
    return PacketAction::DROP;
}

// 4. If allow-list exists, check if app is allowed
if (!allowed_apps_.empty()) {
    if (!is_allowed_app(conn_state.app)) {
        return PacketAction::DROP;
    }
}

// Default: FORWARD
return PacketAction::FORWARD;
```

---

### 7️⃣ `load_balancer.h` / `load_balancer.cpp` - Distribution

**Purpose**: Routes packets to Fast Path threads based on flow hash

**Load Balancing Process:**
```
Input: PacketJob from Reader
       └─ Contains raw bytes

Step 1: Extract five-tuple from packet
        └─ Parse headers, get src_ip, dst_ip, src_port, dst_port, protocol

Step 2: Compute hash of five-tuple
        └─ hash = FiveTupleHash()(five_tuple)

Step 3: Determine target FP
        └─ fp_index = hash % num_fps_
        └─ E.g., if hash%4=2, route to FP2

Step 4: Push to target FP's input queue
        └─ fp_queues_[fp_index]->push(packet_job)

Output: Packet routed to specific FP
```

**Key Classes:**
```cpp
class LoadBalancer {
public:
    LoadBalancer(int lb_id,
                 std::vector<ThreadSafeQueue<PacketJob>*> fp_queues,
                 int fp_start_id);
    
    void start();   // Starts thread
    void stop();    // Stops thread
    
    ThreadSafeQueue<PacketJob>& getInputQueue();
    
    struct LBStats {
        uint64_t packets_received;
        uint64_t packets_dispatched;
        std::vector<uint64_t> per_fp_packets;
    };
    
    LBStats getStats() const;
    
private:
    void run();  // Thread main loop
    
    int lb_id_;
    std::vector<ThreadSafeQueue<PacketJob>*> fp_queues_;
    ThreadSafeQueue<PacketJob> input_queue_;
    std::thread thread_;
};
```

**LB Thread Loop:**
```cpp
while (running_) {
    // 1. Get packet from input queue (blocks if empty)
    PacketJob job = input_queue_.pop();
    
    // 2. Extract five-tuple
    FiveTuple flow = extractFiveTuple(job.raw_bytes);
    
    // 3. Compute hash
    size_t hash = FiveTupleHash()(flow);
    
    // 4. Determine target FP (0, 1, 2, 3)
    int fp_index = hash % fp_queues_.size();
    
    // 5. Route to FP queue
    fp_queues_[fp_index]->push(job);
    
    // 6. Statistics
    packets_dispatched_++;
    per_fp_packets_[fp_index]++;
}
```

---

### 8️⃣ `fast_path.h` / `fast_path.cpp` - DPI Processing

**Purpose**: The core packet analysis engine

**FP Processor Workflow:**
```
For each packet in input queue:
│
├─ 1. Extract five-tuple from raw bytes
│
├─ 2. Connection tracking
│    ├─ Look up in conn_tracker_
│    └─ Create if new connection
│
├─ 3. Deep Packet Inspection (if needed)
│    ├─ Check if TLS (TCP port 443)
│    └─ Extract SNI if TLS Client Hello
│
├─ 4. Application classification
│    ├─ If SNI = "youtube.com" → YOUTUBE
│    ├─ If SNI = "facebook.com" → FACEBOOK
│    └─ If SNI = "google.com" → GOOGLE
│
├─ 5. Rule evaluation
│    ├─ Check rule_manager_
│    └─ Decision: FORWARD or DROP
│
├─ 6. Statistics update
│    ├─ packets_processed_++
│    ├─ packets_forwarded_++ or packets_dropped_++
│    └─ sni_extractions_++ (if SNI found)
│
└─ 7. Output
     └─ Call output_callback_ with decision
```

**Key Classes:**
```cpp
class FastPathProcessor {
public:
    FastPathProcessor(int fp_id,
                     RuleManager* rule_manager,
                     PacketOutputCallback output_callback);
    
    void start();   // Starts thread
    void stop();    // Stops thread
    
    ThreadSafeQueue<PacketJob>& getInputQueue();
    ConnectionTracker& getConnectionTracker();
    
    struct FPStats {
        uint64_t packets_processed;
        uint64_t packets_forwarded;
        uint64_t packets_dropped;
        uint64_t sni_extractions;
    };
    
    FPStats getStats() const;
    
private:
    void run();  // Thread main loop
    
    int fp_id_;
    ConnectionTracker conn_tracker_;
    RuleManager* rule_manager_;
    PacketOutputCallback output_callback_;
    ThreadSafeQueue<PacketJob> input_queue_;
    std::thread thread_;
};
```

**FP Thread Loop (Simplified):**
```cpp
void FastPathProcessor::run() {
    while (running_) {
        // Get packet from LB
        PacketJob job = input_queue_.pop();
        
        // Parse raw bytes into structured form
        ParsedPacket parsed;
        PacketParser::parse(raw_packet, parsed);
        
        // Extract five-tuple
        FiveTuple flow = {
            .src_ip = parseIP(parsed.src_ip),
            .dst_ip = parseIP(parsed.dest_ip),
            .src_port = parsed.src_port,
            .dst_port = parsed.dest_port,
            .protocol = parsed.protocol
        };
        
        // Get or create connection state
        ConnectionState& state = conn_tracker_.getOrCreate(flow);
        
        // Deep packet inspection: Extract SNI if TLS
        if (parsed.dest_port == 443 && parsed.has_tcp) {
            auto sni = SNIExtractor::extract(
                parsed.payload_data, 
                parsed.payload_length);
            
            if (sni.has_value()) {
                state.sni = sni.value();
                state.app = classifyApp(sni.value());
                sni_extractions_++;
            }
        }
        
        // Rule evaluation
        PacketAction action = rule_manager_->evaluate(flow, state);
        
        // Statistics
        packets_processed_++;
        if (action == PacketAction::FORWARD) {
            packets_forwarded_++;
        } else {
            packets_dropped_++;
        }
        
        // Output
        output_callback_(job, action);
    }
}
```

---

### 9️⃣ `dpi_engine.h` / `dpi_engine.cpp` - Orchestrator

**Purpose**: Coordinates all threads and manages the overall engine

**Engine Architecture:**
```
DPIEngine
├─ Config
│  ├─ num_load_balancers = 2
│  ├─ fps_per_lb = 2
│  └─ queue_size = 10000
│
├─ Reader Thread (1)
│  └─ PCAPReader
│
├─ Load Balancer Threads (2)
│  ├─ LB0 → {fp_queues[0], fp_queues[1]}
│  └─ LB1 → {fp_queues[2], fp_queues[3]}
│
├─ Fast Path Threads (4)
│  ├─ FP0: ConnectionTracker, Input Queue
│  ├─ FP1: ConnectionTracker, Input Queue
│  ├─ FP2: ConnectionTracker, Input Queue
│  └─ FP3: ConnectionTracker, Input Queue
│
├─ Output Queue (1)
│  └─ Collects decisions
│
├─ Output Writer Thread (1)
│  └─ PCAPWriter
│
└─ RuleManager (shared)
   └─ Blocking/Allowing rules
```

**Main API:**
```cpp
class DPIEngine {
public:
    struct Config {
        int num_load_balancers;
        int fps_per_lb;
        size_t queue_size;
        std::string rules_file;
        bool verbose;
    };
    
    DPIEngine(const Config& config);
    
    // Initialize threads
    bool initialize();
    
    // Process PCAP file
    bool processFile(const std::string& input_file,
                    const std::string& output_file);
    
    // Rule management
    void blockApp(AppType app);
    void blockIP(const std::string& ip);
    void unblockApp(AppType app);
    
    // Get statistics
    EngineStats getStats() const;
};
```

**Usage Example:**
```cpp
int main() {
    // Create engine with config
    DPIEngine::Config config;
    config.num_load_balancers = 2;
    config.fps_per_lb = 2;
    config.queue_size = 10000;
    
    DPIEngine engine(config);
    
    // Initialize (create threads, queues)
    if (!engine.initialize()) {
        std::cerr << "Initialization failed!\n";
        return 1;
    }
    
    // Add rules
    engine.blockApp(AppType::YOUTUBE);
    engine.blockApp(AppType::FACEBOOK);
    engine.allowApp(AppType::GOOGLE);
    
    // Process file
    if (!engine.processFile("test_dpi.pcap", "output.pcap")) {
        std::cerr << "Processing failed!\n";
        return 1;
    }
    
    // Print statistics
    auto stats = engine.getStats();
    std::cout << "Total: " << stats.packets_processed << " packets\n";
    std::cout << "Forwarded: " << stats.packets_forwarded << "\n";
    std::cout << "Dropped: " << stats.packets_dropped << "\n";
    
    return 0;
}
```

---

## 🔀 Data Flow Diagram

```
┌─ PCAP Input ─────────────────────────────────────────────┐
│ test_dpi.pcap                                            │
│ (Raw Ethernet + IP + TCP/UDP + Payload)                │
└────────────────────┬────────────────────────────────────┘
                     │
                     ▼
        ┌────────────────────────────┐
        │  PCAPReader (Reader Thread)│
        │ • Opens file              │
        │ • Reads raw bytes         │
        │ • Returns 100 packets     │
        └────────────┬───────────────┘
                     │
        ┌────────────▼───────────────┐
        │  Round-robin distribute   │
        │  to LB0 and LB1           │
        └────┬────────────────┬─────┘
             │                │
        ┌────▼────┐      ┌────▼────┐
        │  LB0    │      │  LB1    │
        │Queue    │      │Queue    │
        └────┬────┘      └────┬────┘
             │ extract flow   │
             │ compute hash   │ extract flow
             │ route to FP    │ compute hash
             │ based on hash  │ route to FP
             │                │
        ┌────┴────┬───────┬───┴────┬┐
        │          │       │        │
        ▼          ▼       ▼        ▼
    ┌──────┐  ┌──────┐ ┌──────┐ ┌──────┐
    │ FP0  │  │ FP1  │ │ FP2  │ │ FP3  │
    │Input │  │Input │ │Input │ │Input │
    │Queue │  │Queue │ │Queue │ │Queue │
    └──┬───┘  └──┬───┘ └──┬───┘ └──┬───┘
       │ Parse    │ Parse  │ Parse  │ Parse
       │ headers  │headers │headers │headers
       │ Extract  │Extract │Extract │Extract
       │ 5-tuple  │5-tuple │5-tuple │5-tuple
       │ Lookup   │Lookup  │Lookup  │Lookup
       │ conn     │conn    │conn    │conn
       │ state    │state   │state   │state
       │ DPI:SNI  │DPI:SNI │DPI:SNI │DPI:SNI
       │ Classify │Classify│Classify│Classify
       │ Rules    │Rules   │Rules   │Rules
       │ Decision │Decision│Decision│Decision
       ▼          ▼        ▼        ▼
    ┌──────────────────────────────────┐
    │   Output Queue (Thread-safe)     │
    │ • FORWARD decisions              │
    │ • Collected from all FPs         │
    └──────────┬───────────────────────┘
               │
        ┌──────▼────────────┐
        │ OutputWriter      │
        │ (Output Thread)   │
        │ • Creates PCAP    │
        │ • Writes packets  │
        │ • Closes file     │
        └──────┬────────────┘
               │
               ▼
        ┌─ PCAP Output ──┐
        | output.pcap    │
        │ (Filtered)     │
        └────────────────┘
```

---

## 🎯 Example: Processing 3 Packets

### Packet 1: Google HTTPS
```
Raw Bytes:
[Ethernet: 192.168.1.10 → 142.251.10.46]
[IPv4: 192.168.1.10 → 142.251.10.46, Protocol=TCP]
[TCP: port 54321 → 443, SYN flag]
[Payload: "empty" (SYN has no payload)]

Reader Thread:
  └─ Reads, creates PacketJob

Load Balancers:
  LB0: Receives PacketJob
  └─ Extract: (192.168.1.10, 142.251.10.46, 54321, 443, TCP)
  └─ Hash: 0x12345678 % 4 = 0
  └─ Route to FP0 queue

Fast Path 0:
  1. Parse headers → get 5-tuple, src_port=54321, dest_port=443
  2. Connection tracking: new connection
  3. DPI: TCP port 443, but SYN has no payload
  4. Classification: UNKNOWN (no SNI yet)
  5. Rules: HTTPS/Unknown? → FORWARD
  6. Output: PacketAction::FORWARD

Output Writer:
  └─ Writes packet to output.pcap ✓
```

### Packet 2: Google HTTPS (TLS ClientHello)
```
Raw Bytes:
[Ethernet: 192.168.1.10 → 142.251.10.46]
[IPv4: same source/dest]
[TCP: same ports, PSH+ACK flags]
[Payload: 0x16 0x03 0x03 ... 0x00 0x00 "google.com"]
          ^TLS     ^Version  ^SNI ext   ^SNI value

Reader Thread:
  └─ Reads, creates PacketJob

Load Balancers:
  Same 5-tuple → same hash → same FP (FP0)

Fast Path 0:
  1. Parse headers → same 5-tuple
  2. Connection tracking: LOOKUP → found!
  3. DPI: Extract SNI
      - Byte 0 = 0x16 (TLS) ✓
      - TLS Version 0x0303 (TLS 1.2) ✓
      - Extensions found
      - SNI extension type 0x0000 ✓
      - SNI Value: "google.com"
  4. Classification: "google.com" → GOOGLE
  5. Update connection: app=GOOGLE, sni="google.com"
  6. Rules: Allow GOOGLE? YES → FORWARD
  7. Output: PacketAction::FORWARD

Output Writer:
  └─ Writes packet to output.pcap ✓
```

### Packet 3: YouTube HTTPS (TLS ClientHello)
```
Raw Bytes:
[Ethernet: 192.168.1.20 → 142.251.41.1]
[IPv4: 192.168.1.20 → 142.251.41.1, Protocol=TCP]
[TCP: port 54322 → 443, PSH+ACK]
[Payload: 0x16 0x03 0x03 ... 0x00 0x00 "youtube.com"]

Reader Thread:
  └─ Reads, creates PacketJob

Load Balancers:
  Different 5-tuple:
    (192.168.1.20, 142.251.41.1, 54322, 443, TCP)
  Hash: 0x87654321 % 4 = 3
  Route to FP3 queue

Fast Path 3:
  1. Parse headers → new 5-tuple
  2. Connection tracking: new connection
  3. DPI: Extract SNI
      - Result: "youtube.com"
  4. Classification: YOUTUBE
  5. Update connection: app=YOUTUBE
  6. Rules: Block YOUTUBE? YES → DROP
  7. Output: PacketAction::DROP

Output Writer:
  └─ Packet NOT written to output.pcap ✗
```

### Statistics
```
Packets processed: 3
Packets forwarded: 2 (Google packets)
Packets dropped: 1 (YouTube packet)

Output file: output.pcap contains 2 packets only
```

---

## 🧬 Key Design Patterns

### 1. Producer-Consumer Pattern
```cpp
// Reader produces
while (reader.readNextPacket(pkt)) {
    lb_queue.push(pkt);  // Queue is the buffer
}

// LB consumes, then produces
while (running) {
    PacketJob job = lb_queue.pop();  // Consume from reader
    fp_queues[i].push(job);          // Produce to FP
}

// FP consumes
while (running) {
    PacketJob job = fp_queue.pop();  // Consume from LB
    // Process...
}
```

### 2. Consistent Hashing
```cpp
// Same flow always goes to same processor
FiveTuple flow = {src_ip, dst_ip, src_port, dst_port, proto};

size_t hash1 = flow.hash();
int fp_index1 = hash1 % 4;

FiveTuple flow2 = {src_ip, dst_ip, src_port, dst_port, proto};
size_t hash2 = flow2.hash();
int fp_index2 = hash2 % 4;

assert(fp_index1 == fp_index2);  // Always same FP!
```

### 3. Lock-Free Threading
```cpp
// No locks needed - queues provide synchronization
Thread1 → [Queue] → Thread2
         Thread-safe push/pop

Benefits:
- No mutex contention
- No deadlocks
- Better cache locality
- True parallelism
```

### 4. Connection State Caching
```cpp
// First packet: expensive DPI
if (conn_map.find(flow) == conn_map.end()) {
    // New connection - extract SNI, classify
    auto sni = SNIExtractor::extract(...);  // Expensive
    state.app = classify(sni);
} else {
    // Known connection - use cached state
    state = conn_map[flow];  // Fast lookup
}
```

---

## 🔗 Component Interaction Map

```
┌─────────────────────────────────────────────────────────┐
│                  DPIEngine (Main)                       │
│  • Owns all threads and queues                          │
│  • Coordinates initialization                           │
│  • Provides high-level API                              │
└─────────────────────────────────────────────────────────┘
         │                    │                    │
         ├─read──────────────┤                    │
         │ (via)             │                    │
         ▼                   ▼                    ▼
    ┌─────────┐         ┌──────────┐        ┌──────────┐
    │PCAPReader│      │RuleManager│       │(LBs/FPs,│
    │(reads)   │      │(rules)    │       │threads) │
    └─────────┘       └──────────┘        └──────────┘
         │                    ▲
         │                    │
         │ PacketJob          │
         │                    │           ┌───────────┐
         └────┬───────────────┤           │Connection│
              │ distribute    │           │Tracker(1)│
              │ round-robin   │           └───────────┘
              │               │                  ▲
              ▼               │                  │
        ┌─────────────┐       │          FP uses for
        │Load Balancer│       │          state tracking
        │Thread (2)   │       │
        └──────┬──────┘       │
               │ extract      │
               │ flow, hash   │
               │              │
               ▼              │
    ┌──────────────────────┐  │
    │Fast Path Thread (4)  │  │
    │uses →────────────────┼──┘
    │ ConnectionTracker    │
    │ RuleManager          │
    │ SNIExtractor         │
    │ PacketParser         │
    └──────┬───────────────┘
           │
           │ PacketAction
           │ (FORWARD/DROP)
           │
           ▼
    ┌──────────────────┐
    │OutputQueue       │
    │(collects results)│
    └─────────┬────────┘
              │
              ▼
    ┌──────────────────┐
    │OutputWriter      │
    │(writes to PCAP)  │
    └──────────────────┘
```

---

## 📚 Reading Order for Understanding

1. **Start Here**: `types.h` - Understand FiveTuple and AppType
2. **Then**: `packet_parser.h` - Understand packet structure  
3. **Then**: `sni_extractor.h` - Understand SNI extraction
4. **Then**: `connection_tracker.h` - Understand flow state
5. **Then**: `rule_manager.h` - Understand rule evaluation
6. **Then**: `pcap_reader.h` - Understand I/O
7. **Then**: `load_balancer.h` - Understand distribution
8. **Then**: `fast_path.h` - Understand processing
9. **Finally**: `dpi_engine.h` - Understand orchestration

---

## 🎓 Key Takeaways

| Component | Purpose | Key Insight |
|-----------|---------|------------|
| types.h | Defines FiveTuple | Same flow always hashes to same location |
| pcap_reader.h | Reads packets | Raw bytes → PacketJob |
| packet_parser.h | Parses layers | Raw bytes → Structured data |
| sni_extractor.h | Extracts SNI | TLS payload → Hostname |
| connection_tracker.h | Tracks flows | Caches expensive DPI results |
| rule_manager.h | Evaluates rules | Connection state → FORWARD/DROP |
| load_balancer.h | Routes packets | Hash(5-tuple) → FP index |
| fast_path.h | Processes packets | Heavy lifting - DPI, rules, decisions |
| dpi_engine.h | Orchestrates all | High-level API, thread coordination |

---

*Code Walkthrough Generated: March 13, 2026*
