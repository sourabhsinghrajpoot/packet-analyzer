# Packet Analyzer - Quick Start & Build Guide

## 🚀 Quick Start (5 Minutes)

### For Windows Users

#### Option 1: Install Visual Studio (Easiest)
1. Download Visual Studio Community: https://visualstudio.microsoft.com/
2. Install with "Desktop development with C++" workload
3. In VS, open the folder: `File → Open → Folder`
4. Navigate to `Packet_analyzer-main/Packet_analyzer-main`
5. VS detects CMakeLists.txt automatically
6. Build: `Build → Build All`
7. Run: Terminal → New Terminal
   ```cmd
   Debug\packet_analyzer.exe test_dpi.pcap output.pcap
   ```

#### Option 2: Command Line (With MSVC installed)
```cmd
cd c:\Users\sourabh singh\Downloads\Packet_analyzer-main\Packet_analyzer-main

:: Compile all sources into dpi_engine.exe
cl /EHsc /std:c++17 /O2 /I include /Fe:dpi_engine.exe ^
    src\dpi_mt.cpp ^
    src\pcap_reader.cpp ^
    src\packet_parser.cpp ^
    src\sni_extractor.cpp ^
    src\connection_tracker.cpp ^
    src\load_balancer.cpp ^
    src\fast_path.cpp ^
    src\rule_manager.cpp ^
    src\types.cpp

:: Run
dpi_engine.exe test_dpi.pcap output.pcap

:: View output
type output.pcap | more
```

#### Option 3: Using CMake
```cmd
cd Packet_analyzer-main

:: Create build directory
mkdir build
cd build

:: Configure and build
cmake ..
cmake --build . --config Release

:: Run from build directory
Release\packet_analyzer.exe ..\test_dpi.pcap output.pcap
```

### For Linux Users

```bash
cd ~/Packet_analyzer-main

# Option A: GCC
g++ -std=c++17 -O2 -pthread \
    -I include \
    src/dpi_mt.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/connection_tracker.cpp \
    src/load_balancer.cpp \
    src/fast_path.cpp \
    src/rule_manager.cpp \
    src/types.cpp \
    -o dpi_engine

# Option B: Clang
clang++ -std=c++17 -O2 -pthread \
    -I include \
    src/*.cpp \
    -o dpi_engine

# Option C: CMake
mkdir build && cd build
cmake ..
make -j$(nproc)
cd ..

# Run
./dpi_engine test_dpi.pcap output.pcap
```

### For macOS Users

```bash
# Install Homebrew if needed
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Install dependencies
brew install cmake

cd ~/Packet_analyzer-main

# Build with Clang (default on macOS)
clang++ -std=c++17 -O2 -pthread \
    -I include \
    src/dpi_mt.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/connection_tracker.cpp \
    src/load_balancer.cpp \
    src/fast_path.cpp \
    src/rule_manager.cpp \
    src/types.cpp \
    -o dpi_engine

# Run
./dpi_engine test_dpi.pcap output.pcap
```

---

## 📋 Prerequisites Check

### Windows
```cmd
:: Check for MSVC compiler
cl /help >nul 2>&1 && echo "MSVC: OK" || echo "MSVC: NOT FOUND"

:: Check for CMake
cmake --version >nul 2>&1 && echo "CMake: OK" || echo "CMake: NOT FOUND"

:: Check for Git (optional, for version control)
git --version >nul 2>&1 && echo "Git: OK" || echo "Git: NOT FOUND"
```

### Linux
```bash
# Check GCC/Clang
which g++ && echo "GCC: OK" || echo "GCC: NOT FOUND"
which clang++ && echo "Clang: OK" || echo "Clang: NOT FOUND"

# Check CMake
cmake --version

# Check development headers (on Debian/Ubuntu)
dpkg -l | grep build-essential
```

### macOS
```bash
# Check Clang (included with Xcode Command Line Tools)
xcode-select --install  # If not installed

# Verify
clang --version
cmake --version
```

---

## 🔧 Detailed Compilation Instructions

### Method 1: Manual MSVC (Windows Only)

**Files to compile:**
```
src/dpi_mt.cpp              ← Main multi-threaded engine
src/pcap_reader.cpp         ← PCAP file I/O
src/packet_parser.cpp       ← Protocol parsing
src/sni_extractor.cpp       ← TLS SNI extraction
src/connection_tracker.cpp  ← Flow tracking
src/load_balancer.cpp       ← Load balancer thread
src/fast_path.cpp           ← Fast path processor thread
src/rule_manager.cpp        ← Rule evaluation
src/types.cpp               ← Type definitions
```

**Step-by-step:**
```bash
REM 1. Navigate to project
cd /d C:\Users\sourabh singh\Downloads\Packet_analyzer-main\Packet_analyzer-main

REM 2. Compile individual objects (optional, for debugging)
cl /EHsc /std:c++17 /O2 /I include /c src/types.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/pcap_reader.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/packet_parser.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/sni_extractor.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/connection_tracker.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/load_balancer.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/fast_path.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/rule_manager.cpp
cl /EHsc /std:c++17 /O2 /I include /c src/dpi_mt.cpp

REM 3. Link objects into executable
link /OUT:dpi_engine.exe types.obj pcap_reader.obj packet_parser.obj ^
     sni_extractor.obj connection_tracker.obj load_balancer.obj ^
     fast_path.obj rule_manager.obj dpi_mt.obj

REM 4. Run
dpi_engine.exe test_dpi.pcap output.pcap
```

### Method 2: GCC/Clang (All Platforms)

**Single command compilation:**
```bash
# Linux/macOS
g++ -std=c++17 -O2 -pthread \
    -I include \
    src/types.cpp \
    src/pcap_reader.cpp \
    src/packet_parser.cpp \
    src/sni_extractor.cpp \
    src/connection_tracker.cpp \
    src/load_balancer.cpp \
    src/fast_path.cpp \
    src/rule_manager.cpp \
    src/dpi_mt.cpp \
    -o dpi_engine

# Run
./dpi_engine test_dpi.pcap output.pcap
```

**With debugging symbols:**
```bash
g++ -std=c++17 -g -O0 -pthread \
    -I include \
    src/*.cpp \
    -o dpi_engine_debug

# Debug with GDB
gdb ./dpi_engine_debug
```

### Method 3: CMake (Recommended)

**Step 1: Review CMakeLists.txt**
```cmake
# The provided CMakeLists.txt is for a simpler version
# For multi-threaded version, we need to update it

# Current: src/main.cpp, pcap_reader.cpp, packet_parser.cpp
# Should add: dpi_mt.cpp and all supporting files
```

**Step 2: Update CMakeLists.txt**

If CMakeLists.txt doesn't include all files, update it:
```cmake
cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Enable threading
find_package(Threads REQUIRED)

# Header files location
include_directories(${CMAKE_SOURCE_DIR}/include)

# All source files
set(SOURCES
    src/dpi_mt.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/connection_tracker.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/rule_manager.cpp
    src/types.cpp
)

# Create executable
add_executable(packet_analyzer ${SOURCES})

# Link threads
target_link_libraries(packet_analyzer PUBLIC Threads::Threads)

# Optimization flags
if(MSVC)
    target_compile_options(packet_analyzer PRIVATE /O2 /EHsc)
else()
    target_compile_options(packet_analyzer PRIVATE -O2)
endif()
```

**Step 3: Build**
```bash
mkdir build
cd build
cmake ..
cmake --build . --config Release
```

---

## 🏃 Running the Engine

### Basic Usage
```bash
# Analyze test_dpi.pcap and write results to output.pcap
./dpi_engine test_dpi.pcap output.pcap
```

### Expected Output
```
[INFO] Loading packets from: test_dpi.pcap
[INFO] Starting DPI Engine...
[INFO] 2 Load Balancer threads
[INFO] 4 Fast Path threads (2 per LB)

[INFO] Processing packets...
[■■■■■■■■■■] 100%

[INFO] Processing complete!

=== Statistics ===
Total packets processed: 100
Packets forwarded:       87
Packets dropped:         13

Load Balancer 0: 50 packets → FP0: 25, FP1: 25
Load Balancer 1: 50 packets → FP2: 25, FP3: 25

Fast Path 0: 25 processed, 22 forwarded, 3 dropped
            - 8 unique connections
            - 3 SNI extractions
            
Fast Path 1: 25 processed, 25 forwarded, 0 dropped
            - 10 unique connections
            - 5 SNI extractions
            
Fast Path 2: 25 processed, 20 forwarded, 5 dropped
            - 7 unique connections
            - 2 SNI extractions
            
Fast Path 3: 25 processed, 20 forwarded, 5 dropped
            - 6 unique connections
            - 4 SNI extractions

Output written to: output.pcap
```

### With Verbose Logging
```bash
# Enable detailed logging (if implemented)
./dpi_engine test_dpi.pcap output.pcap --verbose

# Might show:
# [VERBOSE] Packet 1: (192.168.1.10 → 142.251.41.1:443 TCP)
# [VERBOSE] FP3: TLS detected, extracting SNI...
# [VERBOSE] FP3: SNI extracted: "youtube.com" → AppType::YOUTUBE
# [VERBOSE] FP3: Rule check: YOUTUBE in block list? NO
# [VERBOSE] FP3: Decision: FORWARD
# ...
```

---

## 🧪 Testing & Validation

### Test 1: Verify Compilation
```bash
# Compile should produce no errors
./dpi_engine

# Should show usage or version info (depends on implementation)
```

### Test 2: Process Test File
```bash
# Run on provided test data
./dpi_engine test_dpi.pcap output_test.pcap

# Verify output file exists and has content
ls -lh output_test.pcap

# Expected: File should be slightly smaller (dropped packets)
```

### Test 3: Compare with Reference
```bash
# Compare with reference output
cmp output_test.pcap reference_output.pcap
# OR
diff output_test.pcap reference_output.pcap

# You can also use a hex editor to inspect both files
hexdump -C output_test.pcap | head -50
```

### Test 4: Generate New Test Data
```bash
# If you want to create different test cases
python generate_test_pcap.py

# This creates a new test_dpi.pcap with random packets
```

---

## ⚙️ Configuration

### Rule Configuration (Code-based)

Currently rules are defined in the source code. To add rules, modify by adding calls to the DPI engine:

```cpp
// In your main code after creating DPIEngine:
engine.blockApp(AppType::YOUTUBE);
engine.blockApp(AppType::FACEBOOK);
engine.allowApp(AppType::GOOGLE);

engine.blockIP("142.251.0.0");  // YouTube IP range
engine.blockPort(22);            // SSH

// Then process
engine.processFile("test_dpi.pcap", "output.pcap");
```

### Tuning Parameters

Edit these in code or make configurable:

```cpp
// In dpi_engine.h or dpi_mt.cpp
Config config;
config.num_load_balancers = 2;      // Can increase (e.g., 4 for high-core systems)
config.fps_per_lb = 2;              // Can increase (e.g., 4 on 16-core system)
config.queue_size = 10000;          // Increase for high-throughput scenarios
config.verbose = false;             // Set true for debugging
```

**Performance Tuning:**
- More LBs + FPs = Higher throughput (scales with CPU cores)
- Larger queues = More memory, but handles spikes better
- Verbose = Debugging, slower (disable in production)

---

## 🐛 Troubleshooting

### Issue 1: Compilation Errors

**Error**: "Cannot find header files"
```bash
# Solution: Ensure -I include flag is used
# ✓ g++ -I include ...
# ✗ g++ ... (missing -I)
```

**Error**: "Undefined reference to 'pthread_'"
```bash
# Solution: Link threading library
# ✓ g++ ... -pthread
# ✗ g++ ... (missing -pthread)
```

**Error**: "std::optional not available"
```bash
# Solution: Use C++17 standard
# ✓ g++ -std=c++17 ...
# ✗ g++ -std=c++11 ... (too old)
```

### Issue 2: Runtime Errors

**Error**: "Cannot open test_dpi.pcap"
```bash
# Check file exists
ls -l test_dpi.pcap

# Check permissions
chmod 644 test_dpi.pcap
```

**Error**: "SNI extraction fails"
```bash
# Check if packet is actually TLS
# Verify byte 0 is 0x16 (TLS handshake marker)
hexdump -C test_dpi.pcap | head
```

**Error**: "No packets processed"
```bash
# Verify pcap file is valid
file test_dpi.pcap
# Should show: "test_dpi.pcap: tcpdump capture file (big-endian)"
```

### Issue 3: Performance Issues

**Slow processing:**
```
1. Check CPU usage: Top 25% per thread = expected
2. Increase num_load_balancers if available cores > 6
3. Reduce verbose logging
4. Profile with: perf record ./dpi_engine ... && perf report
```

**Memory issues:**
```
1. Reduce queue_size (10000 → 5000)
2. Reduce fps_per_lb (2 → 1)
3. Check for connection state leaks (aging)
```

---

## 📊 Build Verification Checklist

- [ ] Windows/Linux/macOS compiler installed
- [ ] C++17 support available
- [ ] Threading library available
- [ ] Test files present (test_dpi.pcap)
- [ ] Directory structure verified
- [ ] Compilation errors resolved
- [ ] Executable created successfully
- [ ] Test run completes without crashes
- [ ] Output file generated and has content
- [ ] Statistics reported correctly

---

## 📚 Next Steps

1. **Understand the Architecture**: Read [ARCHITECTURE_VISUAL.md](ARCHITECTURE_VISUAL.md)
2. **Review Project Documentation**: Read [README.md](README.md) & [PROJECT_ANALYSIS.md](PROJECT_ANALYSIS.md)
3. **Explore Code**: Start with `src/main.cpp` (simple) before `src/dpi_mt.cpp` (complex)
4. **Modify Rules**: Add custom blocking/allowing logic in rule_manager
5. **Extend Functionality**: Add new protocol parsers or classification methods
6. **Optimize**: Profile and optimize hot paths

---

## 📞 Quick Reference

| Task | Command |
|------|---------|
| Compile (GCC) | `g++ -std=c++17 -O2 -pthread -I include src/*.cpp -o dpi_engine` |
| Compile (MSVC) | `cl /EHsc /std:c++17 /O2 /I include src/dpi_mt.cpp ... -Fe:dpi_engine.exe` |
| Run | `./dpi_engine test_dpi.pcap output.pcap` |
| Debug (GDB) | `gdb ./dpi_engine_debug` |
| Check PCAP | `hexdump -C test_dpi.pcap \| head -20` |
| View Output | `hexdump -C output.pcap \| head -20` |
| Rebuild | `cmake --build . --config Release` |

---

*Build Guide Generated: March 13, 2026*
