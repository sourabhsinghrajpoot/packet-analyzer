cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Source files
set(SOURCES
    src/main.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

# Header files location
include_directories(${CMAKE_SOURCE_DIR}/include)# Windows
cl /EHsc /std:c++17 /O2 /I include /Fe:dpi_engine.exe src/dpi_mt.cpp src/*.cpp

# Linux/macOS
g++ -std=c++17 -O2 -pthread -I include src/*.cpp -o dpi_engine

# Run
./dpi_engine test_dpi.pcap output.pcap

# Create the executable
add_executable(packet_analyzer ${SOURCES})

# For macOS, we might need to link against system libraries later
if(APPLE)
    # Add any macOS-specific settings here
endif()
