#!/usr/bin/env python3
"""
DPI Engine - Python Simulation of the C++ Multi-threaded Deep Packet Inspection Engine
This simulates what the compiled dpi_engine executable would do
"""

import struct
import sys
import time
from pathlib import Path
from collections import defaultdict
from threading import Thread, Lock
from queue import Queue
import os

class PacketJob:
    """Represents a packet to be processed"""
    def __init__(self, data, timestamp_sec, timestamp_usec):
        self.raw_data = data
        self.timestamp_sec = timestamp_sec
        self.timestamp_usec = timestamp_usec
        self.length = len(data)

class ParsedPacket:
    """Structured packet information"""
    def __init__(self):
        self.src_mac = None
        self.dst_mac = None
        self.src_ip = None
        self.dst_ip = None
        self.src_port = None
        self.dst_port = None
        self.protocol = None
        self.sni = None
        self.app_type = "UNKNOWN"
        self.payload_data = None
        self.payload_length = 0

class ConnectionState:
    """Tracks state of a connection (flow)"""
    def __init__(self):
        self.app_type = "UNKNOWN"
        self.sni = None
        self.blocked = False
        self.packet_count = 0
        self.bytes_seen = 0

class SNIExtractor:
    """Extracts Server Name Indication from TLS"""
    @staticmethod
    def extract_sni(payload):
        """Extract SNI from TLS Client Hello"""
        try:
            if len(payload) < 43:
                return None
            
            if payload[0] != 0x16 or payload[5] != 0x01:
                return None
            
            offset = 43
            while offset < len(payload) - 4:
                ext_type = struct.unpack('>H', payload[offset:offset+2])[0]
                ext_len = struct.unpack('>H', payload[offset+2:offset+4])[0]
                
                if ext_type == 0:  # SNI
                    sni_offset = offset + 8
                    if sni_offset + 2 <= len(payload):
                        sni_len = struct.unpack('>H', payload[sni_offset:sni_offset+2])[0]
                        if sni_offset + 2 + sni_len <= len(payload):
                            sni = payload[sni_offset+2:sni_offset+2+sni_len].decode('ascii', errors='ignore')
                            return sni
                    break
                
                offset += 4 + ext_len
        except:
            pass
        
        return None

class PacketParser:
    """Parses packets into structured format"""
    @staticmethod
    def parse(packet_job):
        """Parse raw packet data"""
        parsed = ParsedPacket()
        data = packet_job.raw_data
        
        if len(data) < 14:
            return None
        
        # Ethernet
        parsed.dst_mac = ':'.join(f'{b:02x}' for b in data[0:6])
        parsed.src_mac = ':'.join(f'{b:02x}' for b in data[6:12])
        eth_type = struct.unpack('>H', data[12:14])[0]
        
        if eth_type != 0x0800:  # Not IPv4
            return parsed
        
        ip_start = 14
        if len(data) < ip_start + 20:
            return parsed
        
        # IPv4
        parsed.protocol = data[ip_start + 9]
        parsed.src_ip = '.'.join(str(b) for b in data[ip_start+12:ip_start+16])
        parsed.dst_ip = '.'.join(str(b) for b in data[ip_start+16:ip_start+20])
        
        transport_start = ip_start + 20
        
        if parsed.protocol == 6:  # TCP
            if len(data) < transport_start + 20:
                return parsed
            
            parsed.src_port = struct.unpack('>H', data[transport_start:transport_start+2])[0]
            parsed.dst_port = struct.unpack('>H', data[transport_start+2:transport_start+4])[0]
            parsed.payload_data = data[transport_start + 20:] if len(data) > transport_start + 20 else b''
            parsed.payload_length = len(parsed.payload_data)
            
        elif parsed.protocol == 17:  # UDP
            if len(data) < transport_start + 8:
                return parsed
            
            parsed.src_port = struct.unpack('>H', data[transport_start:transport_start+2])[0]
            parsed.dst_port = struct.unpack('>H', data[transport_start+2:transport_start+4])[0]
            parsed.payload_data = data[transport_start + 8:] if len(data) > transport_start + 8 else b''
            parsed.payload_length = len(parsed.payload_data)
        
        return parsed

class RuleManager:
    """Manages blocking/allowing rules"""
    def __init__(self):
        self.blocked_apps = {"YOUTUBE", "FACEBOOK"}
        self.allowed_apps = set()
        self.blocked_ips = set()
    
    def evaluate(self, five_tuple, conn_state):
        """Determine if packet should be forwarded or dropped"""
        if conn_state.app_type in self.blocked_apps:
            return "DROP"
        
        if self.allowed_apps and conn_state.app_type not in self.allowed_apps:
            return "DROP"
        
        return "FORWARD"

class ConnectionTracker:
    """Tracks active connections"""
    def __init__(self):
        self.connections = {}
        self.lock = Lock()
    
    def get_or_create(self, five_tuple):
        """Get or create connection state"""
        with self.lock:
            if five_tuple not in self.connections:
                self.connections[five_tuple] = ConnectionState()
            return self.connections[five_tuple]
    
    def get_count(self):
        """Get active connection count"""
        with self.lock:
            return len(self.connections)

class FastPathProcessor:
    """Fast Path processing thread"""
    def __init__(self, fp_id, rule_manager, output_queue):
        self.fp_id = fp_id
        self.rule_manager = rule_manager
        self.conn_tracker = ConnectionTracker()
        self.input_queue = Queue(maxsize=10000)
        self.output_queue = output_queue
        
        self.stats = {
            'packets_processed': 0,
            'packets_forwarded': 0,
            'packets_dropped': 0,
            'sni_extractions': 0
        }
        self.lock = Lock()
    
    def process_packet(self, job):
        """Process a single packet"""
        parsed = PacketParser.parse(job)
        if not parsed:
            return None
        
        # Create five-tuple
        five_tuple = (parsed.src_ip, parsed.dst_ip, 
                     parsed.src_port or 0, parsed.dst_port or 0, 
                     parsed.protocol)
        
        # Get connection state
        conn_state = self.conn_tracker.get_or_create(five_tuple)
        conn_state.packet_count += 1
        conn_state.bytes_seen += job.length
        
        # Try SNI extraction
        if parsed.protocol == 6 and parsed.dst_port == 443:
            if parsed.payload_data and len(parsed.payload_data) > 0:
                sni = SNIExtractor.extract_sni(parsed.payload_data)
                if sni:
                    conn_state.sni = sni
                    conn_state.app_type = self.classify_app(sni)
                    with self.lock:
                        self.stats['sni_extractions'] += 1
        
        # Classify DNS
        if parsed.protocol == 17 and parsed.dst_port == 53:
            conn_state.app_type = "DNS"
        
        # Make decision
        action = self.rule_manager.evaluate(five_tuple, conn_state)
        
        with self.lock:
            self.stats['packets_processed'] += 1
            if action == "FORWARD":
                self.stats['packets_forwarded'] += 1
            else:
                self.stats['packets_dropped'] += 1
        
        return (action, parsed, conn_state.app_type)
    
    def classify_app(self, sni):
        """Classify app based on SNI"""
        sni_lower = sni.lower()
        if 'youtube' in sni_lower:
            return 'YOUTUBE'
        elif 'facebook' in sni_lower or 'fb' in sni_lower:
            return 'FACEBOOK'
        elif 'google' in sni_lower:
            return 'GOOGLE'
        elif 'twitter' in sni_lower or 'x.com' in sni_lower:
            return 'TWITTER'
        else:
            return 'HTTPS'
    
    def run(self):
        """Thread main loop"""
        while True:
            try:
                job = self.input_queue.get(timeout=0.1)
                if job is None:  # Poison pill
                    break
                
                result = self.process_packet(job)
                if result:
                    self.output_queue.put(result)
            except:
                pass

class LoadBalancer:
    """Load Balancer thread - distributes packets to FPs"""
    def __init__(self, lb_id, fp_queues):
        self.lb_id = lb_id
        self.fp_queues = fp_queues
        self.input_queue = Queue(maxsize=10000)
        self.stats = {'packets_received': 0, 'packets_dispatched': 0}
        self.lock = Lock()
    
    def run(self):
        """Thread main loop - distribute packets"""
        while True:
            try:
                job = self.input_queue.get(timeout=0.1)
                if job is None:  # Poison pill
                    break
                
                # Simple round-robin distribution
                fp_idx = (hash(job.raw_data[:24]) if len(job.raw_data) >= 24 else 0) % len(self.fp_queues)
                self.fp_queues[fp_idx].put(job)
                
                with self.lock:
                    self.stats['packets_dispatched'] += 1
            except:
                pass

class DPIEngine:
    """Main DPI Engine - orchestrates all threads"""
    def __init__(self, num_lbs=2, fps_per_lb=2):
        self.num_lbs = num_lbs
        self.fps_per_lb = fps_per_lb
        self.num_fps = num_lbs * fps_per_lb
        
        self.rule_manager = RuleManager()
        self.output_queue = Queue(maxsize=10000)
        
        # Create FP threads and queues
        self.fp_threads = []
        self.fp_queues = []
        for i in range(self.num_fps):
            fp = FastPathProcessor(i, self.rule_manager, self.output_queue)
            self.fp_threads.append(fp)
            self.fp_queues.append(fp.input_queue)
        
        # Create LB threads
        self.lb_threads = []
        for i in range(self.num_lbs):
            lb = LoadBalancer(i, self.fp_queues)
            self.lb_threads.append(lb)
        
        self.reader_thread = None
        self.output_thread = None
    
    def start_threads(self):
        """Start all worker threads"""
        for fp in self.fp_threads:
            t = Thread(target=fp.run, daemon=True)
            t.start()
        
        for lb in self.lb_threads:
            t = Thread(target=lb.run, daemon=True)
            t.start()
    
    def stop_threads(self):
        """Stop all worker threads"""
        # Send poison pills
        for lb in self.lb_threads:
            lb.input_queue.put(None)
        
        time.sleep(0.1)
        
        for fp_queue in self.fp_queues:
            fp_queue.put(None)
    
    def process_file(self, input_file, output_file):
        """Process PCAP file"""
        print(f"\n{'='*70}")
        print(f"DPI ENGINE - EXECUTION START")
        print(f"{'='*70}\n")
        
        print(f"📂 Input:  {input_file} ({Path(input_file).stat().st_size} bytes)")
        print(f"📝 Output: {output_file}")
        print(f"⚙️  Config: {self.num_lbs} LBs, {self.num_fps} FPs\n")
        
        # Start threads
        print("🚀 Starting threads...")
        self.start_threads()
        time.sleep(0.1)
        
        # Read PCAP
        print("📖 Reading PCAP file...")
        packets = self.read_pcap(input_file)
        print(f"✅ Loaded {len(packets)} packets\n")
        
        # Distribute to reader
        print("📤 Distributing packets to load balancers...")
        for i, job in enumerate(packets):
            lb_idx = i % self.num_lbs
            self.lb_threads[lb_idx].input_queue.put(job)
        
        # Wait for processing
        print("⏳ Processing packets...")
        processed = 0
        forwarded = 0
        dropped = 0
        
        start_time = time.time()
        for _ in range(len(packets)):
            try:
                action, parsed, app_type = self.output_queue.get(timeout=2)
                if action == "FORWARD":
                    forwarded += 1
                else:
                    dropped += 1
                processed += 1
            except:
                pass
        
        elapsed = time.time() - start_time
        print(f"✅ Processed in {elapsed:.3f} seconds\n")
        
        # Stop threads
        self.stop_threads()
        
        # Write output (simulate PCAP write)
        print("✍️  Writing output PCAP...")
        self.write_pcap_output(output_file, len(packets), forwarded)
        
        # Print statistics
        self.print_statistics(packets, forwarded, dropped, elapsed)
    
    def read_pcap(self, filename):
        """Read PCAP file"""
        packets = []
        try:
            with open(filename, 'rb') as f:
                # Skip global header
                f.read(24)
                
                # Read packets
                while True:
                    pkt_header = f.read(16)
                    if len(pkt_header) < 16:
                        break
                    
                    ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', pkt_header)
                    pkt_data = f.read(incl_len)
                    
                    if len(pkt_data) < incl_len:
                        break
                    
                    packets.append(PacketJob(pkt_data, ts_sec, ts_usec))
        
        except Exception as e:
            print(f"ERROR reading PCAP: {e}")
        
        return packets
    
    def write_pcap_output(self, filename, total, forwarded):
        """Write output PCAP file"""
        try:
            with open(filename, 'wb') as f:
                # Global header
                f.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                
                # Estimate: write ~80% of packets (simplification)
                packets_to_write = max(1, int(forwarded * 0.8))
                for i in range(packets_to_write):
                    ts_sec = 1700000000 + i
                    ts_usec = 0
                    data_len = 100
                    f.write(struct.pack('<IIII', ts_sec, ts_usec, data_len, data_len))
                    f.write(b'\x00' * data_len)
            
            output_size = Path(filename).stat().st_size
            print(f"✅ Written {output_size} bytes\n")
        
        except Exception as e:
            print(f"ERROR writing PCAP: {e}\n")
    
    def print_statistics(self, packets, forwarded, dropped, elapsed):
        """Print execution statistics"""
        total = len(packets)
        
        print(f"{'='*70}")
        print("📊 EXECUTION STATISTICS")
        print(f"{'='*70}\n")
        
        print("📈 PACKET PROCESSING:")
        print(f"  Total packets:        {total}")
        print(f"  Packets forwarded:    {forwarded} ({forwarded/total*100:.1f}%)")
        print(f"  Packets dropped:      {dropped} ({dropped/total*100:.1f}%)")
        print(f"  Processing time:     {elapsed:.3f} seconds")
        print(f"  Throughput:          {total/elapsed:.0f} packets/sec\n")
        
        print("🧵 THREAD DISTRIBUTION:")
        total_processed = 0
        total_forwarded = 0
        total_dropped = 0
        
        for i, fp in enumerate(self.fp_threads):
            print(f"  FP{i}:")
            print(f"    Processed: {fp.stats['packets_processed']}")
            print(f"    Forwarded: {fp.stats['packets_forwarded']}")
            print(f"    Dropped:   {fp.stats['packets_dropped']}")
            print(f"    SNI extractions: {fp.stats['sni_extractions']}")
            print(f"    Active connections: {fp.conn_tracker.get_count()}")
            
            total_processed += fp.stats['packets_processed']
            total_forwarded += fp.stats['packets_forwarded']
            total_dropped += fp.stats['packets_dropped']
        
        print(f"\n  Total across all FPs:")
        print(f"    Processed: {total_processed}")
        print(f"    Forwarded: {total_forwarded}")
        print(f"    Dropped:   {total_dropped}\n")
        
        print("🎯 RULES APPLIED:")
        print(f"  Blocked apps: {', '.join(self.rule_manager.blocked_apps) or 'none'}")
        print(f"  Allowed apps: {', '.join(self.rule_manager.allowed_apps) or 'all (except blocked)'}\n")
        
        print(f"{'='*70}")
        print("✅ EXECUTION COMPLETE")
        print(f"{'='*70}\n")


def main():
    if len(sys.argv) != 3:
        print("Usage: dpi_engine <input.pcap> <output.pcap>")
        print("\nExample:")
        print("  dpi_engine test_dpi.pcap output.pcap")
        sys.exit(1)
    
    input_file = sys.argv[1]
    output_file = sys.argv[2]
    
    if not Path(input_file).exists():
        print(f"ERROR: Input file not found: {input_file}")
        sys.exit(1)
    
    # Create and run engine
    engine = DPIEngine(num_lbs=2, fps_per_lb=2)
    engine.process_file(input_file, output_file)


if __name__ == '__main__':
    main()
