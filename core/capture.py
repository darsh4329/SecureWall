import os
import sys
import socket
import logging
from datetime import datetime

logger = logging.getLogger("SECUREWALL")

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    import scapy.all as scapy
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

class PacketCaptureEngine:
    def __init__(self, callback, interface=None):
        """
        Engine responsible for capturing inbound/outbound packets.
        callback: Function called when a packet is ready for evaluation, shape: callback(packet_dict, raw_payload)
        """
        self.callback = callback
        self.interface = interface
        self.running = False
        
        # Cache local IP connections to optimize mapping speeds
        self.connections_cache = {}
        self.last_cache_update = 0

    def start(self):
        self.running = True
        if sys.platform.startswith("win"):
            self._start_windows()
        else:
            self._start_linux()

    def stop(self):
        self.running = False
        logger.info("Packet capture engine stopped.")

    def _start_linux(self):
        """Captures packets using Scapy sniff on Linux."""
        if not HAS_SCAPY:
            logger.error("Scapy is not installed. Linux capture cannot start.")
            return

        logger.info(f"Starting Linux packet capture on interface: {self.interface or 'all'}")
        
        def scapy_handler(pkt):
            if not self.running:
                return True # Stop sniffing
            
            # Filter only IP packets
            if pkt.haslayer('IP'):
                ip_layer = pkt['IP']
                
                # Determine protocol
                protocol = "OTHER"
                src_port = None
                dst_port = None
                payload = None
                
                if pkt.haslayer('TCP'):
                    protocol = "TCP"
                    src_port = pkt['TCP'].sport
                    dst_port = pkt['TCP'].dport
                    payload = bytes(pkt['TCP'].payload)
                elif pkt.haslayer('UDP'):
                    protocol = "UDP"
                    src_port = pkt['UDP'].sport
                    dst_port = pkt['UDP'].dport
                    payload = bytes(pkt['UDP'].payload)
                elif pkt.haslayer('ICMP'):
                    protocol = "ICMP"
                    payload = bytes(pkt['ICMP'].payload)

                # Determine direction: we guess based on local interface IPs (stubbed as outbound here)
                # True direction requires comparing against local system IPs
                direction = "outbound" 
                
                # Find owning process
                pid, proc_name = self.map_packet_to_process(
                    ip_layer.src, src_port, ip_layer.dst, dst_port, protocol
                )

                packet_info = {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "src_ip": ip_layer.src,
                    "dst_ip": ip_layer.dst,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "direction": direction,
                    "process_id": pid,
                    "process_name": proc_name,
                    "size": len(pkt),
                    "raw_packet": pkt
                }
                
                self.callback(packet_info, payload)

        try:
            # Run scapy sniffing in a blocking way for the thread it runs inside
            scapy.sniff(iface=self.interface, prn=scapy_handler, store=0, stop_filter=lambda x: not self.running)
        except Exception as e:
            logger.error(f"Error in Scapy sniffing: {e}")

    def _start_windows(self):
        """
        Placeholder / stub for Windows WinDivert capture.
        Can be upgraded to WinDivert/pydivert when driver is present.
        """
        logger.info("Starting Windows capture stub (requires WinDivert driver / pydivert).")
        try:
            import pydivert
            # Setup divert filter for IP traffic
            with pydivert.WinDivert("ip") as w:
                for packet in w:
                    if not self.running:
                        break
                    
                    # Convert pydivert packet to standard format
                    protocol = "OTHER"
                    if packet.is_tcp:
                        protocol = "TCP"
                    elif packet.is_udp:
                        protocol = "UDP"
                    elif packet.is_icmp:
                        protocol = "ICMP"

                    direction = "inbound" if packet.is_inbound else "outbound"
                    
                    pid, proc_name = self.map_packet_to_process(
                        packet.src_addr, packet.src_port, packet.dst_addr, packet.dst_port, protocol
                    )

                    packet_info = {
                        "timestamp": datetime.utcnow().isoformat() + "Z",
                        "src_ip": packet.src_addr,
                        "dst_ip": packet.dst_addr,
                        "src_port": packet.src_port,
                        "dst_port": packet.dst_port,
                        "protocol": protocol,
                        "direction": direction,
                        "process_id": pid,
                        "process_name": proc_name,
                        "size": len(packet.raw),
                        "raw_packet": packet
                    }
                    
                    self.callback(packet_info, packet.payload)
        except ImportError:
            logger.warning("pydivert module not found. Simulating traffic for Windows dashboard debugging.")
            self._simulate_traffic()
        except Exception as e:
            logger.error(f"WinDivert capture error: {e}. Simulating fallback traffic.")
            self._simulate_traffic()

    def _simulate_traffic(self):
        """Simulates network traffic for testing/debugging when driver is not available."""
        import random
        import time
        
        simulated_destinations = ["8.8.8.8", "1.1.1.1", "104.244.42.1", "142.250.190.46", "badactor.net"]
        simulated_processes = ["chrome.exe", "spotify.exe", "slack.exe", "untrusted_app.exe", "pycharm64.exe"]
        
        while self.running:
            time.sleep(random.uniform(0.1, 1.0))
            is_dns = random.choice([True, False, False, False])
            
            dst_ip = "8.8.8.8" if is_dns else random.choice(simulated_destinations)
            dst_port = 53 if is_dns else random.choice([80, 443, 8080, 22])
            proc = "chrome.exe" if is_dns else random.choice(simulated_processes)
            proto = "UDP" if is_dns else "TCP"
            
            packet_info = {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "src_ip": "192.168.1.100",
                "dst_ip": dst_ip,
                "src_port": random.randint(49152, 65535),
                "dst_port": dst_port,
                "protocol": proto,
                "direction": "outbound",
                "process_id": random.randint(1000, 9999),
                "process_name": proc,
                "size": random.randint(64, 1500),
                "raw_packet": None
            }
            
            # Generate dummy payload strings to trigger DPI alerts or DNS blocks occasionally
            payload = b""
            if is_dns and dst_ip == "8.8.8.8":
                # Simulated raw DNS response query containing badactor.net
                payload = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09badactor\x03net\x00\x00\x01\x00\x01"
            elif dst_port == 80:
                # Simulated HTTP post payload with sensitive info
                payload = f"POST /login HTTP/1.1\r\nHost: target\r\n\r\npassword={random.choice(['secret123', 'adminpass1'])}".encode()
                
            self.callback(packet_info, payload)

    def map_packet_to_process(self, src_ip, src_port, dst_ip, dst_port, protocol):
        """
        Maps socket endpoints to localized process ID and process Name.
        Uses psutil net_connections lookup.
        """
        if not HAS_PSUTIL or src_port is None or dst_port is None:
            return None, None

        # Build search keys (look for local socket ports match)
        try:
            connections = psutil.net_connections(kind='inet')
            for conn in connections:
                # Match port and protocol
                if conn.laddr and conn.laddr.port == src_port:
                    # Verify protocol type matches
                    is_tcp_match = (protocol == "TCP" and conn.type == socket.SOCK_STREAM)
                    is_udp_match = (protocol == "UDP" and conn.type == socket.SOCK_DGRAM)
                    
                    if (is_tcp_match or is_udp_match) and conn.pid:
                        try:
                            proc = psutil.Process(conn.pid)
                            return conn.pid, proc.name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            return conn.pid, "Access Denied"
        except Exception:
            pass

        return None, None
