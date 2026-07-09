import os
import sys
import json
import queue
import threading
import time
import argparse
from datetime import datetime

# Local module imports
from utils.logger import SecureWallLogger
from utils.geoip import GeoIPLookup
from utils.reporting import SecureWallReportGenerator
from core.rules import RuleEngine
from core.capture import PacketCaptureEngine
from core.enforcer import FirewallEnforcer
from analysis.dpi import DPIScanner
from analysis.dns_filter import DNSFilter
from analysis.anomaly import AnomalyDetector
from ui.notifications import DesktopNotifier
from ui.dashboard import DashboardApp, HAS_TEXTUAL

# Create queue to share packet events safely with UI thread
dashboard_queue = queue.Queue()
system_running = True

def main():
    parser = argparse.ArgumentParser(description="SECUREWALL Personal Firewall")
    parser.add_argument("--interface", help="Network interface to sniff on (Linux only)", default=None)
    parser.add_argument("--no-ui", action="store_true", help="Run in headless daemon mode without TUI dashboard")
    args = parser.parse_args()

    # Create logs path
    if not os.path.exists("logs"):
        os.makedirs("logs")

    # 1. Load configuration settings
    settings_path = "config/settings.json"
    settings = {}
    if os.path.exists(settings_path):
        try:
            with open(settings_path, 'r') as f:
                settings = json.load(f)
        except Exception as e:
            print(f"Error loading settings file: {e}")
            sys.exit(1)
    else:
        print("Configuration file config/settings.json not found.")
        sys.exit(1)

    general_settings = settings.get("general", {})
    dpi_settings = settings.get("dpi", {})
    anomaly_settings = settings.get("anomaly", {})
    response_settings = settings.get("automated_response", {})

    # 2. Initialize Core Subsystems
    wall_logger = SecureWallLogger(
        log_dir=general_settings.get("log_dir", "logs"),
        filename=general_settings.get("log_filename", "securewall.log")
    )
    wall_logger.log_event("INFO", "SYSTEM_STARTUP", "Initializing SECUREWALL modules.")

    geoip = GeoIPLookup(db_path=general_settings.get("geoip_db_path", "config/GeoLite2-Country.mmdb"))
    rules_engine = RuleEngine()
    enforcer = FirewallEnforcer()
    notifier = DesktopNotifier()

    # 3. Initialize Analysis Subsystems
    dpi_scanner = DPIScanner(signatures=dpi_settings.get("signatures"))
    dns_filter = DNSFilter(threat_domains=general_settings.get("dns_threat_list"))
    anomaly_detector = AnomalyDetector(settings=anomaly_settings)
    report_gen = SecureWallReportGenerator(log_path=wall_logger.log_path)

    # 4. Define Central Packet Evaluator Callback
    def packet_evaluator_callback(packet_info, payload):
        """Processes each captured packet through checking, logging, and rules enforcement."""
        if not system_running:
            return

        # Perform Geo-IP lookup
        country_info = geoip.lookup_country(packet_info["src_ip"] if packet_info["direction"] == "inbound" else packet_info["dst_ip"])
        packet_info["country"] = country_info["country_name"] if country_info else "Unknown"

        # Apply default action initially
        eval_action = "ALLOW"
        rule_id = "DEFAULT_ALLOW"

        # A. Evaluate firewall rule engine matching
        matched_rule = rules_engine.match_packet(packet_info)
        if matched_rule:
            eval_action = matched_rule["action"]
            rule_id = matched_rule["id"]

        packet_info["action"] = eval_action
        packet_info["rule_id"] = rule_id

        # B. Perform Deep Packet Inspection (DPI) if enabled
        if dpi_settings.get("enabled", True) and eval_action != "BLOCK":
            dpi_result = dpi_scanner.scan_payload(payload)
            if dpi_result:
                # Trigger alert structure
                alert_info = {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "type": "DPI_ALERT",
                    "details": {
                        "signature": dpi_result["signature"],
                        "severity": dpi_result["severity"],
                        "src_ip": packet_info["src_ip"],
                        "dst_ip": packet_info["dst_ip"],
                        "process": packet_info["process_name"]
                    }
                }
                wall_logger.log_packet(alert_info)
                dashboard_queue.put(alert_info)

                notifier.send_alert("SECUREWALL DPI ALERT", f"Suspicious signature '{dpi_result['signature']}' found in traffic from {packet_info['process_name']}")
                
                # Check for automated process quarantine on high-severity DPI leaks
                if dpi_result["severity"] == "HIGH" and response_settings.get("quarantine_high_severity"):
                    enforcer.quarantine_process(packet_info["process_id"], action=response_settings.get("action", "suspend"))

        # C. DNS Block Filtering check
        if eval_action != "BLOCK":
            dns_result = dns_filter.inspect_dns_packet(payload)
            if dns_result:
                dns_alert = {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "type": "DNS_BLOCKED",
                    "details": {
                        "domain": dns_result["domain"],
                        "src_ip": packet_info["src_ip"],
                        "dst_ip": packet_info["dst_ip"],
                        "process": packet_info["process_name"]
                    }
                }
                wall_logger.log_packet(dns_alert)
                dashboard_queue.put(dns_alert)

                notifier.send_alert("SECUREWALL DNS ALERT", f"Blocked resolving of blacklisted domain: {dns_result['domain']}")
                eval_action = "BLOCK"
                rule_id = "DNS_THREAT_BLOCK"
                
                # Block dynamically
                enforcer.block_flow(packet_info)

            # Secondary DNS block: check if packet destination IP is a known resolved malicious threat IP
            if dns_filter.is_ip_blocked(packet_info["dst_ip"]):
                eval_action = "BLOCK"
                rule_id = "DNS_IP_THREAT_BLOCK"
                enforcer.block_flow(packet_info)

        # D. Anomaly Traffic profiling check
        if eval_action != "BLOCK" and packet_info.get("process_name"):
            anomaly_result = anomaly_detector.record_packet(
                packet_info["process_name"], packet_info["size"], packet_info["dst_ip"]
            )
            if anomaly_result:
                anomaly_alert = {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "type": "ANOMALY_ALERT",
                    "details": {
                        "metric": anomaly_result["metric"],
                        "process": anomaly_result["process"],
                        "severity": anomaly_result["severity"]
                    }
                }
                wall_logger.log_packet(anomaly_alert)
                dashboard_queue.put(anomaly_alert)

                notifier.send_alert("SECUREWALL ANOMALY ALERT", f"Process {anomaly_result['process']} flagged: {anomaly_result['metric']}")
                
                # Auto quarantine process on anomalies if configured
                if anomaly_result["severity"] == "HIGH" and response_settings.get("quarantine_high_severity"):
                    enforcer.quarantine_process(packet_info["process_id"], action=response_settings.get("action", "suspend"))

        # Log & Enforce Action
        packet_info["action"] = eval_action
        packet_info["rule_id"] = rule_id

        # Strip un-serializable raw scapy packet layer before logging
        serializable_info = packet_info.copy()
        if "raw_packet" in serializable_info:
            del serializable_info["raw_packet"]

        # Log details to JSON Rotating Log
        wall_logger.log_packet(serializable_info)

        # Send packet data to Dashboard queue
        dashboard_queue.put(serializable_info)

        # If rule was to block, call enforcer adapter (iptables/netsh)
        if eval_action == "BLOCK" and rule_id != "DNS_THREAT_BLOCK" and rule_id != "DNS_IP_THREAT_BLOCK":
            enforcer.block_flow(packet_info)

    # 5. Initialize Packet Capture Thread
    capture_engine = PacketCaptureEngine(callback=packet_evaluator_callback, interface=args.interface)
    capture_thread = threading.Thread(target=capture_engine.start, daemon=True)
    capture_thread.start()

    # 6. Periodic reporting thread (generates PDF summary every 24 hours, stubbed here at 60 mins for demonstration)
    def report_scheduler():
        while system_running:
            time.sleep(3600)  # Wait 1 hour
            logger_path = report_gen.generate_daily_report()
            wall_logger.log_event("INFO", "REPORT_GENERATED", f"Daily PDF summary generated at {logger_path}")

    scheduler_thread = threading.Thread(target=report_scheduler, daemon=True)
    scheduler_thread.start()

    # 7. Start dashboard UI or run in headless daemon mode
    if args.no_ui or not HAS_TEXTUAL:
        print("Running in headless daemon mode. Press Ctrl+C to terminate.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nShutting down SECUREWALL...")
    else:
        # Run Textual Dashboard (blocking call)
        app = DashboardApp(dashboard_queue=dashboard_queue)
        try:
            app.run()
        finally:
            # Cleanup after closing Dashboard TUI
            global system_running
            system_running = False
            capture_engine.stop()
            geoip.close()
            print("SECUREWALL personal firewall stopped. Log data saved in logs/ directory.")

if __name__ == "__main__":
    main()
