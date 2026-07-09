import json
import os
import ipaddress
import logging

logger = logging.getLogger("SECUREWALL")

class RuleEngine:
    def __init__(self, rules_path="config/rules.json"):
        self.rules_path = rules_path
        self.rules = []
        self.load_rules()

    def load_rules(self):
        """Loads and parses rules from the rules config file."""
        if not os.path.exists(self.rules_path):
            logger.warning(f"Rules configuration file not found at {self.rules_path}. Defaulting to empty rule set.")
            self.rules = []
            return

        try:
            with open(self.rules_path, 'r') as f:
                rules_raw = json.load(f)
                
            self.rules = []
            for rule in rules_raw:
                # Pre-compile IP networks for fast subnet verification
                parsed_rule = rule.copy()
                if rule.get("src_ip"):
                    try:
                        parsed_rule["src_ip_net"] = ipaddress.ip_network(rule["src_ip"], strict=False)
                    except ValueError:
                        logger.error(f"Invalid source IP subnet format in rule {rule.get('id')}: {rule.get('src_ip')}")
                        parsed_rule["src_ip_net"] = None
                else:
                    parsed_rule["src_ip_net"] = None

                if rule.get("dst_ip"):
                    try:
                        parsed_rule["dst_ip_net"] = ipaddress.ip_network(rule["dst_ip"], strict=False)
                    except ValueError:
                        logger.error(f"Invalid destination IP subnet format in rule {rule.get('id')}: {rule.get('dst_ip')}")
                        parsed_rule["dst_ip_net"] = None
                else:
                    parsed_rule["dst_ip_net"] = None
                
                self.rules.append(parsed_rule)
                
            logger.info(f"Successfully loaded {len(self.rules)} rules from config.")
        except Exception as e:
            logger.error(f"Failed to load or parse rules configuration: {e}")
            self.rules = []

    def match_packet(self, packet_info):
        """
        Evaluates a packet dictionary against all configured rules.
        packet_info structure:
        {
            "src_ip": str,
            "dst_ip": str,
            "src_port": int or None,
            "dst_port": int or None,
            "protocol": str, (TCP/UDP/ICMP)
            "direction": str, (inbound/outbound)
            "process_name": str or None
        }
        Returns:
            dict: The matching rule dictionary, or None if no rules match (defaulting to implicit ALLOW).
        """
        for rule in self.rules:
            # Match direction (if specified)
            if rule.get("direction") and rule.get("direction").lower() != packet_info.get("direction").lower():
                continue

            # Match protocol (if specified)
            if rule.get("protocol") and rule.get("protocol").upper() != packet_info.get("protocol").upper():
                continue

            # Match source IP / subnet
            if rule.get("src_ip_net"):
                try:
                    packet_src = ipaddress.ip_address(packet_info.get("src_ip"))
                    if packet_src not in rule["src_ip_net"]:
                        continue
                except ValueError:
                    continue  # Invalid IP address in packet or rule

            # Match destination IP / subnet
            if rule.get("dst_ip_net"):
                try:
                    packet_dst = ipaddress.ip_address(packet_info.get("dst_ip"))
                    if packet_dst not in rule["dst_ip_net"]:
                        continue
                except ValueError:
                    continue

            # Match source port
            if rule.get("src_port") is not None:
                if rule.get("src_port") != packet_info.get("src_port"):
                    continue

            # Match destination port
            if rule.get("dst_port") is not None:
                if rule.get("dst_port") != packet_info.get("dst_port"):
                    continue

            # Match process name (if specified)
            if rule.get("process_name") is not None:
                p_name = packet_info.get("process_name")
                if not p_name or rule.get("process_name").lower() != p_name.lower():
                    continue

            # If all specified criteria match, return this rule immediately
            return rule

        return None
