import logging

logger = logging.getLogger("SECUREWALL")

# Optional dnspython import
try:
    import dns.message
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

class DNSFilter:
    def __init__(self, threat_domains=None):
        # Store threat domains as lower-case sets for O(1) lookup
        self.threat_domains = set(d.lower() for d in (threat_domains or []))
        self.resolved_threat_ips = set()

    def inspect_dns_packet(self, payload_bytes):
        """
        Inspects raw DNS payload bytes for query/response domains.
        Returns:
            dict or None: Threat match details if a domain matches the blocklist, otherwise None.
        """
        if not payload_bytes:
            return None

        # Check if we can parse it using dnspython
        if HAS_DNSPYTHON:
            try:
                dns_msg = dns.message.from_wire(payload_bytes)
                for question in dns_msg.question:
                    domain_name = question.name.to_text().rstrip('.').lower()
                    if domain_name in self.threat_domains:
                        
                        # In case of response, capture answer IPs to dynamically block them
                        ips_resolved = []
                        for rrset in dns_msg.answer:
                            for rd in rrset:
                                # Standard IPv4 (A) or IPv6 (AAAA) record addresses
                                if rd.rdtype in [1, 28]: 
                                    ip_addr = rd.to_text()
                                    self.resolved_threat_ips.add(ip_addr)
                                    ips_resolved.append(ip_addr)

                        logger.warning(f"DNS FILTER ALERT: Malicious domain resolved: {domain_name}")
                        return {
                            "domain": domain_name,
                            "resolved_ips": ips_resolved,
                            "type": "Malicious Domain Query"
                        }
            except Exception:
                pass
        else:
            # Fallback simple domain string scan if library is missing
            try:
                decoded = payload_bytes.decode('utf-8', errors='ignore').lower()
                for domain in self.threat_domains:
                    if domain in decoded:
                        logger.warning(f"DNS FILTER ALERT (Raw fallback): Malicious domain detected: {domain}")
                        return {
                            "domain": domain,
                            "resolved_ips": [],
                            "type": "Malicious Domain Match"
                        }
            except Exception:
                pass

        return None

    def is_ip_blocked(self, ip_address):
        """Checks if a resolved IP address belongs to a blocked domain."""
        return ip_address in self.resolved_threat_ips
