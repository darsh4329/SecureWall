import re
import logging

logger = logging.getLogger("SECUREWALL")

class DPIScanner:
    def __init__(self, signatures=None):
        self.signatures = {}
        if signatures:
            for name, pattern in signatures.items():
                try:
                    self.signatures[name] = re.compile(pattern)
                except re.error as e:
                    logger.error(f"Invalid regex pattern for signature {name}: {e}")

    def scan_payload(self, payload_bytes):
        """
        Scans a raw network byte payload for sensitive strings or matching signatures.
        Returns:
            dict or None: Details of the match if detected, otherwise None.
        """
        if not payload_bytes:
            return None

        # Decode payload safely to scan string representations
        try:
            payload_str = payload_bytes.decode('utf-8', errors='ignore')
        except Exception:
            return None

        for sig_name, regex in self.signatures.items():
            match = regex.search(payload_str)
            if match:
                logger.warning(f"DPI ALERT: Match found for signature '{sig_name}'!")
                return {
                    "signature": sig_name,
                    "matched_segment": match.group(0)[:100],  # Avoid logging massive segments
                    "severity": "HIGH" if sig_name in ["credit_card", "plaintext_password"] else "MEDIUM"
                }
        
        return None
