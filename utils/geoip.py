import os
import logging

logger = logging.getLogger("SECUREWALL")

# Optional geoip2 import to prevent application crash if not installed
try:
    import geoip2.database
    HAS_GEOIP2 = True
except ImportError:
    HAS_GEOIP2 = False

class GeoIPLookup:
    def __init__(self, db_path="config/GeoLite2-Country.mmdb"):
        self.db_path = db_path
        self.reader = None
        
        if HAS_GEOIP2 and os.path.exists(self.db_path):
            try:
                self.reader = geoip2.database.Reader(self.db_path)
                logger.info(f"GeoIP Database loaded successfully from {self.db_path}")
            except Exception as e:
                logger.error(f"Failed to read GeoIP database: {e}")
        else:
            logger.warning("GeoIP Database or geoip2 module missing. Using mock/stub lookup.")

    def lookup_country(self, ip_address):
        """
        Look up country code and country name for a given IP address.
        Returns:
            dict: {"country_code": "US", "country_name": "United States"} or None if private/unknown.
        """
        # Exclude private IP ranges
        if self._is_private_ip(ip_address):
            return {"country_code": "LAN", "country_name": "Local Network"}

        if self.reader:
            try:
                response = self.reader.country(ip_address)
                return {
                    "country_code": response.country.iso_code or "ZZ",
                    "country_name": response.country.name or "Unknown"
                }
            except Exception:
                # IP not found in DB
                return {"country_code": "ZZ", "country_name": "Unknown"}
        else:
            # Fallback mock for common public DNS / testing IPs
            if ip_address == "8.8.8.8" or ip_address == "8.8.4.4":
                return {"country_code": "US", "country_name": "United States"}
            elif ip_address == "1.1.1.1":
                return {"country_code": "AU", "country_name": "Australia"}
            return {"country_code": "ZZ", "country_name": "Unknown Country (Mock)"}

    def _is_private_ip(self, ip):
        """Helper to identify common private IPv4 scopes."""
        if ip.startswith("127.") or ip.startswith("10.") or ip == "0.0.0.0" or ip == "255.255.255.255":
            return True
        if ip.startswith("192.168."):
            return True
        if ip.startswith("172."):
            try:
                parts = ip.split('.')
                second_octet = int(parts[1])
                return 16 <= second_octet <= 31
            except (IndexError, ValueError):
                pass
        return False

    def close(self):
        if self.reader:
            self.reader.close()
