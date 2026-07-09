import os
import json
import logging
from logging.handlers import RotatingFileHandler
from datetime import datetime

class JsonLinesFormatter(logging.Formatter):
    def format(self, record):
        # Check if record msg is already a dict, if not wrap it
        if isinstance(record.msg, dict):
            log_data = record.msg
        else:
            log_data = {
                "message": record.getMessage(),
                "level": record.levelname,
                "logger": record.name
            }
        
        # Ensure timestamp is included
        if "timestamp" not in log_data:
            log_data["timestamp"] = datetime.utcnow().isoformat() + "Z"
            
        return json.dumps(log_data)

class SecureWallLogger:
    def __init__(self, log_dir="logs", filename="securewall.log", max_bytes=10*1024*1024, backup_count=5):
        if not os.path.exists(log_dir):
            os.makedirs(log_dir)
            
        self.log_path = os.path.join(log_dir, filename)
        
        self.logger = logging.getLogger("SECUREWALL")
        self.logger.setLevel(logging.INFO)
        # Avoid duplicate handlers if re-initialized
        if not self.logger.handlers:
            handler = RotatingFileHandler(self.log_path, maxBytes=max_bytes, backupCount=backup_count)
            handler.setFormatter(JsonLinesFormatter())
            self.logger.addHandler(handler)
            
    def log_packet(self, packet_info):
        """
        Log a packet evaluation record.
        packet_info must be a dictionary.
        """
        self.logger.info(packet_info)

    def log_event(self, level, event_type, details):
        """
        Log general system events, alerts, or anomalies.
        """
        log_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "type": event_type,
            "level": level,
            "details": details
        }
        if level.upper() == "WARNING":
            self.logger.warning(log_data)
        elif level.upper() == "ERROR" or level.upper() == "CRITICAL":
            self.logger.error(log_data)
        else:
            self.logger.info(log_data)
