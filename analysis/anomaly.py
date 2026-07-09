import time
import logging

logger = logging.getLogger("SECUREWALL")

# Optional scikit-learn import
try:
    from sklearn.ensemble import IsolationForest
    import numpy as np
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

class AnomalyDetector:
    def __init__(self, settings=None):
        self.settings = settings or {}
        self.enabled = self.settings.get("enabled", True)
        self.learning_mode = self.settings.get("learning_mode", True)
        self.max_learning_packets = self.settings.get("learning_period_packets", 1000)
        self.bandwidth_threshold = self.settings.get("bandwidth_threshold_bytes_per_sec", 5000000)
        self.dest_threshold = self.settings.get("unique_destinations_threshold", 50)
        
        self.total_packets_seen = 0
        
        # State: process profile statistics
        # process_profiles[process_name] = {
        #    "packet_count": int,
        #    "total_bytes": int,
        #    "dest_ips": set(),
        #    "start_time": float
        # }
        self.process_profiles = {}
        
        # For Isolation Forest
        self.training_data = [] # List of [bytes_sec, unique_dests]
        self.model = None

    def record_packet(self, process_name, byte_size, dest_ip):
        """
        Records a packet flow and profiles it.
        Checks for anomalies if learning mode is complete.
        Returns:
            dict or None: Details if anomalous, otherwise None.
        """
        if not self.enabled:
            return None

        self.total_packets_seen += 1
        proc = process_name or "System / Unknown"

        # Initialize profile if not present
        if proc not in self.process_profiles:
            self.process_profiles[proc] = {
                "packet_count": 0,
                "total_bytes": 0,
                "dest_ips": set(),
                "start_time": time.time()
            }

        profile = self.process_profiles[proc]
        profile["packet_count"] += 1
        profile["total_bytes"] += byte_size
        profile["dest_ips"].add(dest_ip)

        duration = time.time() - profile["start_time"]
        if duration <= 0:
            duration = 0.001
        
        bytes_sec = profile["total_bytes"] / duration
        unique_dests = len(profile["dest_ips"])

        # Learning Phase Action
        if self.learning_mode:
            if self.total_packets_seen <= self.max_learning_packets:
                # Store sample for ML model
                if len(self.training_data) < self.max_learning_packets:
                    self.training_data.append([bytes_sec, unique_dests])
                return None
            else:
                self.learning_mode = False
                logger.info("Learning mode finished. Fitting Isolation Forest anomaly model.")
                self._fit_model()

        # Detection Phase Action
        # Method 1: Machine Learning (Isolation Forest)
        if self.model and HAS_SKLEARN:
            try:
                sample = np.array([[bytes_sec, unique_dests]])
                pred = self.model.predict(sample)
                if pred[0] == -1:
                    logger.warning(f"ANOMALY DETECTED (ML): Process {proc} is behaving abnormally!")
                    return {
                        "process": proc,
                        "metric": "ML Outlier",
                        "value": f"{bytes_sec:.1f} B/s, {unique_dests} dests",
                        "severity": "HIGH"
                    }
            except Exception:
                pass

        # Method 2: Fallback Threshold Verification
        if bytes_sec > self.bandwidth_threshold:
            logger.warning(f"ANOMALY DETECTED: Process {proc} exceeded bandwidth limit! ({bytes_sec/1000:.1f} KB/s)")
            return {
                "process": proc,
                "metric": "Bandwidth Exceeded",
                "value": f"{bytes_sec/1000:.1f} KB/s",
                "severity": "MEDIUM"
            }

        if unique_dests > self.dest_threshold:
            logger.warning(f"ANOMALY DETECTED: Process {proc} contacting too many unique IPs! ({unique_dests})")
            return {
                "process": proc,
                "metric": "Unique Connections Spike",
                "value": f"{unique_dests} destinations",
                "severity": "MEDIUM"
            }

        return None

    def _fit_model(self):
        """Fits an Isolation Forest to the learned features."""
        if HAS_SKLEARN and len(self.training_data) > 10:
            try:
                X = np.array(self.training_data)
                self.model = IsolationForest(contamination=0.01, random_state=42)
                self.model.fit(X)
                logger.info("Isolation Forest fitted successfully.")
            except Exception as e:
                logger.error(f"Error training Isolation Forest: {e}")
        else:
            logger.info("Insufficient training data or scikit-learn missing. Using statistical heuristics.")
