import sys
import os
import subprocess
import logging

logger = logging.getLogger("SECUREWALL")

class FirewallEnforcer:
    def __init__(self):
        self.platform = sys.platform
        self._init_enforcer()

    def _init_enforcer(self):
        """Initializes state and runs checks on privileges."""
        if self.platform.startswith("linux"):
            # Check for root privileges
            if os.geteuid() != 0:
                logger.warning("FirewallEnforcer: SECUREWALL is not running as ROOT/sudo. iptables enforcement will fail.")
        elif self.platform.startswith("win"):
            # In Windows, check if admin
            try:
                import ctypes
                is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
                if not is_admin:
                    logger.warning("FirewallEnforcer: SECUREWALL is not running as Administrator. Windows enforcement will fail.")
            except Exception:
                pass

    def block_flow(self, packet_info):
        """
        Dynamically block traffic matching the given packet signature.
        packet_info is a dictionary containing flow keys.
        """
        src_ip = packet_info.get("src_ip")
        dst_ip = packet_info.get("dst_ip")
        dst_port = packet_info.get("dst_port")
        protocol = packet_info.get("protocol", "TCP").lower()
        direction = packet_info.get("direction", "outbound")

        logger.info(f"ENFORCER: Blocking {direction} flow: {src_ip} -> {dst_ip}:{dst_port} ({protocol.upper()})")

        if self.platform.startswith("linux"):
            self._block_linux(src_ip, dst_ip, dst_port, protocol, direction)
        elif self.platform.startswith("win"):
            self._block_windows(src_ip, dst_ip, dst_port, protocol, direction)

    def _block_linux(self, src_ip, dst_ip, dst_port, protocol, direction):
        """Linux dynamic blocker using iptables command line wrapper."""
        try:
            # Build iptables block rule
            cmd = ["iptables", "-A"]
            if direction == "inbound":
                cmd += ["INPUT", "-s", src_ip]
                if dst_port:
                    cmd += ["-p", protocol, "--dport", str(dst_port)]
            else:
                cmd += ["OUTPUT", "-d", dst_ip]
                if dst_port:
                    cmd += ["-p", protocol, "--dport", str(dst_port)]
            
            cmd += ["-j", "DROP"]
            
            # Execute block
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            logger.info(f"Successfully added iptables rule: {' '.join(cmd)}")
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to execute iptables block command: {e}")
        except Exception as e:
            logger.error(f"Unexpected error applying iptables block: {e}")

    def _block_windows(self, src_ip, dst_ip, dst_port, protocol, direction):
        """
        Windows enforcer using WinDivert/pydivert drop or netsh rules.
        For simplicity, we add a block rule via netsh advfirewall.
        """
        try:
            rule_name = f"SECUREWALL_BLOCK_{dst_ip}_{dst_port}"
            cmd = ["netsh", "advfirewall", "firewall", "add", "rule", 
                   f"name={rule_name}", "dir=" + ("in" if direction == "inbound" else "out"),
                   "action=block", f"remoteip={dst_ip}"]
            
            if dst_port and protocol in ["tcp", "udp"]:
                cmd += [f"protocol={protocol}", f"remoteport={str(dst_port)}"]
                
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            logger.info(f"Successfully added Windows Firewall block rule via netsh: {rule_name}")
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to execute netsh block command: {e}")
        except Exception as e:
            logger.error(f"Unexpected error applying netsh block: {e}")

    def quarantine_process(self, pid, action="suspend"):
        """
        Quarantines a process by either suspending or killing it.
        """
        if not pid:
            return False
            
        try:
            import psutil
            process = psutil.Process(pid)
            if action == "suspend":
                process.suspend()
                logger.warning(f"PROCESS QUARANTINE: Suspended process '{process.name()}' (PID: {pid})")
                return True
            elif action == "kill":
                process.kill()
                logger.warning(f"PROCESS QUARANTINE: Killed process '{process.name()}' (PID: {pid})")
                return True
        except Exception as e:
            logger.error(f"Failed to quarantine process PID {pid}: {e}")
            
        return False
