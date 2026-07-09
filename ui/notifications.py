import os
import sys
import logging

logger = logging.getLogger("SECUREWALL")

class DesktopNotifier:
    def __init__(self):
        self.notifier_available = False
        
        # Check platform-specific imports
        if sys.platform.startswith("win"):
            # Windows notifications (using ctypes/winrt or toast notifier if available)
            try:
                # Lazy import toast notifier if user has it installed
                from winnotify import notify
                self.notify_func = notify
                self.notifier_available = True
            except ImportError:
                try:
                    from win10toast import ToastNotifier
                    self.toaster = ToastNotifier()
                    self.notify_func = self._win_toast
                    self.notifier_available = True
                except ImportError:
                    self.notifier_available = False
        elif sys.platform.startswith("linux"):
            # Linux notifications via notify-send command
            # Check if notify-send command exists
            self.notifier_available = os.system("which notify-send > /dev/null 2>&1") == 0
            if self.notifier_available:
                self.notify_func = self._linux_notify

    def send_alert(self, title, message):
        """Sends a desktop notification alert if supported, otherwise logs to file."""
        logger.info(f"Desktop notification triggered: [{title}] {message}")
        if not self.notifier_available:
            return

        try:
            self.notify_func(title, message)
        except Exception as e:
            logger.debug(f"Failed to show desktop notification: {e}")

    def _win_toast(self, title, message):
        self.toaster.show_toast(
            title,
            message,
            icon_path=None,
            duration=5,
            threaded=True
        )

    def _linux_notify(self, title, message):
        # Escape quotes for subprocess call
        escaped_title = title.replace('"', '\\"')
        escaped_msg = message.replace('"', '\\"')
        os.system(f'notify-send "{escaped_title}" "{escaped_msg}"')
