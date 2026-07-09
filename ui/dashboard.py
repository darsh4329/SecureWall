import sys
import time
from datetime import datetime
from collections import deque

try:
    from textual.app import App, ComposeResult
    from textual.widgets import Header, Footer, DataTable, Static, Log
    from textual.containers import Container, Horizontal, Vertical
    from textual.reactive import reactive
    from textual.coordinate import Coordinate
    HAS_TEXTUAL = True
except ImportError:
    HAS_TEXTUAL = False

class DummyApp:
    def run(self):
        print("Textual is not installed. Run 'pip install textual' to launch the TUI Dashboard.")

# Build TUI Dashboard App if library is present
if HAS_TEXTUAL:
    class DashboardApp(App):
        TITLE = "SECUREWALL Dashboard"
        SUB_TITLE = "Real-time Personal Firewall Monitor"
        CSS = """
        Screen {
            background: #0f172a;
        }

        #stats-container {
            height: 6;
            margin: 1 1 0 1;
            layout: grid;
            grid-size: 4;
            grid-gutter: 1;
        }

        .stat-box {
            background: #1e293b;
            color: #f8fafc;
            border: tall #334155;
            align: center middle;
            text-align: center;
            text-style: bold;
        }

        #main-container {
            layout: grid;
            grid-size: 2;
            grid-gutter: 1;
            margin: 1;
        }

        .pane {
            background: #1e293b;
            border: solid #334155;
            padding: 1;
        }

        #logs-pane {
            height: 100%;
        }

        DataTable {
            height: 100%;
            background: #1e293b;
        }
        """

        # Reactive dashboard metrics
        total_packets = reactive(0)
        allowed_count = reactive(0)
        blocked_count = reactive(0)
        bandwidth_rate = reactive(0.0) # KB/s

        def __init__(self, dashboard_queue, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.queue = dashboard_queue
            self.connections = {}  # (src, dst, proto) -> details
            self.blocked_events = deque(maxlen=20)
            self.system_logs = deque(maxlen=50)
            self.total_bytes_interval = 0
            self.last_bw_calc_time = time.time()

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with Container(id="stats-container"):
                yield Static(id="stat-packets", classes="stat-box")
                yield Static(id="stat-allowed", classes="stat-box")
                yield Static(id="stat-blocked", classes="stat-box")
                yield Static(id="stat-bandwidth", classes="stat-box")
            
            with Container(id="main-container"):
                with Container(classes="pane"):
                    yield Static("[bold #38bdf8]Active Connections[/bold #38bdf8]")
                    yield DataTable(id="connections-table")
                
                with Container(classes="pane"):
                    yield Static("[bold #ef4444]Blocked Incidents & Threats[/bold #ef4444]")
                    yield DataTable(id="blocked-table")
            
            yield Footer()

        def on_mount(self) -> None:
            # Set up Tables
            conn_table = self.query_one("#connections-table", DataTable)
            conn_table.add_columns("Process", "Protocol", "Source", "Destination", "Bytes")
            
            block_table = self.query_one("#blocked-table", DataTable)
            block_table.add_columns("Timestamp", "Process", "Rule/Reason", "Source", "Destination")
            
            # Start timer for processing packet queue and metrics refresh
            self.set_interval(0.2, self.update_dashboard)
            self.set_interval(1.0, self.calculate_bandwidth)

        def update_dashboard(self) -> None:
            # Consume everything available in queue
            while not self.queue.empty():
                item = self.queue.get_nowait()
                
                # Check if it is a general system alert
                if "type" in item:
                    e_type = item["type"]
                    ts = item.get("timestamp", "")[11:19]
                    details = item.get("details", {})
                    
                    if e_type in ["DPI_ALERT", "DNS_BLOCKED", "ANOMALY_ALERT"]:
                        self.blocked_count += 1
                        reason = f"{e_type}: {details.get('signature') or details.get('domain') or details.get('metric')}"
                        self.query_one("#blocked-table", DataTable).add_row(
                            ts,
                            details.get("process") or "System",
                            reason,
                            details.get("src_ip") or "-",
                            details.get("dst_ip") or "-"
                        )
                    continue

                # Process flow record
                self.total_packets += 1
                action = item.get("action", "ALLOW")
                self.total_bytes_interval += item.get("size", 0)

                if action == "ALLOW":
                    self.allowed_count += 1
                    # Track Active Connection list
                    key = (item.get("src_ip"), item.get("dst_ip"), item.get("protocol"))
                    self.connections[key] = {
                        "process": item.get("process_name") or "System",
                        "proto": item.get("protocol"),
                        "src": f"{item.get('src_ip')}:{item.get('src_port')}",
                        "dst": f"{item.get('dst_ip')}:{item.get('dst_port')}",
                        "bytes": self.connections.get(key, {}).get("bytes", 0) + item.get("size", 0)
                    }
                elif action == "BLOCK":
                    self.blocked_count += 1
                    # Log to block table
                    ts = item.get("timestamp", "")[11:19]
                    self.query_one("#blocked-table", DataTable).add_row(
                        ts,
                        item.get("process_name") or "System",
                        f"Blocked (Rule: {item.get('rule_id')})",
                        item.get("src_ip"),
                        f"{item.get('dst_ip')}:{item.get('dst_port')}"
                    )

            # Update Stat Boxes content
            self.query_one("#stat-packets", Static).update(f"Total Packets\n[cyan]{self.total_packets}[/cyan]")
            self.query_one("#stat-allowed", Static).update(f"Allowed\n[green]{self.allowed_count}[/green]")
            self.query_one("#stat-blocked", Static).update(f"Blocked\n[red]{self.blocked_count}[/red]")
            
            # Refresh Active Connections Table content
            conn_table = self.query_one("#connections-table", DataTable)
            conn_table.clear()
            
            # Limit visible active connections list to save rendering budget
            sorted_conns = sorted(self.connections.values(), key=lambda x: x["bytes"], reverse=True)[:15]
            for conn in sorted_conns:
                conn_table.add_row(
                    conn["process"],
                    conn["proto"],
                    conn["src"],
                    conn["dst"],
                    f"{conn['bytes']:,} B"
                )

        def calculate_bandwidth(self) -> None:
            now = time.time()
            dt = now - self.last_bw_calc_time
            if dt > 0:
                self.bandwidth_rate = (self.total_bytes_interval / 1024.0) / dt
            self.total_bytes_interval = 0
            self.last_bw_calc_time = now
            
            self.query_one("#stat-bandwidth", Static).update(f"Bandwidth\n[yellow]{self.bandwidth_rate:.1f} KB/s[/yellow]")
else:
    class DashboardApp(DummyApp):
        def __init__(self, dashboard_queue):
            pass
