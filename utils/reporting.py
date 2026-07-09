import os
import json
from datetime import datetime

# Prevent crash if reportlab is missing
try:
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

class SecureWallReportGenerator:
    def __init__(self, log_path="logs/securewall.log", report_dir="reports"):
        self.log_path = log_path
        self.report_dir = report_dir
        if not os.path.exists(self.report_dir):
            os.makedirs(self.report_dir)

    def generate_daily_report(self):
        """
        Reads the log file, aggregates traffic metrics, and writes a PDF summary.
        """
        if not HAS_REPORTLAB:
            return "ReportLab is not installed. PDF generation is unavailable."

        now_str = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        report_filename = f"securewall_report_{now_str}.pdf"
        report_filepath = os.path.join(self.report_dir, report_filename)

        # Parse log events
        total_packets = 0
        allowed_count = 0
        blocked_count = 0
        log_only_count = 0
        dpi_alerts = []
        dns_blocked_events = []
        anomaly_alerts = []
        process_stats = {}
        country_stats = {}

        if os.path.exists(self.log_path):
            with open(self.log_path, "r") as f:
                for line in f:
                    try:
                        record = json.loads(line.strip())
                        
                        # Handle general alert logs
                        if "type" in record:
                            e_type = record["type"]
                            if e_type == "DPI_ALERT":
                                dpi_alerts.append(record)
                            elif e_type == "DNS_BLOCKED":
                                dns_blocked_events.append(record)
                            elif e_type == "ANOMALY_ALERT":
                                anomaly_alerts.append(record)
                            continue

                        # Handle packet flow logs
                        total_packets += 1
                        action = record.get("action", "ALLOW")
                        if action == "ALLOW":
                            allowed_count += 1
                        elif action == "BLOCK":
                            blocked_count += 1
                        elif action == "LOG_ONLY":
                            log_only_count += 1

                        proc = record.get("process_name") or "System / Unknown"
                        process_stats[proc] = process_stats.get(proc, 0) + 1

                        country = record.get("country", "Local/Unknown")
                        country_stats[country] = country_stats.get(country, 0) + 1

                    except Exception:
                        continue

        # Setup document
        doc = SimpleDocTemplate(report_filepath, pagesize=letter)
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontSize=24,
            leading=28,
            textColor=colors.HexColor('#1E3A8A'),
            spaceAfter=15
        )
        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor('#4B5563'),
            spaceAfter=30
        )
        h2_style = ParagraphStyle(
            'SectionHeader',
            parent=styles['Heading2'],
            fontSize=14,
            leading=18,
            textColor=colors.HexColor('#1E3A8A'),
            spaceBefore=15,
            spaceAfter=10
        )

        story = []

        # Document Header
        story.append(Paragraph("SECUREWALL Personal Firewall", title_style))
        story.append(Paragraph(f"Daily Security & Traffic Report — Generated at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", subtitle_style))
        story.append(Spacer(1, 10))

        # Overall Metrics Summary Table
        summary_data = [
            ["Metric", "Value"],
            ["Total Evaluated Packets", str(total_packets)],
            ["Allowed Packets", str(allowed_count)],
            ["Blocked Packets", str(blocked_count)],
            ["Log Only Packets", str(log_only_count)],
            ["DPI Incidents Flagged", str(len(dpi_alerts))],
            ["DNS Threats Filtered", str(len(dns_blocked_events))],
            ["Traffic Anomalies Detected", str(len(anomaly_alerts))]
        ]
        
        t_summary = Table(summary_data, colWidths=[200, 150])
        t_summary.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1E3A8A')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('ALIGN', (0,0), (-1,-1), 'LEFT'),
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0,0), (-1,0), 6),
            ('BACKGROUND', (0,1), (-1,-1), colors.HexColor('#F3F4F6')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E7EB')),
        ]))
        story.append(Paragraph("Executive Traffic Summary", h2_style))
        story.append(t_summary)
        story.append(Spacer(1, 20))

        # Process Traffic Breakdown Table
        proc_data = [["Process Name", "Packet Count"]]
        sorted_procs = sorted(process_stats.items(), key=lambda x: x[1], reverse=True)[:5]
        for p, count in sorted_procs:
            proc_data.append([p, str(count)])
        
        if len(proc_data) > 1:
            t_proc = Table(proc_data, colWidths=[200, 150])
            t_proc.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1F2937')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E7EB')),
            ]))
            story.append(Paragraph("Top 5 Network Consuming Processes", h2_style))
            story.append(t_proc)
            story.append(Spacer(1, 20))

        # Security Detections Table
        sec_events = []
        for alert in dpi_alerts[:5]:
            sec_events.append([alert.get("timestamp")[:19], "DPI Alert", alert.get("details", {}).get("reason", "Suspicious Data")])
        for dns_ev in dns_blocked_events[:5]:
            sec_events.append([dns_ev.get("timestamp")[:19], "DNS Block", f"Domain: {dns_ev.get('details', {}).get('domain')}"])
        for anom in anomaly_alerts[:5]:
            sec_events.append([anom.get("timestamp")[:19], "Anomaly", anom.get("details", {}).get("metric", "High Volume")])

        sec_data = [["Timestamp", "Alert Type", "Details"]]
        for item in sec_events:
            sec_data.append([item[0], item[1], item[2]])

        if len(sec_data) > 1:
            t_sec = Table(sec_data, colWidths=[120, 100, 280])
            t_sec.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#DC2626')),
                ('TEXTCOLOR', (0,0), (-1,0), colors.white),
                ('ALIGN', (0,0), (-1,-1), 'LEFT'),
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#E5E7EB')),
            ]))
            story.append(Paragraph("Critical Security Incidents (Top 15)", h2_style))
            story.append(t_sec)

        # Build PDF
        try:
            doc.build(story)
            return report_filepath
        except Exception as e:
            return f"Error rendering PDF report: {e}"
