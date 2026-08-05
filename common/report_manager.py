#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Report Manager

Multi-format output (JSON/HTML) and management via SQLite database
"""

import html
import json
import os
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List, Optional


class ReportManager:
    """Report management class"""

    def __init__(self, reports_dir="./reports"):
        self.reports_dir = reports_dir
        self.db_path = os.path.join(reports_dir, "reports.db")

        # Create directory
        os.makedirs(reports_dir, exist_ok=True)

        # Initialize database
        self._init_database()

    def _init_database(self):
        """Initialize the database"""
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                format TEXT NOT NULL,
                filepath TEXT NOT NULL,
                risk_level TEXT,
                target_host TEXT,
                generated_by TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()
        conn.close()

    def save_report(
        self,
        title: str,
        content: str,
        format: str = "json",
        risk_level: Optional[str] = None,
        target_host: Optional[str] = None,
        generated_by: str = "main_agent",
    ) -> Dict:
        """
        Save a report

        Args:
            title: Report title
            content: Report content
            format: Output format (json/html)
            risk_level: Risk level (HIGH/MEDIUM/LOW)
            target_host: Target host
            generated_by: Generating agent

        Returns:
            Save result (filepath, filename, etc.)
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"report_{timestamp}.{format}"
        filepath = os.path.join(self.reports_dir, filename)

        # Save by format
        if format == "json":
            self._save_json(filepath, title, content, generated_by)
        elif format == "html":
            self._save_html(
                filepath, title, content, risk_level, target_host, generated_by
            )
        else:
            raise ValueError(f"Unsupported format: {format}")

        # Record in database
        self._save_to_database(
            timestamp=datetime.now().isoformat(),
            title=title,
            content=content,
            format=format,
            filepath=filepath,
            risk_level=risk_level,
            target_host=target_host,
            generated_by=generated_by,
        )

        return {
            "status": "saved",
            "filepath": filepath,
            "filename": filename,
            "format": format,
            "timestamp": datetime.now().isoformat(),
        }

    def _save_json(self, filepath: str, title: str, content: str, generated_by: str):
        """Save in JSON format"""
        report_data = {
            "title": title,
            "content": content,
            "generated_by": generated_by,
            "timestamp": datetime.now().isoformat(),
        }

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2)

    def _save_html(
        self,
        filepath: str,
        title: str,
        content: str,
        risk_level: Optional[str],
        target_host: Optional[str],
        generated_by: str,
    ):
        """Save in HTML format"""
        risk_color = {
            "HIGH": "#dc3545",
            "MEDIUM": "#ffc107",
            "LOW": "#28a745",
        }.get(risk_level, "#6c757d")

        safe_title = html.escape(title)
        safe_content = html.escape(content)
        safe_target_host = html.escape(target_host) if target_host else None
        safe_generated_by = html.escape(generated_by)
        safe_risk_level = html.escape(risk_level) if risk_level else None

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{safe_title}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background-color: #2c3e50;
            color: white;
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 20px;
        }}
        .header h1 {{
            margin: 0;
            font-size: 28px;
        }}
        .metadata {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }}
        .metadata-item {{
            background-color: white;
            padding: 15px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .metadata-label {{
            font-size: 12px;
            color: #666;
            text-transform: uppercase;
            margin-bottom: 5px;
        }}
        .metadata-value {{
            font-size: 18px;
            font-weight: bold;
        }}
        .risk-level {{
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            color: white;
            background-color: {risk_color};
            font-weight: bold;
        }}
        .content {{
            background-color: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            white-space: pre-wrap;
            line-height: 1.6;
        }}
        .footer {{
            margin-top: 20px;
            text-align: center;
            color: #666;
            font-size: 14px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 {safe_title}</h1>
    </div>

    <div class="metadata">
        <div class="metadata-item">
            <div class="metadata-label">Generated At</div>
            <div class="metadata-value">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>
        {f'<div class="metadata-item"><div class="metadata-label">Target Host</div><div class="metadata-value">{safe_target_host}</div></div>' if safe_target_host else ''}
        {f'<div class="metadata-item"><div class="metadata-label">Risk Level</div><div class="metadata-value"><span class="risk-level">{safe_risk_level}</span></div></div>' if safe_risk_level else ''}
        <div class="metadata-item">
            <div class="metadata-label">Generated By</div>
            <div class="metadata-value">{safe_generated_by}</div>
        </div>
    </div>

    <div class="content">
{safe_content}
    </div>

    <div class="footer">
        <p>🤖 Generated by Multi-Agent Security Monitoring System</p>
    </div>
</body>
</html>
"""

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_content)

    def _save_to_database(
        self,
        timestamp: str,
        title: str,
        content: str,
        format: str,
        filepath: str,
        risk_level: Optional[str],
        target_host: Optional[str],
        generated_by: str,
    ):
        """Record in database"""
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """
            INSERT INTO reports (timestamp, title, content, format, filepath, risk_level, target_host, generated_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                timestamp,
                title,
                content,
                format,
                filepath,
                risk_level,
                target_host,
                generated_by,
            ),
        )
        conn.commit()
        conn.close()

    def search_reports(
        self,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        risk_level: Optional[str] = None,
        target_host: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict]:
        """
        Search reports

        Args:
            start_date: Start date (YYYY-MM-DD)
            end_date: End date (YYYY-MM-DD)
            risk_level: Risk level
            target_host: Target host
            limit: Number of results to retrieve (default: 50)

        Returns:
            List of reports
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row

        query = "SELECT * FROM reports WHERE 1=1"
        params = []

        if start_date:
            query += " AND timestamp >= ?"
            params.append(start_date)

        if end_date:
            query += " AND timestamp <= ?"
            params.append(end_date)

        if risk_level:
            query += " AND risk_level = ?"
            params.append(risk_level)

        if target_host:
            query += " AND target_host LIKE ?"
            params.append(f"%{target_host}%")

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        cursor = conn.execute(query, params)
        results = [dict(row) for row in cursor.fetchall()]
        conn.close()

        return results

    def get_report_by_id(self, report_id: int) -> Optional[Dict]:
        """Get a report by ID"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row

        cursor = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,))
        row = cursor.fetchone()
        conn.close()

        return dict(row) if row else None

    def get_recent_reports(self, limit: int = 10) -> List[Dict]:
        """Get recent reports"""
        return self.search_reports(limit=limit)

    def get_trend_analysis(self, days: int = 30) -> Dict:
        """Trend analysis (risk level changes, port detection frequency)

        Args:
            days: Analysis period (number of days)

        Returns:
            Trend analysis results
        """
        from collections import Counter

        cutoff = (datetime.now() - timedelta(days=days)).isoformat()

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row

        # Risk level changes
        cursor = conn.execute(
            """
            SELECT timestamp, risk_level
            FROM reports
            WHERE timestamp >= ? AND risk_level IS NOT NULL
            ORDER BY timestamp
        """,
            (cutoff,),
        )
        risk_rows = [dict(row) for row in cursor.fetchall()]

        risk_level_counts = Counter(r["risk_level"] for r in risk_rows)

        # Daily risk level aggregation
        daily_risk: Dict[str, Dict[str, int]] = {}
        for row in risk_rows:
            day = row["timestamp"][:10]  # YYYY-MM-DD
            if day not in daily_risk:
                daily_risk[day] = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
            level = row.get("risk_level", "LOW")
            if level in daily_risk[day]:
                daily_risk[day][level] += 1

        # Port detection frequency (extract open port information from content)
        cursor = conn.execute(
            """
            SELECT content
            FROM reports
            WHERE timestamp >= ?
        """,
            (cutoff,),
        )

        port_counter = Counter()
        import re

        for row in cursor.fetchall():
            content = row[0] or ""
            # Extract port number patterns
            ports = re.findall(r"\b(\d{1,5})/(?:tcp|udp)", content)
            port_counter.update(ports)

        conn.close()

        return {
            "period_days": days,
            "total_reports": len(risk_rows),
            "risk_level_summary": dict(risk_level_counts),
            "daily_risk_trend": daily_risk,
            "top_detected_ports": dict(port_counter.most_common(20)),
            "generated_at": datetime.now().isoformat(),
        }

    def generate_summary_report(self, days: int = 7) -> Dict:
        """Generate a summary report

        Args:
            days: Target period (number of days)

        Returns:
            Summary report dictionary
        """
        trend = self.get_trend_analysis(days)
        recent = self.get_recent_reports(limit=5)

        summary = {
            "title": f"Security Scan Summary Report (Last {days} Days)",
            "period": f"Last {days} days",
            "total_scans": trend["total_reports"],
            "risk_summary": trend["risk_level_summary"],
            "top_ports": trend["top_detected_ports"],
            "recent_reports": [
                {
                    "title": r.get("title", ""),
                    "risk_level": r.get("risk_level", ""),
                    "timestamp": r.get("timestamp", ""),
                    "target_host": r.get("target_host", ""),
                }
                for r in recent
            ],
            "generated_at": datetime.now().isoformat(),
        }

        return summary
