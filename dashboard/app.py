# ============================================================
# FILE: dashboard/app.py
# PURPOSE: Flask web server that serves the live IDS dashboard
#
# HOW TO RUN:
#   Open a NEW terminal in VS Code (keep main.py running too)
#   python dashboard/app.py
#   Then open browser → http://localhost:5000
# ============================================================

# ── IMPORTS ──────────────────────────────────────────────────

from flask import Flask, render_template, jsonify
# Flask        → the web framework class
# render_template → loads HTML files from templates/ folder
# jsonify      → converts Python dict/list to JSON response
#                JSON is what the browser reads to update data

import sys
import os

# Add project root to path so we can import database/db.py
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(BASE_DIR)

from database.db import (
    get_recent_alerts,   # fetch last N alerts from MySQL
    get_threat_stats,    # fetch count per threat type
    get_connection       # raw connection for custom queries
)

import datetime
# datetime: used to format timestamps nicely


# ── CREATE FLASK APP ─────────────────────────────────────────
# Flask(__name__) creates the web application
# __name__ tells Flask where to find template files
# Flask looks for templates in:  dashboard/templates/
# Flask looks for static files in: dashboard/static/

app = Flask(__name__)


# ── HELPER FUNCTION ──────────────────────────────────────────

def get_dashboard_stats():
    """
    Fetches all numbers needed for the dashboard stat cards.
    Returns a dictionary with counts and recent activity.
    """
    conn = get_connection()
    if conn is None:
        # Return empty stats if DB is not available
        return {
            "total_alerts"  : 0,
            "dos_count"     : 0,
            "probe_count"   : 0,
            "other_count"   : 0,
            "total_packets" : 0,
            "last_alert_time": "No alerts yet"
        }

    try:
        cursor = conn.cursor(dictionary=True)

        # Count total alerts
        cursor.execute("SELECT COUNT(*) AS total FROM alerts")
        total_alerts = cursor.fetchone()["total"]

        # Count by threat type
        cursor.execute("""
            SELECT threat_type, COUNT(*) AS cnt
            FROM alerts
            GROUP BY threat_type
        """)
        counts = {row["threat_type"]: row["cnt"]
                  for row in cursor.fetchall()}

        # Count total packets saved
        cursor.execute("SELECT COUNT(*) AS total FROM packets")
        total_packets = cursor.fetchone()["total"]

        # Get time of most recent alert
        cursor.execute("""
            SELECT alerted_at FROM alerts
            ORDER BY alerted_at DESC
            LIMIT 1
        """)
        row = cursor.fetchone()
        if row:
            # Format datetime as readable string
            last_time = row["alerted_at"].strftime("%H:%M:%S")
        else:
            last_time = "No alerts yet"

        return {
            "total_alerts"   : total_alerts,
            "dos_count"      : counts.get("DoS",   0),
            "probe_count"    : counts.get("Probe",  0),
            "other_count"    : counts.get("Other",  0),
            "total_packets"  : total_packets,
            "last_alert_time": last_time
        }

    except Exception as e:
        print(f"[Dashboard] Stats error: {e}")
        return {}
    finally:
        cursor.close()
        conn.close()


# ── ROUTES ───────────────────────────────────────────────────
# A route = a URL that the browser can visit
# @app.route("/") means: when browser goes to localhost:5000/
# the function below it runs and returns something to the browser

# ── ROUTE 1: Main page ───────────────────────────────────────
@app.route("/")
def index():
    """
    Serves the main dashboard HTML page.
    render_template("index.html") loads the file from
    dashboard/templates/index.html and sends it to the browser.
    """
    return render_template("index.html")


# ── ROUTE 2: Alerts API ───────────────────────────────────────
@app.route("/api/alerts")
def api_alerts():
    """
    Returns the last 50 alerts as JSON.
    The browser calls this every 5 seconds via JavaScript fetch().

    Example response:
    [
      {"id":1, "threat_type":"DoS", "confidence":0.94,
       "severity":"critical", "src_ip":"10.0.0.5",
       "dst_ip":"192.168.1.1", "alerted_at":"23:42:01"},
      ...
    ]
    """
    alerts = get_recent_alerts(limit=50)

    # Convert datetime objects to strings
    # JSON cannot serialize Python datetime objects directly
    for alert in alerts:
        if isinstance(alert.get("alerted_at"), datetime.datetime):
            alert["alerted_at"] = \
                alert["alerted_at"].strftime("%Y-%m-%d %H:%M:%S")

        # Round confidence to percentage string
        if "confidence" in alert:
            conf_pct = int(alert["confidence"] * 100)
            alert["confidence_pct"] = conf_pct

    # jsonify() converts Python list → JSON response
    # Flask automatically sets Content-Type: application/json
    return jsonify(alerts)


# ── ROUTE 3: Stats API ────────────────────────────────────────
@app.route("/api/stats")
def api_stats():
    """
    Returns dashboard stat card numbers as JSON.
    Browser calls this every 5 seconds to update the cards.
    """
    stats = get_dashboard_stats()
    return jsonify(stats)


# ── ROUTE 4: Recent IPs API ───────────────────────────────────
@app.route("/api/top_attackers")
def api_top_attackers():
    """
    Returns the top 5 most active attacking IP addresses.
    Useful for seeing if one IP is responsible for many attacks.
    """
    conn = get_connection()
    if conn is None:
        return jsonify([])

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT
                src_ip,
                COUNT(*)          AS attack_count,
                MAX(threat_type)  AS latest_threat,
                MAX(alerted_at)   AS last_seen
            FROM alerts
            WHERE threat_type != 'Normal'
            GROUP BY src_ip
            ORDER BY attack_count DESC
            LIMIT 5
        """)
        rows = cursor.fetchall()

        # Convert datetime to string
        for row in rows:
            if isinstance(row.get("last_seen"), datetime.datetime):
                row["last_seen"] = \
                    row["last_seen"].strftime("%H:%M:%S")

        return jsonify(rows)

    except Exception as e:
        return jsonify([])
    finally:
        cursor.close()
        conn.close()


# ── START THE SERVER ──────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 45)
    print("  IDS Dashboard starting...")
    print("  Open browser → http://localhost:5000")
    print("=" * 45)

    # app.run() starts the Flask development server
    #
    # host="0.0.0.0"  → accept connections from any IP
    #                   (not just localhost)
    #                   Lets you view from phone on same WiFi
    #
    # port=5000       → listen on port 5000
    #                   localhost:5000 in browser
    #
    # debug=False     → don't show error details in browser
    #                   set True only during development
    #
    # use_reloader=False → don't restart when file changes
    #                      Important! Reloader causes double-loading
    #                      of our DB connections

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        use_reloader=False
    )