# ============================================================
# FILE: database/db.py
# PURPOSE: All functions to save and read data from MySQL
#          This is the ONLY file that touches the database.
#          All other files call functions from here.
# ============================================================

import mysql.connector   # the library that connects Python to MySQL
import datetime

# ============================================================
# DATABASE CONFIGURATION
# All connection settings in one place.
# If you change your password, only change it here.
# ============================================================

DB_CONFIG = {
    "host"    : "localhost",   # MySQL is running on THIS computer
    "user"    : "root",        # MySQL username
    "password": "root123",     # MySQL password you set during install
    "database": "network_ids"  # which database to use
}
# DB_CONFIG is a Python dictionary — key:value pairs
# mysql.connector.connect(**DB_CONFIG) unpacks it as arguments


# ============================================================
# get_connection()
# Creates and returns a fresh connection to MySQL.
# Called at the start of every database operation.
# ============================================================

def get_connection():
    """
    Opens a connection to MySQL and returns it.
    Think of it like picking up a phone before making a call.
    You must open connection → do work → close connection.
    """
    try:
        # mysql.connector.connect() dials MySQL
        # **DB_CONFIG unpacks the dictionary as keyword arguments
        # same as: connect(host="localhost", user="root", ...)
        connection = mysql.connector.connect(**DB_CONFIG)
        return connection

    except mysql.connector.Error as e:
        # If connection fails (MySQL not running, wrong password etc.)
        # print the error clearly and return None
        print(f"[DB ERROR] Could not connect to MySQL: {e}")
        print("Make sure MySQL is running and password is correct.")
        return None


# ============================================================
# save_packet()
# Saves one packet's basic info to the packets table.
# Returns the new row's id (we need it to link features + alerts)
# ============================================================

def save_packet(features):
    """
    Parameters:
        features → the dictionary returned by extract_features()

    Returns:
        int → the auto-generated id of the new packets row
        None → if saving failed
    """

    # Open connection
    conn = get_connection()
    if conn is None:
        return None  # connection failed, give up

    try:
        # cursor is like a pen — we use it to write SQL commands
        # Think: connection = phone call, cursor = what you say
        cursor = conn.cursor()

        # The SQL INSERT statement
        # %s are placeholders — like blank spaces in a form
        # We never put values directly in SQL strings!
        # That would allow SQL injection attacks.
        # mysql.connector replaces %s safely
        sql = """
            INSERT INTO packets
                (src_ip, dst_ip, protocol, packet_size, ttl)
            VALUES
                (%s, %s, %s, %s, %s)
        """

        # The values tuple — matches the %s placeholders in order
        # features["protocol"] is a number (1=TCP 2=UDP 3=ICMP)
        # we convert to text for readability
        protocol_names = {1:"TCP", 2:"UDP", 3:"ICMP", 4:"ARP", 0:"OTHER"}
        protocol_text  = protocol_names.get(features["protocol"], "OTHER")

        values = (
            features["src_ip"],       # %s 1 → src_ip
            features["dst_ip"],       # %s 2 → dst_ip
            protocol_text,            # %s 3 → protocol
            features["packet_size"],  # %s 4 → packet_size
            features["ttl"],          # %s 5 → ttl
        )

        # Execute runs the SQL with the values inserted safely
        cursor.execute(sql, values)

        # COMMIT saves the changes permanently to disk
        # Without commit, the insert is temporary and lost when
        # the connection closes — like saving a Word document
        conn.commit()

        # cursor.lastrowid gives us the auto-generated id
        # of the row we just inserted
        # We return this so we can link features and alerts to it
        packet_id = cursor.lastrowid
        return packet_id

    except mysql.connector.Error as e:
        print(f"[DB ERROR] save_packet failed: {e}")
        return None

    finally:
        # finally block ALWAYS runs — even if there was an error
        # Always close cursor and connection to free up resources
        # Like hanging up the phone after a call
        cursor.close()
        conn.close()


# ============================================================
# save_features()
# Saves all 23 features linked to a packet_id
# ============================================================

def save_features(packet_id, features):
    """
    Parameters:
        packet_id → int from save_packet() — links to packets table
        features  → full features dictionary from extract_features()
    """

    conn = get_connection()
    if conn is None:
        return False   # False = failed

    try:
        cursor = conn.cursor()

        sql = """
            INSERT INTO features (
                packet_id,
                ip_version, header_length, ttl_category,
                src_port, dst_port, tcp_flags,
                syn_flag, ack_flag, fin_flag, window_size,
                payload_size, payload_entropy,
                is_well_known, is_suspicious, port_diff,
                pkt_rate, is_broadcast, hour_of_day
            )
            VALUES (
                %s,
                %s, %s, %s,
                %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s,
                %s, %s, %s,
                %s, %s, %s
            )
        """

        values = (
            packet_id,
            features["ip_version"],
            features["header_length"],
            features["ttl_category"],
            features["src_port"],
            features["dst_port"],
            features["tcp_flags"],
            features["syn_flag"],
            features["ack_flag"],
            features["fin_flag"],
            features["window_size"],
            features["payload_size"],
            features["payload_entropy"],
            features["is_well_known"],
            features["is_suspicious"],
            features["port_diff"],
            features["pkt_rate"],
            features["is_broadcast"],
            features["hour_of_day"],
        )

        cursor.execute(sql, values)
        conn.commit()
        return True    # True = success

    except mysql.connector.Error as e:
        print(f"[DB ERROR] save_features failed: {e}")
        return False

    finally:
        cursor.close()
        conn.close()


# ============================================================
# save_alert()
# Saves a threat alert when AI detects something suspicious
# The TRIGGER in MySQL will auto-log critical ones
# ============================================================

def save_alert(packet_id, threat_type, confidence, src_ip, dst_ip):
    """
    Parameters:
        packet_id   → links this alert to the original packet
        threat_type → "DoS", "Port_Scan", "MITM", "Normal"
        confidence  → float 0.0 to 1.0 e.g. 0.94
        src_ip      → attacker IP
        dst_ip      → victim IP
    """

    conn = get_connection()
    if conn is None:
        return False

    try:
        cursor = conn.cursor()

        # Decide severity based on threat type and confidence
        # This is a simple rule — AI model will improve this later
        if threat_type == "Normal":
            severity = "low"
        elif confidence < 0.7:
            severity = "medium"
        elif threat_type in ("DoS", "MITM"):
            severity = "critical"
        else:
            severity = "high"

        sql = """
            INSERT INTO alerts
                (packet_id, threat_type, confidence,
                 severity, src_ip, dst_ip)
            VALUES
                (%s, %s, %s, %s, %s, %s)
        """

        values = (
            packet_id,
            threat_type,
            confidence,
            severity,
            src_ip,
            dst_ip
        )

        cursor.execute(sql, values)
        conn.commit()

        alert_id = cursor.lastrowid

        # The TRIGGER handles threat_log automatically!
        # If confidence > 0.85, MySQL trigger fires by itself
        # No extra Python code needed here

        print(f"  [ALERT SAVED] {threat_type} | "
              f"Confidence={confidence:.0%} | "
              f"Severity={severity} | "
              f"ID={alert_id}")

        return alert_id

    except mysql.connector.Error as e:
        print(f"[DB ERROR] save_alert failed: {e}")
        return False

    finally:
        cursor.close()
        conn.close()


# ============================================================
# get_recent_alerts()
# Fetches the last N alerts — used by dashboard
# ============================================================

def get_recent_alerts(limit=20):
    """
    Returns a list of the most recent alerts.
    Used by the Flask dashboard to show the live threat feed.

    Parameters:
        limit → how many alerts to return (default 20)

    Returns:
        list of dictionaries, each dict = one alert row
    """

    conn = get_connection()
    if conn is None:
        return []   # empty list if connection failed

    try:
        # dictionary=True makes each row come back as a dict
        # instead of a plain tuple
        # e.g. {"id":1, "threat_type":"DoS", ...}
        # much easier to work with than (1, "DoS", ...)
        cursor = conn.cursor(dictionary=True)

        sql = """
            SELECT
                id,
                threat_type,
                confidence,
                severity,
                src_ip,
                dst_ip,
                alerted_at
            FROM alerts
            ORDER BY alerted_at DESC
            LIMIT %s
        """
        # ORDER BY alerted_at DESC = newest first
        # LIMIT %s = return only this many rows

        cursor.execute(sql, (limit,))

        # fetchall() retrieves ALL result rows into a Python list
        rows = cursor.fetchall()
        return rows

    except mysql.connector.Error as e:
        print(f"[DB ERROR] get_recent_alerts failed: {e}")
        return []

    finally:
        cursor.close()
        conn.close()


# ============================================================
# get_threat_stats()
# Returns count of each threat type — for dashboard charts
# ============================================================

def get_threat_stats():
    """
    Returns how many of each threat type we have seen.
    e.g. {"DoS": 42, "Port_Scan": 17, "Normal": 891}
    """

    conn = get_connection()
    if conn is None:
        return {}

    try:
        cursor = conn.cursor(dictionary=True)

        # GROUP BY groups all rows with same threat_type together
        # COUNT(*) counts how many rows in each group
        sql = """
            SELECT
                threat_type,
                COUNT(*) AS total
            FROM alerts
            GROUP BY threat_type
            ORDER BY total DESC
        """

        cursor.execute(sql)
        rows = cursor.fetchall()

        # Convert list of dicts to one dict
        # [{"threat_type":"DoS","total":42}, ...] →
        # {"DoS": 42, "Port_Scan": 17}
        stats = {row["threat_type"]: row["total"] for row in rows}
        return stats

    except mysql.connector.Error as e:
        print(f"[DB ERROR] get_threat_stats failed: {e}")
        return {}

    finally:
        cursor.close()
        conn.close()