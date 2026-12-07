import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path("twinhunter.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            mac_address TEXT PRIMARY KEY,
            device_name TEXT,
            vendor TEXT,
            ip_address TEXT,
            os_browser TEXT,
            current_activity TEXT,
            status TEXT,
            first_seen TEXT,
            last_seen TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS dns_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            mac_address TEXT,
            app_name TEXT,
            domain TEXT,
            source_type TEXT,
            FOREIGN KEY (mac_address) REFERENCES devices(mac_address)
        )
    """)

    conn.commit()
    conn.close()


def clear_db():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM dns_events")
    cur.execute("DELETE FROM devices")
    conn.commit()
    conn.close()


def upsert_device(
    mac: str,
    vendor: str,
    ip: str,
    device_name: str = "Unknown Device",
    os_browser: str = "Unknown OS",
    activity: str = "Idle / Connected",
    status: str = "ONLINE",
):
    now = datetime.now().strftime("%H:%M:%S")
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO devices (
            mac_address, device_name, vendor, ip_address,
            os_browser, current_activity, status, first_seen, last_seen
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(mac_address) DO UPDATE SET
            ip_address = excluded.ip_address,
            status = excluded.status,
            last_seen = CASE WHEN excluded.status = 'ONLINE' THEN excluded.last_seen ELSE devices.last_seen END,
            device_name = CASE
                WHEN excluded.device_name != 'Unknown Device' THEN excluded.device_name
                ELSE devices.device_name
            END,
            vendor = CASE
                WHEN excluded.vendor != 'Wi-Fi Client Device' THEN excluded.vendor
                ELSE devices.vendor
            END,
            os_browser = CASE
                WHEN excluded.os_browser != 'Unknown OS' THEN excluded.os_browser
                ELSE devices.os_browser
            END,
            current_activity = CASE
                WHEN excluded.current_activity != 'Idle / Connected' THEN excluded.current_activity
                ELSE devices.current_activity
            END
    """, (mac, device_name, vendor, ip, os_browser, activity, status, now, now))

    conn.commit()
    conn.close()


def mark_offline_devices(active_ips: set):
    conn = get_connection()
    cur = conn.cursor()
    rows = cur.execute("SELECT mac_address, ip_address, status FROM devices").fetchall()
    for r in rows:
        if r["ip_address"] not in active_ips and r["status"] == "ONLINE":
            cur.execute(
                "UPDATE devices SET status = 'LEFT', current_activity = 'Disconnected' WHERE mac_address = ?",
                (r["mac_address"],),
            )
    conn.commit()
    conn.close()


def log_domain_event(mac: str, app_name: str, domain: str, source_type: str = "DNS"):
    now = datetime.now().strftime("%H:%M:%S")
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO dns_events (timestamp, mac_address, app_name, domain, source_type)
        VALUES (?, ?, ?, ?, ?)
    """, (now, mac, app_name, domain, source_type))

    conn.commit()
    conn.close()


def fetch_all_devices():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM devices ORDER BY status DESC, last_seen DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def fetch_recent_events(limit: int = 12):
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM dns_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]
