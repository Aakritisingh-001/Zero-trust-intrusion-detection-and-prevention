"""
logger_db.py — Persistent Audit Logger (SQLite + Security Log File)

Records all alerts, firewall block/unblock events, and trust score changes in:
  1. SQLite database: logs/zt_idps.db
  2. Plain-text security log: logs/zt_idps.log
"""

import csv
import io
import os
import sqlite3
import threading
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
DB_PATH = os.path.join(LOG_DIR, "zt_idps.db")
LOG_FILE_PATH = os.path.join(LOG_DIR, "zt_idps.log")

_db_lock = threading.Lock()


def _get_conn():
    os.makedirs(LOG_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create SQLite tables if they do not exist."""
    with _db_lock:
        conn = _get_conn()
        try:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at  TEXT NOT NULL,
                    time_short  TEXT NOT NULL,
                    layer       TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    signature   TEXT NOT NULL,
                    sid         TEXT NOT NULL,
                    protocol    TEXT NOT NULL,
                    src_ip      TEXT NOT NULL,
                    src_port    TEXT NOT NULL,
                    dst_port    TEXT NOT NULL,
                    severity    TEXT NOT NULL,
                    action      TEXT NOT NULL,
                    reason      TEXT NOT NULL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS trust_history (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    old_score  INTEGER NOT NULL,
                    new_score  INTEGER NOT NULL,
                    status     TEXT NOT NULL,
                    action     TEXT NOT NULL,
                    reason     TEXT NOT NULL
                )
            """)
            conn.commit()
        finally:
            conn.close()


def _append_text_log(line):
    os.makedirs(LOG_DIR, exist_ok=True)
    with open(LOG_FILE_PATH, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def log_alert(alert):
    """Save an alert record to SQLite and append to logs/zt_idps.log."""
    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute(
                """
                INSERT INTO alerts (
                    created_at, time_short, layer, attack_type, signature,
                    sid, protocol, src_ip, src_port, dst_port, severity,
                    action, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso,
                    alert.get("Time", ""),
                    alert.get("Layer", ""),
                    alert.get("Type", ""),
                    alert.get("Signature", ""),
                    alert.get("SID", ""),
                    alert.get("Protocol", ""),
                    alert.get("Source IP", ""),
                    str(alert.get("Src Port", "—")),
                    str(alert.get("Dst Port", "—")),
                    alert.get("Severity", ""),
                    alert.get("Action", ""),
                    alert.get("Reason", ""),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        _append_text_log(
            f"[{now_iso}] [ALERT] layer={alert.get('Layer')} "
            f"type=\"{alert.get('Type')}\" src={alert.get('Source IP')} "
            f"dst_port={alert.get('Dst Port')} sev={alert.get('Severity')} "
            f"action={alert.get('Action')}"
        )


def log_trust_change(ip_address, old_score, new_score, status, action, reason):
    """Save a trust-score or firewall enforcement transition to SQLite and log file."""
    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute(
                """
                INSERT INTO trust_history (
                    created_at, ip_address, old_score, new_score,
                    status, action, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now_iso, ip_address, int(old_score), int(new_score), status, action, reason),
            )
            conn.commit()
        finally:
            conn.close()

        _append_text_log(
            f"[{now_iso}] [POLICY] ip={ip_address} score={old_score}->{new_score} "
            f"status={status} action={action} reason=\"{reason}\""
        )


def get_recent_alerts(limit=300, severity=None, action=None, src_ip=None):
    """Query persistent alerts from SQLite with optional filters."""
    with _db_lock:
        conn = _get_conn()
        try:
            query = "SELECT * FROM alerts WHERE 1=1"
            params = []
            if severity and severity != "ALL":
                query += " AND severity = ?"
                params.append(severity)
            if action and action != "ALL":
                query += " AND action = ?"
                params.append(action)
            if src_ip and src_ip.strip():
                query += " AND src_ip LIKE ?"
                params.append(f"%{src_ip.strip()}%")
            query += " ORDER BY id DESC LIMIT ?"
            params.append(int(limit))
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def get_trust_history(limit=200):
    """Query persistent trust-score / firewall history from SQLite."""
    with _db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute(
                "SELECT * FROM trust_history ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def get_db_counts():
    """Return total stored alerts and policy/trust events in SQLite."""
    with _db_lock:
        conn = _get_conn()
        try:
            a_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            t_count = conn.execute("SELECT COUNT(*) FROM trust_history").fetchone()[0]
            return a_count, t_count
        finally:
            conn.close()


def read_raw_log(tail=80):
    """Return the last N lines of logs/zt_idps.log."""
    with _db_lock:
        if not os.path.exists(LOG_FILE_PATH):
            return ""
        with open(LOG_FILE_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()
        return "".join(lines[-tail:])


def export_alerts_csv():
    """Return all stored alerts formatted as a CSV string."""
    rows = get_recent_alerts(limit=5000)
    if not rows:
        return ""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def clear_all_logs():
    """Clear SQLite tables and reset logs/zt_idps.log."""
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute("DELETE FROM alerts")
            conn.execute("DELETE FROM trust_history")
            conn.commit()
        finally:
            conn.close()
        if os.path.exists(LOG_FILE_PATH):
            with open(LOG_FILE_PATH, "w", encoding="utf-8") as f:
                f.write("")


init_db()
