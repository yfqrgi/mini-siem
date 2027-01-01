import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

DB_NAME = Path("siem_events.db")


def init_db(db_path: Path = DB_NAME):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            attack_type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'MEDIUM'
        )
        """
    )

    # Eski bazalarda severity ustuni bo'lmasa, xavfsiz qo'shish
    cursor.execute("PRAGMA table_info(alerts)")
    columns = {row[1] for row in cursor.fetchall()}
    if "severity" not in columns:
        cursor.execute(
            "ALTER TABLE alerts ADD COLUMN severity TEXT NOT NULL DEFAULT 'MEDIUM'"
        )

    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_alerts_ip_type ON alerts (ip_address, attack_type)"
    )

    conn.commit()
    conn.close()


def has_recent_alert(
    ip_address: str,
    attack_type: str,
    cooldown_minutes: int = 15,
    db_path: Path = DB_NAME,
) -> bool:
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cutoff = (datetime.now() - timedelta(minutes=cooldown_minutes)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )
    cursor.execute(
        """
        SELECT 1 FROM alerts
        WHERE ip_address = ? AND attack_type = ? AND timestamp >= ?
        LIMIT 1
        """,
        (ip_address, attack_type, cutoff),
    )
    row = cursor.fetchone()
    conn.close()
    return row is not None


def save_alert(
    ip_address: str,
    attempts: int,
    attack_type: str = "SSH Brute-Force",
    severity: str = "HIGH",
    db_path: Path = DB_NAME,
):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute(
        """
        INSERT INTO alerts (timestamp, ip_address, attempts, attack_type, severity)
        VALUES (?, ?, ?, ?, ?)
        """,
        (now, ip_address, attempts, attack_type, severity),
    )

    conn.commit()
    conn.close()


def get_all_alerts(db_path: Path = DB_NAME):
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, timestamp, ip_address, attempts, attack_type, severity FROM alerts ORDER BY timestamp DESC"
    )
    rows = cursor.fetchall()

    conn.close()
    return rows