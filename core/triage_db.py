import sqlite3
import os
import hashlib

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "triage_state.db")

def _get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = _get_conn()
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS finding_status (
            id TEXT PRIMARY KEY,
            control_id TEXT,
            target TEXT,
            status TEXT,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def generate_id(control_id, target):
    """Generates a stable unique ID for a finding based on its control and target."""
    raw = f"{control_id}_{target}".encode('utf-8')
    return hashlib.sha256(raw).hexdigest()

def get_status(control_id, target):
    init_db()
    conn = _get_conn()
    c = conn.cursor()
    fid = generate_id(control_id, target)
    c.execute('SELECT status FROM finding_status WHERE id = ?', (fid,))
    row = c.fetchone()
    conn.close()
    return row["status"] if row else "Pending"

def update_status(control_id, target, status):
    init_db()
    conn = _get_conn()
    c = conn.cursor()
    fid = generate_id(control_id, target)
    c.execute('''
        INSERT INTO finding_status (id, control_id, target, status)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET status = excluded.status, updated_at = CURRENT_TIMESTAMP
    ''', (fid, control_id, target, status))
    conn.commit()
    conn.close()
