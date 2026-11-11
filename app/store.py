import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(os.getenv('DATA_DIR', '/data'))


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def db():
    ROOT.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(ROOT / 'investigations.db', timeout=30)
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def init():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY, alert_key TEXT UNIQUE, status TEXT NOT NULL,
            alert TEXT NOT NULL, report TEXT, error TEXT, created TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT, time TEXT,
            action TEXT, detail TEXT);
        ''')
        c.execute("UPDATE cases SET status='failed', error='Service restarted; approve the case again to retry' WHERE status='running'")


def audit(case_id, action, detail, conn=None):
    sql = 'INSERT INTO audit(case_id,time,action,detail) VALUES(?,?,?,?)'
    args = (case_id, now(), action, json.dumps(detail))
    if conn is not None:
        return conn.execute(sql, args)
    with db() as c:
        c.execute(sql, args)
