"""
db.py - SOC analyst database (SQLite)

Stores ONLY two things per analyst:
    analyst_id     -> the login ID (e.g. "analyst01")
    password_hash  -> the hashed password (never the real password)
"""

import os                      # build file paths, create folders
import sqlite3                 # built-in Python database (no server needed)
from contextlib import closing # makes sure the connection always closes

# Where the database file lives: wazuh-soc-dashboard/data/soc.db
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "data", "soc.db")


def get_connection():
    """Open a connection to the database file."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)  # create data/ if missing
    conn = sqlite3.connect(DB_PATH)                        # opens (or creates) soc.db
    conn.row_factory = sqlite3.Row                         # rows act like dicts: row["analyst_id"]
    return conn


def init_db():
    """Create the analysts table if it doesn't exist yet."""
    with closing(get_connection()) as conn:   # connection auto-closes after this block
        with conn:                            # auto-commit if no error
            conn.execute("""
                CREATE TABLE IF NOT EXISTS analysts (
                    analyst_id    TEXT PRIMARY KEY,   -- unique login ID
                    password_hash TEXT NOT NULL       -- hash only, never plaintext
                )
            """)


def get_password_hash(analyst_id):
    """Return the stored hash for this analyst, or None if they don't exist."""
    with closing(get_connection()) as conn:
        row = conn.execute(
            "SELECT password_hash FROM analysts WHERE analyst_id = ?",  # ? = placeholder
            (analyst_id,),                                              # value filled in safely
        ).fetchone()                                                    # first match or None
    return row["password_hash"] if row else None


def save_analyst(analyst_id, password_hash):
    """Create a new analyst, or update the password if the ID already exists."""
    with closing(get_connection()) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO analysts (analyst_id, password_hash)
                VALUES (?, ?)
                ON CONFLICT(analyst_id) DO UPDATE SET password_hash = excluded.password_hash
                """,
                (analyst_id, password_hash),
            )