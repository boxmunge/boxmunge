# SPDX-License-Identifier: Apache-2.0
"""Shared replay protection for Python workers using one SQLite file."""
import sqlite3
import time


class SQLiteReplay:
    def __init__(self, path, *, capacity=8192, clock=time.time):
        if not path or str(path) == ":memory:":
            raise ValueError("Replay storage needs a durable SQLite file shared by every app worker.")
        if capacity < 1:
            raise ValueError("Replay capacity must be positive.")
        self.path, self.capacity, self.clock = str(path), capacity, clock
        with sqlite3.connect(self.path, timeout=2) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS nonces (key TEXT, nonce TEXT, expires INTEGER, PRIMARY KEY(key, nonce))")

    def __call__(self, key, nonce, expires):
        with sqlite3.connect(self.path, timeout=2) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM nonces WHERE expires < ?", (self.clock(),))
            if db.execute("SELECT COUNT(*) FROM nonces").fetchone()[0] >= self.capacity:
                return False
            try:
                db.execute("INSERT INTO nonces VALUES (?, ?, ?)", (key, nonce, expires))
            except sqlite3.IntegrityError:
                return False
        return True
