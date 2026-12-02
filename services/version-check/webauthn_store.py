"""SQLite storage for the admin passkey, its ceremony challenges and the session key.

Tables come from the db_schema migration `_admin_passkey`. Every function
opens its own connection: gunicorn workers share nothing but the database,
so a challenge issued by one worker must be redeemable in another.
"""

import hmac
import sqlite3
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import db

CHALLENGE_TTL_SECONDS = 5 * 60
# Issuing a sign-in challenge needs no credentials. Each client is limited in
# memory (passkey_routes), so no address is stored; this global cap bounds the
# table. At the cap a new sign-in challenge evicts the oldest pending sign-in
# challenge, so a crowd of clients cannot lock the maintainer out: it can only
# make a ceremony race the eviction.
MAX_PENDING_CHALLENGES = 10_000
PURPOSES = ("register", "login")


class TooManyChallenges(RuntimeError):
    """The client, or every client together, already holds its cap of challenges."""


@dataclass(frozen=True)
class Credential:
    credential_id: bytes
    public_key: bytes
    sign_count: int


def _connect(db_path: Path) -> sqlite3.Connection:
    return db.connect(db_path, isolation_level=None)


def _check_purpose(purpose: str) -> None:
    if purpose not in PURPOSES:
        raise ValueError(f"challenge purpose must be one of {PURPOSES}, got {purpose!r}")


def _make_room(conn: sqlite3.Connection, purpose: str, pending: int) -> None:
    """Evict the oldest pending sign-in challenges to fit one more; refuse a registration.

    Registration challenges are never evicted, and are never issued at the
    cap: registering needs the operator's code and happens once.
    """
    excess = pending - MAX_PENDING_CHALLENGES + 1
    if purpose != "login":
        raise TooManyChallenges(
            f"{pending} passkey ceremonies are pending; "
            f"try again in {CHALLENGE_TTL_SECONDS // 60} minutes")
    evicted = conn.execute(
        "DELETE FROM admin_challenges WHERE rowid IN (SELECT rowid FROM admin_challenges "
        "WHERE purpose = 'login' ORDER BY expires_unix, rowid LIMIT ?)", (excess,)).rowcount
    if evicted < excess:
        raise TooManyChallenges(f"{pending} registration ceremonies are pending; "
                                f"try again in {CHALLENGE_TTL_SECONDS // 60} minutes")
    print(f"WARNING webauthn_store: {pending} passkey challenges pending (the cap): evicted the "
          f"{evicted} oldest sign-in challenge(s)", file=sys.stderr, flush=True)


def issue_challenge(db_path: Path, challenge: bytes, purpose: str, now: int) -> None:
    """Record a challenge that redeem_challenge accepts once, until it expires."""
    _check_purpose(purpose)
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM admin_challenges WHERE expires_unix <= ?", (now,))
            pending = conn.execute("SELECT COUNT(*) FROM admin_challenges").fetchone()[0]
            if pending >= MAX_PENDING_CHALLENGES:
                _make_room(conn, purpose, pending)
            conn.execute("INSERT INTO admin_challenges (challenge, purpose, expires_unix) "
                         "VALUES (?, ?, ?)",
                         (challenge, purpose, now + CHALLENGE_TTL_SECONDS))
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def redeem_challenge(db_path: Path, challenge: bytes, purpose: str, now: int) -> bool:
    """True once for an unexpired challenge issued for `purpose`; it is deleted either way."""
    _check_purpose(purpose)
    conn = _connect(db_path)
    try:
        row = conn.execute("DELETE FROM admin_challenges WHERE challenge = ? AND purpose = ? "
                           "RETURNING expires_unix", (challenge, purpose)).fetchone()
    finally:
        conn.close()
    return row is not None and now < row[0]


def active_credential(db_path: Path, code_mac: str) -> Credential | None:
    """The stored credential, unless it was registered under a different code.

    A credential whose code_mac does not match is ignored: rotating the
    registration code is how the operator replaces a lost passkey.
    """
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT credential_id, public_key, sign_count, code_mac "
                           "FROM admin_credential WHERE slot = 1").fetchone()
    finally:
        conn.close()
    if row is None or not hmac.compare_digest(row[3].encode(), code_mac.encode()):
        return None
    return Credential(row[0], row[1], row[2])


def store_credential(db_path: Path, credential: Credential, code_mac: str) -> bool:
    """Store the one credential; False if one registered under `code_mac` already exists.

    A credential registered under another code is replaced. The check and
    the write share one transaction, so two concurrent registrations cannot
    both succeed.
    """
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT code_mac FROM admin_credential WHERE slot = 1").fetchone()
            if row is not None and hmac.compare_digest(row[0].encode(), code_mac.encode()):
                conn.execute("ROLLBACK")
                return False
            conn.execute("DELETE FROM admin_credential")
            conn.execute(
                "INSERT INTO admin_credential (slot, credential_id, public_key, sign_count, "
                "code_mac, created_at) VALUES (1, ?, ?, ?, ?, ?)",
                (credential.credential_id, credential.public_key, credential.sign_count,
                 code_mac, datetime.now(timezone.utc).isoformat()))
            conn.execute("COMMIT")
            return True
        except BaseException:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def advance_sign_count(db_path: Path, credential: Credential, new_count: int) -> bool:
    """Record a verified assertion's sign count; False if another sign-in moved it first."""
    conn = _connect(db_path)
    try:
        cursor = conn.execute(
            "UPDATE admin_credential SET sign_count = ? "
            "WHERE slot = 1 AND credential_id = ? AND sign_count = ?",
            (new_count, credential.credential_id, credential.sign_count))
    finally:
        conn.close()
    return cursor.rowcount == 1


def session_key(db_path: Path) -> bytes:
    """The random key, created by the schema migration, that every session MAC needs."""
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT key FROM admin_session_key WHERE slot = 1").fetchone()
    finally:
        conn.close()
    if row is None or len(row[0]) != 32:
        raise RuntimeError(f"{db_path} has no 32-byte admin session key; the schema migration "
                           "creates it, so this database was altered by hand")
    return row[0]
