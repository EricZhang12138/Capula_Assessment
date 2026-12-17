"""SQLite persistence.

SQLite is the smallest thing that satisfies "the vault must survive a server
restart" without standing up external infrastructure: a single ACID file, in
the standard library. All state lives in two tables — ``accounts`` and
``vaults``.

Concurrency: every uvicorn worker thread shares one connection guarded by a
lock. That serialises writes, which is plenty for this exercise and keeps the
critical anti-replay operation (:meth:`check_and_bump_nonce`) atomic. A
production deployment would move to a connection pool / Postgres.
"""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from .errors import AlreadyActive

_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    email              TEXT    PRIMARY KEY,
    public_key         BLOB    NOT NULL,          -- raw 32-byte Ed25519 key
    key_algorithm      TEXT    NOT NULL,
    status             TEXT    NOT NULL,          -- 'pending' | 'active'
    verification_token TEXT,                      -- NULL once verified
    last_nonce         INTEGER NOT NULL DEFAULT 0,-- replay high-water mark
    created_at         TEXT    NOT NULL,
    verified_at        TEXT
);

CREATE TABLE IF NOT EXISTS vaults (
    email      TEXT    PRIMARY KEY REFERENCES accounts(email) ON DELETE CASCADE,
    blob       BLOB    NOT NULL,                  -- opaque, client-encrypted
    version    INTEGER NOT NULL,                  -- bumped on every store
    updated_at TEXT    NOT NULL
);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Account:
    email: str
    public_key: bytes
    key_algorithm: str
    status: str
    verification_token: Optional[str]
    last_nonce: int


class Storage:
    def __init__(self, db_path: str) -> None:
        self._lock = threading.Lock()
        # check_same_thread=False because uvicorn serves sync handlers from a
        # thread pool; the lock below provides the actual mutual exclusion.
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ #
    # Accounts
    # ------------------------------------------------------------------ #
    def register_pending(
        self, email: str, public_key: bytes, key_algorithm: str, token: str
    ) -> None:
        """Create (or re-create) a *pending* account.

        Re-registering an email that is still pending is allowed — it simply
        issues a fresh token and public key, which lets someone recover from a
        lost verification token or reclaim an address an attacker squatted but
        could never verify. Re-registering an *active* email is rejected.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM accounts WHERE email = ?", (email,)
            ).fetchone()
            if row is not None and row["status"] == "active":
                raise AlreadyActive()
            self._conn.execute(
                """
                INSERT INTO accounts
                    (email, public_key, key_algorithm, status,
                     verification_token, last_nonce, created_at)
                VALUES (?, ?, ?, 'pending', ?, 0, ?)
                ON CONFLICT(email) DO UPDATE SET
                    public_key         = excluded.public_key,
                    key_algorithm      = excluded.key_algorithm,
                    status             = 'pending',
                    verification_token = excluded.verification_token,
                    last_nonce         = 0,
                    created_at         = excluded.created_at
                """,
                (email, public_key, key_algorithm, token, _now_iso()),
            )
            self._conn.commit()

    def get_account(self, email: str) -> Optional[Account]:
        row = self._conn.execute(
            "SELECT * FROM accounts WHERE email = ?", (email,)
        ).fetchone()
        if row is None:
            return None
        return Account(
            email=row["email"],
            public_key=bytes(row["public_key"]),
            key_algorithm=row["key_algorithm"],
            status=row["status"],
            verification_token=row["verification_token"],
            last_nonce=row["last_nonce"],
        )

    def activate(self, email: str, token: str) -> bool:
        """Verify a pending account by token. Constant-time token comparison."""
        import hmac

        with self._lock:
            row = self._conn.execute(
                "SELECT status, verification_token FROM accounts WHERE email = ?",
                (email,),
            ).fetchone()
            if (
                row is None
                or row["status"] != "pending"
                or not row["verification_token"]
                or not hmac.compare_digest(row["verification_token"], token)
            ):
                return False
            self._conn.execute(
                "UPDATE accounts SET status='active', verification_token=NULL, "
                "verified_at=? WHERE email=?",
                (_now_iso(), email),
            )
            self._conn.commit()
            return True

    def check_and_bump_nonce(self, email: str, nonce: int) -> bool:
        """Atomically accept ``nonce`` iff it is strictly greater than the last.

        This single conditional UPDATE is the core anti-replay mechanism: two
        concurrent requests carrying the same nonce cannot both succeed, because
        only one UPDATE can move ``last_nonce`` past it.
        """
        with self._lock:
            cur = self._conn.execute(
                "UPDATE accounts SET last_nonce = ? "
                "WHERE email = ? AND last_nonce < ? AND status = 'active'",
                (nonce, email, nonce),
            )
            self._conn.commit()
            return cur.rowcount == 1

    # ------------------------------------------------------------------ #
    # Vaults
    # ------------------------------------------------------------------ #
    def put_vault(self, email: str, blob: bytes) -> int:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO vaults (email, blob, version, updated_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT(email) DO UPDATE SET
                    blob       = excluded.blob,
                    version    = vaults.version + 1,
                    updated_at = excluded.updated_at
                """,
                (email, blob, _now_iso()),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT version FROM vaults WHERE email = ?", (email,)
            ).fetchone()
            return row["version"]

    def get_vault(self, email: str) -> Optional[bytes]:
        row = self._conn.execute(
            "SELECT blob FROM vaults WHERE email = ?", (email,)
        ).fetchone()
        return None if row is None else bytes(row["blob"])
