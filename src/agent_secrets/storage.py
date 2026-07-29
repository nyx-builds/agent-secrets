"""Encrypted storage layer for agent-secrets.

Uses Fernet symmetric encryption (AES-128-CBC + HMAC-SHA256) from the cryptography library.
The master key is derived from a password/passphrase using PBKDF2.
Secret values are encrypted at rest; metadata is stored in plaintext for searchability.
"""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .models import AccessPolicy, AuditEntry, SecretMeta, SecretStatus, SecretType


class VaultError(Exception):
    pass


class DecryptionError(VaultError):
    pass


class Vault:
    """Encrypted secrets vault backed by SQLite."""

    def __init__(self, db_path: str | Path, master_key: Optional[bytes] = None, password: Optional[str] = None):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        if master_key:
            self._fernet = Fernet(master_key)
        elif password:
            self._fernet = Fernet(self._derive_key(password))
        else:
            self._fernet = Fernet(Fernet.generate_key())

        self._init_db()

    @staticmethod
    def _derive_key(password: str, salt: Optional[bytes] = None) -> bytes:
        if salt is None:
            salt = b"agent-secrets-salt-v1"
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000)
        return base64.urlsafe_b64encode(kdf.derive(password.encode()))

    @staticmethod
    def generate_key() -> bytes:
        return Fernet.generate_key()

    def _get_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_db(self) -> None:
        with self._get_conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS secrets (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    type TEXT NOT NULL DEFAULT 'other',
                    status TEXT NOT NULL DEFAULT 'active',
                    description TEXT DEFAULT '',
                    tags TEXT DEFAULT '[]',
                    encrypted_value TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    accessed_at TEXT,
                    accessed_count INTEGER DEFAULT 0,
                    expires_at TEXT,
                    rotated_from TEXT,
                    rotation_count INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    id TEXT PRIMARY KEY,
                    secret_id TEXT,
                    secret_name TEXT,
                    action TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    actor TEXT DEFAULT 'agent',
                    metadata TEXT DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS policies (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    description TEXT DEFAULT '',
                    allowed_secrets TEXT DEFAULT '[]',
                    denied_secrets TEXT DEFAULT '[]',
                    allowed_types TEXT DEFAULT '[]',
                    max_access_count INTEGER,
                    expires_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_secrets_name ON secrets(name);
                CREATE INDEX IF NOT EXISTS idx_secrets_status ON secrets(status);
                CREATE INDEX IF NOT EXISTS idx_audit_secret_id ON audit_log(secret_id);
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
            """)

    def _encrypt(self, value: str) -> str:
        return self._fernet.encrypt(value.encode()).decode()

    def _decrypt(self, encrypted: str) -> str:
        try:
            return self._fernet.decrypt(encrypted.encode()).decode()
        except InvalidToken as e:
            raise DecryptionError("Failed to decrypt secret — wrong key or corrupted data") from e

    def _write_audit(self, conn: sqlite3.Connection, secret_id: str, secret_name: str,
                     action: str, actor: str = "agent") -> None:
        """Write audit entry using an EXISTING connection (no new connection)."""
        conn.execute(
            """INSERT INTO audit_log (id, secret_id, secret_name, action, timestamp, actor)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (str(uuid.uuid4()), secret_id, secret_name, action,
             datetime.now(timezone.utc).isoformat(), actor),
        )

    # ---- Public API ----

    def store(self, name: str, value: str, type: SecretType = SecretType.OTHER,
              description: str = "", tags: Optional[list[str]] = None,
              expires_at: Optional[str] = None) -> SecretMeta:
        sid = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        encrypted = self._encrypt(value)
        try:
            with self._get_conn() as conn:
                conn.execute(
                    """INSERT INTO secrets
                       (id, name, type, status, description, tags, encrypted_value,
                        created_at, updated_at, accessed_count, rotation_count)
                       VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, 0, 0)""",
                    (sid, name, type.value, description, json.dumps(tags or []),
                     encrypted, now, now),
                )
                self._write_audit(conn, sid, name, "created")
        except sqlite3.IntegrityError:
            raise VaultError(f"Secret '{name}' already exists")

        return SecretMeta(id=sid, name=name, type=type, status=SecretStatus.ACTIVE,
                          description=description, tags=tags or [], created_at=now,
                          updated_at=now, accessed_at=None, accessed_count=0,
                          expires_at=expires_at, rotated_from=None, rotation_count=0)

    def retrieve(self, name: str, actor: str = "agent") -> tuple[str, SecretMeta]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not row:
                raise VaultError(f"Secret '{name}' not found")
            if row["status"] == SecretStatus.REVOKED.value:
                raise VaultError(f"Secret '{name}' is revoked")
            value = self._decrypt(row["encrypted_value"])
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "UPDATE secrets SET accessed_at = ?, accessed_count = accessed_count + 1 WHERE id = ?",
                (now, row["id"]),
            )
            self._write_audit(conn, row["id"], name, "accessed", actor=actor)
            meta = self._row_to_meta(dict(row))
            meta.accessed_at = now
            meta.accessed_count += 1
            return value, meta

    def list_secrets(self, include_status: Optional[list[str]] = None) -> list[SecretMeta]:
        with self._get_conn() as conn:
            if include_status:
                placeholders = ",".join("?" * len(include_status))
                rows = conn.execute(
                    f"SELECT * FROM secrets WHERE status IN ({placeholders}) ORDER BY name",
                    include_status,
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM secrets ORDER BY name").fetchall()
            self._write_audit(conn, "-", "-", "listed")
            return [self._row_to_meta(dict(r)) for r in rows]

    def update(self, name: str, value: Optional[str] = None, description: Optional[str] = None,
               tags: Optional[list[str]] = None, expires_at: Optional[str] = None) -> SecretMeta:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not row:
                raise VaultError(f"Secret '{name}' not found")
            now = datetime.now(timezone.utc).isoformat()
            updates: dict[str, Any] = {"updated_at": now}
            if value is not None:
                updates["encrypted_value"] = self._encrypt(value)
            if description is not None:
                updates["description"] = description
            if tags is not None:
                updates["tags"] = json.dumps(tags)
            if expires_at is not None:
                updates["expires_at"] = expires_at
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            vals = list(updates.values()) + [row["id"]]
            conn.execute(f"UPDATE secrets SET {set_clause} WHERE id = ?", vals)
            self._write_audit(conn, row["id"], name, "updated")
            row2 = conn.execute("SELECT * FROM secrets WHERE id = ?", (row["id"],)).fetchone()
            return self._row_to_meta(dict(row2))

    def rotate(self, name: str, new_value: str) -> SecretMeta:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not row:
                raise VaultError(f"Secret '{name}' not found")
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """UPDATE secrets SET encrypted_value = ?, updated_at = ?,
                   rotation_count = rotation_count + 1, status = 'active', rotated_from = ?
                   WHERE id = ?""",
                (self._encrypt(new_value), now, row["id"], row["id"]),
            )
            self._write_audit(conn, row["id"], name, "rotated")
            row2 = conn.execute("SELECT * FROM secrets WHERE id = ?", (row["id"],)).fetchone()
            return self._row_to_meta(dict(row2))

    def revoke(self, name: str) -> SecretMeta:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not row:
                raise VaultError(f"Secret '{name}' not found")
            now = datetime.now(timezone.utc).isoformat()
            conn.execute("UPDATE secrets SET status = 'revoked', updated_at = ? WHERE id = ?", (now, row["id"]))
            self._write_audit(conn, row["id"], name, "revoked")
            row2 = conn.execute("SELECT * FROM secrets WHERE id = ?", (row["id"],)).fetchone()
            return self._row_to_meta(dict(row2))

    def delete(self, name: str) -> bool:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not row:
                raise VaultError(f"Secret '{name}' not found")
            conn.execute("DELETE FROM secrets WHERE id = ?", (row["id"],))
            conn.execute("DELETE FROM audit_log WHERE secret_id = ?", (row["id"],))
            self._write_audit(conn, "-", name, "deleted")
            return True

    def search(self, query: str, tag: Optional[str] = None) -> list[SecretMeta]:
        with self._get_conn() as conn:
            pattern = f"%{query}%"
            rows = conn.execute(
                "SELECT * FROM secrets WHERE name LIKE ? OR description LIKE ? ORDER BY name",
                (pattern, pattern),
            ).fetchall()
            metas = [self._row_to_meta(dict(r)) for r in rows]
            if tag:
                metas = [m for m in metas if tag in m.tags]
            return metas

    def get_audit_log(self, secret_name: Optional[str] = None, limit: int = 50) -> list[AuditEntry]:
        with self._get_conn() as conn:
            if secret_name:
                rows = conn.execute(
                    "SELECT * FROM audit_log WHERE secret_name = ? ORDER BY timestamp DESC LIMIT ?",
                    (secret_name, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?", (limit,),
                ).fetchall()
            entries = []
            for r in rows:
                d = dict(r)
                if isinstance(d.get("metadata"), str):
                    d["metadata"] = json.loads(d["metadata"])
                entries.append(AuditEntry(**d))
            return entries

    def create_policy(self, name: str, description: str = "",
                      allowed_secrets: Optional[list[str]] = None,
                      denied_secrets: Optional[list[str]] = None,
                      allowed_types: Optional[list[SecretType]] = None,
                      max_access_count: Optional[int] = None,
                      expires_at: Optional[str] = None) -> AccessPolicy:
        pid = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        with self._get_conn() as conn:
            try:
                conn.execute(
                    """INSERT INTO policies
                       (id, name, description, allowed_secrets, denied_secrets,
                        allowed_types, max_access_count, expires_at, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (pid, name, description, json.dumps(allowed_secrets or []),
                     json.dumps(denied_secrets or []),
                     json.dumps([t.value for t in (allowed_types or [])]),
                     max_access_count, expires_at, now),
                )
            except sqlite3.IntegrityError:
                raise VaultError(f"Policy '{name}' already exists")
        return AccessPolicy(id=pid, name=name, description=description,
                            allowed_secrets=allowed_secrets or [],
                            denied_secrets=denied_secrets or [],
                            allowed_types=allowed_types or [],
                            max_access_count=max_access_count,
                            expires_at=expires_at, created_at=now)

    def list_policies(self) -> list[AccessPolicy]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM policies ORDER BY name").fetchall()
            return [self._row_to_policy(dict(r)) for r in rows]

    def check_access(self, policy_name: str, secret_name: str,
                     secret_type: SecretType = SecretType.OTHER) -> bool:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM policies WHERE name = ?", (policy_name,)).fetchone()
            if not row:
                raise VaultError(f"Policy '{policy_name}' not found")
            denied = json.loads(row["denied_secrets"])
            for pattern in denied:
                if pattern in secret_name or pattern == "*":
                    return False
            allowed = json.loads(row["allowed_secrets"])
            if not allowed:
                return True
            allowed_types = json.loads(row["allowed_types"])
            for pattern in allowed:
                if pattern in secret_name or pattern == "*":
                    if allowed_types and secret_type.value not in allowed_types:
                        return False
                    return True
            return False

    def get_stats(self) -> dict[str, Any]:
        with self._get_conn() as conn:
            total = conn.execute("SELECT COUNT(*) as c FROM secrets").fetchone()["c"]
            active = conn.execute("SELECT COUNT(*) as c FROM secrets WHERE status = 'active'").fetchone()["c"]
            rotated = conn.execute("SELECT COUNT(*) as c FROM secrets WHERE rotation_count > 0").fetchone()["c"]
            revoked = conn.execute("SELECT COUNT(*) as c FROM secrets WHERE status = 'revoked'").fetchone()["c"]
            total_accesses = conn.execute("SELECT COALESCE(SUM(accessed_count), 0) as c FROM secrets").fetchone()["c"]
            total_policies = conn.execute("SELECT COUNT(*) as c FROM policies").fetchone()["c"]
            audit_count = conn.execute("SELECT COUNT(*) as c FROM audit_log").fetchone()["c"]
            return {
                "total_secrets": total,
                "active_secrets": active,
                "rotated_secrets": rotated,
                "revoked_secrets": revoked,
                "total_accesses": total_accesses,
                "total_policies": total_policies,
                "audit_entries": audit_count,
            }

    def _row_to_meta(self, row: dict) -> SecretMeta:
        return SecretMeta(
            id=row["id"], name=row["name"],
            type=SecretType(row["type"]), status=SecretStatus(row["status"]),
            description=row.get("description", ""),
            tags=json.loads(row.get("tags", "[]")),
            created_at=row["created_at"], updated_at=row["updated_at"],
            accessed_at=row.get("accessed_at"),
            accessed_count=row.get("accessed_count", 0),
            expires_at=row.get("expires_at"),
            rotated_from=row.get("rotated_from"),
            rotation_count=row.get("rotation_count", 0),
        )

    def _row_to_policy(self, row: dict) -> AccessPolicy:
        return AccessPolicy(
            id=row["id"], name=row["name"], description=row.get("description", ""),
            allowed_secrets=json.loads(row.get("allowed_secrets", "[]")),
            denied_secrets=json.loads(row.get("denied_secrets", "[]")),
            allowed_types=[SecretType(t) for t in json.loads(row.get("allowed_types", "[]"))],
            max_access_count=row.get("max_access_count"),
            expires_at=row.get("expires_at"), created_at=row["created_at"],
        )
