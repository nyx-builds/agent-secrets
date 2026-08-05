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

from .models import (
    AccessPolicy, AuditEntry, ExpiryAlert, RotationPolicy,
    SecretMeta, SecretStatus, SecretType, VersionInfo,
)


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

                CREATE TABLE IF NOT EXISTS secret_versions (
                    id TEXT PRIMARY KEY,
                    secret_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    encrypted_value TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    is_current INTEGER DEFAULT 0,
                    UNIQUE(secret_id, version),
                    FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_versions_secret_id ON secret_versions(secret_id);
                CREATE INDEX IF NOT EXISTS idx_versions_is_current ON secret_versions(is_current);

                CREATE TABLE IF NOT EXISTS rotation_policies (
                    id TEXT PRIMARY KEY,
                    secret_name TEXT UNIQUE NOT NULL,
                    interval_days INTEGER NOT NULL,
                    last_rotated_at TEXT,
                    next_rotation_due TEXT NOT NULL,
                    auto_rotate INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rotation_secret ON rotation_policies(secret_name);
            """)

    def _encrypt(self, value: str) -> str:
        return self._fernet.encrypt(value.encode()).decode()

    def _decrypt(self, encrypted: str) -> str:
        try:
            return self._fernet.decrypt(encrypted.encode()).decode()
        except InvalidToken as e:
            raise DecryptionError("Failed to decrypt secret — wrong key or corrupted data") from e

    def _write_audit(self, conn: sqlite3.Connection, secret_id: str, secret_name: str,
                     action: str, actor: str = "agent",
                     extra_meta: Optional[dict] = None) -> None:
        """Write audit entry using an EXISTING connection (no new connection)."""
        meta_json = json.dumps(extra_meta) if extra_meta else "{}"
        conn.execute(
            """INSERT INTO audit_log (id, secret_id, secret_name, action, timestamp, actor, metadata)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (str(uuid.uuid4()), secret_id, secret_name, action,
             datetime.now(timezone.utc).isoformat(), actor, meta_json),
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
                        created_at, updated_at, accessed_count, rotation_count, expires_at)
                       VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, 0, 0, ?)""",
                    (sid, name, type.value, description, json.dumps(tags or []),
                     encrypted, now, now, expires_at),
                )
                # Version 1
                vid = str(uuid.uuid4())
                conn.execute(
                    """INSERT INTO secret_versions (id, secret_id, version, encrypted_value, created_at, is_current)
                       VALUES (?, ?, 1, ?, ?, 1)""",
                    (vid, sid, encrypted, now),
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
            value_changed = False
            if value is not None:
                updates["encrypted_value"] = self._encrypt(value)
                value_changed = True
            if description is not None:
                updates["description"] = description
            if tags is not None:
                updates["tags"] = json.dumps(tags)
            if expires_at is not None:
                updates["expires_at"] = expires_at
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            vals = list(updates.values()) + [row["id"]]
            conn.execute(f"UPDATE secrets SET {set_clause} WHERE id = ?", vals)

            # If value changed, record a new version
            if value_changed:
                self._add_version(conn, row["id"], updates["encrypted_value"], now)

            self._write_audit(conn, row["id"], name, "updated")
            row2 = conn.execute("SELECT * FROM secrets WHERE id = ?", (row["id"],)).fetchone()
            return self._row_to_meta(dict(row2))

    def _add_version(self, conn: sqlite3.Connection, secret_id: str,
                     encrypted_value: str, now: str) -> int:
        """Add a new version record and return the version number."""
        # Mark all existing versions as non-current
        conn.execute("UPDATE secret_versions SET is_current = 0 WHERE secret_id = ?", (secret_id,))
        # Get next version number
        row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) as max_v FROM secret_versions WHERE secret_id = ?",
            (secret_id,),
        ).fetchone()
        next_v = row["max_v"] + 1
        vid = str(uuid.uuid4())
        conn.execute(
            """INSERT INTO secret_versions (id, secret_id, version, encrypted_value, created_at, is_current)
               VALUES (?, ?, ?, ?, ?, 1)""",
            (vid, secret_id, next_v, encrypted_value, now),
        )
        return next_v

    def rotate(self, name: str, new_value: str) -> SecretMeta:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not row:
                raise VaultError(f"Secret '{name}' not found")
            now = datetime.now(timezone.utc).isoformat()
            new_encrypted = self._encrypt(new_value)
            conn.execute(
                """UPDATE secrets SET encrypted_value = ?, updated_at = ?,
                   rotation_count = rotation_count + 1, status = 'active', rotated_from = ?
                   WHERE id = ?""",
                (new_encrypted, now, row["id"], row["id"]),
            )
            # Add version
            self._add_version(conn, row["id"], new_encrypted, now)

            # Update rotation policy if exists
            self._touch_rotation_policy(conn, name, now)

            self._write_audit(conn, row["id"], name, "rotated")
            row2 = conn.execute("SELECT * FROM secrets WHERE id = ?", (row["id"],)).fetchone()
            return self._row_to_meta(dict(row2))

    def _touch_rotation_policy(self, conn: sqlite3.Connection, secret_name: str, now_str: str) -> None:
        """Update last_rotated_at and next_rotation_due for an existing rotation policy."""
        rp_row = conn.execute(
            "SELECT * FROM rotation_policies WHERE secret_name = ?", (secret_name,)
        ).fetchone()
        if rp_row:
            from datetime import timedelta
            next_due = (datetime.fromisoformat(now_str) + timedelta(days=rp_row["interval_days"])).isoformat()
            conn.execute(
                "UPDATE rotation_policies SET last_rotated_at = ?, next_rotation_due = ? WHERE secret_name = ?",
                (now_str, next_due, secret_name),
            )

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
            conn.execute("DELETE FROM secret_versions WHERE secret_id = ?", (row["id"],))
            conn.execute("DELETE FROM rotation_policies WHERE secret_name = ?", (name,))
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
            expired = conn.execute("SELECT COUNT(*) as c FROM secrets WHERE status = 'expired'").fetchone()["c"]
            total_accesses = conn.execute("SELECT COALESCE(SUM(accessed_count), 0) as c FROM secrets").fetchone()["c"]
            total_policies = conn.execute("SELECT COUNT(*) as c FROM policies").fetchone()["c"]
            total_versions = conn.execute("SELECT COUNT(*) as c FROM secret_versions").fetchone()["c"]
            total_rotation = conn.execute("SELECT COUNT(*) as c FROM rotation_policies").fetchone()["c"]
            audit_count = conn.execute("SELECT COUNT(*) as c FROM audit_log").fetchone()["c"]
            return {
                "total_secrets": total,
                "active_secrets": active,
                "rotated_secrets": rotated,
                "revoked_secrets": revoked,
                "expired_secrets": expired,
                "total_accesses": total_accesses,
                "total_policies": total_policies,
                "total_versions": total_versions,
                "total_rotation_policies": total_rotation,
                "audit_entries": audit_count,
            }

    # ---- Secret Versioning ----

    def get_versions(self, name: str) -> list[VersionInfo]:
        """Get version history for a secret."""
        with self._get_conn() as conn:
            secret = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not secret:
                raise VaultError(f"Secret '{name}' not found")
            rows = conn.execute(
                """SELECT * FROM secret_versions WHERE secret_id = ?
                   ORDER BY version DESC""", (secret["id"],),
            ).fetchall()
            return [self._row_to_version(dict(r), name) for r in rows]

    def get_version_value(self, name: str, version: int) -> str:
        """Retrieve the plaintext value of a specific historical version."""
        with self._get_conn() as conn:
            secret = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not secret:
                raise VaultError(f"Secret '{name}' not found")
            row = conn.execute(
                "SELECT * FROM secret_versions WHERE secret_id = ? AND version = ?",
                (secret["id"], version),
            ).fetchone()
            if not row:
                raise VaultError(f"Version {version} not found for '{name}'")
            return self._decrypt(row["encrypted_value"])

    def rollback_version(self, name: str, version: int) -> SecretMeta:
        """Roll back the secret to a previous version's value.

        This creates a *new* version whose value equals the old version's value.
        """
        with self._get_conn() as conn:
            secret = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not secret:
                raise VaultError(f"Secret '{name}' not found")
            old = conn.execute(
                "SELECT * FROM secret_versions WHERE secret_id = ? AND version = ?",
                (secret["id"], version),
            ).fetchone()
            if not old:
                raise VaultError(f"Version {version} not found for '{name}'")
            now = datetime.now(timezone.utc).isoformat()
            encrypted_old = old["encrypted_value"]
            conn.execute(
                "UPDATE secrets SET encrypted_value = ?, updated_at = ? WHERE id = ?",
                (encrypted_old, now, secret["id"]),
            )
            new_v = self._add_version(conn, secret["id"], encrypted_old, now)
            self._write_audit(
                conn, secret["id"], name, "rolled_back",
                extra_meta={"from_version": new_v, "to_version": version},
            )
            row2 = conn.execute("SELECT * FROM secrets WHERE id = ?", (secret["id"],)).fetchone()
            return self._row_to_meta(dict(row2))

    def delete_version(self, name: str, version: int) -> bool:
        """Delete a historical version (cannot delete the current version)."""
        with self._get_conn() as conn:
            secret = conn.execute("SELECT * FROM secrets WHERE name = ?", (name,)).fetchone()
            if not secret:
                raise VaultError(f"Secret '{name}' not found")
            row = conn.execute(
                "SELECT * FROM secret_versions WHERE secret_id = ? AND version = ?",
                (secret["id"], version),
            ).fetchone()
            if not row:
                raise VaultError(f"Version {version} not found for '{name}'")
            if row["is_current"]:
                raise VaultError(f"Cannot delete the current version of '{name}'")
            conn.execute("DELETE FROM secret_versions WHERE id = ?", (row["id"],))
            return True

    # ---- Auto-Expiration / TTL ----

    def _check_expired(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        """Check if a secret has expired based on expires_at. Returns True if expired."""
        expires_at = row["expires_at"] if "expires_at" in row.keys() else None
        if not expires_at:
            return False
        try:
            exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            return False
        now = datetime.now(timezone.utc)
        return now >= exp_dt

    def expire_secrets(self) -> list[SecretMeta]:
        """Sweep: mark all secrets whose ``expires_at`` has passed as expired.

        Returns the list of newly expired secrets.
        """
        expired: list[SecretMeta] = []
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM secrets WHERE status = 'active' AND expires_at IS NOT NULL",
            ).fetchall()
            now = datetime.now(timezone.utc)
            for row in rows:
                if self._check_expired(conn, row):
                    conn.execute(
                        "UPDATE secrets SET status = 'expired', updated_at = ? WHERE id = ?",
                        (now.isoformat(), row["id"]),
                    )
                    self._write_audit(conn, row["id"], row["name"], "expired")
                    expired.append(self._row_to_meta(dict(row)))
        return expired

    def check_expiry(
        self, secret_name: Optional[str] = None, within_hours: float = 24,
    ) -> list[ExpiryAlert]:
        """Check expiry status without mutating. Returns alerts for expired and soon-to-expire."""
        alerts: list[ExpiryAlert] = []
        with self._get_conn() as conn:
            if secret_name:
                rows = conn.execute(
                    "SELECT * FROM secrets WHERE name = ? AND status = 'active'",
                    (secret_name,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM secrets WHERE status = 'active'",
                ).fetchall()

            now = datetime.now(timezone.utc)
            for row in rows:
                expires_at = row["expires_at"]
                if not expires_at:
                    alerts.append(ExpiryAlert(
                        secret_name=row["name"], secret_id=row["id"],
                        status="no_expiry", message="No expiry set",
                    ))
                    continue
                try:
                    exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
                except (ValueError, AttributeError):
                    alerts.append(ExpiryAlert(
                        secret_name=row["name"], secret_id=row["id"],
                        status="no_expiry", expires_at=expires_at,
                        message="Invalid expiry timestamp",
                    ))
                    continue

                hours_left = (exp_dt - now).total_seconds() / 3600
                if hours_left <= 0:
                    status = "expired"
                    msg = f"Expired {-hours_left:.1f}h ago"
                elif hours_left <= within_hours:
                    status = "expiring_soon"
                    msg = f"Expires in {hours_left:.1f}h"
                else:
                    status = "active"
                    msg = f"Expires in {hours_left / 24:.1f}d"

                alerts.append(ExpiryAlert(
                    secret_name=row["name"], secret_id=row["id"],
                    status=status, expires_at=expires_at,
                    hours_remaining=round(hours_left, 1), message=msg,
                ))
        return alerts

    # ---- Rotation Scheduling ----

    def set_rotation_policy(
        self, secret_name: str, interval_days: int, auto_rotate: bool = False,
    ) -> RotationPolicy:
        """Create or update a rotation policy for a secret."""
        if interval_days < 1:
            raise VaultError("interval_days must be >= 1")
        with self._get_conn() as conn:
            secret = conn.execute(
                "SELECT * FROM secrets WHERE name = ?", (secret_name,),
            ).fetchone()
            if not secret:
                raise VaultError(f"Secret '{secret_name}' not found")

            now = datetime.now(timezone.utc)
            # Use last rotation or creation time as the base
            last_rotated = secret["updated_at"]
            try:
                last_dt = datetime.fromisoformat(last_rotated.replace("Z", "+00:00"))
            except (ValueError, AttributeError):
                last_dt = now
            from datetime import timedelta
            next_due = (last_dt + timedelta(days=interval_days)).isoformat()

            existing = conn.execute(
                "SELECT * FROM rotation_policies WHERE secret_name = ?", (secret_name,),
            ).fetchone()

            if existing:
                conn.execute(
                    """UPDATE rotation_policies SET interval_days = ?, auto_rotate = ?,
                       next_rotation_due = ? WHERE secret_name = ?""",
                    (interval_days, 1 if auto_rotate else 0, next_due, secret_name),
                )
                rp_id = existing["id"]
            else:
                rp_id = str(uuid.uuid4())
                conn.execute(
                    """INSERT INTO rotation_policies
                       (id, secret_name, interval_days, last_rotated_at, next_rotation_due, auto_rotate, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (rp_id, secret_name, interval_days, last_rotated, next_due,
                     1 if auto_rotate else 0, now.isoformat()),
                )
        return RotationPolicy(
            id=rp_id, secret_name=secret_name, interval_days=interval_days,
            last_rotated_at=last_rotated, next_rotation_due=next_due,
            auto_rotate=auto_rotate, created_at=now.isoformat(),
        )

    def get_rotation_policy(self, secret_name: str) -> Optional[RotationPolicy]:
        """Get the rotation policy for a secret, or None."""
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM rotation_policies WHERE secret_name = ?", (secret_name,),
            ).fetchone()
            if not row:
                return None
            return self._row_to_rotation_policy(dict(row))

    def list_rotation_policies(self) -> list[RotationPolicy]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM rotation_policies ORDER BY next_rotation_due",
            ).fetchall()
            return [self._row_to_rotation_policy(dict(r)) for r in rows]

    def delete_rotation_policy(self, secret_name: str) -> bool:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM rotation_policies WHERE secret_name = ?", (secret_name,),
            ).fetchone()
            if not row:
                raise VaultError(f"No rotation policy for '{secret_name}'")
            conn.execute(
                "DELETE FROM rotation_policies WHERE secret_name = ?", (secret_name,),
            )
            return True

    def check_rotation_due(self, secret_name: Optional[str] = None) -> list[dict[str, Any]]:
        """Check which secrets are due for rotation. Returns a list of dicts."""
        results: list[dict[str, Any]] = []
        with self._get_conn() as conn:
            if secret_name:
                rows = conn.execute(
                    "SELECT * FROM rotation_policies WHERE secret_name = ?", (secret_name,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM rotation_policies ORDER BY next_rotation_due",
                ).fetchall()

            now = datetime.now(timezone.utc)
            for row in rows:
                try:
                    due_dt = datetime.fromisoformat(
                        row["next_rotation_due"].replace("Z", "+00:00")
                    )
                except (ValueError, AttributeError):
                    continue
                days_overdue = (now - due_dt).total_seconds() / 86400
                results.append({
                    "secret_name": row["secret_name"],
                    "interval_days": row["interval_days"],
                    "last_rotated_at": row["last_rotated_at"],
                    "next_rotation_due": row["next_rotation_due"],
                    "days_overdue": round(days_overdue, 1),
                    "is_due": days_overdue >= 0,
                    "auto_rotate": bool(row["auto_rotate"]),
                })
        return results

    # ---- Auto-Rotation Execution ----

    def run_auto_rotation(self, generator_fn=None) -> list[dict[str, Any]]:
        """Execute auto-rotation for all due secrets that have auto_rotate=True.

        For each secret with a rotation policy where ``auto_rotate`` is enabled
        and the rotation due date has passed, this method generates a new secret
        value (via ``generator_fn`` or a default strong password) and rotates it.

        Returns a list of result dicts: ``{secret_name, rotated, reason}``.
        """
        results: list[dict[str, Any]] = []
        if generator_fn is None:
            from .generator import generate_password

            def generator_fn() -> str:
                return generate_password(length=32).value

        with self._get_conn() as conn:
            now = datetime.now(timezone.utc)
            rows = conn.execute(
                "SELECT * FROM rotation_policies WHERE auto_rotate = 1 ORDER BY next_rotation_due",
            ).fetchall()

            for rp_row in rows:
                try:
                    due_dt = datetime.fromisoformat(
                        rp_row["next_rotation_due"].replace("Z", "+00:00"),
                    )
                except (ValueError, AttributeError):
                    results.append({
                        "secret_name": rp_row["secret_name"],
                        "rotated": False,
                        "reason": "invalid next_rotation_due timestamp",
                    })
                    continue

                if now < due_dt:
                    results.append({
                        "secret_name": rp_row["secret_name"],
                        "rotated": False,
                        "reason": f"not due yet ({(due_dt - now).days}d remaining)",
                    })
                    continue

                # Check the secret still exists and is active
                secret = conn.execute(
                    "SELECT * FROM secrets WHERE name = ?", (rp_row["secret_name"],),
                ).fetchone()
                if not secret:
                    results.append({
                        "secret_name": rp_row["secret_name"],
                        "rotated": False,
                        "reason": "secret not found",
                    })
                    continue
                if secret["status"] != SecretStatus.ACTIVE.value:
                    results.append({
                        "secret_name": rp_row["secret_name"],
                        "rotated": False,
                        "reason": f"secret status is '{secret['status']}'",
                    })
                    continue

                # Generate and rotate
                new_value = generator_fn()
                new_encrypted = self._encrypt(new_value)
                now_str = now.isoformat()
                conn.execute(
                    """UPDATE secrets SET encrypted_value = ?, updated_at = ?,
                       rotation_count = rotation_count + 1, status = 'active'
                       WHERE id = ?""",
                    (new_encrypted, now_str, secret["id"]),
                )
                self._add_version(conn, secret["id"], new_encrypted, now_str)
                # Update rotation policy timestamps
                from datetime import timedelta
                next_due = (now + timedelta(days=rp_row["interval_days"])).isoformat()
                conn.execute(
                    "UPDATE rotation_policies SET last_rotated_at = ?, next_rotation_due = ? WHERE secret_name = ?",
                    (now_str, next_due, rp_row["secret_name"]),
                )
                self._write_audit(conn, secret["id"], rp_row["secret_name"], "auto_rotated",
                                  extra_meta={"interval_days": rp_row["interval_days"]})
                results.append({
                    "secret_name": rp_row["secret_name"],
                    "rotated": True,
                    "reason": f"auto-rotated (was {abs((now - due_dt).days)}d overdue)",
                    "new_rotation_count": secret["rotation_count"] + 1,
                })

        return results

    # ---- Secret Strength Auditing ----

    def audit_strength(self, min_entropy: float = 60.0) -> list[dict[str, Any]]:
        """Audit the cryptographic strength of all stored secrets.

        Decrypts each secret value, estimates entropy, classifies strength,
        and flags secrets below ``min_entropy`` bits as ``weak``.

        Returns a list of audit dicts.
        """
        from .generator import calculate_entropy, _classify_strength

        results: list[dict[str, Any]] = []
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM secrets WHERE status IN ('active', 'rotated') ORDER BY name",
            ).fetchall()

            for row in rows:
                try:
                    value = self._decrypt(row["encrypted_value"])
                except Exception:
                    results.append({
                        "secret_name": row["name"],
                        "status": "error",
                        "reason": "decryption failed",
                        "entropy_bits": 0,
                        "strength": "unknown",
                        "is_weak": True,
                    })
                    continue

                # Estimate pool size from character composition
                pool = 0
                if any(c.islower() for c in value):
                    pool += 26
                if any(c.isupper() for c in value):
                    pool += 26
                if any(c.isdigit() for c in value):
                    pool += 10
                if any(not c.isalnum() for c in value):
                    pool += 32  # approximate symbol pool
                if pool == 0:
                    pool = 1

                entropy = calculate_entropy(value, pool)
                strength = _classify_strength(entropy)
                is_weak = entropy < min_entropy

                results.append({
                    "secret_name": row["name"],
                    "length": len(value),
                    "entropy_bits": round(entropy, 1),
                    "strength": strength,
                    "is_weak": is_weak,
                    "status": row["status"],
                    "type": row["type"],
                })

        return results

    # ---- Vault Backup / Restore ----

    def backup(self) -> dict[str, Any]:
        """Export the entire vault as an encrypted backup dict.

        The backup contains encrypted secret values (still encrypted with the
        current key), all metadata, audit log, policies, rotation policies,
        and version history. Safe to serialize to JSON.

        To restore, the same master key / password must be used.
        """
        with self._get_conn() as conn:
            secrets = [dict(r) for r in conn.execute("SELECT * FROM secrets").fetchall()]
            audit = [dict(r) for r in conn.execute("SELECT * FROM audit_log").fetchall()]
            policies = [dict(r) for r in conn.execute("SELECT * FROM policies").fetchall()]
            versions = [dict(r) for r in conn.execute("SELECT * FROM secret_versions").fetchall()]
            rotation_pols = [dict(r) for r in conn.execute("SELECT * FROM rotation_policies").fetchall()]

        return {
            "format": "agent-secrets-backup",
            "version": 1,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "secret_count": len(secrets),
            "secrets": secrets,
            "audit_log": audit,
            "policies": policies,
            "versions": versions,
            "rotation_policies": rotation_pols,
        }

    def restore(self, data: dict[str, Any], mode: str = "merge") -> dict[str, Any]:
        """Restore vault from a backup dict.

        Modes:
          - ``merge`` (default): insert new secrets, skip existing names.
          - ``replace``: drop all existing data and restore from backup.

        Returns a summary dict.
        """
        if data.get("format") != "agent-secrets-backup":
            raise VaultError("Invalid backup format — expected 'agent-secrets-backup'")

        with self._get_conn() as conn:
            if mode == "replace":
                conn.execute("DELETE FROM secrets")
                conn.execute("DELETE FROM audit_log")
                conn.execute("DELETE FROM policies")
                conn.execute("DELETE FROM secret_versions")
                conn.execute("DELETE FROM rotation_policies")

            restored_secrets = 0
            skipped_secrets = 0

            for s in data.get("secrets", []):
                if mode == "merge":
                    existing = conn.execute(
                        "SELECT id FROM secrets WHERE name = ?", (s["name"],),
                    ).fetchone()
                    if existing:
                        skipped_secrets += 1
                        continue

                conn.execute(
                    """INSERT INTO secrets
                       (id, name, type, status, description, tags, encrypted_value,
                        created_at, updated_at, accessed_at, accessed_count, expires_at,
                        rotated_from, rotation_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (s["id"], s["name"], s.get("type", "other"), s.get("status", "active"),
                     s.get("description", ""), s.get("tags", "[]"), s["encrypted_value"],
                     s["created_at"], s["updated_at"], s.get("accessed_at"),
                     s.get("accessed_count", 0), s.get("expires_at"),
                     s.get("rotated_from"), s.get("rotation_count", 0)),
                )
                restored_secrets += 1

            restored_policies = 0
            for p in data.get("policies", []):
                if mode == "merge":
                    existing = conn.execute(
                        "SELECT id FROM policies WHERE name = ?", (p["name"],),
                    ).fetchone()
                    if existing:
                        continue
                conn.execute(
                    """INSERT OR IGNORE INTO policies
                       (id, name, description, allowed_secrets, denied_secrets,
                        allowed_types, max_access_count, expires_at, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (p["id"], p["name"], p.get("description", ""),
                     p.get("allowed_secrets", "[]"), p.get("denied_secrets", "[]"),
                     p.get("allowed_types", "[]"), p.get("max_access_count"),
                     p.get("expires_at"), p["created_at"]),
                )
                restored_policies += 1

            restored_versions = 0
            for v in data.get("versions", []):
                conn.execute(
                    """INSERT OR IGNORE INTO secret_versions
                       (id, secret_id, version, encrypted_value, created_at, is_current)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (v["id"], v["secret_id"], v["version"], v["encrypted_value"],
                     v["created_at"], v.get("is_current", 0)),
                )
                restored_versions += 1

            restored_rotation = 0
            for rp in data.get("rotation_policies", []):
                conn.execute(
                    """INSERT OR IGNORE INTO rotation_policies
                       (id, secret_name, interval_days, last_rotated_at,
                        next_rotation_due, auto_rotate, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (rp["id"], rp["secret_name"], rp["interval_days"],
                     rp.get("last_rotated_at"), rp["next_rotation_due"],
                     rp.get("auto_rotate", 0), rp["created_at"]),
                )
                restored_rotation += 1

            restored_audit = 0
            for a in data.get("audit_log", []):
                conn.execute(
                    """INSERT OR IGNORE INTO audit_log
                       (id, secret_id, secret_name, action, timestamp, actor, metadata)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (a["id"], a["secret_id"], a["secret_name"], a["action"],
                     a["timestamp"], a.get("actor", "agent"), a.get("metadata", "{}")),
                )
                restored_audit += 1

        return {
            "mode": mode,
            "restored_secrets": restored_secrets,
            "skipped_secrets": skipped_secrets,
            "restored_policies": restored_policies,
            "restored_versions": restored_versions,
            "restored_rotation_policies": restored_rotation,
            "restored_audit_entries": restored_audit,
        }

    # ---- Row converters ----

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

    def _row_to_version(self, row: dict, secret_name: str = "") -> VersionInfo:
        return VersionInfo(
            id=row["id"], secret_id=row["secret_id"], secret_name=secret_name,
            version=row["version"], created_at=row["created_at"],
            is_current=bool(row.get("is_current", 0)),
        )

    def _row_to_rotation_policy(self, row: dict) -> RotationPolicy:
        return RotationPolicy(
            id=row["id"], secret_name=row["secret_name"],
            interval_days=row["interval_days"],
            last_rotated_at=row.get("last_rotated_at"),
            next_rotation_due=row["next_rotation_due"],
            auto_rotate=bool(row.get("auto_rotate", 0)),
            created_at=row["created_at"],
        )
