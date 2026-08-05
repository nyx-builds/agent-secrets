"""Data models for agent-secrets."""
from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field


class SecretType(str, enum.Enum):
    API_KEY = "api_key"
    TOKEN = "token"
    PASSWORD = "password"
    CERTIFICATE = "certificate"
    CONNECTION_STRING = "connection_string"
    SSH_KEY = "ssh_key"
    OAUTH = "oauth"
    OTHER = "other"


class SecretStatus(str, enum.Enum):
    ACTIVE = "active"
    ROTATED = "rotated"
    REVOKED = "revoked"
    EXPIRED = "expired"


class SecretMeta(BaseModel):
    """Metadata for a stored secret (never contains the secret value itself)."""
    id: str
    name: str
    type: SecretType = SecretType.OTHER
    status: SecretStatus = SecretStatus.ACTIVE
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    accessed_at: Optional[str] = None
    accessed_count: int = 0
    expires_at: Optional[str] = None
    rotated_from: Optional[str] = None  # previous secret id
    rotation_count: int = 0


class AuditEntry(BaseModel):
    """Audit log entry for a secret access event."""
    id: str
    secret_id: str
    secret_name: str
    action: str  # "created", "accessed", "updated", "rotated", "revoked", "deleted", "listed"
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    actor: str = "agent"
    metadata: dict[str, Any] = Field(default_factory=dict)


class AccessPolicy(BaseModel):
    """Access policy for controlling which secrets an agent can use."""
    id: str
    name: str
    description: str = ""
    allowed_secrets: list[str] = Field(default_factory=list)  # secret names or patterns
    denied_secrets: list[str] = Field(default_factory=list)
    allowed_types: list[SecretType] = Field(default_factory=list)
    max_access_count: Optional[int] = None
    expires_at: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class VaultStats(BaseModel):
    """Statistics about the vault."""
    total_secrets: int = 0
    active_secrets: int = 0
    rotated_secrets: int = 0
    revoked_secrets: int = 0
    expired_secrets: int = 0
    total_accesses: int = 0
    total_policies: int = 0
    total_versions: int = 0
    total_rotation_policies: int = 0
    audit_entries: int = 0


class VersionInfo(BaseModel):
    """A historical version of a secret's value."""
    id: str
    secret_id: str
    secret_name: str = ""
    version: int
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    is_current: bool = False


class RotationPolicy(BaseModel):
    """Rotation schedule policy for a secret."""
    id: str
    secret_name: str
    interval_days: int
    last_rotated_at: Optional[str] = None
    next_rotation_due: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    auto_rotate: bool = False
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ExpiryAlert(BaseModel):
    """An expiry status report for a single secret."""
    secret_name: str
    secret_id: str
    status: str  # "expired", "expiring_soon", "active", "no_expiry"
    expires_at: Optional[str] = None
    hours_remaining: Optional[float] = None
    message: str = ""


class GeneratedSecret(BaseModel):
    """Result of a secret generation operation."""
    name: str = ""
    value: str
    type: SecretType = SecretType.OTHER
    entropy_bits: float = 0.0
    strength: str = "unknown"  # weak, fair, strong, very_strong
