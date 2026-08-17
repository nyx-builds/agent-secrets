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
    CONSUMED = "consumed"  # read-once secret that has been read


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
    read_once: bool = False  # if True, the value is destroyed after first read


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
    consumed_secrets: int = 0
    read_once_secrets: int = 0
    total_accesses: int = 0
    total_policies: int = 0
    total_versions: int = 0
    total_rotation_policies: int = 0
    total_leases: int = 0
    active_leases: int = 0
    total_templates: int = 0
    total_renders: int = 0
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


class LeaseStatus(str, enum.Enum):
    ACTIVE = "active"
    REDEEMED = "redeemed"  # fully used (uses reached max_uses)
    RELEASED = "released"
    EXPIRED = "expired"
    REVOKED = "revoked"


class Lease(BaseModel):
    """A time-boxed, revocable grant to access a secret.

    Enables zero-exposure workflows: instead of the agent holding a plaintext
    secret in its context forever, it mints a lease token that can be redeemed
    exactly once for the secret value, and expires automatically.
    """
    id: str
    token: str
    secret_name: str
    secret_id: str
    status: LeaseStatus = LeaseStatus.ACTIVE
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str
    redeemed_at: Optional[str] = None
    redeemed: bool = False
    max_uses: int = 1
    uses: int = 0
    actor: str = "agent"
    purpose: str = ""


class Template(BaseModel):
    """A reusable text template with {{secret.NAME}} placeholders.

    Templates let agents produce configured artifacts (connection strings,
    config files, auth headers) WITHOUT the raw secret values ever entering
    the model context — values are substituted vault-side.
    """
    id: str
    name: str
    body: str
    description: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_rendered_at: Optional[str] = None
    render_count: int = 0


class RenderResult(BaseModel):
    """Result of rendering a template (or ad-hoc text) vault-side."""
    rendered: str
    template_name: Optional[str] = None
    secrets_used: list[str] = Field(default_factory=list)
    missing_secrets: list[str] = Field(default_factory=list)
    redacted: bool = False


class RedactionResult(BaseModel):
    """Result of scanning text for known secret values."""
    clean_text: str
    found_count: int = 0
    found_secrets: list[str] = Field(default_factory=list)  # secret names found
    placeholders: dict[str, str] = Field(default_factory=dict)  # placeholder -> secret name
