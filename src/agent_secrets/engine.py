"""Business logic / engine layer for agent-secrets."""
from __future__ import annotations

from typing import Any, Optional

from .generator import generate as generate_secret
from .models import (
    AccessPolicy, AuditEntry, ExpiryAlert, GeneratedSecret, Lease,
    RedactionResult, RenderResult, RotationPolicy, SecretMeta, SecretStatus,
    SecretType, Template, VersionInfo,
)
from .storage import Vault, VaultError


class SecretsEngine:
    """High-level secrets management engine."""

    def __init__(self, vault: Vault):
        self.vault = vault

    def store(
        self, name: str, value: str, type: str = "other",
        description: str = "", tags: Optional[list[str]] = None,
        expires_at: Optional[str] = None, read_once: bool = False,
    ) -> SecretMeta:
        """Store a new secret (optionally read-once: destroyed after first read)."""
        try:
            stype = SecretType(type)
        except ValueError:
            stype = SecretType.OTHER
        return self.vault.store(name, value, stype, description, tags, expires_at,
                                read_once=read_once)

    def get(self, name: str) -> tuple[str, SecretMeta]:
        """Retrieve a secret value + metadata."""
        return self.vault.retrieve(name)

    def get_meta(self, name: str) -> SecretMeta:
        """Fetch metadata only — never retrieves, consumes, or audits the value."""
        return self.vault.get_meta(name)

    def list(self, status: Optional[str] = None) -> list[SecretMeta]:
        """List all secrets (metadata only)."""
        statuses = [status] if status else None
        return self.vault.list_secrets(statuses)

    def update(
        self, name: str, value: Optional[str] = None,
        description: Optional[str] = None, tags: Optional[list[str]] = None,
        expires_at: Optional[str] = None,
    ) -> SecretMeta:
        """Update a secret."""
        return self.vault.update(name, value, description, tags, expires_at)

    def rotate(self, name: str, new_value: str) -> SecretMeta:
        """Rotate a secret to a new value."""
        return self.vault.rotate(name, new_value)

    def revoke(self, name: str) -> SecretMeta:
        """Revoke a secret."""
        return self.vault.revoke(name)

    def delete(self, name: str) -> bool:
        """Permanently delete a secret."""
        return self.vault.delete(name)

    def search(self, query: str, tag: Optional[str] = None) -> list[SecretMeta]:
        """Search secrets by name, description, or tag."""
        return self.vault.search(query, tag)

    def audit_log(self, secret_name: Optional[str] = None, limit: int = 50) -> list[AuditEntry]:
        """Get audit log."""
        return self.vault.get_audit_log(secret_name, limit)

    def create_policy(
        self, name: str, description: str = "",
        allowed_secrets: Optional[list[str]] = None,
        denied_secrets: Optional[list[str]] = None,
        allowed_types: Optional[list[str]] = None,
        max_access_count: Optional[int] = None,
        expires_at: Optional[str] = None,
    ) -> AccessPolicy:
        """Create an access policy."""
        types = []
        if allowed_types:
            for t in allowed_types:
                try:
                    types.append(SecretType(t))
                except ValueError:
                    pass
        return self.vault.create_policy(
            name, description, allowed_secrets, denied_secrets,
            types, max_access_count, expires_at,
        )

    def list_policies(self) -> list[AccessPolicy]:
        return self.vault.list_policies()

    def check_access(self, policy_name: str, secret_name: str, secret_type: str = "other") -> bool:
        try:
            stype = SecretType(secret_type)
        except ValueError:
            stype = SecretType.OTHER
        return self.vault.check_access(policy_name, secret_name, stype)

    def stats(self) -> dict[str, Any]:
        return self.vault.get_stats()

    # ---- Secret Versioning ----

    def get_versions(self, name: str) -> list[VersionInfo]:
        """Get version history for a secret."""
        return self.vault.get_versions(name)

    def get_version_value(self, name: str, version: int) -> str:
        """Retrieve the value of a specific historical version."""
        return self.vault.get_version_value(name, version)

    def rollback_version(self, name: str, version: int) -> SecretMeta:
        """Roll back to a previous version's value (creates a new version)."""
        return self.vault.rollback_version(name, version)

    def delete_version(self, name: str, version: int) -> bool:
        """Delete a historical version (not the current one)."""
        return self.vault.delete_version(name, version)

    # ---- Auto-Expiration / TTL ----

    def expire_secrets(self) -> list[SecretMeta]:
        """Sweep: mark all secrets whose expires_at has passed as expired."""
        return self.vault.expire_secrets()

    def check_expiry(
        self, secret_name: Optional[str] = None, within_hours: float = 24,
    ) -> list[ExpiryAlert]:
        """Check expiry status of secrets without mutating state."""
        return self.vault.check_expiry(secret_name, within_hours)

    # ---- Rotation Scheduling ----

    def set_rotation_policy(
        self, secret_name: str, interval_days: int, auto_rotate: bool = False,
    ) -> RotationPolicy:
        """Create or update a rotation policy for a secret."""
        return self.vault.set_rotation_policy(secret_name, interval_days, auto_rotate)

    def get_rotation_policy(self, secret_name: str) -> Optional[RotationPolicy]:
        """Get rotation policy for a secret, or None."""
        return self.vault.get_rotation_policy(secret_name)

    def list_rotation_policies(self) -> list[RotationPolicy]:
        """List all rotation policies."""
        return self.vault.list_rotation_policies()

    def delete_rotation_policy(self, secret_name: str) -> bool:
        """Delete a rotation policy."""
        return self.vault.delete_rotation_policy(secret_name)

    def check_rotation_due(self, secret_name: Optional[str] = None) -> list[dict[str, Any]]:
        """Check which secrets are due for rotation."""
        return self.vault.check_rotation_due(secret_name)

    # ---- Secret Generator ----

    def generate(
        self, kind: str = "password", length: Optional[int] = None, **kwargs,
    ) -> GeneratedSecret:
        """Generate a strong secret value (password, api_key, token, passphrase, uuid)."""
        return generate_secret(kind=kind, length=length, **kwargs)

    def generate_and_store(
        self, name: str, kind: str = "password", length: Optional[int] = None,
        description: str = "", tags: Optional[list[str]] = None,
        expires_at: Optional[str] = None, **kwargs,
    ) -> tuple[GeneratedSecret, SecretMeta]:
        """Generate a strong secret and store it atomically.

        Returns both the generated secret (with value + entropy) and the stored metadata.
        """
        gen = generate_secret(kind=kind, length=length, **kwargs)
        meta = self.store(
            name, gen.value, type=gen.type.value,
            description=description, tags=tags, expires_at=expires_at,
        )
        gen.name = name
        return gen, meta

    def batch_store(self, secrets: dict[str, str], type: str = "other",
                    description: str = "", tags: Optional[list[str]] = None) -> list[SecretMeta]:
        """Store multiple secrets at once."""
        results = []
        for name, value in secrets.items():
            try:
                meta = self.store(name, value, type, description, tags)
                results.append(meta)
            except VaultError:
                # Update if exists
                meta = self.update(name, value)
                results.append(meta)
        return results

    # ---- Auto-Rotation Execution ----

    def run_auto_rotation(self, generator_fn=None) -> list[dict[str, Any]]:
        """Execute auto-rotation for all due secrets with auto_rotate enabled."""
        return self.vault.run_auto_rotation(generator_fn)

    # ---- Secret Strength Auditing ----

    def audit_strength(self, min_entropy: float = 60.0) -> list[dict[str, Any]]:
        """Audit the strength of all stored secrets."""
        return self.vault.audit_strength(min_entropy)

    # ---- Vault Backup / Restore ----

    def backup(self) -> dict[str, Any]:
        """Export the entire vault as an encrypted backup dict."""
        return self.vault.backup()

    def restore(self, data: dict[str, Any], mode: str = "merge") -> dict[str, Any]:
        """Restore vault from a backup dict."""
        return self.vault.restore(data, mode)

    def export_metadata(self) -> dict[str, Any]:
        """Export all secret metadata (no values) for backup/inspection."""
        all_secrets = self.list()
        return {
            "secrets": [s.model_dump(mode="json") for s in all_secrets],
            "policies": [p.model_dump(mode="json") for p in self.list_policies()],
            "stats": self.stats(),
        }

    # ---- Zero-Exposure Access (v0.3.0) ----

    def grant_lease(self, secret_name: str, ttl_seconds: int = 300,
                    max_uses: int = 1, actor: str = "agent",
                    purpose: str = "") -> Lease:
        """Grant a time-boxed, revocable lease token for a secret."""
        return self.vault.grant_lease(secret_name, ttl_seconds, max_uses, actor, purpose)

    def redeem_lease(self, token: str, actor: str = "agent") -> tuple[str, Lease]:
        """Redeem a lease token for the secret value (single-use by default)."""
        return self.vault.redeem_lease(token, actor)

    def revoke_lease(self, token: str, actor: str = "agent") -> Lease:
        """Revoke a lease immediately — token becomes worthless."""
        return self.vault.revoke_lease(token, actor)

    def extend_lease(self, token: str, add_seconds: int = 300,
                     actor: str = "agent") -> Lease:
        """Renew an active lease — extend its expiry by ``add_seconds``."""
        return self.vault.extend_lease(token, add_seconds, actor)

    def list_leases(self, secret_name: Optional[str] = None,
                    status: Optional[str] = None) -> list[Lease]:
        """List leases, optionally filtered."""
        return self.vault.list_leases(secret_name, status)

    def expire_leases(self) -> list[Lease]:
        """Sweep overdue active leases to 'expired'."""
        return self.vault.expire_leases()

    def create_template(self, name: str, body: str, description: str = "") -> Template:
        """Create a reusable {{secret.NAME}} template."""
        return self.vault.create_template(name, body, description)

    def get_template(self, name: str) -> Template:
        return self.vault.get_template(name)

    def list_templates(self) -> list[Template]:
        return self.vault.list_templates()

    def update_template(self, name: str, body: Optional[str] = None,
                        description: Optional[str] = None) -> Template:
        return self.vault.update_template(name, body, description)

    def delete_template(self, name: str) -> bool:
        return self.vault.delete_template(name)

    def render(self, text: Optional[str] = None, template_name: Optional[str] = None,
               keep_placeholders: bool = False) -> RenderResult:
        """Render {{secret.NAME}} placeholders vault-side (values never logged)."""
        return self.vault.render(text, template_name, keep_placeholders)

    def redact(self, text: str, placeholder_template: str = "[REDACTED:{{name}}]") -> RedactionResult:
        """Strip known secret values from text before sharing it."""
        return self.vault.redact(text, placeholder_template)
