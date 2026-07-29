"""Business logic / engine layer for agent-secrets."""
from __future__ import annotations

from typing import Any, Optional

from .models import AccessPolicy, AuditEntry, SecretMeta, SecretStatus, SecretType
from .storage import Vault, VaultError


class SecretsEngine:
    """High-level secrets management engine."""

    def __init__(self, vault: Vault):
        self.vault = vault

    def store(
        self, name: str, value: str, type: str = "other",
        description: str = "", tags: Optional[list[str]] = None,
        expires_at: Optional[str] = None,
    ) -> SecretMeta:
        """Store a new secret."""
        try:
            stype = SecretType(type)
        except ValueError:
            stype = SecretType.OTHER
        return self.vault.store(name, value, stype, description, tags, expires_at)

    def get(self, name: str) -> tuple[str, SecretMeta]:
        """Retrieve a secret value + metadata."""
        return self.vault.retrieve(name)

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

    def export_metadata(self) -> dict[str, Any]:
        """Export all secret metadata (no values) for backup/inspection."""
        all_secrets = self.list()
        return {
            "secrets": [s.model_dump(mode="json") for s in all_secrets],
            "policies": [p.model_dump(mode="json") for p in self.list_policies()],
            "stats": self.stats(),
        }
