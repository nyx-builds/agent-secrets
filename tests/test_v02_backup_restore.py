"""Tests for v0.2.0 vault backup and restore."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from agent_secrets.storage import Vault, VaultError
from agent_secrets.engine import SecretsEngine


@pytest.fixture
def engine(tmp_path):
    vault = Vault(tmp_path / "vault.db", password="test-pass")
    return SecretsEngine(vault)


@pytest.fixture
def populated_engine(engine):
    """Engine with sample secrets, policies, rotation policies."""
    engine.store("api-key-1", "secret-1", type="api_key", description="Primary API key", tags=["prod"])
    engine.store("db-password", "secret-2", type="password", tags=["staging"])
    engine.store("oauth-token", "secret-3", type="token")
    engine.create_policy("allow-prod", allowed_secrets=["api-key-1"])
    engine.set_rotation_policy("api-key-1", interval_days=30, auto_rotate=True)
    return engine


class TestBackup:
    """Test vault backup export."""

    def test_backup_format(self, populated_engine):
        """Backup should have the correct format marker."""
        data = populated_engine.backup()
        assert data["format"] == "agent-secrets-backup"
        assert data["version"] == 1

    def test_backup_secret_count(self, populated_engine):
        """Backup should report correct secret count."""
        data = populated_engine.backup()
        assert data["secret_count"] == 3
        assert len(data["secrets"]) == 3

    def test_backup_includes_created_at(self, populated_engine):
        """Backup should have a created_at timestamp."""
        data = populated_engine.backup()
        assert "created_at" in data

    def test_backup_secrets_have_encrypted_values(self, populated_engine):
        """Backup secrets should contain encrypted (not plaintext) values."""
        data = populated_engine.backup()
        for s in data["secrets"]:
            assert "encrypted_value" in s
            # Should NOT contain the plaintext
            assert s["encrypted_value"] not in ("secret-1", "secret-2", "secret-3")

    def test_backup_includes_policies(self, populated_engine):
        """Backup should include access policies."""
        data = populated_engine.backup()
        assert len(data["policies"]) == 1
        assert data["policies"][0]["name"] == "allow-prod"

    def test_backup_includes_rotation_policies(self, populated_engine):
        """Backup should include rotation policies."""
        data = populated_engine.backup()
        assert len(data["rotation_policies"]) == 1
        assert data["rotation_policies"][0]["secret_name"] == "api-key-1"

    def test_backup_includes_versions(self, populated_engine):
        """Backup should include version history."""
        populated_engine.rotate("api-key-1", "new-value")
        data = populated_engine.backup()
        # Original store creates v1, rotate creates v2
        versions_for_key = [v for v in data["versions"] if v["secret_id"] == data["secrets"][0]["id"]]
        assert len(versions_for_key) >= 2

    def test_backup_includes_audit_log(self, populated_engine):
        """Backup should include audit entries."""
        data = populated_engine.backup()
        assert len(data["audit_log"]) > 0

    def test_backup_json_serializable(self, populated_engine):
        """Backup must be JSON serializable."""
        data = populated_engine.backup()
        json_str = json.dumps(data)
        assert len(json_str) > 0
        restored = json.loads(json_str)
        assert restored["format"] == "agent-secrets-backup"


class TestRestore:
    """Test vault restore."""

    def test_restore_merge_mode(self, populated_engine, tmp_path):
        """Merge restore: new secrets inserted, existing skipped."""
        backup = populated_engine.backup()

        # Create a fresh vault with one secret that conflicts
        new_vault = Vault(tmp_path / "new.db", password="test-pass")
        new_engine = SecretsEngine(new_vault)
        new_engine.store("api-key-1", "already-exists-value")
        new_engine.store("unique-key", "unique-value")

        summary = new_engine.restore(backup, mode="merge")

        assert summary["restored_secrets"] == 2  # db-password, oauth-token
        assert summary["skipped_secrets"] == 1  # api-key-1 (already exists)

        # Verify the conflicting secret wasn't overwritten
        value, _ = new_engine.get("api-key-1")
        assert value == "already-exists-value"

        # Verify new secrets were added
        value, _ = new_engine.get("db-password")
        assert value == "secret-2"

    def test_restore_replace_mode(self, populated_engine, tmp_path):
        """Replace restore: wipe current data, restore from backup."""
        backup = populated_engine.backup()

        new_vault = Vault(tmp_path / "replace.db", password="test-pass")
        new_engine = SecretsEngine(new_vault)
        new_engine.store("will-be-deleted", "value")
        new_engine.store("also-deleted", "value")

        summary = new_engine.restore(backup, mode="replace")

        assert summary["restored_secrets"] == 3
        assert summary["skipped_secrets"] == 0

        # Old secrets should be gone
        all_secrets = new_engine.list()
        names = [s.name for s in all_secrets]
        assert "will-be-deleted" not in names
        assert "api-key-1" in names

    def test_restore_invalid_format(self, engine):
        """Restore should reject non-backup dicts."""
        with pytest.raises(VaultError, match="Invalid backup format"):
            engine.restore({"format": "something-else"})

    def test_restore_preserves_encrypted_values(self, populated_engine, tmp_path):
        """Restored secrets should have the same encrypted values (same key)."""
        backup = populated_engine.backup()

        new_vault = Vault(tmp_path / "preserve.db", password="test-pass")
        new_engine = SecretsEngine(new_vault)
        new_engine.restore(backup, mode="replace")

        # Same password = same key, so decryption should work
        value, _ = new_engine.get("api-key-1")
        assert value == "secret-1"

    def test_restore_different_key_corrupts(self, populated_engine, tmp_path):
        """Restoring with a different password should produce undecryptable values."""
        backup = populated_engine.backup()

        new_vault = Vault(tmp_path / "diff-key.db", password="different-password")
        new_engine = SecretsEngine(new_vault)
        new_engine.restore(backup, mode="replace")

        # Different key = can't decrypt
        from agent_secrets.storage import DecryptionError
        with pytest.raises(DecryptionError):
            new_engine.get("api-key-1")

    def test_restore_summary_fields(self, populated_engine, tmp_path):
        """Restore summary should include all count fields."""
        backup = populated_engine.backup()
        new_vault = Vault(tmp_path / "summary.db", password="test-pass")
        new_engine = SecretsEngine(new_vault)

        summary = new_engine.restore(backup, mode="replace")

        assert "mode" in summary
        assert "restored_secrets" in summary
        assert "skipped_secrets" in summary
        assert "restored_policies" in summary
        assert "restored_versions" in summary
        assert "restored_rotation_policies" in summary
        assert "restored_audit_entries" in summary

    def test_backup_restore_roundtrip(self, populated_engine, tmp_path):
        """Full roundtrip: backup → restore → verify same data."""
        original_backup = populated_engine.backup()

        # Restore into fresh vault
        new_vault = Vault(tmp_path / "roundtrip.db", password="test-pass")
        new_engine = SecretsEngine(new_vault)
        new_engine.restore(original_backup, mode="replace")

        # Take a backup of the restored vault
        second_backup = new_engine.backup()

        # Secret counts should match
        assert second_backup["secret_count"] == original_backup["secret_count"]

        # All secret names should match
        original_names = {s["name"] for s in original_backup["secrets"]}
        restored_names = {s["name"] for s in second_backup["secrets"]}
        assert original_names == restored_names

    def test_restore_empty_backup(self, engine):
        """Restore from a minimal (empty) backup."""
        empty_backup = {
            "format": "agent-secrets-backup",
            "version": 1,
            "secrets": [],
            "audit_log": [],
            "policies": [],
            "versions": [],
            "rotation_policies": [],
        }
        summary = engine.restore(empty_backup, mode="merge")
        assert summary["restored_secrets"] == 0
