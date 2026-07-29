"""Tests for agent-secrets storage layer."""
import pytest
from agent_secrets.storage import Vault, VaultError, DecryptionError
from agent_secrets.models import SecretType, SecretStatus


@pytest.fixture
def vault(tmp_path):
    """Create a temporary vault for testing."""
    return Vault(str(tmp_path / "test_vault.db"), password="test-password-123")


@pytest.fixture
def vault2(tmp_path):
    """Second vault with different password for decryption tests."""
    return Vault(str(tmp_path / "vault2.db"), password="other-password")


class TestVaultStoreRetrieve:
    def test_store_and_retrieve(self, vault):
        vault.store("api_key", "sk-12345", type=SecretType.API_KEY)
        value, meta = vault.retrieve("api_key")
        assert value == "sk-12345"
        assert meta.name == "api_key"
        assert meta.type == SecretType.API_KEY
        assert meta.status == SecretStatus.ACTIVE

    def test_store_duplicate_raises(self, vault):
        vault.store("key1", "val1")
        with pytest.raises(VaultError, match="already exists"):
            vault.store("key1", "val2")

    def test_retrieve_nonexistent(self, vault):
        with pytest.raises(VaultError, match="not found"):
            vault.retrieve("doesnotexist")

    def test_store_with_tags(self, vault):
        vault.store("db_pass", "secret123", tags=["prod", "database"])
        _, meta = vault.retrieve("db_pass")
        assert "prod" in meta.tags
        assert "database" in meta.tags

    def test_store_with_description(self, vault):
        vault.store("token", "tok-abc", description="Production API token")
        _, meta = vault.retrieve("token")
        assert meta.description == "Production API token"


class TestVaultEncryption:
    def test_value_is_encrypted_at_rest(self, vault):
        vault.store("secret", "plaintext-value-here")
        # The value in the DB should NOT be the plaintext
        import sqlite3
        conn = sqlite3.connect(str(vault.db_path))
        row = conn.execute("SELECT encrypted_value FROM secrets WHERE name = 'secret'").fetchone()
        assert row[0] != "plaintext-value-here"
        assert "plaintext" not in row[0]
        conn.close()

    def test_wrong_password_cannot_decrypt(self, tmp_path):
        v1 = Vault(str(tmp_path / "enc.db"), password="password1")
        v1.store("key", "secret-value")

        v2 = Vault(str(tmp_path / "enc.db"), password="password2")
        with pytest.raises(DecryptionError):
            v2.retrieve("key")

    def test_generated_key_round_trip(self, tmp_path):
        from agent_secrets.storage import Vault
        key = Vault.generate_key()
        v1 = Vault(str(tmp_path / "keytest.db"), master_key=key)
        v1.store("test", "round-trip-value")

        v2 = Vault(str(tmp_path / "keytest.db"), master_key=key)
        value, _ = v2.retrieve("test")
        assert value == "round-trip-value"


class TestVaultList:
    def test_list_empty(self, vault):
        assert vault.list_secrets() == []

    def test_list_multiple(self, vault):
        vault.store("key1", "v1")
        vault.store("key2", "v2")
        vault.store("key3", "v3")
        secrets = vault.list_secrets()
        assert len(secrets) == 3

    def test_list_by_status(self, vault):
        vault.store("active1", "v1")
        vault.store("active2", "v2")
        vault.revoke("active2")
        active = vault.list_secrets(include_status=["active"])
        assert len(active) == 1
        assert active[0].name == "active1"


class TestVaultUpdate:
    def test_update_value(self, vault):
        vault.store("key", "old-value")
        meta = vault.update("key", value="new-value")
        value, _ = vault.retrieve("key")
        assert value == "new-value"

    def test_update_description(self, vault):
        vault.store("key", "val", description="old desc")
        meta = vault.update("key", description="new desc")
        assert meta.description == "new desc"

    def test_update_tags(self, vault):
        vault.store("key", "val", tags=["a"])
        meta = vault.update("key", tags=["a", "b", "c"])
        assert meta.tags == ["a", "b", "c"]

    def test_update_nonexistent(self, vault):
        with pytest.raises(VaultError, match="not found"):
            vault.update("nope", value="x")


class TestVaultRotate:
    def test_rotate_increments_count(self, vault):
        vault.store("key", "v1")
        meta = vault.rotate("key", "v2")
        assert meta.rotation_count == 1
        value, _ = vault.retrieve("key")
        assert value == "v2"

    def test_rotate_multiple_times(self, vault):
        vault.store("key", "v1")
        vault.rotate("key", "v2")
        vault.rotate("key", "v3")
        meta = vault.rotate("key", "v4")
        assert meta.rotation_count == 3


class TestVaultRevoke:
    def test_revoke_changes_status(self, vault):
        vault.store("key", "val")
        meta = vault.revoke("key")
        assert meta.status == SecretStatus.REVOKED

    def test_retrieve_revoked_raises(self, vault):
        vault.store("key", "val")
        vault.revoke("key")
        with pytest.raises(VaultError, match="revoked"):
            vault.retrieve("key")


class TestVaultDelete:
    def test_delete_removes_secret(self, vault):
        vault.store("key", "val")
        assert vault.delete("key") is True
        with pytest.raises(VaultError, match="not found"):
            vault.retrieve("key")

    def test_delete_nonexistent(self, vault):
        with pytest.raises(VaultError, match="not found"):
            vault.delete("nope")


class TestVaultSearch:
    def test_search_by_name(self, vault):
        vault.store("openai_key", "v1")
        vault.store("anthropic_key", "v2")
        vault.store("db_password", "v3")
        results = vault.search("key")
        assert len(results) == 2

    def test_search_by_description(self, vault):
        vault.store("s1", "v1", description="Production database password")
        vault.store("s2", "v2", description="Staging token")
        results = vault.search("database")
        assert len(results) == 1
        assert results[0].name == "s1"

    def test_search_by_tag(self, vault):
        vault.store("s1", "v1", tags=["prod"])
        vault.store("s2", "v2", tags=["staging"])
        vault.store("s3", "v3", tags=["prod"])
        results = vault.search("", tag="prod")
        assert len(results) == 2


class TestVaultAudit:
    def test_audit_on_store(self, vault):
        vault.store("key", "val")
        log = vault.get_audit_log()
        assert len(log) >= 1
        assert any(e.action == "created" for e in log)

    def test_audit_on_retrieve(self, vault):
        vault.store("key", "val")
        vault.retrieve("key")
        log = vault.get_audit_log(secret_name="key")
        actions = [e.action for e in log]
        assert "created" in actions
        assert "accessed" in actions

    def test_audit_on_rotate(self, vault):
        vault.store("key", "v1")
        vault.rotate("key", "v2")
        log = vault.get_audit_log(secret_name="key")
        assert any(e.action == "rotated" for e in log)

    def test_audit_on_revoke(self, vault):
        vault.store("key", "val")
        vault.revoke("key")
        log = vault.get_audit_log(secret_name="key")
        assert any(e.action == "revoked" for e in log)


class TestVaultPolicies:
    def test_create_policy(self, vault):
        p = vault.create_policy("readonly", allowed_secrets=["api_*"])
        assert p.name == "readonly"
        assert "api_*" in p.allowed_secrets

    def test_policy_allows(self, vault):
        vault.create_policy("api-only", allowed_secrets=["api_"])
        assert vault.check_access("api-only", "api_key_1") is True
        assert vault.check_access("api-only", "db_password") is False

    def test_policy_deny_overrides(self, vault):
        vault.create_policy("deny-prod", allowed_secrets=["*"], denied_secrets=["prod_"])
        assert vault.check_access("deny-prod", "staging_key") is True
        assert vault.check_access("deny-prod", "prod_key") is False

    def test_policy_duplicate_raises(self, vault):
        vault.create_policy("p1")
        with pytest.raises(VaultError, match="already exists"):
            vault.create_policy("p1")

    def test_list_policies(self, vault):
        vault.create_policy("p1")
        vault.create_policy("p2")
        policies = vault.list_policies()
        assert len(policies) == 2


class TestVaultStats:
    def test_stats_empty(self, vault):
        stats = vault.get_stats()
        assert stats["total_secrets"] == 0
        assert stats["active_secrets"] == 0

    def test_stats_with_secrets(self, vault):
        vault.store("k1", "v1")
        vault.store("k2", "v2")
        vault.retrieve("k1")
        stats = vault.get_stats()
        assert stats["total_secrets"] == 2
        assert stats["active_secrets"] == 2
        assert stats["total_accesses"] == 1
