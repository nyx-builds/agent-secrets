"""Tests for v0.2.0 — Secret Versioning."""
import pytest
from agent_secrets.engine import SecretsEngine
from agent_secrets.storage import Vault, VaultError
from agent_secrets.models import SecretStatus


@pytest.fixture
def engine(tmp_path):
    vault = Vault(str(tmp_path / "ver_test.db"), password="test-pass")
    return SecretsEngine(vault)


class TestVersionCreation:
    def test_store_creates_version_1(self, engine):
        engine.store("key", "v1")
        versions = engine.get_versions("key")
        assert len(versions) == 1
        assert versions[0].version == 1
        assert versions[0].is_current is True

    def test_update_value_creates_version(self, engine):
        engine.store("key", "v1")
        engine.update("key", value="v2")
        versions = engine.get_versions("key")
        assert len(versions) == 2
        # Latest version should be current
        assert versions[0].version == 2
        assert versions[0].is_current is True
        assert versions[1].version == 1
        assert versions[1].is_current is False

    def test_update_metadata_only_no_new_version(self, engine):
        engine.store("key", "v1")
        engine.update("key", description="new desc")
        versions = engine.get_versions("key")
        assert len(versions) == 1  # no new version

    def test_rotate_creates_version(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        engine.rotate("key", "v3")
        versions = engine.get_versions("key")
        assert len(versions) == 3
        assert versions[0].version == 3
        assert versions[0].is_current is True

    def test_versions_ordered_newest_first(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        engine.rotate("key", "v3")
        versions = engine.get_versions("key")
        v_nums = [v.version for v in versions]
        assert v_nums == [3, 2, 1]


class TestVersionValueRetrieval:
    def test_get_current_version_value(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        val = engine.get_version_value("key", 2)
        assert val == "v2"

    def test_get_old_version_value(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        val = engine.get_version_value("key", 1)
        assert val == "v1"

    def test_get_nonexistent_version_raises(self, engine):
        engine.store("key", "v1")
        with pytest.raises(VaultError, match="not found"):
            engine.get_version_value("key", 99)

    def test_get_version_nonexistent_secret(self, engine):
        with pytest.raises(VaultError, match="not found"):
            engine.get_version_value("nope", 1)


class TestVersionRollback:
    def test_rollback_restores_old_value(self, engine):
        engine.store("key", "original")
        engine.rotate("key", "changed")
        meta = engine.rollback_version("key", 1)
        value, _ = engine.get("key")
        assert value == "original"

    def test_rollback_creates_new_version(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        engine.rollback_version("key", 1)
        versions = engine.get_versions("key")
        assert len(versions) == 3
        assert versions[0].version == 3
        assert versions[0].is_current is True

    def test_rollback_to_nonexistent_version(self, engine):
        engine.store("key", "v1")
        with pytest.raises(VaultError, match="not found"):
            engine.rollback_version("key", 99)

    def test_rollback_writes_audit(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        engine.rollback_version("key", 1)
        log = engine.audit_log("key")
        actions = [e.action for e in log]
        assert "rolled_back" in actions


class TestVersionDeletion:
    def test_delete_old_version(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        engine.rotate("key", "v3")
        assert engine.delete_version("key", 1) is True
        versions = engine.get_versions("key")
        v_nums = [v.version for v in versions]
        assert v_nums == [3, 2]

    def test_cannot_delete_current_version(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        with pytest.raises(VaultError, match="current version"):
            engine.delete_version("key", 2)

    def test_delete_nonexistent_version(self, engine):
        engine.store("key", "v1")
        with pytest.raises(VaultError, match="not found"):
            engine.delete_version("key", 99)


class TestVersioningCascade:
    def test_delete_secret_cascades_versions(self, engine):
        engine.store("key", "v1")
        engine.rotate("key", "v2")
        engine.delete("key")
        with pytest.raises(VaultError, match="not found"):
            engine.get_versions("key")


class TestVersioningIntegration:
    def test_full_lifecycle(self, engine):
        """Store → update → rotate → rollback → verify."""
        engine.store("db_pass", "pass1", type="password")
        engine.update("db_pass", value="pass2")
        engine.rotate("db_pass", "pass3")

        versions = engine.get_versions("db_pass")
        assert len(versions) == 3

        # Rollback to version 1
        engine.rollback_version("db_pass", 1)
        value, meta = engine.get("db_pass")
        assert value == "pass1"
        assert meta.rotation_count == 1

        # Should now have 4 versions
        versions = engine.get_versions("db_pass")
        assert len(versions) == 4
