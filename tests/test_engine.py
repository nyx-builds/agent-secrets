"""Tests for agent-secrets engine layer."""
import pytest
from agent_secrets.engine import SecretsEngine
from agent_secrets.storage import Vault, VaultError
from agent_secrets.models import SecretStatus


@pytest.fixture
def engine(tmp_path):
    vault = Vault(str(tmp_path / "engine_test.db"), password="test-pass")
    return SecretsEngine(vault)


class TestEngineStore:
    def test_store_basic(self, engine):
        meta = engine.store("api_key", "sk-test-123", type="api_key")
        assert meta.name == "api_key"
        assert meta.type.value == "api_key"

    def test_store_with_invalid_type_defaults(self, engine):
        meta = engine.store("key", "val", type="nonexistent")
        assert meta.type.value == "other"


class TestEngineGet:
    def test_get_returns_value_and_meta(self, engine):
        engine.store("key", "secret-value")
        value, meta = engine.get("key")
        assert value == "secret-value"
        assert meta.name == "key"


class TestEngineList:
    def test_list_all(self, engine):
        engine.store("k1", "v1")
        engine.store("k2", "v2")
        secrets = engine.list()
        assert len(secrets) == 2

    def test_list_by_status(self, engine):
        engine.store("k1", "v1")
        engine.revoke("k1")
        active = engine.list(status="active")
        assert len(active) == 0


class TestEngineRotate:
    def test_rotate(self, engine):
        engine.store("key", "v1")
        meta = engine.rotate("key", "v2")
        assert meta.rotation_count == 1
        value, _ = engine.get("key")
        assert value == "v2"


class TestEngineBatchStore:
    def test_batch_store_new(self, engine):
        metas = engine.batch_store({"k1": "v1", "k2": "v2", "k3": "v3"})
        assert len(metas) == 3

    def test_batch_store_updates_existing(self, engine):
        engine.store("k1", "old")
        metas = engine.batch_store({"k1": "new", "k2": "new2"})
        assert len(metas) == 2
        value, _ = engine.get("k1")
        assert value == "new"


class TestEngineExport:
    def test_export_metadata(self, engine):
        engine.store("k1", "v1", tags=["prod"])
        engine.store("k2", "v2")
        data = engine.export_metadata()
        assert "secrets" in data
        assert "policies" in data
        assert "stats" in data
        assert len(data["secrets"]) == 2
        # Values should NOT be in export
        for s in data["secrets"]:
            assert "value" not in s or s.get("value") is None


class TestEngineStats:
    def test_stats(self, engine):
        engine.store("k1", "v1")
        engine.store("k2", "v2")
        engine.get("k1")
        stats = engine.stats()
        assert stats["total_secrets"] == 2
        assert stats["total_accesses"] == 1
