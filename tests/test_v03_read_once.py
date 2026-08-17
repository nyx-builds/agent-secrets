"""v0.3.0 — Read-once secrets: value destroyed after first read."""
import pytest

from agent_secrets.engine import SecretsEngine
from agent_secrets.models import SecretStatus
from agent_secrets.storage import Vault, VaultError


@pytest.fixture
def engine(tmp_path):
    vault = Vault(tmp_path / "vault.db", password="test")
    return SecretsEngine(vault)


class TestStoreReadOnce:
    def test_store_read_once_sets_flag(self, engine):
        meta = engine.store("otp", "123456", read_once=True)
        assert meta.read_once is True
        assert meta.status == SecretStatus.ACTIVE

    def test_normal_secret_read_once_false_by_default(self, engine):
        meta = engine.store("normal", "value")
        assert meta.read_once is False

    def test_read_once_listed_in_metadata(self, engine):
        engine.store("otp", "123456", read_once=True)
        engine.store("normal", "abc")
        metas = {m.name: m for m in engine.list()}
        assert metas["otp"].read_once is True
        assert metas["normal"].read_once is False


class TestReadOnceDestruction:
    def test_first_read_returns_value(self, engine):
        engine.store("otp", "super-secret-otp", read_once=True)
        value, meta = engine.get("otp")
        assert value == "super-secret-otp"
        assert meta.status == SecretStatus.CONSUMED

    def test_second_read_raises(self, engine):
        engine.store("otp", "super-secret-otp", read_once=True)
        engine.get("otp")
        with pytest.raises(VaultError, match="already been consumed"):
            engine.get("otp")

    def test_value_is_cryptographically_destroyed(self, engine):
        """After consumption, even direct DB access must not recover the value."""
        engine.store("otp", "super-secret-otp", read_once=True)
        engine.get("otp")
        with pytest.raises(VaultError):
            engine.get("otp")
        import sqlite3
        conn = sqlite3.connect(str(engine.vault.db_path))
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT encrypted_value FROM secrets WHERE name = 'otp'").fetchone()
        decrypted = engine.vault._decrypt(row["encrypted_value"])
        assert decrypted == ""  # overwritten with empty string
        # Check all versions of this secret are destroyed
        srow = conn.execute("SELECT id FROM secrets WHERE name = 'otp'").fetchone()
        vrows = conn.execute(
            "SELECT encrypted_value FROM secret_versions WHERE secret_id = ?", (srow["id"],)
        ).fetchall()
        for vr in vrows:
            assert engine.vault._decrypt(vr["encrypted_value"]) == ""
        conn.close()

    def test_version_value_not_recoverable_after_consume(self, engine):
        engine.store("otp", "super-secret-otp", read_once=True)
        engine.get("otp")
        with pytest.raises(VaultError):
            engine.get("otp")
        # get_version_value returns the destroyed (empty) value, not the original
        value = engine.get_version_value("otp", 1)
        assert value == ""

    def test_consumed_secret_in_stats(self, engine):
        engine.store("otp", "123", read_once=True)
        engine.get("otp")
        stats = engine.stats()
        assert stats["consumed_secrets"] == 1
        assert stats["read_once_secrets"] == 1

    def test_consumed_audit_entry(self, engine):
        engine.store("otp", "123", read_once=True)
        engine.get("otp")
        entries = engine.audit_log(secret_name="otp")
        actions = [e.action for e in entries]
        assert "consumed" in actions


class TestReadOnceEdgeCases:
    def test_read_once_with_expiry(self, engine):
        from datetime import datetime, timedelta, timezone
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        engine.store("otp", "123", read_once=True, expires_at=expires)
        value, meta = engine.get("otp")
        assert value == "123"

    def test_read_once_cannot_be_re_stored_same_name(self, engine):
        engine.store("otp", "123", read_once=True)
        with pytest.raises(VaultError, match="already exists"):
            engine.store("otp", "456", read_once=True)

    def test_backup_restore_preserves_read_once_flag(self, engine):
        engine.store("otp", "123", read_once=True)
        backup = engine.backup()
        # Restore into a fresh vault
        import pathlib
        vault2 = Vault(pathlib.Path(engine.vault.db_path).parent / "vault2.db", password="test")
        engine2 = SecretsEngine(vault2)
        summary = engine2.restore(backup)
        assert summary["restored_secrets"] == 1
        metas = {m.name: m for m in engine2.list()}
        assert metas["otp"].read_once is True


class TestServerReadOnce:
    def test_mcp_store_read_once_tool(self, engine, tmp_path):
        import asyncio
        from agent_secrets.server import create_server
        server = create_server(str(tmp_path / "srv.db"), password="test")

        async def run():
            res = await server.handle_tool_call("store_secret_read_once", {
                "name": "enroll-token", "value": "tok_abc123",
            })
            return res

        result = asyncio.run(run())
        assert '"stored_read_once"' in result["content"][0]["text"]
        assert '"read_once": true' in result["content"][0]["text"]

    def test_mcp_get_after_consume_returns_error(self, engine, tmp_path):
        import asyncio
        from agent_secrets.server import create_server
        server = create_server(str(tmp_path / "srv.db"), password="test")

        async def run():
            await server.handle_tool_call("store_secret_read_once", {
                "name": "enroll-token", "value": "tok_abc123",
            })
            return await server.handle_tool_call("get_secret", {"name": "enroll-token"})

        result = asyncio.run(run())
        assert result.get("isError") is True


class TestReadOnceMCPGuards:
    """v0.3.0: get_secret must refuse to burn read-once secrets; consume_secret is explicit."""

    def _server(self, tmp_path):
        from agent_secrets.server import create_server
        return create_server(str(tmp_path / "srv.db"), password="test")

    def test_get_meta_does_not_consume(self, engine):
        engine.store("otp", "123456", read_once=True)
        meta = engine.get_meta("otp")
        assert meta.read_once is True
        assert meta.status == SecretStatus.ACTIVE  # not consumed
        # value still retrievable exactly once
        value, meta2 = engine.get("otp")
        assert value == "123456"

    def test_get_meta_missing_raises(self, engine):
        with pytest.raises(VaultError, match="not found"):
            engine.get_meta("ghost")

    def test_get_secret_refuses_read_once(self, engine, tmp_path):
        import asyncio
        server = self._server(tmp_path)

        async def run():
            await server.handle_tool_call("store_secret_read_once", {
                "name": "enroll-token", "value": "tok_abc123"})
            return await server.handle_tool_call("get_secret", {"name": "enroll-token"})

        result = asyncio.run(run())
        assert result.get("isError") is True
        assert "consume_secret" in result["content"][0]["text"]

    def test_get_secret_refusal_does_not_burn(self, tmp_path):
        """A refused get_secret must leave the read-once value intact."""
        import asyncio
        server = self._server(tmp_path)

        async def run():
            await server.handle_tool_call("store_secret_read_once", {
                "name": "enroll-token", "value": "tok_abc123"})
            refused = await server.handle_tool_call("get_secret", {"name": "enroll-token"})
            consume = await server.handle_tool_call("consume_secret", {"name": "enroll-token"})
            after = await server.handle_tool_call("get_secret", {"name": "enroll-token"})
            return refused, consume, after

        refused, consume, after = asyncio.run(run())
        assert refused.get("isError") is True          # refused the first time
        assert consume.get("isError") is None          # explicit consume works
        assert "tok_abc123" in consume["content"][0]["text"]
        assert after.get("isError") is True            # burned after explicit consume

    def test_consume_secret_rejects_normal_secret(self, tmp_path):
        import asyncio
        server = self._server(tmp_path)

        async def run():
            await server.handle_tool_call("store_secret", {
                "name": "api-key", "value": "vk_normal"})
            return await server.handle_tool_call("consume_secret", {"name": "api-key"})

        result = asyncio.run(run())
        assert result.get("isError") is True
        assert "not a read-once" in result["content"][0]["text"]

    def test_get_secret_normal_secret_still_works(self, tmp_path):
        import asyncio
        server = self._server(tmp_path)

        async def run():
            await server.handle_tool_call("store_secret", {
                "name": "api-key", "value": "vk_normal"})
            return await server.handle_tool_call("get_secret", {"name": "api-key"})

        result = asyncio.run(run())
        assert result.get("isError") is None
        assert "vk_normal" in result["content"][0]["text"]
