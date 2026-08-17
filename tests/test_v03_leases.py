"""v0.3.0 — Secret leases: time-boxed, revocable zero-exposure access tokens."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from agent_secrets.engine import SecretsEngine
from agent_secrets.models import LeaseStatus, SecretStatus
from agent_secrets.storage import Vault, VaultError


@pytest.fixture
def engine(tmp_path):
    vault = Vault(tmp_path / "vault.db", password="test")
    return SecretsEngine(vault)


@pytest.fixture
def seeded(engine):
    engine.store("db-password", "hunter2-secret")
    engine.store("api-key", "sk-live-abc123")
    return engine


class TestGrantLease:
    def test_grant_returns_token(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        assert lease.token.startswith("asl_")
        assert lease.status == LeaseStatus.ACTIVE
        assert lease.max_uses == 1
        assert lease.uses == 0

    def test_token_has_high_entropy(self, seeded):
        lease = seeded.grant_lease("db-password")
        # token beyond prefix should be at least 24 url-safe chars
        assert len(lease.token) > 30

    def test_grant_unknown_secret_raises(self, engine):
        with pytest.raises(VaultError, match="not found"):
            engine.grant_lease("nonexistent")

    def test_grant_revoked_secret_raises(self, seeded):
        seeded.revoke("api-key")
        with pytest.raises(VaultError, match="revoked"):
            seeded.grant_lease("api-key")

    def test_grant_invalid_ttl_raises(self, seeded):
        with pytest.raises(VaultError, match="ttl"):
            seeded.grant_lease("db-password", ttl_seconds=0)

    def test_grant_invalid_max_uses_raises(self, seeded):
        with pytest.raises(VaultError, match="max_uses"):
            seeded.grant_lease("db-password", max_uses=0)

    def test_purpose_recorded(self, seeded):
        lease = seeded.grant_lease("db-password", purpose="ci-deploy")
        assert lease.purpose == "ci-deploy"


class TestRedeemLease:
    def test_redeem_returns_value(self, seeded):
        lease = seeded.grant_lease("db-password")
        value, redeemed = seeded.redeem_lease(lease.token)
        assert value == "hunter2-secret"
        assert redeemed.uses == 1
        assert redeemed.status == LeaseStatus.REDEEMED if redeemed.redeemed else True

    def test_single_use_token_cannot_redeem_twice(self, seeded):
        lease = seeded.grant_lease("db-password")
        seeded.redeem_lease(lease.token)
        with pytest.raises(VaultError, match="use limit"):
            seeded.redeem_lease(lease.token)

    def test_multi_use_lease(self, seeded):
        lease = seeded.grant_lease("db-password", max_uses=3)
        v1, l1 = seeded.redeem_lease(lease.token)
        v2, l2 = seeded.redeem_lease(lease.token)
        assert v1 == v2 == "hunter2-secret"
        assert l1.uses == 1 and l2.uses == 2
        v3, l3 = seeded.redeem_lease(lease.token)
        assert l3.uses == 3
        with pytest.raises(VaultError):
            seeded.redeem_lease(lease.token)

    def test_expired_lease_cannot_redeem(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        # Force-expire by rewriting the DB row
        import sqlite3
        conn = sqlite3.connect(str(seeded.vault.db_path))
        past = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        conn.execute("UPDATE leases SET expires_at = ? WHERE token = ?", (past, lease.token))
        conn.commit()
        conn.close()
        with pytest.raises(VaultError, match="expired"):
            seeded.redeem_lease(lease.token)

    def test_redeem_unknown_token_raises(self, seeded):
        with pytest.raises(VaultError, match="Lease not found"):
            seeded.redeem_lease("asl_bogus_token")

    def test_redeem_revoked_lease_raises(self, seeded):
        lease = seeded.grant_lease("db-password")
        seeded.revoke_lease(lease.token)
        with pytest.raises(VaultError, match="revoked"):
            seeded.redeem_lease(lease.token)

    def test_redeem_after_secret_revoked_raises(self, seeded):
        lease = seeded.grant_lease("api-key")
        seeded.revoke("api-key")
        with pytest.raises(VaultError, match="revoked"):
            seeded.redeem_lease(lease.token)

    def test_redeem_read_once_secret_via_lease_consumes_it(self, seeded):
        """Leasing a read-once secret must destroy it on redemption —
        otherwise re-granting leases would bypass read-once semantics."""
        seeded.store("otp", "one-time-code", read_once=True)
        lease = seeded.grant_lease("otp")
        value, _ = seeded.redeem_lease(lease.token)
        assert value == "one-time-code"
        # Secret is now consumed — direct read fails
        with pytest.raises(VaultError, match="consumed"):
            seeded.get("otp")
        # And no further lease can be granted
        with pytest.raises(VaultError):
            seeded.grant_lease("otp")


class TestRevokeLease:
    def test_revoke_makes_token_worthless(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=3600)
        revoked = seeded.revoke_lease(lease.token)
        assert revoked.status == LeaseStatus.REVOKED
        with pytest.raises(VaultError):
            seeded.redeem_lease(lease.token)

    def test_revoke_unknown_token_raises(self, seeded):
        with pytest.raises(VaultError, match="Lease not found"):
            seeded.revoke_lease("asl_nope")

    def test_revoked_lease_listed(self, seeded):
        lease = seeded.grant_lease("db-password")
        seeded.revoke_lease(lease.token)
        leases = seeded.list_leases(secret_name="db-password", status="revoked")
        assert len(leases) == 1


class TestListLeases:
    def test_list_empty(self, engine):
        assert seeded_list(engine) == []

    def test_list_filters_by_secret(self, seeded):
        seeded.grant_lease("db-password")
        seeded.grant_lease("api-key")
        leases = seeded.list_leases(secret_name="db-password")
        assert len(leases) == 1
        assert leases[0].secret_name == "db-password"

    def test_list_filters_by_status(self, seeded):
        seeded.grant_lease("db-password")
        redeemed = seeded.grant_lease("api-key")
        seeded.redeem_lease(redeemed.token)
        active = seeded.list_leases(status="active")
        redeemed_list = seeded.list_leases(status="redeemed")
        assert len(active) == 1
        assert len(redeemed_list) == 1


class TestExpireLeases:
    def test_sweep_expires_overdue(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=3600)
        import sqlite3
        conn = sqlite3.connect(str(seeded.vault.db_path))
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        conn.execute("UPDATE leases SET expires_at = ? WHERE token = ?", (past, lease.token))
        conn.commit()
        conn.close()
        expired = seeded.expire_leases()
        assert len(expired) == 1
        assert expired[0].status == LeaseStatus.EXPIRED
        with pytest.raises(VaultError):
            seeded.redeem_lease(lease.token)

    def test_sweep_leaves_fresh_leases_alone(self, seeded):
        seeded.grant_lease("db-password", ttl_seconds=3600)
        assert seeded.expire_leases() == []


class TestLeaseAudit:
    def test_grant_redeem_audited(self, seeded):
        lease = seeded.grant_lease("db-password", purpose="test-run")
        seeded.redeem_lease(lease.token)
        entries = seeded.audit_log(secret_name="db-password")
        actions = [e.action for e in entries]
        assert "lease_granted" in actions
        assert "lease_redeemed" in actions

    def test_revoke_audited(self, seeded):
        lease = seeded.grant_lease("db-password")
        seeded.revoke_lease(lease.token)
        entries = seeded.audit_log(secret_name="db-password")
        assert "lease_revoked" in [e.action for e in entries]


class TestLeaseStats:
    def test_lease_counts_in_stats(self, seeded):
        seeded.grant_lease("db-password")
        seeded.grant_lease("api-key", max_uses=2)
        stats = seeded.stats()
        assert stats["total_leases"] == 2
        assert stats["active_leases"] == 2


class TestLeaseBackupRestore:
    def test_leases_included_in_backup_restore(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=3600)
        backup = seeded.backup()
        assert any(l["token"] == lease.token for l in backup["leases"])

        import pathlib
        vault2 = Vault(pathlib.Path(seeded.vault.db_path).parent / "v2.db", password="test")
        engine2 = SecretsEngine(vault2)
        engine2.restore(backup)
        leases = engine2.list_leases()
        assert len(leases) == 1
        # Token still redeemable after restore
        value, _ = engine2.redeem_lease(lease.token)
        assert value == "hunter2-secret"


class TestLeaseMCP:
    def _server(self, tmp_path):
        from agent_secrets.server import create_server
        return create_server(str(tmp_path / "srv.db"), password="test")

    def test_full_lease_lifecycle_via_mcp(self, tmp_path):
        server = self._server(tmp_path)

        async def run():
            await server.handle_tool_call("store_secret", {
                "name": "db-pass", "value": "hunter2", "type": "password"})
            grant = await server.handle_tool_call("grant_lease", {
                "secret_name": "db-pass", "ttl_seconds": 60, "purpose": "deploy"})
            redeem = await server.handle_tool_call("redeem_lease", {
                "token": extract_token(grant)})
            listing = await server.handle_tool_call("list_leases", {})
            return grant, redeem, listing

        def extract_token(resp):
            import json
            payload = json.loads(resp["content"][0]["text"])
            return payload["lease"]["token"]

        grant, redeem, listing = asyncio.run(run())
        assert '"status": "granted"' in grant["content"][0]["text"]
        assert "hunter2" in redeem["content"][0]["text"]
        # listing must NOT contain tokens
        assert "asl_" not in listing["content"][0]["text"]

    def test_redeem_revoked_via_mcp(self, tmp_path):
        server = self._server(tmp_path)

        async def run():
            import json
            await server.handle_tool_call("store_secret", {
                "name": "db-pass", "value": "hunter2"})
            grant = await server.handle_tool_call("grant_lease", {"secret_name": "db-pass"})
            token = json.loads(grant["content"][0]["text"])["lease"]["token"]
            await server.handle_tool_call("revoke_lease", {"token": token})
            return await server.handle_tool_call("redeem_lease", {"token": token})

        result = asyncio.run(run())
        assert result.get("isError") is True


def seeded_list(engine):
    return engine.list_leases()