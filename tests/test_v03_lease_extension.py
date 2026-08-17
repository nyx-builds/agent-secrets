"""v0.3.0 — Lease renewal (extend_lease): push expiry out on active leases.

Semantics (mirroring HashiCorp Vault lease renewal):
- Only ACTIVE leases can be renewed — revoked/redeemed/expired are terminal.
- New expiry = later of (now, current expiry) + add_seconds, so a renewal
  never shortens a lease.
- Invalid add_seconds and unknown tokens raise VaultError.
- Every renewal is audited as 'lease_extended'.
"""
from datetime import datetime, timedelta, timezone

import pytest

from agent_secrets.engine import SecretsEngine
from agent_secrets.storage import Vault, VaultError


@pytest.fixture
def engine(tmp_path):
    vault = Vault(tmp_path / "vault.db", password="test")
    return SecretsEngine(vault)


@pytest.fixture
def seeded(engine):
    engine.store("db-password", "hunter2-secret")
    return engine


class TestExtendLease:
    def test_extend_pushes_expiry_out(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        extended = seeded.extend_lease(lease.token, add_seconds=600)
        orig = datetime.fromisoformat(lease.expires_at)
        new = datetime.fromisoformat(extended.expires_at)
        assert new > orig
        # new expiry ≈ original + 600s (measured from the later of now/original)
        delta = new - orig
        assert timedelta(seconds=590) <= delta <= timedelta(seconds=610)

    def test_extend_keeps_lease_active(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        extended = seeded.extend_lease(lease.token)
        assert extended.status.value == "active"
        assert extended.uses == 0

    def test_still_redeemable_after_extend(self, seeded):
        """The whole point of renewal: a lease that was about to expire
        remains redeemable after being extended."""
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        seeded.extend_lease(lease.token, add_seconds=3600)
        value, redeemed = seeded.redeem_lease(lease.token)
        assert value == "hunter2-secret"

    def test_expired_lease_cannot_be_extended(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        import sqlite3
        conn = sqlite3.connect(str(seeded.vault.db_path))
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        conn.execute("UPDATE leases SET expires_at = ? WHERE token = ?",
                     (past, lease.token))
        conn.commit()
        conn.close()
        # Mark it terminal via sweep first
        seeded.expire_leases()
        with pytest.raises(VaultError, match="only active leases"):
            seeded.extend_lease(lease.token)

    def test_revoked_lease_cannot_be_extended(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=3600)
        seeded.revoke_lease(lease.token)
        with pytest.raises(VaultError, match="only active leases"):
            seeded.extend_lease(lease.token)

    def test_redeemed_lease_cannot_be_extended(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=3600)
        seeded.redeem_lease(lease.token)
        with pytest.raises(VaultError, match="only active leases"):
            seeded.extend_lease(lease.token)

    def test_invalid_add_seconds_raises(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        with pytest.raises(VaultError, match="add_seconds"):
            seeded.extend_lease(lease.token, add_seconds=0)
        with pytest.raises(VaultError, match="add_seconds"):
            seeded.extend_lease(lease.token, add_seconds=-5)

    def test_unknown_token_raises(self, seeded):
        with pytest.raises(VaultError, match="Lease not found"):
            seeded.extend_lease("asl_bogus")

    def test_extend_is_audited(self, seeded):
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        seeded.extend_lease(lease.token, add_seconds=120, actor="ci-runner")
        entries = seeded.audit_log(secret_name="db-password")
        ext = [e for e in entries if e.action == "lease_extended"]
        assert len(ext) == 1
        assert ext[0].actor == "ci-runner"

    def test_double_extend_accumulates(self, seeded):
        """Renewing twice: the second renewal builds on the first —
        expiry only ever moves forward."""
        lease = seeded.grant_lease("db-password", ttl_seconds=60)
        e1 = seeded.extend_lease(lease.token, add_seconds=300)
        e2 = seeded.extend_lease(lease.token, add_seconds=300)
        d1 = datetime.fromisoformat(e1.expires_at)
        d2 = datetime.fromisoformat(e2.expires_at)
        assert d2 > d1
        delta = d2 - d1
        assert timedelta(seconds=290) <= delta <= timedelta(seconds=310)

    def test_extend_multi_use_lease_between_redemptions(self, seeded):
        """A multi-use lease can be renewed between redemptions."""
        lease = seeded.grant_lease("db-password", ttl_seconds=60, max_uses=2)
        v1, l1 = seeded.redeem_lease(lease.token)
        assert l1.uses == 1
        seeded.extend_lease(lease.token, add_seconds=3600)
        v2, l2 = seeded.redeem_lease(lease.token)
        assert v1 == v2 == "hunter2-secret"
        assert l2.uses == 2


class TestExtendLeaseMCP:
    def test_extend_via_mcp(self, tmp_path):
        import asyncio
        import json
        from agent_secrets.server import create_server
        server = create_server(str(tmp_path / "srv.db"), password="test")

        async def run():
            await server.handle_tool_call("store_secret", {
                "name": "db-pass", "value": "hunter2"})
            grant = await server.handle_tool_call("grant_lease", {
                "secret_name": "db-pass", "ttl_seconds": 60})
            token = json.loads(grant["content"][0]["text"])["lease"]["token"]
            return await server.handle_tool_call("extend_lease", {
                "token": token, "add_seconds": 600})

        result = asyncio.run(run())
        assert result.get("isError") is None
        assert '"status": "extended"' in result["content"][0]["text"]

    def test_extend_revoked_via_mcp_errors(self, tmp_path):
        import asyncio
        import json
        from agent_secrets.server import create_server
        server = create_server(str(tmp_path / "srv.db"), password="test")

        async def run():
            await server.handle_tool_call("store_secret", {
                "name": "db-pass", "value": "hunter2"})
            grant = await server.handle_tool_call("grant_lease", {
                "secret_name": "db-pass", "ttl_seconds": 60})
            token = json.loads(grant["content"][0]["text"])["lease"]["token"]
            await server.handle_tool_call("revoke_lease", {"token": token})
            return await server.handle_tool_call("extend_lease", {"token": token})

        result = asyncio.run(run())
        assert result.get("isError") is True
