"""Tests for v0.2.0 — Auto-Expiration & TTL."""
from datetime import datetime, timedelta, timezone

import pytest
from agent_secrets.engine import SecretsEngine
from agent_secrets.storage import Vault, VaultError
from agent_secrets.models import SecretStatus


@pytest.fixture
def engine(tmp_path):
    vault = Vault(str(tmp_path / "exp_test.db"), password="test-pass")
    return SecretsEngine(vault)


def _past_iso(hours_ago: float = 1) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()

def _future_iso(hours_ahead: float = 1) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours_ahead)).isoformat()


class TestExpirySweep:
    def test_expire_no_expiry_secrets(self, engine):
        engine.store("key1", "v1")
        engine.store("key2", "v2")
        expired = engine.expire_secrets()
        assert expired == []

    def test_expire_past_expiry(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso(1))
        expired = engine.expire_secrets()
        assert len(expired) == 1
        assert expired[0].name == "key1"

    def test_expire_does_not_touch_future(self, engine):
        engine.store("key1", "v1", expires_at=_future_iso(24))
        engine.store("key2", "v2", expires_at=_past_iso(1))
        expired = engine.expire_secrets()
        assert len(expired) == 1
        assert expired[0].name == "key2"

    def test_expired_secret_status(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso())
        engine.expire_secrets()
        secrets = engine.list()
        assert secrets[0].status == SecretStatus.EXPIRED

    def test_expire_already_expired_not_re_expired(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso(1))
        engine.expire_secrets()
        # Second sweep should find nothing new
        expired = engine.expire_secrets()
        assert expired == []

    def test_expire_writes_audit(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso())
        engine.expire_secrets()
        log = engine.audit_log("key1")
        actions = [e.action for e in log]
        assert "expired" in actions

    def test_expire_skips_revoked(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso())
        engine.revoke("key1")
        expired = engine.expire_secrets()
        assert expired == []


class TestExpiryCheck:
    def test_check_expired_status(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso(1))
        alerts = engine.check_expiry()
        assert len(alerts) == 1
        assert alerts[0].status == "expired"

    def test_check_expiring_soon(self, engine):
        engine.store("key1", "v1", expires_at=_future_iso(12))
        alerts = engine.check_expiry(within_hours=24)
        assert alerts[0].status == "expiring_soon"
        assert alerts[0].hours_remaining > 0

    def test_check_active(self, engine):
        engine.store("key1", "v1", expires_at=_future_iso(720))  # 30 days
        alerts = engine.check_expiry(within_hours=24)
        assert alerts[0].status == "active"

    def test_check_no_expiry(self, engine):
        engine.store("key1", "v1")
        alerts = engine.check_expiry()
        assert alerts[0].status == "no_expiry"

    def test_check_specific_secret(self, engine):
        engine.store("key1", "v1")
        engine.store("key2", "v2", expires_at=_past_iso(1))
        alerts = engine.check_expiry(secret_name="key2")
        assert len(alerts) == 1
        assert alerts[0].secret_name == "key2"

    def test_check_custom_threshold(self, engine):
        engine.store("key1", "v1", expires_at=_future_iso(72))
        # With 48h threshold, 72h ahead is "active"
        alerts = engine.check_expiry(within_hours=48)
        assert alerts[0].status == "active"
        # With 96h threshold, 72h ahead is "expiring_soon"
        alerts = engine.check_expiry(within_hours=96)
        assert alerts[0].status == "expiring_soon"

    def test_hours_remaining_calculation(self, engine):
        engine.store("key1", "v1", expires_at=_future_iso(6))
        alerts = engine.check_expiry()
        assert alerts[0].hours_remaining is not None
        assert 5.5 < alerts[0].hours_remaining < 6.5


class TestExpiryIntegration:
    def test_expire_then_check_empty(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso(1))
        engine.expire_secrets()
        # Expired secrets are no longer active, so won't show up in check
        alerts = engine.check_expiry()
        assert alerts == []

    def test_stats_track_expired(self, engine):
        engine.store("key1", "v1", expires_at=_past_iso(1))
        engine.store("key2", "v2")
        engine.expire_secrets()
        stats = engine.stats()
        assert stats["expired_secrets"] == 1
        assert stats["active_secrets"] == 1
