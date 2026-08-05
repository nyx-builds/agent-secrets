"""Tests for v0.2.0 — Rotation Scheduling Policies."""
from datetime import datetime, timedelta, timezone

import pytest
from agent_secrets.engine import SecretsEngine
from agent_secrets.storage import Vault, VaultError


@pytest.fixture
def engine(tmp_path):
    vault = Vault(str(tmp_path / "rot_test.db"), password="test-pass")
    return SecretsEngine(vault)


def _future_iso(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _past_iso(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


class TestSetRotationPolicy:
    def test_set_basic(self, engine):
        engine.store("key", "v1")
        rp = engine.set_rotation_policy("key", interval_days=30)
        assert rp.secret_name == "key"
        assert rp.interval_days == 30
        assert rp.auto_rotate is False

    def test_set_auto_rotate(self, engine):
        engine.store("key", "v1")
        rp = engine.set_rotation_policy("key", interval_days=7, auto_rotate=True)
        assert rp.auto_rotate is True

    def test_set_nonexistent_secret_raises(self, engine):
        with pytest.raises(VaultError, match="not found"):
            engine.set_rotation_policy("nope", interval_days=30)

    def test_set_invalid_interval_raises(self, engine):
        engine.store("key", "v1")
        with pytest.raises(VaultError, match="interval_days"):
            engine.set_rotation_policy("key", interval_days=0)

    def test_update_existing_policy(self, engine):
        engine.store("key", "v1")
        engine.set_rotation_policy("key", interval_days=30)
        rp = engine.set_rotation_policy("key", interval_days=60)
        assert rp.interval_days == 60


class TestGetRotationPolicy:
    def test_get_existing(self, engine):
        engine.store("key", "v1")
        engine.set_rotation_policy("key", interval_days=30)
        rp = engine.get_rotation_policy("key")
        assert rp is not None
        assert rp.interval_days == 30

    def test_get_nonexistent(self, engine):
        engine.store("key", "v1")
        assert engine.get_rotation_policy("key") is None


class TestListRotationPolicies:
    def test_list_empty(self, engine):
        assert engine.list_rotation_policies() == []

    def test_list_multiple(self, engine):
        engine.store("k1", "v1")
        engine.store("k2", "v2")
        engine.set_rotation_policy("k1", interval_days=30)
        engine.set_rotation_policy("k2", interval_days=60)
        policies = engine.list_rotation_policies()
        assert len(policies) == 2


class TestDeleteRotationPolicy:
    def test_delete_existing(self, engine):
        engine.store("key", "v1")
        engine.set_rotation_policy("key", interval_days=30)
        assert engine.delete_rotation_policy("key") is True
        assert engine.get_rotation_policy("key") is None

    def test_delete_nonexistent_raises(self, engine):
        engine.store("key", "v1")
        with pytest.raises(VaultError, match="No rotation policy"):
            engine.delete_rotation_policy("key")


class TestCheckRotationDue:
    def test_check_not_due(self, engine):
        engine.store("key", "v1")
        engine.set_rotation_policy("key", interval_days=30)
        due = engine.check_rotation_due()
        assert len(due) == 1
        assert due[0]["is_due"] is False

    def test_check_due(self, engine):
        engine.store("key", "v1")
        engine.set_rotation_policy("key", interval_days=1)
        # Manually set next_rotation_due to past via DB
        with engine.vault._get_conn() as conn:
            conn.execute(
                "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
                (_past_iso(5), "key"),
            )
        due = engine.check_rotation_due()
        assert len(due) == 1
        assert due[0]["is_due"] is True
        assert due[0]["days_overdue"] > 0

    def test_check_specific_secret(self, engine):
        engine.store("k1", "v1")
        engine.store("k2", "v2")
        engine.set_rotation_policy("k1", interval_days=30)
        engine.set_rotation_policy("k2", interval_days=60)
        due = engine.check_rotation_due(secret_name="k1")
        assert len(due) == 1
        assert due[0]["secret_name"] == "k1"

    def test_check_no_policies(self, engine):
        due = engine.check_rotation_due()
        assert due == []


class TestRotationUpdatesPolicy:
    def test_rotate_updates_last_rotated(self, engine):
        engine.store("key", "v1")
        rp = engine.set_rotation_policy("key", interval_days=30)
        old_last = rp.last_rotated_at

        engine.rotate("key", "v2")

        rp2 = engine.get_rotation_policy("key")
        # next_rotation_due should be pushed forward
        assert rp2.last_rotated_at != old_last or rp2.next_rotation_due != rp.next_rotation_due


class TestRotationPolicyStats:
    def test_stats_track_rotation_policies(self, engine):
        engine.store("k1", "v1")
        engine.set_rotation_policy("k1", interval_days=30)
        stats = engine.stats()
        assert stats["total_rotation_policies"] == 1
