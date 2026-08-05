"""Tests for v0.2.0 auto-rotation execution."""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from agent_secrets.storage import Vault, VaultError
from agent_secrets.engine import SecretsEngine


@pytest.fixture
def engine(tmp_path):
    vault = Vault(tmp_path / "vault.db", password="test-pass")
    return SecretsEngine(vault)


class TestAutoRotation:
    """Test auto-rotation execution."""

    def test_auto_rotation_no_policies(self, engine):
        """With no rotation policies, run_auto_rotation returns empty list."""
        results = engine.run_auto_rotation()
        assert results == []

    def test_auto_rotation_not_due(self, engine):
        """Secret with a future rotation due date should not be rotated."""
        engine.store("api-key-1", "secret-value-1")
        # Set rotation policy with 30 days interval (future due)
        rp = engine.set_rotation_policy("api-key-1", interval_days=30, auto_rotate=True)
        results = engine.run_auto_rotation(generator_fn=lambda: "new-value")

        assert len(results) == 1
        assert results[0]["rotated"] is False
        assert "not due yet" in results[0]["reason"]

    def test_auto_rotation_not_auto_enabled(self, engine):
        """Secret with auto_rotate=False should not be rotated even if due."""
        engine.store("api-key-1", "secret-value-1")
        engine.set_rotation_policy("api-key-1", interval_days=30, auto_rotate=False)
        results = engine.run_auto_rotation(generator_fn=lambda: "new-value")
        # auto_rotate=False means it won't appear in the query at all
        assert results == []

    def test_auto_rotation_due_and_enabled(self, engine):
        """Secret that is due and has auto_rotate=True should be rotated."""
        engine.store("api-key-1", "secret-value-1")
        engine.set_rotation_policy("api-key-1", interval_days=1, auto_rotate=True)

        # Manually set next_rotation_due to the past
        past_time = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
        engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past_time, "api-key-1"),
        ).connection.commit()

        results = engine.run_auto_rotation(generator_fn=lambda: "new-rotated-value")

        assert len(results) == 1
        assert results[0]["rotated"] is True
        assert "auto-rotated" in results[0]["reason"]
        assert results[0]["secret_name"] == "api-key-1"

        # Verify the value was actually changed
        value, meta = engine.get("api-key-1")
        assert value == "new-rotated-value"
        assert meta.rotation_count == 1

    def test_auto_rotation_default_generator(self, engine):
        """Without a custom generator_fn, default should generate a strong password."""
        engine.store("api-key-1", "old-value")
        engine.set_rotation_policy("api-key-1", interval_days=1, auto_rotate=True)

        past_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past_time, "api-key-1"),
        ).connection.commit()

        results = engine.run_auto_rotation()
        assert results[0]["rotated"] is True

        value, meta = engine.get("api-key-1")
        assert len(value) >= 20  # default password is 32 chars

    def test_auto_rotation_revoked_secret(self, engine):
        """Revoked secrets should not be auto-rotated."""
        engine.store("api-key-1", "secret-value-1")
        engine.revoke("api-key-1")
        engine.set_rotation_policy("api-key-1", interval_days=1, auto_rotate=True)

        past_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past_time, "api-key-1"),
        ).connection.commit()

        results = engine.run_auto_rotation(generator_fn=lambda: "new-value")
        assert results[0]["rotated"] is False
        assert "status" in results[0]["reason"].lower()

    def test_auto_rotation_deleted_secret(self, engine):
        """If secret was deleted but rotation policy somehow remains."""
        engine.store("api-key-1", "secret-value-1")
        engine.set_rotation_policy("api-key-1", interval_days=1, auto_rotate=True)
        engine.delete("api-key-1")

        results = engine.run_auto_rotation(generator_fn=lambda: "new-value")
        # delete also removes rotation policy, so no results
        assert results == []

    def test_auto_rotation_updates_next_due(self, engine):
        """After rotation, next_rotation_due should advance by interval_days."""
        engine.store("api-key-1", "secret-value-1")
        engine.set_rotation_policy("api-key-1", interval_days=30, auto_rotate=True)

        past_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past_time, "api-key-1"),
        ).connection.commit()

        engine.run_auto_rotation(generator_fn=lambda: "new-value")

        rp = engine.get_rotation_policy("api-key-1")
        # next_rotation_due should now be ~30 days in the future
        due_dt = datetime.fromisoformat(rp.next_rotation_due.replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        delta = due_dt - now
        assert 28 < delta.days < 32

    def test_auto_rotation_multiple_secrets(self, engine):
        """Rotate multiple due secrets in one call."""
        engine.store("key-1", "val-1")
        engine.store("key-2", "val-2")
        engine.store("key-3", "val-3")

        # key-1 and key-2 are due with auto-rotate; key-3 is not due
        engine.set_rotation_policy("key-1", interval_days=1, auto_rotate=True)
        engine.set_rotation_policy("key-2", interval_days=1, auto_rotate=True)
        engine.set_rotation_policy("key-3", interval_days=365, auto_rotate=True)

        past_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        conn = engine.vault._get_conn()
        conn.execute("UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name IN ('key-1', 'key-2')", (past_time,))
        conn.commit()

        results = engine.run_auto_rotation(generator_fn=lambda: "rotated")

        rotated = [r for r in results if r["rotated"]]
        not_rotated = [r for r in results if not r["rotated"]]
        assert len(rotated) == 2
        assert len(not_rotated) == 1

    def test_auto_rotation_creates_version(self, engine):
        """Auto-rotation should create a new version record."""
        engine.store("api-key-1", "original-value")
        engine.set_rotation_policy("api-key-1", interval_days=1, auto_rotate=True)

        past_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past_time, "api-key-1"),
        ).connection.commit()

        engine.run_auto_rotation(generator_fn=lambda: "new-value")

        versions = engine.get_versions("api-key-1")
        assert len(versions) == 2  # original + auto-rotation

    def test_auto_rotation_audit_log(self, engine):
        """Auto-rotation should write an audit entry."""
        engine.store("api-key-1", "original-value")
        engine.set_rotation_policy("api-key-1", interval_days=1, auto_rotate=True)

        past_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past_time, "api-key-1"),
        ).connection.commit()

        engine.run_auto_rotation(generator_fn=lambda: "new-value")

        log = engine.audit_log(secret_name="api-key-1")
        actions = [e.action for e in log]
        assert "auto_rotated" in actions

    def test_auto_rotation_custom_generator_fn(self, engine):
        """Custom generator function is called to produce the new value."""
        engine.store("api-key-1", "original-value")
        engine.set_rotation_policy("api-key-1", interval_days=1, auto_rotate=True)

        past_time = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past_time, "api-key-1"),
        ).connection.commit()

        call_count = [0]
        def custom_gen():
            call_count[0] += 1
            return f"custom-value-{call_count[0]}"

        engine.run_auto_rotation(generator_fn=custom_gen)
        value, _ = engine.get("api-key-1")
        assert value == "custom-value-1"
