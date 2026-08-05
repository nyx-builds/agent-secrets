"""Tests for v0.2.0 secret strength auditing."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from agent_secrets.storage import Vault
from agent_secrets.engine import SecretsEngine


@pytest.fixture
def engine(tmp_path):
    vault = Vault(tmp_path / "vault.db", password="test-pass")
    return SecretsEngine(vault)


class TestStrengthAudit:
    """Test secret strength auditing."""

    def test_empty_vault(self, engine):
        """Empty vault returns empty audit."""
        results = engine.audit_strength()
        assert results == []

    def test_strong_secret(self, engine):
        """A long, varied secret should classify as strong or very_strong."""
        engine.store("strong-key", "Abcd3fgh!jklmnopQrs7uvwxyz1234567890")
        results = engine.audit_strength()
        assert len(results) == 1
        assert results[0]["secret_name"] == "strong-key"
        assert results[0]["entropy_bits"] > 60
        assert results[0]["is_weak"] is False
        assert results[0]["strength"] in ("strong", "very_strong")

    def test_weak_secret(self, engine):
        """A short secret should be classified as weak."""
        engine.store("weak-key", "abc")
        results = engine.audit_strength()
        assert len(results) == 1
        assert results[0]["is_weak"] is True
        assert results[0]["entropy_bits"] < 60
        assert results[0]["strength"] == "weak"

    def test_min_entropy_threshold(self, engine):
        """Threshold controls what's flagged as weak."""
        engine.store("medium-key", "abcd1234ABCD")  # 12 chars, ~70 bits

        results_default = engine.audit_strength()  # min_entropy=60
        assert results_default[0]["is_weak"] is False

        results_strict = engine.audit_strength(min_entropy=100)
        assert results_strict[0]["is_weak"] is True

    def test_mixed_secrets(self, engine):
        """Mix of strong and weak secrets in one audit."""
        engine.store("strong", "Abcd3fgh!jklmnopQrs7uvwxyz1234567890")
        engine.store("weak", "x")
        engine.store("medium", "password12345")

        results = engine.audit_strength(min_entropy=50)
        assert len(results) == 3

        weak = [r for r in results if r["is_weak"]]
        strong = [r for r in results if not r["is_weak"]]
        assert len(weak) >= 1
        assert len(strong) >= 1

    def test_audit_excludes_revoked(self, engine):
        """Revoked secrets should not be audited (only active/rotated)."""
        engine.store("key-1", "strong-value-123")
        engine.revoke("key-1")
        results = engine.audit_strength()
        # Revoked status doesn't match active/rotated
        assert len(results) == 0

    def test_audit_includes_rotated(self, engine):
        """Rotated secrets (rotation_count > 0, still active) should be audited."""
        engine.store("key-1", "strong-value-123")
        engine.rotate("key-1", "new-strong-value-456")
        results = engine.audit_strength()
        assert len(results) == 1

    def test_entropy_estimation_digits_only(self, engine):
        """A digits-only secret has lower entropy per character."""
        engine.store("digits-only", "1234567890")
        results = engine.audit_strength()
        # Pool of 10 digits, 10 chars = ~33 bits
        assert results[0]["entropy_bits"] < 40

    def test_entropy_estimation_mixed_chars(self, engine):
        """A secret with all character classes has higher entropy."""
        engine.store("mixed", "Aa1!Bb2@Cc3#Dd4$Ee5%")
        results = engine.audit_strength()
        # Pool of ~94, 20 chars = ~130 bits
        assert results[0]["entropy_bits"] > 120

    def test_audit_includes_length(self, engine):
        """Each audit result should include the secret length."""
        engine.store("key-1", "12345678")
        results = engine.audit_strength()
        assert results[0]["length"] == 8

    def test_audit_includes_type(self, engine):
        """Each audit result should include the secret type."""
        engine.store("key-1", "12345678", type="api_key")
        results = engine.audit_strength()
        assert results[0]["type"] == "api_key"

    def test_audit_includes_status(self, engine):
        """Each audit result should include the secret status."""
        engine.store("key-1", "strong-value-123")
        results = engine.audit_strength()
        assert results[0]["status"] == "active"

    def test_audit_sorted_by_name(self, engine):
        """Results should be sorted alphabetically by secret name."""
        engine.store("zebra", "strong-value-123-aaa")
        engine.store("alpha", "strong-value-123-aaa")
        engine.store("mid", "strong-value-123-aaa")
        results = engine.audit_strength()
        names = [r["secret_name"] for r in results]
        assert names == ["alpha", "mid", "zebra"]
