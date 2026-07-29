"""Tests for agent-secrets models."""
import pytest
from agent_secrets.models import SecretMeta, SecretType, SecretStatus, AuditEntry, AccessPolicy


def test_secret_type_values():
    assert SecretType.API_KEY.value == "api_key"
    assert SecretType.TOKEN.value == "token"
    assert SecretType.PASSWORD.value == "password"
    assert SecretType.CERTIFICATE.value == "certificate"
    assert SecretType.SSH_KEY.value == "ssh_key"
    assert SecretType.OAUTH.value == "oauth"
    assert SecretType.OTHER.value == "other"


def test_secret_status_values():
    assert SecretStatus.ACTIVE.value == "active"
    assert SecretStatus.ROTATED.value == "rotated"
    assert SecretStatus.REVOKED.value == "revoked"
    assert SecretStatus.EXPIRED.value == "expired"


def test_secret_meta_creation():
    meta = SecretMeta(id="test-id", name="api_key_1", type=SecretType.API_KEY)
    assert meta.name == "api_key_1"
    assert meta.type == SecretType.API_KEY
    assert meta.status == SecretStatus.ACTIVE
    assert meta.tags == []
    assert meta.accessed_count == 0
    assert meta.rotation_count == 0


def test_audit_entry_creation():
    entry = AuditEntry(id="audit-1", secret_id="sec-1", secret_name="api", action="accessed")
    assert entry.action == "accessed"
    assert entry.actor == "agent"
    assert entry.metadata == {}


def test_access_policy_creation():
    policy = AccessPolicy(id="pol-1", name="readonly")
    assert policy.name == "readonly"
    assert policy.allowed_secrets == []
    assert policy.denied_secrets == []
