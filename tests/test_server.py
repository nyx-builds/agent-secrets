"""Tests for agent-secrets MCP server."""
import pytest
import json
from agent_secrets.server import SecretsMCPServer, TOOL_DEFINITIONS
from agent_secrets.engine import SecretsEngine
from agent_secrets.storage import Vault


@pytest.fixture
def server(tmp_path):
    vault = Vault(str(tmp_path / "server_test.db"), password="test-pass")
    engine = SecretsEngine(vault)
    return SecretsMCPServer(engine)


class TestToolDefinitions:
    def test_tool_count(self):
        assert len(TOOL_DEFINITIONS) == 43

    def test_tool_names(self):
        names = [t["name"] for t in TOOL_DEFINITIONS]
        expected = [
            # Original 14
            "store_secret", "get_secret", "list_secrets", "update_secret",
            "rotate_secret", "revoke_secret", "delete_secret", "search_secrets",
            "get_audit_log", "create_policy", "list_policies", "check_access",
            "batch_store", "vault_stats",
            # v0.2.0 — Versioning (4)
            "get_versions", "get_version_value", "rollback_version", "delete_version",
            # v0.2.0 — Expiry (2)
            "expire_secrets", "check_expiry",
            # v0.2.0 — Rotation Scheduling (4)
            "set_rotation_policy", "list_rotation_policies",
            "check_rotation_due", "delete_rotation_policy",
            # v0.2.0 — Generator (2)
            "generate_secret", "generate_and_store",
            # v0.2.0 — Auto-Rotation, Audit, Backup (4)
            "run_auto_rotation", "audit_strength",
            "backup_vault", "restore_vault",
            # v0.3.0 — Zero-Exposure Access (13)
            "store_secret_read_once", "consume_secret",
            "grant_lease", "redeem_lease", "revoke_lease", "extend_lease",
            "list_leases",
            "expire_leases",
            "render_template", "redact_text",
            "create_template", "list_templates", "delete_template",
        ]
        assert names == expected

    def test_all_tools_have_required_fields(self):
        for tool in TOOL_DEFINITIONS:
            assert "name" in tool
            assert "description" in tool
            assert "inputSchema" in tool
            assert tool["inputSchema"]["type"] == "object"


class TestStoreSecret:
    @pytest.mark.asyncio
    async def test_store(self, server):
        result = await server.handle_tool_call("store_secret", {
            "name": "api_key", "value": "sk-12345", "type": "api_key"
        })
        assert "content" in result
        text = result["content"][0]["text"]
        data = json.loads(text)
        assert data["status"] == "stored"
        assert data["secret"]["name"] == "api_key"

    @pytest.mark.asyncio
    async def test_store_missing_required(self, server):
        result = await server.handle_tool_call("store_secret", {"name": "test"})
        assert result.get("isError") is True


class TestGetSecret:
    @pytest.mark.asyncio
    async def test_get(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "val123"})
        result = await server.handle_tool_call("get_secret", {"name": "key"})
        data = json.loads(result["content"][0]["text"])
        assert data["value"] == "val123"
        assert data["name"] == "key"


class TestListSecrets:
    @pytest.mark.asyncio
    async def test_list(self, server):
        await server.handle_tool_call("store_secret", {"name": "k1", "value": "v1"})
        await server.handle_tool_call("store_secret", {"name": "k2", "value": "v2"})
        result = await server.handle_tool_call("list_secrets", {})
        data = json.loads(result["content"][0]["text"])
        assert len(data) == 2
        # Values should not be in list
        for s in data:
            assert "value" not in s
            assert "encrypted_value" not in s


class TestRotateSecret:
    @pytest.mark.asyncio
    async def test_rotate(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        result = await server.handle_tool_call("rotate_secret", {"name": "key", "new_value": "v2"})
        data = json.loads(result["content"][0]["text"])
        assert data["status"] == "rotated"
        assert data["secret"]["rotation_count"] == 1

        # Verify new value
        result2 = await server.handle_tool_call("get_secret", {"name": "key"})
        data2 = json.loads(result2["content"][0]["text"])
        assert data2["value"] == "v2"


class TestVaultStats:
    @pytest.mark.asyncio
    async def test_stats(self, server):
        await server.handle_tool_call("store_secret", {"name": "k1", "value": "v1"})
        result = await server.handle_tool_call("vault_stats", {})
        data = json.loads(result["content"][0]["text"])
        assert data["total_secrets"] == 1
        assert data["active_secrets"] == 1


class TestBatchStore:
    @pytest.mark.asyncio
    async def test_batch(self, server):
        result = await server.handle_tool_call("batch_store", {
            "secrets": {"k1": "v1", "k2": "v2", "k3": "v3"}
        })
        data = json.loads(result["content"][0]["text"])
        assert data["count"] == 3


class TestPolicies:
    @pytest.mark.asyncio
    async def test_create_and_check(self, server):
        # Create policy
        await server.handle_tool_call("create_policy", {
            "name": "api-only", "allowed_secrets": ["api_"]
        })
        # Check access - allowed
        result = await server.handle_tool_call("check_access", {
            "policy_name": "api-only", "secret_name": "api_key"
        })
        data = json.loads(result["content"][0]["text"])
        assert data["allowed"] is True

        # Check access - denied
        result = await server.handle_tool_call("check_access", {
            "policy_name": "api-only", "secret_name": "db_pass"
        })
        data = json.loads(result["content"][0]["text"])
        assert data["allowed"] is False


class TestUnknownTool:
    @pytest.mark.asyncio
    async def test_unknown_tool(self, server):
        result = await server.handle_tool_call("nonexistent", {})
        assert result.get("isError") is True


# ---- v0.2.0 Server Tests ----

class TestVersioningTools:
    @pytest.mark.asyncio
    async def test_get_versions(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        await server.handle_tool_call("rotate_secret", {"name": "key", "new_value": "v2"})
        result = await server.handle_tool_call("get_versions", {"name": "key"})
        data = json.loads(result["content"][0]["text"])
        assert len(data) == 2
        assert data[0]["version"] == 2

    @pytest.mark.asyncio
    async def test_get_version_value(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        await server.handle_tool_call("rotate_secret", {"name": "key", "new_value": "v2"})
        result = await server.handle_tool_call("get_version_value", {"name": "key", "version": 1})
        data = json.loads(result["content"][0]["text"])
        assert data["value"] == "v1"

    @pytest.mark.asyncio
    async def test_rollback_version(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        await server.handle_tool_call("rotate_secret", {"name": "key", "new_value": "v2"})
        result = await server.handle_tool_call("rollback_version", {"name": "key", "version": 1})
        data = json.loads(result["content"][0]["text"])
        assert data["status"] == "rolled_back"
        # Verify value is back to v1
        result2 = await server.handle_tool_call("get_secret", {"name": "key"})
        assert json.loads(result2["content"][0]["text"])["value"] == "v1"

    @pytest.mark.asyncio
    async def test_delete_version(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        await server.handle_tool_call("rotate_secret", {"name": "key", "new_value": "v2"})
        await server.handle_tool_call("rotate_secret", {"name": "key", "new_value": "v3"})
        result = await server.handle_tool_call("delete_version", {"name": "key", "version": 1})
        data = json.loads(result["content"][0]["text"])
        assert data["status"] == "deleted"


class TestExpiryTools:
    @pytest.mark.asyncio
    async def test_check_expiry(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        result = await server.handle_tool_call("check_expiry", {})
        data = json.loads(result["content"][0]["text"])
        assert len(data) == 1
        assert data[0]["status"] == "no_expiry"

    @pytest.mark.asyncio
    async def test_expire_secrets(self, server):
        from datetime import datetime, timedelta, timezone
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1", "expires_at": past})
        result = await server.handle_tool_call("expire_secrets", {})
        data = json.loads(result["content"][0]["text"])
        assert data["expired_count"] == 1


class TestRotationPolicyTools:
    @pytest.mark.asyncio
    async def test_set_and_list_rotation_policy(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        result = await server.handle_tool_call("set_rotation_policy", {"name": "key", "interval_days": 30})
        data = json.loads(result["content"][0]["text"])
        assert data["status"] == "set"
        assert data["policy"]["interval_days"] == 30

        result = await server.handle_tool_call("list_rotation_policies", {})
        data = json.loads(result["content"][0]["text"])
        assert len(data) == 1

    @pytest.mark.asyncio
    async def test_check_rotation_due(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        await server.handle_tool_call("set_rotation_policy", {"name": "key", "interval_days": 30})
        result = await server.handle_tool_call("check_rotation_due", {})
        data = json.loads(result["content"][0]["text"])
        assert len(data) == 1
        assert data[0]["is_due"] is False

    @pytest.mark.asyncio
    async def test_delete_rotation_policy(self, server):
        await server.handle_tool_call("store_secret", {"name": "key", "value": "v1"})
        await server.handle_tool_call("set_rotation_policy", {"name": "key", "interval_days": 30})
        result = await server.handle_tool_call("delete_rotation_policy", {"name": "key"})
        data = json.loads(result["content"][0]["text"])
        assert data["status"] == "deleted"


class TestGeneratorTools:
    @pytest.mark.asyncio
    async def test_generate_password(self, server):
        result = await server.handle_tool_call("generate_secret", {"kind": "password", "length": 20})
        data = json.loads(result["content"][0]["text"])
        assert len(data["value"]) == 20
        assert data["entropy_bits"] > 0

    @pytest.mark.asyncio
    async def test_generate_api_key(self, server):
        result = await server.handle_tool_call("generate_secret", {"kind": "api_key"})
        data = json.loads(result["content"][0]["text"])
        assert data["value"].startswith("sk-")

    @pytest.mark.asyncio
    async def test_generate_passphrase(self, server):
        result = await server.handle_tool_call("generate_secret", {"kind": "passphrase", "length": 4})
        data = json.loads(result["content"][0]["text"])
        assert "-" in data["value"]

    @pytest.mark.asyncio
    async def test_generate_and_store(self, server):
        result = await server.handle_tool_call("generate_and_store", {
            "name": "auto_key", "kind": "api_key", "description_field": "Auto-generated"
        })
        data = json.loads(result["content"][0]["text"])
        assert data["status"] == "generated_and_stored"
        assert data["generated"]["value"]
        assert data["secret"]["name"] == "auto_key"

        # Verify it was stored
        result2 = await server.handle_tool_call("get_secret", {"name": "auto_key"})
        val = json.loads(result2["content"][0]["text"])["value"]
        assert val == data["generated"]["value"]

    @pytest.mark.asyncio
    async def test_generate_uuid(self, server):
        result = await server.handle_tool_call("generate_secret", {"kind": "uuid"})
        data = json.loads(result["content"][0]["text"])
        assert "-" in data["value"]


class TestAutoRotationTool:
    @pytest.mark.asyncio
    async def test_run_auto_rotation_no_policies(self, server):
        result = await server.handle_tool_call("run_auto_rotation", {})
        data = json.loads(result["content"][0]["text"])
        assert data["total_policies_checked"] == 0
        assert data["rotated_count"] == 0

    @pytest.mark.asyncio
    async def test_run_auto_rotation_with_due_secret(self, server):
        await server.handle_tool_call("store_secret", {"name": "api-key", "value": "old-val"})
        await server.handle_tool_call("set_rotation_policy", {
            "name": "api-key", "interval_days": 1, "auto_rotate": True,
        })
        # Force overdue
        from datetime import datetime, timezone, timedelta
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        server.engine.vault._get_conn().execute(
            "UPDATE rotation_policies SET next_rotation_due = ? WHERE secret_name = ?",
            (past, "api-key"),
        ).connection.commit()

        result = await server.handle_tool_call("run_auto_rotation", {"kind": "password"})
        data = json.loads(result["content"][0]["text"])
        assert data["rotated_count"] == 1
        assert data["results"][0]["rotated"] is True


class TestStrengthAuditTool:
    @pytest.mark.asyncio
    async def test_audit_strength_empty(self, server):
        result = await server.handle_tool_call("audit_strength", {})
        data = json.loads(result["content"][0]["text"])
        assert data["total_audited"] == 0

    @pytest.mark.asyncio
    async def test_audit_strength_with_secret(self, server):
        await server.handle_tool_call("store_secret", {"name": "k", "value": "Abcd3fgh!jklmnopQrs7uvwxyz1234567890"})
        result = await server.handle_tool_call("audit_strength", {"min_entropy": 60})
        data = json.loads(result["content"][0]["text"])
        assert data["total_audited"] == 1
        assert data["weak_count"] == 0

    @pytest.mark.asyncio
    async def test_audit_strength_weak(self, server):
        await server.handle_tool_call("store_secret", {"name": "k", "value": "abc"})
        result = await server.handle_tool_call("audit_strength", {"min_entropy": 60})
        data = json.loads(result["content"][0]["text"])
        assert data["weak_count"] == 1


class TestBackupRestoreTools:
    @pytest.mark.asyncio
    async def test_backup_empty_vault(self, server):
        result = await server.handle_tool_call("backup_vault", {})
        data = json.loads(result["content"][0]["text"])
        assert data["format"] == "agent-secrets-backup"
        assert data["secret_count"] == 0

    @pytest.mark.asyncio
    async def test_backup_populated_vault(self, server):
        await server.handle_tool_call("store_secret", {"name": "key-1", "value": "v1"})
        await server.handle_tool_call("store_secret", {"name": "key-2", "value": "v2"})
        result = await server.handle_tool_call("backup_vault", {})
        data = json.loads(result["content"][0]["text"])
        assert data["secret_count"] == 2

    @pytest.mark.asyncio
    async def test_restore_merge_mode(self, server):
        await server.handle_tool_call("store_secret", {"name": "key-1", "value": "v1"})
        backup = json.loads((await server.handle_tool_call("backup_vault", {}))["content"][0]["text"])

        # Add a new secret then restore backup (merge)
        await server.handle_tool_call("store_secret", {"name": "key-2", "value": "v2"})
        result = await server.handle_tool_call("restore_vault", {"backup": backup, "mode": "merge"})
        data = json.loads(result["content"][0]["text"])
        assert data["restored_secrets"] == 0  # key-1 already exists
        assert data["skipped_secrets"] == 1

    @pytest.mark.asyncio
    async def test_restore_replace_mode(self, server):
        await server.handle_tool_call("store_secret", {"name": "key-1", "value": "v1"})
        backup = json.loads((await server.handle_tool_call("backup_vault", {}))["content"][0]["text"])

        await server.handle_tool_call("store_secret", {"name": "temp", "value": "temp"})
        result = await server.handle_tool_call("restore_vault", {"backup": backup, "mode": "replace"})
        data = json.loads(result["content"][0]["text"])
        assert data["restored_secrets"] == 1
        assert data["skipped_secrets"] == 0

        # Verify temp is gone
        listing = json.loads((await server.handle_tool_call("list_secrets", {}))["content"][0]["text"])
        names = [s["name"] for s in listing]
        assert "temp" not in names
        assert "key-1" in names
