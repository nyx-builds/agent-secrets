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
        assert len(TOOL_DEFINITIONS) == 14

    def test_tool_names(self):
        names = [t["name"] for t in TOOL_DEFINITIONS]
        expected = [
            "store_secret", "get_secret", "list_secrets", "update_secret",
            "rotate_secret", "revoke_secret", "delete_secret", "search_secrets",
            "get_audit_log", "create_policy", "list_policies", "check_access",
            "batch_store", "vault_stats",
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
