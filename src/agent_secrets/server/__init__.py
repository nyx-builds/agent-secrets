"""MCP server for agent-secrets."""
from __future__ import annotations

import json
from typing import Any

from ..engine import SecretsEngine
from ..models import SecretType
from ..storage import Vault

TOOL_DEFINITIONS = [
    {
        "name": "store_secret",
        "description": "Store a new encrypted secret (API key, token, password, etc.). The value is encrypted at rest.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Unique identifier for the secret"},
                "value": {"type": "string", "description": "The secret value to encrypt and store"},
                "type": {"type": "string", "enum": [t.value for t in SecretType],
                          "description": "Type of secret", "default": "other"},
                "description": {"type": "string", "description": "Human-readable description"},
                "tags": {"type": "array", "items": {"type": "string"}, "description": "Tags for categorization"},
                "expires_at": {"type": "string", "description": "ISO 8601 expiry timestamp"},
            },
            "required": ["name", "value"],
        },
    },
    {
        "name": "get_secret",
        "description": "Retrieve a secret value by name. Records an access in the audit log.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Name of the secret to retrieve"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "list_secrets",
        "description": "List all secrets (metadata only — never exposes values).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": ["active", "rotated", "revoked", "expired"],
                           "description": "Filter by status"},
            },
        },
    },
    {
        "name": "update_secret",
        "description": "Update a secret's value and/or metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "value": {"type": "string", "description": "New secret value"},
                "description": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "expires_at": {"type": "string"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "rotate_secret",
        "description": "Rotate a secret to a new value. Increments rotation count.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "new_value": {"type": "string"},
            },
            "required": ["name", "new_value"],
        },
    },
    {
        "name": "revoke_secret",
        "description": "Revoke a secret. Marks it as revoked but does not delete it.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "delete_secret",
        "description": "Permanently delete a secret and its audit history.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "search_secrets",
        "description": "Search secrets by name, description, or tag.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "tag": {"type": "string", "description": "Filter by tag"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_audit_log",
        "description": "Get the audit log of secret access events.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "secret_name": {"type": "string", "description": "Filter by secret name"},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "create_policy",
        "description": "Create an access policy to control which secrets an agent can access.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "allowed_secrets": {"type": "array", "items": {"type": "string"},
                                     "description": "Secret names or patterns to allow (* = wildcard)"},
                "denied_secrets": {"type": "array", "items": {"type": "string"}},
                "allowed_types": {"type": "array", "items": {"type": "string"}},
                "max_access_count": {"type": "integer"},
                "expires_at": {"type": "string"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "list_policies",
        "description": "List all access policies.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "check_access",
        "description": "Check if a policy allows access to a specific secret.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_name": {"type": "string"},
                "secret_name": {"type": "string"},
                "secret_type": {"type": "string", "default": "other"},
            },
            "required": ["policy_name", "secret_name"],
        },
    },
    {
        "name": "batch_store",
        "description": "Store multiple secrets at once from a JSON object.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "secrets": {"type": "object", "description": "Map of name to value"},
                "type": {"type": "string", "default": "other"},
                "description": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["secrets"],
        },
    },
    {
        "name": "vault_stats",
        "description": "Get statistics about the vault (counts, access totals, etc.).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class SecretsMCPServer:
    """MCP server that exposes secrets management tools."""

    def __init__(self, engine: SecretsEngine):
        self.engine = engine

    def get_tool_definitions(self) -> list[dict]:
        return TOOL_DEFINITIONS

    async def handle_tool_call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Handle a tool call and return the result."""
        try:
            if name == "store_secret":
                meta = self.engine.store(
                    arguments["name"], arguments["value"],
                    type=arguments.get("type", "other"),
                    description=arguments.get("description", ""),
                    tags=arguments.get("tags"),
                    expires_at=arguments.get("expires_at"),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "stored", "secret": meta.model_dump(mode="json")}, indent=2)}]}

            elif name == "get_secret":
                value, meta = self.engine.get(arguments["name"])
                return {"content": [{"type": "text", "text": json.dumps({
                    "name": meta.name, "value": value, "type": meta.type.value,
                    "status": meta.status.value, "accessed_count": meta.accessed_count,
                }, indent=2)}]}

            elif name == "list_secrets":
                secrets = self.engine.list(status=arguments.get("status"))
                return {"content": [{"type": "text", "text": json.dumps(
                    [s.model_dump(mode="json") for s in secrets], indent=2)}]}

            elif name == "update_secret":
                meta = self.engine.update(
                    arguments["name"], value=arguments.get("value"),
                    description=arguments.get("description"),
                    tags=arguments.get("tags"), expires_at=arguments.get("expires_at"),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "updated", "secret": meta.model_dump(mode="json")}, indent=2)}]}

            elif name == "rotate_secret":
                meta = self.engine.rotate(arguments["name"], arguments["new_value"])
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "rotated", "secret": meta.model_dump(mode="json")}, indent=2)}]}

            elif name == "revoke_secret":
                meta = self.engine.revoke(arguments["name"])
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "revoked", "secret": meta.model_dump(mode="json")}, indent=2)}]}

            elif name == "delete_secret":
                self.engine.delete(arguments["name"])
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "deleted", "name": arguments["name"]})}]}

            elif name == "search_secrets":
                results = self.engine.search(arguments["query"], tag=arguments.get("tag"))
                return {"content": [{"type": "text", "text": json.dumps(
                    [s.model_dump(mode="json") for s in results], indent=2)}]}

            elif name == "get_audit_log":
                entries = self.engine.audit_log(
                    secret_name=arguments.get("secret_name"),
                    limit=arguments.get("limit", 50),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    [e.model_dump(mode="json") for e in entries], indent=2)}]}

            elif name == "create_policy":
                policy = self.engine.create_policy(
                    arguments["name"], description=arguments.get("description", ""),
                    allowed_secrets=arguments.get("allowed_secrets"),
                    denied_secrets=arguments.get("denied_secrets"),
                    allowed_types=arguments.get("allowed_types"),
                    max_access_count=arguments.get("max_access_count"),
                    expires_at=arguments.get("expires_at"),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "created", "policy": policy.model_dump(mode="json")}, indent=2)}]}

            elif name == "list_policies":
                policies = self.engine.list_policies()
                return {"content": [{"type": "text", "text": json.dumps(
                    [p.model_dump(mode="json") for p in policies], indent=2)}]}

            elif name == "check_access":
                allowed = self.engine.check_access(
                    arguments["policy_name"], arguments["secret_name"],
                    secret_type=arguments.get("secret_type", "other"),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"allowed": allowed, "policy": arguments["policy_name"],
                     "secret": arguments["secret_name"]})}]}

            elif name == "batch_store":
                metas = self.engine.batch_store(
                    arguments["secrets"], type=arguments.get("type", "other"),
                    description=arguments.get("description", ""),
                    tags=arguments.get("tags"),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "stored", "count": len(metas),
                     "secrets": [m.model_dump(mode="json") for m in metas]}, indent=2)}]}

            elif name == "vault_stats":
                stats = self.engine.stats()
                return {"content": [{"type": "text", "text": json.dumps(stats, indent=2)}]}

            else:
                return {"content": [{"type": "text", "text": json.dumps(
                    {"error": f"Unknown tool: {name}"})}], "isError": True}

        except Exception as e:
            return {"content": [{"type": "text", "text": json.dumps(
                {"error": str(e)})}], "isError": True}


def create_server(db_path: str = "~/.agent-secrets/vault.db",
                  password: str = "default-password") -> SecretsMCPServer:
    """Create a configured MCP server instance."""
    import os
    db_path = os.path.expanduser(db_path)
    vault = Vault(db_path, password=password)
    engine = SecretsEngine(vault)
    return SecretsMCPServer(engine)
