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
    {
        "name": "get_versions",
        "description": "Get the full version history of a secret. Shows all past values as version records (metadata only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Secret name"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "get_version_value",
        "description": "Retrieve the plaintext value of a specific historical version of a secret.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "version": {"type": "integer", "description": "Version number to retrieve"},
            },
            "required": ["name", "version"],
        },
    },
    {
        "name": "rollback_version",
        "description": "Roll back a secret to a previous version's value. Creates a new version with the old value.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "version": {"type": "integer", "description": "Version to roll back to"},
            },
            "required": ["name", "version"],
        },
    },
    {
        "name": "delete_version",
        "description": "Delete a historical version of a secret. Cannot delete the current version.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "version": {"type": "integer"},
            },
            "required": ["name", "version"],
        },
    },
    {
        "name": "expire_secrets",
        "description": "Sweep: mark all secrets whose expires_at has passed as expired. Returns newly expired secrets.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "check_expiry",
        "description": "Check expiry status of secrets. Returns alerts for expired and soon-to-expire secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Check a specific secret (optional)"},
                "within_hours": {"type": "number", "default": 24,
                                  "description": "Threshold for 'expiring soon' alert"},
            },
        },
    },
    {
        "name": "set_rotation_policy",
        "description": "Set a rotation schedule for a secret. Triggers alerts when rotation is overdue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "interval_days": {"type": "integer", "description": "Rotation interval in days"},
                "auto_rotate": {"type": "boolean", "default": False},
            },
            "required": ["name", "interval_days"],
        },
    },
    {
        "name": "list_rotation_policies",
        "description": "List all rotation policies.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "check_rotation_due",
        "description": "Check which secrets are due for rotation based on their rotation policies.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Check a specific secret (optional)"},
            },
        },
    },
    {
        "name": "delete_rotation_policy",
        "description": "Delete a rotation policy for a secret.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "generate_secret",
        "description": "Generate a strong secret (password, api_key, token, passphrase, or uuid). Returns the value with entropy metrics.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["password", "api_key", "token", "passphrase", "uuid"],
                          "default": "password"},
                "length": {"type": "integer", "description": "Length (or word count for passphrase)"},
                "include_uppercase": {"type": "boolean", "default": True},
                "include_digits": {"type": "boolean", "default": True},
                "include_symbols": {"type": "boolean", "default": True},
                "safe_symbols": {"type": "boolean", "default": False,
                                  "description": "Use config-safe symbols only"},
                "prefix": {"type": "string", "default": "sk", "description": "Prefix for api_key"},
                "url_safe": {"type": "boolean", "default": True, "description": "For token: URL-safe encoding"},
            },
        },
    },
    {
        "name": "generate_and_store",
        "description": "Generate a strong secret AND store it in one atomic operation. Returns the generated value + stored metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Secret name to store under"},
                "kind": {"type": "string", "enum": ["password", "api_key", "token", "passphrase", "uuid"],
                          "default": "password"},
                "length": {"type": "integer"},
                "description_field": {"type": "string", "description": "Secret description"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "expires_at": {"type": "string"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "run_auto_rotation",
        "description": "Execute auto-rotation for all secrets with auto_rotate policies that are due. Generates new values and rotates them. Call this on a schedule (cron, timer).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["password", "api_key", "token", "passphrase", "uuid"],
                          "default": "password", "description": "Type of secret to generate for rotation"},
                "length": {"type": "integer", "description": "Length for generated rotation value"},
            },
        },
    },
    {
        "name": "audit_strength",
        "description": "Audit the cryptographic strength of all stored secrets. Decrypts values, estimates entropy, and flags weak secrets below the threshold.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_entropy": {"type": "number", "default": 60,
                                 "description": "Minimum entropy in bits — secrets below are flagged weak"},
            },
        },
    },
    {
        "name": "backup_vault",
        "description": "Export the entire vault (encrypted values stay encrypted) as a JSON-serializable backup dict. Includes secrets, audit log, policies, versions, and rotation policies.",
        "inputSchema": { "type": "object", "properties": {} },
    },
    {
        "name": "restore_vault",
        "description": "Restore vault from a backup dict. Mode 'merge' skips existing names; 'replace' wipes current data first.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "backup": {"type": "object", "description": "Backup dict from backup_vault"},
                "mode": {"type": "string", "enum": ["merge", "replace"], "default": "merge"},
            },
            "required": ["backup"],
        },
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

            # ---- Secret Versioning ----

            elif name == "get_versions":
                versions = self.engine.get_versions(arguments["name"])
                return {"content": [{"type": "text", "text": json.dumps(
                    [v.model_dump(mode="json") for v in versions], indent=2)}]}

            elif name == "get_version_value":
                value = self.engine.get_version_value(arguments["name"], arguments["version"])
                return {"content": [{"type": "text", "text": json.dumps(
                    {"name": arguments["name"], "version": arguments["version"],
                     "value": value}, indent=2)}]}

            elif name == "rollback_version":
                meta = self.engine.rollback_version(arguments["name"], arguments["version"])
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "rolled_back", "to_version": arguments["version"],
                     "secret": meta.model_dump(mode="json")}, indent=2)}]}

            elif name == "delete_version":
                self.engine.delete_version(arguments["name"], arguments["version"])
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "deleted", "name": arguments["name"],
                     "version": arguments["version"]})}]}

            # ---- Auto-Expiration / TTL ----

            elif name == "expire_secrets":
                expired = self.engine.expire_secrets()
                return {"content": [{"type": "text", "text": json.dumps(
                    {"expired_count": len(expired),
                     "secrets": [m.model_dump(mode="json") for m in expired]}, indent=2)}]}

            elif name == "check_expiry":
                alerts = self.engine.check_expiry(
                    secret_name=arguments.get("name"),
                    within_hours=arguments.get("within_hours", 24),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    [a.model_dump(mode="json") for a in alerts], indent=2)}]}

            # ---- Rotation Scheduling ----

            elif name == "set_rotation_policy":
                rp = self.engine.set_rotation_policy(
                    arguments["name"], arguments["interval_days"],
                    auto_rotate=arguments.get("auto_rotate", False),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "set", "policy": rp.model_dump(mode="json")}, indent=2)}]}

            elif name == "list_rotation_policies":
                policies = self.engine.list_rotation_policies()
                return {"content": [{"type": "text", "text": json.dumps(
                    [p.model_dump(mode="json") for p in policies], indent=2)}]}

            elif name == "check_rotation_due":
                due = self.engine.check_rotation_due(secret_name=arguments.get("name"))
                return {"content": [{"type": "text", "text": json.dumps(due, indent=2)}]}

            elif name == "delete_rotation_policy":
                self.engine.delete_rotation_policy(arguments["name"])
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "deleted", "name": arguments["name"]})}]}

            # ---- Secret Generator ----

            elif name == "generate_secret":
                kind = arguments.get("kind", "password")
                gen_kwargs: dict[str, Any] = {}
                if kind in ("password", "pwd"):
                    gen_kwargs = {
                        "include_uppercase": arguments.get("include_uppercase", True),
                        "include_digits": arguments.get("include_digits", True),
                        "include_symbols": arguments.get("include_symbols", True),
                        "safe_symbols": arguments.get("safe_symbols", False),
                    }
                elif kind in ("api_key", "apikey", "key"):
                    gen_kwargs = {"prefix": arguments.get("prefix", "sk")}
                elif kind == "token":
                    gen_kwargs = {"url_safe": arguments.get("url_safe", True)}
                gen = self.engine.generate(
                    kind=kind,
                    length=arguments.get("length"),
                    **gen_kwargs,
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    gen.model_dump(mode="json"), indent=2)}]}

            elif name == "generate_and_store":
                gen, meta = self.engine.generate_and_store(
                    arguments["name"],
                    kind=arguments.get("kind", "password"),
                    length=arguments.get("length"),
                    description=arguments.get("description_field", ""),
                    tags=arguments.get("tags"),
                    expires_at=arguments.get("expires_at"),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "generated_and_stored",
                     "generated": gen.model_dump(mode="json"),
                     "secret": meta.model_dump(mode="json")}, indent=2)}]}

            # ---- Auto-Rotation Execution ----

            elif name == "run_auto_rotation":
                kind = arguments.get("kind", "password")
                length = arguments.get("length")

                def gen_fn() -> str:
                    g = self.engine.generate(kind=kind, length=length)
                    return g.value

                results = self.engine.run_auto_rotation(generator_fn=gen_fn)
                rotated = [r for r in results if r.get("rotated")]
                return {"content": [{"type": "text", "text": json.dumps(
                    {"total_policies_checked": len(results),
                     "rotated_count": len(rotated),
                     "results": results}, indent=2)}]}

            # ---- Strength Auditing ----

            elif name == "audit_strength":
                results = self.engine.audit_strength(
                    min_entropy=arguments.get("min_entropy", 60.0),
                )
                weak = [r for r in results if r.get("is_weak")]
                return {"content": [{"type": "text", "text": json.dumps(
                    {"total_audited": len(results),
                     "weak_count": len(weak),
                     "audits": results}, indent=2)}]}

            # ---- Vault Backup / Restore ----

            elif name == "backup_vault":
                backup_data = self.engine.backup()
                return {"content": [{"type": "text", "text": json.dumps(
                    backup_data, indent=2)}]}

            elif name == "restore_vault":
                summary = self.engine.restore(
                    arguments["backup"],
                    mode=arguments.get("mode", "merge"),
                )
                return {"content": [{"type": "text", "text": json.dumps(
                    {"status": "restored", **summary}, indent=2)}]}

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
