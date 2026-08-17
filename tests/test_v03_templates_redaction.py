"""v0.3.0 — Templates (vault-side rendering) and secret redaction."""
import asyncio

import pytest

from agent_secrets.engine import SecretsEngine
from agent_secrets.storage import Vault, VaultError


@pytest.fixture
def engine(tmp_path):
    vault = Vault(tmp_path / "vault.db", password="test")
    return SecretsEngine(vault)


@pytest.fixture
def seeded(engine):
    engine.store("db-password", "hunter2")
    engine.store("api-key", "sk-live-abc123")
    engine.store("db-host", "db.internal.example.com")
    return engine


class TestCreateTemplate:
    def test_create(self, engine):
        t = engine.create_template(
            "conn-string",
            "postgres://admin:{{secret.db-password}}@{{secret.db-host}}:5432/prod",
            description="Production DB connection",
        )
        assert t.name == "conn-string"
        assert "{{secret.db-password}}" in t.body
        assert t.render_count == 0

    def test_duplicate_name_raises(self, engine):
        engine.create_template("t1", "hello {{secret.x}}")
        with pytest.raises(VaultError, match="already exists"):
            engine.create_template("t1", "other")

    def test_get_template(self, engine):
        engine.create_template("t1", "body")
        t = engine.get_template("t1")
        assert t.body == "body"

    def test_get_missing_raises(self, engine):
        with pytest.raises(VaultError, match="not found"):
            engine.get_template("nope")

    def test_list_templates(self, engine):
        engine.create_template("a", "x")
        engine.create_template("b", "y")
        names = [t.name for t in engine.list_templates()]
        assert names == ["a", "b"]

    def test_update_template(self, engine):
        engine.create_template("t1", "old body")
        t = engine.update_template("t1", body="new body", description="updated")
        assert t.body == "new body"
        assert t.description == "updated"
        assert engine.get_template("t1").body == "new body"

    def test_delete_template(self, engine):
        engine.create_template("t1", "body")
        assert engine.delete_template("t1") is True
        with pytest.raises(VaultError):
            engine.get_template("t1")

    def test_delete_missing_raises(self, engine):
        with pytest.raises(VaultError):
            engine.delete_template("nope")


class TestRender:
    def test_render_adhoc_text(self, seeded):
        result = seeded.render(text="password is {{secret.db-password}}!")
        assert result.rendered == "password is hunter2!"
        assert result.secrets_used == ["db-password"]
        assert result.missing_secrets == []

    def test_render_multiple_secrets(self, seeded):
        result = seeded.render(
            text="{{secret.api-key}}@{{secret.db-host}}")
        assert result.rendered == "sk-live-abc123@db.internal.example.com"
        assert set(result.secrets_used) == {"api-key", "db-host"}

    def test_render_template_by_name(self, seeded):
        seeded.create_template("conn", "postgres://u:{{secret.db-password}}@h/db")
        result = seeded.render(template_name="conn")
        assert result.rendered == "postgres://u:hunter2@h/db"
        assert result.template_name == "conn"

    def test_render_increments_count(self, seeded):
        seeded.create_template("conn", "u={{secret.db-password}}")
        seeded.render(template_name="conn")
        seeded.render(template_name="conn")
        t = seeded.get_template("conn")
        assert t.render_count == 2
        assert t.last_rendered_at is not None

    def test_render_missing_secret_removed_by_default(self, seeded):
        result = seeded.render(text="a {{secret.nothing}} b")
        assert result.rendered == "a  b"
        assert result.missing_secrets == ["nothing"]

    def test_render_missing_secret_kept_with_flag(self, seeded):
        result = seeded.render(text="a {{secret.nothing}} b", keep_placeholders=True)
        assert "{{secret.nothing}}" in result.rendered
        assert result.missing_secrets == ["nothing"]

    def test_render_with_whitespace_variants(self, seeded):
        result = seeded.render(text="{{secret.db-password}} and {{ secret.db-password }}")
        assert result.rendered == "hunter2 and hunter2"

    def test_render_no_args_raises(self, engine):
        with pytest.raises(VaultError, match="Provide either"):
            engine.render()

    def test_render_unknown_template_raises(self, engine):
        with pytest.raises(VaultError, match="not found"):
            engine.render(template_name="nope")

    def test_render_revoked_secret_is_missing(self, seeded):
        seeded.revoke("db-password")
        result = seeded.render(text="pw={{secret.db-password}}", keep_placeholders=True)
        assert "hunter2" not in result.rendered
        assert result.missing_secrets == ["db-password"]

    def test_render_consumed_read_once_is_missing(self, seeded):
        seeded.store("otp", "burn-me", read_once=True)
        seeded.get("otp")  # consumes
        result = seeded.render(text="otp={{secret.otp}}", keep_placeholders=True)
        assert "burn-me" not in result.rendered
        assert result.missing_secrets == ["otp"]

    def test_render_audit_logged_without_values(self, seeded):
        seeded.create_template("t", "x={{secret.db-password}}")
        seeded.render(template_name="t")
        entries = seeded.audit_log()
        render_entry = next(e for e in entries if e.action == "template_rendered")
        # The audit metadata records names, never values
        assert "db-password" in str(render_entry.metadata)
        assert "hunter2" not in str(render_entry.metadata)
        assert "hunter2" not in render_entry.secret_name


class TestRedaction:
    def test_redact_finds_leaked_value(self, seeded):
        text = f"Deploy failed with key sk-live-abc123 at 3pm"
        result = seeded.redact(text)
        assert "sk-live-abc123" not in result.clean_text
        assert "[REDACTED:api-key]" in result.clean_text
        assert result.found_count == 1
        assert result.found_secrets == ["api-key"]

    def test_redact_multiple_occurrences(self, seeded):
        text = "pw hunter2 and again hunter2"
        result = seeded.redact(text)
        assert "hunter2" not in result.clean_text
        assert result.clean_text.count("[REDACTED:db-password]") == 2

    def test_redact_multiple_secrets(self, seeded):
        text = "creds: hunter2 / sk-live-abc123"
        result = seeded.redact(text)
        assert result.found_count == 2
        assert set(result.found_secrets) == {"db-password", "api-key"}

    def test_redact_no_secrets(self, seeded):
        result = seeded.redact("nothing to see here")
        assert result.clean_text == "nothing to see here"
        assert result.found_count == 0

    def test_redact_custom_placeholder(self, seeded):
        result = seeded.redact("hunter2", placeholder_template="«{{name}}»")
        assert result.clean_text == "«db-password»"

    def test_redact_skips_revoked(self, seeded):
        seeded.revoke("db-password")
        result = seeded.redact("leaked: hunter2")
        # revoked secrets are not redacted (value inaccessible to the vault itself? no —
        # values remain decryptable, but revoked secrets are excluded from scanning)
        assert result.found_count == 0

    def test_redact_audited(self, seeded):
        seeded.redact("leak hunter2")
        entries = seeded.audit_log()
        assert "redacted" in [e.action for e in entries]


class TestZeroExposureWorkflow:
    """End-to-end: never touch raw values until the last possible moment."""

    def test_full_workflow(self, tmp_path):
        vault = Vault(tmp_path / "v.db", password="p")
        engine = SecretsEngine(vault)
        deploy_key_value = "deploy-key-" + "d3pl0y"
        engine.store("api-key", deploy_key_value)
        engine.create_template(
            "deploy-cmd",
            "curl -H 'Authorization: Bearer " + "{{" + "secret.api-key" + "}}" + "' https://api.example.com")

        # 1. Render the deploy command vault-side
        r = engine.render(template_name="deploy-cmd")
        assert deploy_key_value in r.rendered
        assert r.secrets_used == ["api-key"]

        # 2. Simulate the agent leaking the value into output, then redact
        leaked = "Ran: curl -H 'Authorization: Bearer " + deploy_key_value + "' OK"
        red = engine.redact(leaked)
        assert deploy_key_value not in red.clean_text
        assert "[REDACTED:api-key]" in red.clean_text

        # 3. One-time enrollment token via lease + read-once
        engine.store("enroll-token", "enr_123", read_once=True)
        lease = engine.grant_lease("enroll-token", ttl_seconds=30)
        val, _ = engine.redeem_lease(lease.token)
        assert val == "enr_123"
        with pytest.raises(VaultError):
            engine.grant_lease("enroll-token")  # consumed


class TestMCPTools:
    def _server(self, tmp_path):
        from agent_secrets.server import create_server
        return create_server(str(tmp_path / "srv.db"), password="test")

    def test_create_list_delete_template_tools(self, tmp_path):
        server = self._server(tmp_path)

        async def run():
            c = await server.handle_tool_call("create_template", {
                "name": "greeting", "body": "hello {{secret.who}}", "description": "test"})
            l = await server.handle_tool_call("list_templates", {})
            d = await server.handle_tool_call("delete_template", {"name": "greeting"})
            return c, l, d

        c, l, d = asyncio.run(run())
        assert '"created"' in c["content"][0]["text"]
        assert "greeting" in l["content"][0]["text"]
        assert '"deleted"' in d["content"][0]["text"]

    def test_render_and_redact_tools(self, tmp_path):
        server = self._server(tmp_path)

        async def run():
            await server.handle_tool_call("store_secret", {
                "name": "api-key", "value": "vk_test_123"})
            r = await server.handle_tool_call("render_template", {
                "text": "key={{secret.api-key}}"})
            red = await server.handle_tool_call("redact_text", {
                "text": "leaked vk_test_123 here"})
            return r, red

        r, red = asyncio.run(run())
        assert "vk_test_123" in r["content"][0]["text"]
        body = red["content"][0]["text"]
        assert "vk_test_123" not in body
        assert "[REDACTED:api-key]" in body

    def test_render_with_missing_secret_reports(self, tmp_path):
        server = self._server(tmp_path)

        async def run():
            return await server.handle_tool_call("render_template", {
                "text": "x={{secret.ghost}}", "keep_placeholders": True})

        r = asyncio.run(run())
        assert "ghost" in r["content"][0]["text"]
        assert '"missing_secrets": [\n    "ghost"\n  ]' in r["content"][0]["text"]
