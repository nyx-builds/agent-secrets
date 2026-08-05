"""Tests for v0.2.0 — Secret Generator."""
import re
import string

import pytest
from agent_secrets.engine import SecretsEngine
from agent_secrets.generator import (
    generate_password, generate_api_key, generate_token,
    generate_passphrase, generate_uuid_v4, generate,
    calculate_entropy, _classify_strength,
)
from agent_secrets.models import SecretType
from agent_secrets.storage import Vault, VaultError


@pytest.fixture
def engine(tmp_path):
    vault = Vault(str(tmp_path / "gen_test.db"), password="test-pass")
    return SecretsEngine(vault)


class TestPasswordGeneration:
    def test_default_length(self):
        gen = generate_password()
        assert len(gen.value) == 20

    def test_custom_length(self):
        gen = generate_password(length=32)
        assert len(gen.value) == 32

    def test_minimum_length(self):
        gen = generate_password(length=2)
        assert len(gen.value) >= 4

    def test_includes_uppercase(self):
        gen = generate_password(length=50, include_uppercase=True, include_digits=False, include_symbols=False)
        assert any(c in string.ascii_uppercase for c in gen.value)

    def test_includes_digits(self):
        gen = generate_password(length=50, include_uppercase=False, include_digits=True, include_symbols=False)
        assert any(c in string.digits for c in gen.value)

    def test_includes_symbols(self):
        gen = generate_password(length=50, include_uppercase=False, include_digits=False, include_symbols=True)
        assert any(c in "!@#$%^&*()-_=+[]{}<>?" for c in gen.value)

    def test_lowercase_only(self):
        gen = generate_password(length=50, include_uppercase=False, include_digits=False, include_symbols=False)
        assert all(c in string.ascii_lowercase for c in gen.value)

    def test_safe_symbols_only(self):
        gen = generate_password(length=100, include_uppercase=False, include_digits=False,
                                include_symbols=True, safe_symbols=True)
        for c in gen.value:
            if c not in string.ascii_lowercase:
                assert c in "!@#$%^*-=+"

    def test_has_entropy(self):
        gen = generate_password(length=20)
        assert gen.entropy_bits > 0
        assert gen.strength in ("weak", "fair", "strong", "very_strong")

    def test_two_passwords_differ(self):
        g1 = generate_password()
        g2 = generate_password()
        assert g1.value != g2.value


class TestAPIKeyGeneration:
    def test_default_length(self):
        gen = generate_api_key()
        assert gen.type == SecretType.API_KEY
        # sk-xxxxxxxx-xxxxxxxx-... format
        assert gen.value.startswith("sk-")

    def test_custom_prefix(self):
        gen = generate_api_key(prefix="pk")
        assert gen.value.startswith("pk-")

    def test_no_prefix(self):
        gen = generate_api_key(prefix="")
        assert "-" in gen.value

    def test_alphanumeric_only(self):
        gen = generate_api_key(length=60)
        body = gen.value.replace("-", "").replace("sk", "")
        assert all(c in string.ascii_letters + string.digits for c in body)


class TestTokenGeneration:
    def test_url_safe(self):
        gen = generate_token(url_safe=True)
        # URL-safe base64: letters, digits, -, _
        assert all(c in string.ascii_letters + string.digits + "-_" for c in gen.value)

    def test_hex(self):
        gen = generate_token(url_safe=False)
        assert all(c in string.hexdigits for c in gen.value)

    def test_has_entropy(self):
        gen = generate_token()
        assert gen.entropy_bits > 80  # should be strong


class TestPassphraseGeneration:
    def test_default_words(self):
        gen = generate_passphrase()
        # 5 words + 1 number = 6 parts
        assert len(gen.value.split("-")) >= 5

    def test_custom_words(self):
        gen = generate_passphrase(num_words=3)
        parts = gen.value.split("-")
        assert len(parts) >= 3

    def test_capitalized(self):
        gen = generate_passphrase(capitalize=True, include_number=False)
        words = gen.value.split("-")
        for w in words:
            assert w[0].isupper()

    def test_no_number(self):
        gen = generate_passphrase(include_number=False)
        last = gen.value.split("-")[-1]
        assert not last.isdigit()

    def test_two_passphrases_differ(self):
        p1 = generate_passphrase()
        p2 = generate_passphrase()
        assert p1.value != p2.value


class TestUUIDGeneration:
    def test_uuid_format(self):
        gen = generate_uuid_v4()
        assert re.match(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", gen.value
        )

    def test_no_dashes(self):
        gen = generate_uuid_v4(dashes=False)
        assert "-" not in gen.value
        assert len(gen.value) == 32


class TestGenerateDispatch:
    def test_dispatch_password(self):
        gen = generate("password")
        assert gen.type == SecretType.PASSWORD

    def test_dispatch_api_key(self):
        gen = generate("api_key")
        assert gen.type == SecretType.API_KEY

    def test_dispatch_token(self):
        gen = generate("token")
        assert gen.type == SecretType.TOKEN

    def test_dispatch_passphrase(self):
        gen = generate("passphrase")
        assert gen.value

    def test_dispatch_uuid(self):
        gen = generate("uuid")
        assert "-" in gen.value

    def test_dispatch_unknown_raises(self):
        with pytest.raises(ValueError, match="Unknown secret kind"):
            generate("nonexistent")

    def test_dispatch_case_insensitive(self):
        gen = generate("PASSWORD")
        assert gen.type == SecretType.PASSWORD


class TestEntropyCalculation:
    def test_calculate_entropy(self):
        # 8 chars from 62-char pool: 8 * log2(62) ≈ 47.6
        e = calculate_entropy("abcdefgh", 62)
        assert 47 < e < 48

    def test_entropy_zero_empty(self):
        assert calculate_entropy("", 62) == 0.0

    def test_entropy_zero_pool_1(self):
        assert calculate_entropy("aaa", 1) == 0.0


class TestStrengthClassification:
    def test_very_strong(self):
        assert _classify_strength(200) == "very_strong"

    def test_strong(self):
        assert _classify_strength(100) == "strong"

    def test_fair(self):
        assert _classify_strength(70) == "fair"

    def test_weak(self):
        assert _classify_strength(20) == "weak"


class TestGenerateAndStore:
    def test_generate_and_store_password(self, engine):
        gen, meta = engine.generate_and_store("api_key", kind="password", length=20)
        assert gen.value
        assert meta.name == "api_key"
        # Verify stored
        value, _ = engine.get("api_key")
        assert value == gen.value

    def test_generate_and_store_api_key(self, engine):
        gen, meta = engine.generate_and_store("service_key", kind="api_key")
        assert gen.type == SecretType.API_KEY
        assert meta.type.value == "api_key"

    def test_generate_and_store_passphrase(self, engine):
        gen, meta = engine.generate_and_store("master_pass", kind="passphrase")
        assert gen.value
        assert "-" in gen.value

    def test_generate_and_store_with_tags(self, engine):
        gen, meta = engine.generate_and_store(
            "key1", kind="token", tags=["prod", "auto-generated"]
        )
        assert "prod" in meta.tags
        assert "auto-generated" in meta.tags
