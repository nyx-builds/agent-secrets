"""Cryptographic secret generator for agent-secrets.

Generates strong passwords, API keys, tokens, and passphrases using the
``secrets`` module (CSPRNG). Includes entropy estimation and strength
classification.
"""
from __future__ import annotations

import math
import secrets
import string
from typing import Optional

from .models import GeneratedSecret, SecretType

# ---------------------------------------------------------------------------
# Character pools
# ---------------------------------------------------------------------------

_LOWER = string.ascii_lowercase
_UPPER = string.ascii_uppercase
_DIGITS = string.digits
_SYMBOLS = "!@#$%^&*()-_=+[]{}<>?"
_SYMBOLS_SAFE = "!@#$%^*-=+"  # no quotes / parens / brackets that break config files

# EFF Diceware short word list (subset, curated for clarity & no homophones)
_WORDS: list[str] = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
    "hotel", "india", "juliet", "kilo", "lima", "mike", "november",
    "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform",
    "victor", "whiskey", "xray", "yankee", "zulu",
    "amber", "azure", "cobalt", "coral", "crimson", "emerald", "ivory",
    "jade", "lavender", "magenta", "onyx", "pearl", "ruby", "sapphire",
    "scarlet", "silver", "topaz", "violet", "willow", "birch", "cedar",
    "maple", "oak", "pine", "rose", "lily", "iris", "fern", "sage",
]

_STRENGTH_THRESHOLDS = [
    (128, "very_strong"),
    (80, "strong"),
    (60, "fair"),
    (36, "weak"),
]


def _classify_strength(entropy_bits: float) -> str:
    for threshold, label in _STRENGTH_THRESHOLDS:
        if entropy_bits >= threshold:
            return label
    return "weak"


def calculate_entropy(value: str, pool_size: int) -> float:
    """Calculate the entropy (in bits) of a value given its character pool size."""
    if pool_size <= 1 or len(value) == 0:
        return 0.0
    return len(value) * math.log2(pool_size)


def generate_password(
    length: int = 20,
    include_uppercase: bool = True,
    include_digits: bool = True,
    include_symbols: bool = True,
    safe_symbols: bool = False,
) -> GeneratedSecret:
    """Generate a random password with configurable character classes.

    Guarantees at least one character from each included class.
    """
    if length < 4:
        length = 4

    pool = _LOWER
    required: list[str] = []

    if include_uppercase:
        pool += _UPPER
        required.append(secrets.choice(_UPPER))
    if include_digits:
        pool += _DIGITS
        required.append(secrets.choice(_DIGITS))
    if include_symbols:
        sym_pool = _SYMBOLS_SAFE if safe_symbols else _SYMBOLS
        pool += sym_pool
        required.append(secrets.choice(sym_pool))

    # Fill the remainder randomly
    remaining = length - len(required)
    chars = required + [secrets.choice(pool) for _ in range(remaining)]

    # Shuffle to avoid predictable positions of required chars
    secrets.SystemRandom().shuffle(chars)
    value = "".join(chars)

    entropy = calculate_entropy(value, len(pool))
    return GeneratedSecret(
        value=value,
        type=SecretType.PASSWORD,
        entropy_bits=round(entropy, 1),
        strength=_classify_strength(entropy),
    )


def generate_api_key(
    prefix: str = "sk",
    length: int = 40,
    segment_length: int = 8,
    separator: str = "-",
) -> GeneratedSecret:
    """Generate an API key in a recognisable format like ``sk-aB3x9K-mN2pQ7...``.

    Uses URL-safe base62 characters (alphanumeric only).
    """
    if length < 8:
        length = 8
    pool = _LOWER + _UPPER + _DIGITS
    body_parts: list[str] = []
    generated = 0
    while generated < length:
        seg_len = min(segment_length, length - generated)
        seg = "".join(secrets.choice(pool) for _ in range(seg_len))
        body_parts.append(seg)
        generated += seg_len

    body = separator.join(body_parts)
    value = f"{prefix}{separator}{body}" if prefix else body

    entropy = calculate_entropy(value, len(pool))
    return GeneratedSecret(
        value=value,
        type=SecretType.API_KEY,
        entropy_bits=round(entropy, 1),
        strength=_classify_strength(entropy),
    )


def generate_token(
    length: int = 32,
    url_safe: bool = True,
) -> GeneratedSecret:
    """Generate an opaque bearer token.

    By default uses ``secrets.token_urlsafe`` which produces URL-safe base64.
    Set ``url_safe=False`` for a hex token.
    """
    if url_safe:
        nbytes = max(length * 3 // 4, 16)  # base64 inflates ~4/3
        value = secrets.token_urlsafe(nbytes)
        pool_size = 64  # base64 alphabet
    else:
        nbytes = max(length // 2, 16)
        value = secrets.token_hex(nbytes)
        pool_size = 16  # hex alphabet

    entropy = calculate_entropy(value, pool_size)
    return GeneratedSecret(
        value=value,
        type=SecretType.TOKEN,
        entropy_bits=round(entropy, 1),
        strength=_classify_strength(entropy),
    )


def generate_passphrase(
    num_words: int = 5,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
) -> GeneratedSecret:
    """Generate a memorable passphrase from a curated word list.

    Example: ``Cedar-Magenta-Oscar-Bravo-42``
    """
    if num_words < 2:
        num_words = 2

    words: list[str] = []
    for _ in range(num_words):
        w = secrets.choice(_WORDS)
        if capitalize:
            w = w.capitalize()
        words.append(w)

    if include_number:
        words.append(str(secrets.randbelow(100)))

    value = separator.join(words)

    # Entropy: log2(pool^num_words)
    entropy = num_words * math.log2(len(_WORDS))
    if include_number:
        entropy += math.log2(100)

    return GeneratedSecret(
        value=value,
        type=SecretType.PASSWORD,
        entropy_bits=round(entropy, 1),
        strength=_classify_strength(entropy),
    )


def generate_uuid_v4(dashes: bool = True) -> GeneratedSecret:
    """Generate a random UUID v4 string."""
    value = str(secrets.token_hex(16))
    if dashes:
        value = f"{value[:8]}-{value[8:12]}-{value[12:16]}-{value[16:20]}-{value[20:]}"
    return GeneratedSecret(
        value=value,
        type=SecretType.OTHER,
        entropy_bits=122.0,  # UUID v4 has 122 bits of entropy
        strength=_classify_strength(122.0),
    )


def generate(
    kind: str = "password",
    length: Optional[int] = None,
    **kwargs,
) -> GeneratedSecret:
    """Dispatch to the right generator by ``kind``.

    Supported kinds: ``password``, ``api_key``, ``token``, ``passphrase``, ``uuid``.
    """
    kind = kind.lower().strip()

    if kind in ("password", "pwd"):
        return generate_password(length=length or 20, **kwargs)
    if kind in ("api_key", "apikey", "key"):
        return generate_api_key(length=length or 40, **kwargs)
    if kind == "token":
        return generate_token(length=length or 32, **kwargs)
    if kind == "passphrase":
        return generate_passphrase(num_words=length or 5, **kwargs)
    if kind in ("uuid", "guid"):
        return generate_uuid_v4(**kwargs)

    raise ValueError(
        f"Unknown secret kind '{kind}'. "
        f"Supported: password, api_key, token, passphrase, uuid"
    )
