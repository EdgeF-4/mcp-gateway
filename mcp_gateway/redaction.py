"""Redaction of secret-looking values before anything is logged or returned.

Two complementary strategies are used. Structured values (the argument objects
on a tool call) are redacted by key: any field whose name looks like a secret
has its value replaced wholesale. Free text (error messages, and string values
inside arguments) is redacted by pattern: tokens that look like keys, bearer
tokens, JWTs, or private keys are masked in place.

Redaction errs toward over-masking. In an audit trail a masked value that turned
out to be harmless costs nothing, while a single leaked secret is exactly the
failure this module exists to prevent.
"""

import re

PLACEHOLDER = "[redacted]"

# Substrings (with separators removed) that mark a field name as sensitive.
_SECRET_NAME_PARTS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "clientsecret",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "authorization",
    "credential",
    "credentials",
    "cookie",
    "session",
    "bearer",
)

_NON_ALNUM = re.compile(r"[^a-z0-9]")

# Patterns for secret-looking values inside free text.
_VALUE_PATTERNS = (
    # JSON Web Tokens.
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    # Authorization scheme followed by a token.
    re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    # PEM private key blocks.
    re.compile(
        r"-----BEGIN[A-Z ]*PRIVATE KEY-----.*?-----END[A-Z ]*PRIVATE KEY-----",
        re.DOTALL,
    ),
    # AWS access key ids.
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # Vendor style prefixed keys, for example sk-live-xxxxxxxx.
    re.compile(r"\b[A-Za-z]{2,}-(?:live|test|prod)?-?[A-Za-z0-9]{16,}\b"),
    # Inline assignments such as token=... or api_key: ...
    re.compile(
        r"(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key"
        r"|client[_-]?secret|credential)\b\s*[=:]\s*\S+"
    ),
    # Long hex runs (hashes, raw keys).
    re.compile(r"\b[0-9a-fA-F]{32,}\b"),
)


def _is_secret_name(name):
    normalized = _NON_ALNUM.sub("", str(name).lower())
    return any(part in normalized for part in _SECRET_NAME_PARTS)


def redact_text(value):
    """Mask secret-looking substrings inside a string."""
    if not isinstance(value, str):
        return value
    masked = value
    for pattern in _VALUE_PATTERNS:
        masked = pattern.sub(PLACEHOLDER, masked)
    return masked


def redact(value):
    """Return a deep copy of ``value`` with secret-looking content masked."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if _is_secret_name(key):
                result[key] = PLACEHOLDER
            else:
                result[key] = redact(item)
        return result
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


class Redactor:
    """A configurable wrapper so redaction can be turned off per deployment."""

    def __init__(self, enabled=True):
        self.enabled = enabled

    def redact(self, value):
        return redact(value) if self.enabled else value

    def redact_text(self, value):
        return redact_text(value) if self.enabled else value
