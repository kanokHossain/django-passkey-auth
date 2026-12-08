from __future__ import annotations

import binascii

from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

from .models import MAX_CREDENTIAL_ID_BYTES


def user_handle_for(user) -> bytes:
    """Return the WebAuthn user handle for ``user``.

    The handle is the user's primary key as UTF-8 bytes. It is stable, contains
    no personal information such as an email address, and lets the server check
    that a discoverable credential belongs to the account it claims to.
    """
    return str(user.pk).encode("utf-8")


def decode_base64url(value: object) -> bytes | None:
    """Decode a base64url string, returning ``None`` for anything invalid or empty."""
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64url_to_bytes(value)
    except (binascii.Error, ValueError):
        return None
    return raw or None


def normalize_credential_id(value: object) -> str | None:
    """Return ``value`` as canonical unpadded base64url, or ``None`` if invalid."""
    raw = decode_base64url(value)
    if raw is None or len(raw) > MAX_CREDENTIAL_ID_BYTES:
        return None
    return bytes_to_base64url(raw)
