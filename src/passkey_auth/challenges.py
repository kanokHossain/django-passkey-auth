"""Single-use WebAuthn challenges stored in the Django session.

Each ceremony ("registration" or "authentication") has at most one pending
challenge per session. Starting a new ceremony replaces the previous challenge,
and completing one always removes it, whether verification succeeds or not.
"""

from __future__ import annotations

import time

from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

REGISTRATION = "registration"
AUTHENTICATION = "authentication"
CEREMONIES = (REGISTRATION, AUTHENTICATION)

SESSION_KEY_PREFIX = "passkey_auth.challenge."


class ChallengeError(Exception):
    """Raised when no valid challenge is available for a ceremony."""


def _now() -> float:
    return time.time()


def _session_key(ceremony: str) -> str:
    if ceremony not in CEREMONIES:
        raise ValueError(f"Unknown ceremony {ceremony!r}")
    return SESSION_KEY_PREFIX + ceremony


def store_challenge(request, ceremony: str, challenge: bytes, timeout: int, **extra) -> None:
    """Store ``challenge`` for ``ceremony`` in the session, valid for ``timeout`` seconds."""
    request.session[_session_key(ceremony)] = {
        "challenge": bytes_to_base64url(challenge),
        "expires_at": _now() + timeout,
        **extra,
    }


def pop_challenge(request, ceremony: str) -> dict:
    """Remove and return the pending challenge for ``ceremony``.

    The returned dict contains ``challenge`` (bytes) plus any extra values passed
    to :func:`store_challenge`. Raises :class:`ChallengeError` if there is no
    challenge, it is malformed, or it has expired.
    """
    data = request.session.pop(_session_key(ceremony), None)
    if not isinstance(data, dict) or "challenge" not in data:
        raise ChallengeError("No pending challenge. Start the ceremony again.")
    try:
        expires_at = float(data["expires_at"])
        challenge = base64url_to_bytes(data["challenge"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ChallengeError("Stored challenge is malformed. Start the ceremony again.") from exc
    if _now() > expires_at:
        raise ChallengeError("The challenge has expired. Start the ceremony again.")
    return {**data, "challenge": challenge}
