"""Access to and validation of the ``PASSKEY_*`` settings.

Settings are read on every call rather than cached at import time, so that
``override_settings`` in tests and per-environment settings behave as expected.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

USER_VERIFICATION_CHOICES = ("required", "preferred", "discouraged")

DEFAULT_CHALLENGE_TIMEOUT = 300
DEFAULT_USER_VERIFICATION = "preferred"
DEFAULT_REJECT_CLONED = True

_LOCAL_HOSTS = ("localhost",)


@dataclass(frozen=True)
class Problem:
    """A single configuration problem, shared by runtime errors and system checks."""

    id: str
    msg: str
    hint: str = ""


@dataclass(frozen=True)
class PasskeyConfig:
    rp_id: str
    rp_name: str
    allowed_origins: tuple[str, ...]
    challenge_timeout: int
    user_verification: str
    reject_cloned_authenticators: bool


def _is_local_host(host: str) -> bool:
    return host in _LOCAL_HOSTS or host.endswith(".localhost")


def _host_matches_rp_id(host: str, rp_id: str) -> bool:
    return host == rp_id or host.endswith("." + rp_id)


def _validate_rp_id(rp_id: object) -> list[Problem]:
    if rp_id is None:
        return [
            Problem(
                "passkey_auth.E001",
                "PASSKEY_RP_ID is not set.",
                "Set it to the domain users see in the address bar, "
                "for example 'example.com' or 'localhost'.",
            )
        ]
    if not isinstance(rp_id, str) or not rp_id.strip():
        return [Problem("passkey_auth.E002", "PASSKEY_RP_ID must be a non-empty string.")]
    if "://" in rp_id or "/" in rp_id or ":" in rp_id or rp_id != rp_id.strip():
        return [
            Problem(
                "passkey_auth.E002",
                f"PASSKEY_RP_ID {rp_id!r} must be a bare domain without scheme, port or path.",
                "Use 'example.com', not 'https://example.com:443/'.",
            )
        ]
    try:
        ipaddress.ip_address(rp_id)
    except ValueError:
        return []
    return [
        Problem(
            "passkey_auth.E002",
            f"PASSKEY_RP_ID {rp_id!r} is an IP address, which browsers reject.",
            "Use 'localhost' for local development.",
        )
    ]


def _validate_rp_name(rp_name: object) -> list[Problem]:
    if rp_name is None:
        return [
            Problem(
                "passkey_auth.E003",
                "PASSKEY_RP_NAME is not set.",
                "Set it to a human readable name for your site, for example 'Example Inc.'.",
            )
        ]
    if not isinstance(rp_name, str) or not rp_name.strip():
        return [Problem("passkey_auth.E004", "PASSKEY_RP_NAME must be a non-empty string.")]
    return []


def _validate_origins(origins: object, rp_id: object) -> list[Problem]:
    if origins is None:
        return [
            Problem(
                "passkey_auth.E005",
                "PASSKEY_ALLOWED_ORIGINS is not set.",
                "Set it to a list of origins, for example ['https://example.com'].",
            )
        ]
    if isinstance(origins, str) or not isinstance(origins, (list, tuple)) or not origins:
        return [
            Problem(
                "passkey_auth.E006",
                "PASSKEY_ALLOWED_ORIGINS must be a non-empty list of origin strings.",
            )
        ]

    problems: list[Problem] = []
    for origin in origins:
        if not isinstance(origin, str):
            problems.append(
                Problem("passkey_auth.E006", f"Origin {origin!r} in PASSKEY_ALLOWED_ORIGINS is not a string.")
            )
            continue
        parts = urlsplit(origin)
        host = parts.hostname or ""
        if (
            parts.scheme not in ("http", "https")
            or not host
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
        ):
            problems.append(
                Problem(
                    "passkey_auth.E007",
                    f"Origin {origin!r} is not a valid origin.",
                    "An origin is a scheme, host and optional port, for example 'https://example.com'.",
                )
            )
            continue
        if parts.scheme == "http" and not _is_local_host(host):
            problems.append(
                Problem(
                    "passkey_auth.E008",
                    f"Origin {origin!r} uses plain HTTP.",
                    "Browsers only allow WebAuthn over HTTPS, except on localhost.",
                )
            )
        if isinstance(rp_id, str) and rp_id and not _host_matches_rp_id(host, rp_id):
            problems.append(
                Problem(
                    "passkey_auth.E009",
                    f"Origin {origin!r} does not belong to PASSKEY_RP_ID {rp_id!r}.",
                    "Each origin's host must equal the RP ID or be a subdomain of it.",
                )
            )
    return problems


def _validate_optional() -> list[Problem]:
    problems: list[Problem] = []
    timeout = getattr(settings, "PASSKEY_CHALLENGE_TIMEOUT", DEFAULT_CHALLENGE_TIMEOUT)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        problems.append(
            Problem("passkey_auth.E010", "PASSKEY_CHALLENGE_TIMEOUT must be a positive integer (seconds).")
        )
    uv = getattr(settings, "PASSKEY_USER_VERIFICATION", DEFAULT_USER_VERIFICATION)
    if uv not in USER_VERIFICATION_CHOICES:
        problems.append(
            Problem(
                "passkey_auth.E011",
                f"PASSKEY_USER_VERIFICATION must be one of {', '.join(USER_VERIFICATION_CHOICES)}.",
            )
        )
    return problems


def collect_problems() -> list[Problem]:
    """Return every problem with the current ``PASSKEY_*`` settings."""
    rp_id = getattr(settings, "PASSKEY_RP_ID", None)
    return [
        *_validate_rp_id(rp_id),
        *_validate_rp_name(getattr(settings, "PASSKEY_RP_NAME", None)),
        *_validate_origins(getattr(settings, "PASSKEY_ALLOWED_ORIGINS", None), rp_id),
        *_validate_optional(),
    ]


def get_config() -> PasskeyConfig:
    """Return the validated configuration or raise ``ImproperlyConfigured``."""
    problems = collect_problems()
    if problems:
        details = "; ".join(f"{p.msg} {p.hint}".strip() for p in problems)
        raise ImproperlyConfigured(f"django-passkey-auth is not configured correctly: {details}")
    return PasskeyConfig(
        rp_id=settings.PASSKEY_RP_ID,
        rp_name=settings.PASSKEY_RP_NAME,
        allowed_origins=tuple(o.rstrip("/") for o in settings.PASSKEY_ALLOWED_ORIGINS),
        challenge_timeout=getattr(settings, "PASSKEY_CHALLENGE_TIMEOUT", DEFAULT_CHALLENGE_TIMEOUT),
        user_verification=getattr(settings, "PASSKEY_USER_VERIFICATION", DEFAULT_USER_VERIFICATION),
        reject_cloned_authenticators=bool(
            getattr(settings, "PASSKEY_REJECT_CLONED_AUTHENTICATORS", DEFAULT_REJECT_CLONED)
        ),
    )
