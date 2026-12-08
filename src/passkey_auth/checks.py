from django.conf import settings
from django.core import checks
from django.utils.module_loading import import_string

from .conf import collect_problems

BACKEND_PATH = "passkey_auth.backends.PasskeyBackend"


@checks.register(checks.Tags.security)
def check_passkey_settings(app_configs=None, **kwargs):
    """Report missing or invalid ``PASSKEY_*`` settings via ``manage.py check``."""
    return [checks.Error(p.msg, hint=p.hint or None, id=p.id) for p in collect_problems()]


@checks.register(checks.Tags.security)
def check_authentication_backend(app_configs=None, **kwargs):
    """Passkey logins silently fail unless the backend is installed."""
    from .backends import PasskeyBackend

    for path in getattr(settings, "AUTHENTICATION_BACKENDS", []):
        try:
            backend = import_string(path)
        except ImportError:
            continue
        if isinstance(backend, type) and issubclass(backend, PasskeyBackend):
            return []
    return [
        checks.Error(
            f"{BACKEND_PATH} is not in AUTHENTICATION_BACKENDS.",
            hint=f"Add '{BACKEND_PATH}' to AUTHENTICATION_BACKENDS so passkey logins can succeed.",
            id="passkey_auth.E012",
        )
    ]
