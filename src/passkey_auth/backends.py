"""Authentication backend that verifies WebAuthn assertions."""

from __future__ import annotations

import logging

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.utils import timezone
from webauthn import verify_authentication_response
from webauthn.helpers.exceptions import WebAuthnException

from .conf import get_config
from .models import Passkey
from .signals import passkey_used
from .utils import decode_base64url, normalize_credential_id, user_handle_for

logger = logging.getLogger("passkey_auth")


class PasskeyBackend(BaseBackend):
    """Authenticate a user from a signed WebAuthn assertion.

    Called through ``django.contrib.auth.authenticate`` with two keyword
    arguments: ``passkey_credential`` (the JSON-decoded output of
    ``navigator.credentials.get()``) and ``passkey_challenge`` (the challenge
    bytes issued for this ceremony). Any other call is ignored, so the backend
    can sit next to ``ModelBackend`` without interfering with password logins.
    """

    def authenticate(self, request, passkey_credential=None, passkey_challenge=None, **kwargs):
        if passkey_credential is None or passkey_challenge is None:
            return None
        if not isinstance(passkey_credential, dict):
            logger.info("Passkey login rejected: credential is not a JSON object.")
            return None

        credential_id = normalize_credential_id(passkey_credential.get("id"))
        if credential_id is None:
            logger.info("Passkey login rejected: missing or malformed credential id.")
            return None

        try:
            passkey = Passkey.objects.select_related("user").get(credential_id=credential_id)
        except Passkey.DoesNotExist:
            logger.info("Passkey login rejected: unknown credential %s.", credential_id)
            return None

        user = passkey.user
        if not self.user_can_authenticate(user):
            logger.info("Passkey login rejected: user %s is inactive.", user.pk)
            return None

        if not self._user_handle_matches(passkey_credential, user):
            logger.warning(
                "Passkey login rejected: user handle does not match the owner of credential %s.",
                credential_id,
            )
            return None

        config = get_config()
        try:
            # The library's own sign-count comparison is disabled by passing 0, so
            # that the check below runs only on assertions with a valid signature
            # and can log a clone warning instead of a generic failure.
            verified = verify_authentication_response(
                credential=passkey_credential,
                expected_challenge=passkey_challenge,
                expected_rp_id=config.rp_id,
                expected_origin=list(config.allowed_origins),
                credential_public_key=bytes(passkey.public_key),
                credential_current_sign_count=0,
                require_user_verification=config.user_verification == "required",
            )
        except (WebAuthnException, ValueError, TypeError) as exc:
            logger.info("Passkey login rejected for credential %s: %s", credential_id, exc)
            return None

        new_sign_count = verified.new_sign_count
        if sign_count_indicates_clone(passkey.sign_count, new_sign_count):
            logger.warning(
                "Possible cloned authenticator: credential %s (user %s) presented sign count %s, "
                "stored sign count is %s.",
                credential_id,
                user.pk,
                new_sign_count,
                passkey.sign_count,
            )
            if config.reject_cloned_authenticators:
                return None

        passkey.sign_count = new_sign_count
        passkey.last_used_at = timezone.now()
        passkey.save(update_fields=["sign_count", "last_used_at"])

        passkey_used.send(sender=Passkey, passkey=passkey, user=user, request=request)
        user.passkey = passkey
        return user

    def get_user(self, user_id):
        user_model = get_user_model()
        try:
            user = user_model._default_manager.get(pk=user_id)
        except user_model.DoesNotExist:
            return None
        return user if self.user_can_authenticate(user) else None

    @staticmethod
    def user_can_authenticate(user) -> bool:
        return getattr(user, "is_active", True)

    @staticmethod
    def _user_handle_matches(credential: dict, user) -> bool:
        response = credential.get("response")
        user_handle = response.get("userHandle") if isinstance(response, dict) else None
        if not user_handle:
            # userHandle is optional for non-discoverable credentials.
            return True
        return decode_base64url(user_handle) == user_handle_for(user)


def sign_count_indicates_clone(stored: int, presented: int) -> bool:
    """Return True if a signature counter went backwards or did not advance.

    Authenticators that do not implement a counter (many synced passkeys) always
    report 0. In that case both values stay 0 and no conclusion can be drawn.
    """
    if stored == 0 and presented == 0:
        return False
    return presented <= stored
