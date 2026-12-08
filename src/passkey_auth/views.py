"""JSON endpoints for passkey registration, login and management.

Every state-changing endpoint is wrapped in ``csrf_protect``, so it is protected
even if ``CsrfViewMiddleware`` is not installed.
"""

from __future__ import annotations

import json
import logging
from functools import wraps

from django.conf import settings
from django.contrib.auth import authenticate, login
from django.contrib.auth.decorators import login_required
from django.db import IntegrityError, transaction
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render, resolve_url
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from django.views.decorators.http import require_GET, require_http_methods, require_POST
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .challenges import AUTHENTICATION, REGISTRATION, ChallengeError, pop_challenge, store_challenge
from .conf import get_config
from .models import MAX_CREDENTIAL_ID_BYTES, Passkey
from .signals import passkey_registered
from .utils import user_handle_for

logger = logging.getLogger("passkey_auth")

VALID_TRANSPORTS = frozenset(t.value for t in AuthenticatorTransport)
DEFAULT_PASSKEY_NAME = "Passkey"
NAME_MAX_LENGTH = Passkey._meta.get_field("name").max_length


class BadRequest(Exception):
    def __init__(self, message: str, code: str = "bad_request", status: int = 400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.status = status


def json_error(message: str, code: str = "bad_request", status: int = 400) -> JsonResponse:
    return JsonResponse({"error": message, "code": code}, status=status)


def json_endpoint(view):
    """Turn ``BadRequest`` into a JSON error and disable caching."""

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        try:
            return view(request, *args, **kwargs)
        except BadRequest as exc:
            return json_error(exc.message, exc.code, exc.status)

    return never_cache(wrapper)


def json_login_required(view):
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return json_error("Authentication required.", "not_authenticated", 401)
        return view(request, *args, **kwargs)

    return wrapper


def _parse_body(request) -> dict:
    if not request.body:
        return {}
    try:
        data = json.loads(request.body)
    except (UnicodeDecodeError, ValueError) as exc:
        raise BadRequest("Request body must be valid JSON.", "invalid_json") from exc
    if not isinstance(data, dict):
        raise BadRequest("Request body must be a JSON object.", "invalid_json")
    return data


def _get_credential(body: dict) -> dict:
    credential = body.get("credential")
    if not isinstance(credential, dict):
        raise BadRequest("The 'credential' field must be a JSON object.", "invalid_credential")
    return credential


def _pop_challenge(request, ceremony: str) -> dict:
    try:
        return pop_challenge(request, ceremony)
    except ChallengeError as exc:
        raise BadRequest(str(exc), "invalid_challenge") from exc


def _options_response(options) -> JsonResponse:
    return JsonResponse(json.loads(options_to_json(options)))


def _clean_transports(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [t for t in value if isinstance(t, str) and t in VALID_TRANSPORTS]


def _descriptor(passkey: Passkey) -> PublicKeyCredentialDescriptor:
    transports = [AuthenticatorTransport(t) for t in _clean_transports(passkey.transports)]
    return PublicKeyCredentialDescriptor(
        id=base64url_to_bytes(passkey.credential_id),
        transports=transports or None,
    )


def _safe_redirect(request, url: object) -> str:
    if isinstance(url, str) and url_has_allowed_host_and_scheme(
        url,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return url
    return resolve_url(settings.LOGIN_REDIRECT_URL)


# Registration ----------------------------------------------------------------


@csrf_protect
@require_POST
@json_endpoint
@json_login_required
def registration_begin(request):
    """Return ``PublicKeyCredentialCreationOptions`` for the logged-in user."""
    config = get_config()
    user = request.user
    display_name = getattr(user, "get_full_name", lambda: "")() or user.get_username()
    options = generate_registration_options(
        rp_id=config.rp_id,
        rp_name=config.rp_name,
        user_id=user_handle_for(user),
        user_name=user.get_username(),
        user_display_name=display_name,
        timeout=config.challenge_timeout * 1000,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement(config.user_verification),
        ),
        exclude_credentials=[_descriptor(p) for p in Passkey.objects.filter(user=user)],
    )
    store_challenge(
        request,
        REGISTRATION,
        options.challenge,
        config.challenge_timeout,
        user_id=str(user.pk),
    )
    return _options_response(options)


@csrf_protect
@require_POST
@json_endpoint
@json_login_required
def registration_complete(request):
    """Verify the attestation from ``navigator.credentials.create()`` and save the passkey."""
    config = get_config()
    body = _parse_body(request)
    credential = _get_credential(body)
    name = body.get("name")
    name = name.strip()[:NAME_MAX_LENGTH] if isinstance(name, str) else ""

    pending = _pop_challenge(request, REGISTRATION)
    if pending.get("user_id") != str(request.user.pk):
        raise BadRequest("The challenge was issued to a different user.", "invalid_challenge")

    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=pending["challenge"],
            expected_rp_id=config.rp_id,
            expected_origin=list(config.allowed_origins),
            require_user_verification=config.user_verification == "required",
        )
    except (WebAuthnException, ValueError, TypeError) as exc:
        logger.info("Passkey registration rejected for user %s: %s", request.user.pk, exc)
        raise BadRequest("The passkey could not be verified.", "verification_failed") from exc

    if len(verified.credential_id) > MAX_CREDENTIAL_ID_BYTES:
        raise BadRequest("The credential ID is too long.", "verification_failed")

    credential_id = bytes_to_base64url(verified.credential_id)
    response = credential.get("response")
    transports = _clean_transports(response.get("transports") if isinstance(response, dict) else None)
    try:
        with transaction.atomic():
            passkey = Passkey.objects.create(
                user=request.user,
                name=name or DEFAULT_PASSKEY_NAME,
                credential_id=credential_id,
                public_key=verified.credential_public_key,
                sign_count=verified.sign_count,
                transports=transports,
                aaguid=str(verified.aaguid or ""),
            )
    except IntegrityError as exc:
        raise BadRequest("This passkey is already registered.", "already_registered", 409) from exc

    passkey_registered.send(sender=Passkey, passkey=passkey, user=request.user, request=request)
    return JsonResponse({"passkey": passkey.to_dict()}, status=201)


# Authentication ---------------------------------------------------------------


@csrf_protect
@require_POST
@json_endpoint
def authentication_begin(request):
    """Return ``PublicKeyCredentialRequestOptions`` for a usernameless login."""
    config = get_config()
    options = generate_authentication_options(
        rp_id=config.rp_id,
        timeout=config.challenge_timeout * 1000,
        # An empty allow list lets the browser offer any discoverable credential.
        allow_credentials=[],
        user_verification=UserVerificationRequirement(config.user_verification),
    )
    store_challenge(request, AUTHENTICATION, options.challenge, config.challenge_timeout)
    return _options_response(options)


@csrf_protect
@require_POST
@json_endpoint
def authentication_complete(request):
    """Verify the assertion from ``navigator.credentials.get()`` and log the user in."""
    body = _parse_body(request)
    credential = _get_credential(body)
    pending = _pop_challenge(request, AUTHENTICATION)

    user = authenticate(
        request,
        passkey_credential=credential,
        passkey_challenge=pending["challenge"],
    )
    if user is None:
        raise BadRequest("Passkey login failed.", "authentication_failed")

    login(request, user)
    return JsonResponse(
        {
            "ok": True,
            "redirect": _safe_redirect(request, body.get("next")),
            "user": {"id": str(user.pk), "username": user.get_username()},
        }
    )


# Management -------------------------------------------------------------------


@require_GET
@json_endpoint
@json_login_required
def passkey_list(request):
    """List the logged-in user's passkeys."""
    passkeys = Passkey.objects.filter(user=request.user)
    return JsonResponse({"passkeys": [p.to_dict() for p in passkeys]})


@csrf_protect
@require_http_methods(["DELETE"])
@json_endpoint
@json_login_required
def passkey_delete(request, pk: int):
    """Delete one of the logged-in user's passkeys."""
    deleted, _ = Passkey.objects.filter(user=request.user, pk=pk).delete()
    if not deleted:
        raise BadRequest("Passkey not found.", "not_found", 404)
    return HttpResponse(status=204)


@require_GET
@ensure_csrf_cookie
@login_required
def manage(request):
    """Minimal HTML page for adding and removing passkeys."""
    passkeys = Passkey.objects.filter(user=request.user)
    return render(request, "passkey_auth/manage.html", {"passkeys": passkeys})
