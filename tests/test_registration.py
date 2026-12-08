import json
import uuid
from unittest import mock

import pytest
from django.test import Client
from django.urls import reverse
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import InvalidRegistrationResponse

from passkey_auth.challenges import REGISTRATION, SESSION_KEY_PREFIX
from passkey_auth.models import Passkey
from passkey_auth.signals import passkey_registered
from passkey_auth.utils import user_handle_for

from .authenticator import AAGUID, SoftAuthenticator
from .conftest import post_json

pytestmark = pytest.mark.django_db


def begin(client):
    response = post_json(client, "registration_begin")
    assert response.status_code == 200, response.content
    return response.json()


# Begin ------------------------------------------------------------------------------


def test_begin_requires_login(client):
    response = post_json(client, "registration_begin")
    assert response.status_code == 401
    assert response.json() == {"error": "Authentication required.", "code": "not_authenticated"}


def test_begin_rejects_get(auth_client):
    response = auth_client.get(reverse("passkey_auth:registration_begin"))
    assert response.status_code == 405


def test_begin_returns_creation_options(auth_client, user):
    options = begin(auth_client)
    assert options["rp"] == {"name": "Passkey Tests", "id": "localhost"}
    assert options["user"]["name"] == "alice"
    assert options["user"]["displayName"] == "Alice Smith"
    assert options["user"]["id"] == bytes_to_base64url(user_handle_for(user))
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["userVerification"] == "preferred"
    assert options["attestation"] == "none"
    assert options["timeout"] == 300_000
    assert options["excludeCredentials"] == []
    stored = auth_client.session[SESSION_KEY_PREFIX + REGISTRATION]
    assert stored["challenge"] == options["challenge"]
    assert stored["user_id"] == str(user.pk)


def test_begin_falls_back_to_username_for_display_name(client, other_user):
    client.force_login(other_user)
    assert begin(client)["user"]["displayName"] == "bob"


def test_begin_excludes_existing_credentials(auth_client, user, other_user, make_passkey):
    mine = make_passkey(user, transports=["usb", "bogus"])
    make_passkey(other_user)
    excluded = begin(auth_client)["excludeCredentials"]
    assert excluded == [{"type": "public-key", "id": mine.credential_id, "transports": ["usb"]}]


def test_begin_response_is_not_cached(auth_client):
    response = post_json(auth_client, "registration_begin")
    assert "no-cache" in response["Cache-Control"]


@pytest.mark.parametrize("uv", ["required", "discouraged"])
def test_begin_uses_configured_user_verification(auth_client, settings, uv):
    settings.PASSKEY_USER_VERIFICATION = uv
    assert begin(auth_client)["authenticatorSelection"]["userVerification"] == uv


# Complete (real verification with a software authenticator) ------------------------


def test_full_registration_flow(auth_client, user, authenticator):
    received = []

    def handler(sender, **kwargs):
        received.append(kwargs)

    passkey_registered.connect(handler)
    try:
        options = begin(auth_client)
        credential = authenticator.create(options)
        response = post_json(
            auth_client, "registration_complete", {"credential": credential, "name": "Phone"}
        )
    finally:
        passkey_registered.disconnect(handler)

    assert response.status_code == 201, response.content
    passkey = Passkey.objects.get()
    assert passkey.user == user
    assert passkey.name == "Phone"
    assert passkey.credential_id == authenticator.credential_id_b64
    assert bytes(passkey.public_key) == authenticator._cose_public_key()
    assert passkey.sign_count == 0
    assert passkey.transports == ["internal", "hybrid"]
    assert passkey.aaguid == str(uuid.UUID(bytes=AAGUID))
    assert passkey.last_used_at is None

    body = response.json()["passkey"]
    assert body["id"] == passkey.pk
    assert body["name"] == "Phone"
    assert "public_key" not in body

    assert len(received) == 1
    assert received[0]["passkey"] == passkey
    assert received[0]["user"] == user
    assert received[0]["request"] is not None
    assert SESSION_KEY_PREFIX + REGISTRATION not in auth_client.session


def test_registration_defaults_name_and_truncates(auth_client, authenticator):
    credential = authenticator.create(begin(auth_client))
    post_json(auth_client, "registration_complete", {"credential": credential, "name": "   "})
    assert Passkey.objects.get().name == "Passkey"

    second = SoftAuthenticator()
    credential = second.create(begin(auth_client))
    post_json(auth_client, "registration_complete", {"credential": credential, "name": "x" * 500})
    assert Passkey.objects.get(credential_id=second.credential_id_b64).name == "x" * 100


def test_registration_filters_unknown_transports(auth_client, authenticator):
    credential = authenticator.create(begin(auth_client), transports=("usb", "carrier-pigeon"))
    post_json(auth_client, "registration_complete", {"credential": credential})
    assert Passkey.objects.get().transports == ["usb"]


def test_registration_rejects_wrong_origin(auth_client, authenticator):
    credential = authenticator.create(begin(auth_client), origin="https://evil.example")
    response = post_json(auth_client, "registration_complete", {"credential": credential})
    assert response.status_code == 400
    assert response.json()["code"] == "verification_failed"
    assert not Passkey.objects.exists()


def test_registration_rejects_tampered_challenge(auth_client, authenticator):
    options = begin(auth_client)
    options["challenge"] = bytes_to_base64url(b"not the challenge")
    response = post_json(auth_client, "registration_complete", {"credential": authenticator.create(options)})
    assert response.status_code == 400
    assert response.json()["code"] == "verification_failed"


def test_registration_requires_uv_when_configured(auth_client, settings):
    settings.PASSKEY_USER_VERIFICATION = "required"
    authenticator = SoftAuthenticator(user_verified=False)
    response = post_json(
        auth_client, "registration_complete", {"credential": authenticator.create(begin(auth_client))}
    )
    assert response.status_code == 400
    assert response.json()["code"] == "verification_failed"


def test_registration_rejects_duplicate_credential(auth_client, user, authenticator, make_passkey):
    make_passkey(user, authenticator)
    credential = authenticator.create(begin(auth_client))
    response = post_json(auth_client, "registration_complete", {"credential": credential})
    assert response.status_code == 409
    assert response.json()["code"] == "already_registered"
    assert Passkey.objects.count() == 1


# Complete: error paths -------------------------------------------------------------


def test_complete_requires_login(client):
    response = post_json(client, "registration_complete", {"credential": {}})
    assert response.status_code == 401


def test_complete_without_begin(auth_client, authenticator):
    options = {"user": {"id": "AA"}, "rp": {"id": "localhost"}, "challenge": "AA"}
    response = post_json(auth_client, "registration_complete", {"credential": authenticator.create(options)})
    assert response.status_code == 400
    assert response.json()["code"] == "invalid_challenge"


def test_challenge_cannot_be_reused(auth_client, authenticator):
    options = begin(auth_client)
    post_json(auth_client, "registration_complete", {"credential": SoftAuthenticator().create(options)})
    response = post_json(auth_client, "registration_complete", {"credential": authenticator.create(options)})
    assert response.status_code == 400
    assert response.json()["code"] == "invalid_challenge"


def test_challenge_is_consumed_even_when_verification_fails(auth_client, authenticator):
    options = begin(auth_client)
    bad = authenticator.create(options, origin="https://evil.example")
    assert post_json(auth_client, "registration_complete", {"credential": bad}).status_code == 400
    good = authenticator.create(options)
    response = post_json(auth_client, "registration_complete", {"credential": good})
    assert response.json()["code"] == "invalid_challenge"


def test_expired_challenge(auth_client, authenticator):
    with mock.patch("passkey_auth.challenges._now", return_value=1000.0):
        options = begin(auth_client)
    with mock.patch("passkey_auth.challenges._now", return_value=1000.0 + 301):
        response = post_json(
            auth_client, "registration_complete", {"credential": authenticator.create(options)}
        )
    assert response.status_code == 400
    assert "expired" in response.json()["error"]


def test_challenge_bound_to_user(client, user, other_user, authenticator):
    client.force_login(user)
    options = begin(client)
    # Simulate a session that changes hands without the challenge being cleared.
    session = client.session
    pending = session[SESSION_KEY_PREFIX + REGISTRATION]
    client.force_login(other_user)
    session = client.session
    session[SESSION_KEY_PREFIX + REGISTRATION] = pending
    session.save()
    response = post_json(client, "registration_complete", {"credential": authenticator.create(options)})
    assert response.status_code == 400
    assert "different user" in response.json()["error"]


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"not json", "invalid_json"),
        (b"[1, 2]", "invalid_json"),
        (b"\xff\xfe", "invalid_json"),
        (b"", "invalid_credential"),
        (json.dumps({"credential": "abc"}).encode(), "invalid_credential"),
        (json.dumps({"name": "x"}).encode(), "invalid_credential"),
    ],
)
def test_complete_rejects_malformed_bodies(auth_client, body, code):
    response = auth_client.post(
        reverse("passkey_auth:registration_complete"), data=body, content_type="application/json"
    )
    assert response.status_code == 400
    assert response.json()["code"] == code


def test_complete_rejects_garbage_credential(auth_client):
    begin(auth_client)
    response = post_json(auth_client, "registration_complete", {"credential": {"id": "x", "response": 5}})
    assert response.status_code == 400
    assert response.json()["code"] == "verification_failed"


# Complete with the verifier mocked ----------------------------------------------------


def _verified(credential_id=b"\x01" * 16, sign_count=0, aaguid=""):
    return mock.Mock(
        credential_id=credential_id,
        credential_public_key=b"pk",
        sign_count=sign_count,
        aaguid=aaguid,
    )


def test_complete_passes_expected_values_to_verifier(auth_client, settings):
    settings.PASSKEY_USER_VERIFICATION = "required"
    options = begin(auth_client)
    credential = {"id": "AQ", "response": {"transports": "usb"}}
    with mock.patch("passkey_auth.views.verify_registration_response", return_value=_verified()) as verify:
        response = post_json(auth_client, "registration_complete", {"credential": credential})
    assert response.status_code == 201
    kwargs = verify.call_args.kwargs
    assert kwargs["credential"] == credential
    assert bytes_to_base64url(kwargs["expected_challenge"]) == options["challenge"]
    assert kwargs["expected_rp_id"] == "localhost"
    assert kwargs["expected_origin"] == ["http://localhost:8000"]
    assert kwargs["require_user_verification"] is True
    passkey = Passkey.objects.get()
    assert passkey.transports == []
    assert passkey.aaguid == ""


def test_complete_maps_library_errors_to_400(auth_client):
    begin(auth_client)
    with mock.patch(
        "passkey_auth.views.verify_registration_response",
        side_effect=InvalidRegistrationResponse("bad attestation"),
    ):
        response = post_json(auth_client, "registration_complete", {"credential": {"id": "AQ"}})
    assert response.status_code == 400
    assert response.json() == {"error": "The passkey could not be verified.", "code": "verification_failed"}


def test_complete_rejects_oversized_credential_id(auth_client):
    begin(auth_client)
    with mock.patch(
        "passkey_auth.views.verify_registration_response",
        return_value=_verified(credential_id=b"\x00" * 1024),
    ):
        response = post_json(auth_client, "registration_complete", {"credential": {"id": "AQ"}})
    assert response.status_code == 400
    assert not Passkey.objects.exists()


# CSRF ---------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["registration_begin", "registration_complete"])
def test_registration_endpoints_enforce_csrf(user, name):
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    response = post_json(client, name, {"credential": {}})
    assert response.status_code == 403


def test_registration_begin_accepts_valid_csrf_token(user):
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    client.get(reverse("passkey_auth:manage"))
    token = client.cookies["csrftoken"].value
    response = post_json(client, "registration_begin", HTTP_X_CSRFTOKEN=token)
    assert response.status_code == 200
