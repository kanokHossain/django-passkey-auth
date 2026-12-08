import json
from unittest import mock

import pytest
from django.contrib.auth import SESSION_KEY
from django.test import Client
from django.urls import reverse

from passkey_auth.challenges import AUTHENTICATION, SESSION_KEY_PREFIX
from passkey_auth.signals import passkey_used

from .authenticator import SoftAuthenticator
from .conftest import post_json

pytestmark = pytest.mark.django_db


def complete(client, credential, **extra):
    return post_json(client, "authentication_complete", {"credential": credential, **extra})


# Begin --------------------------------------------------------------------------------


def test_begin_returns_usernameless_request_options(client):
    response = post_json(client, "authentication_begin")
    assert response.status_code == 200
    options = response.json()
    assert options["rpId"] == "localhost"
    assert options["allowCredentials"] == []
    assert options["userVerification"] == "preferred"
    assert options["timeout"] == 300_000
    assert client.session[SESSION_KEY_PREFIX + AUTHENTICATION]["challenge"] == options["challenge"]


def test_begin_rejects_get(client):
    assert client.get(reverse("passkey_auth:authentication_begin")).status_code == 405


def test_begin_with_broken_settings_raises_clear_error(client, settings):
    from django.core.exceptions import ImproperlyConfigured

    del settings.PASSKEY_RP_ID
    with pytest.raises(ImproperlyConfigured, match="PASSKEY_RP_ID is not set"):
        post_json(client, "authentication_begin")


# Complete (real signatures) -------------------------------------------------------------


def test_full_login_flow(client, user, authenticator, make_passkey, begin_login):
    passkey = make_passkey(user, authenticator)
    received = []

    def handler(sender, **kwargs):
        received.append(kwargs)

    passkey_used.connect(handler)
    try:
        response = complete(client, authenticator.get(begin_login()))
    finally:
        passkey_used.disconnect(handler)

    assert response.status_code == 200, response.content
    assert response.json() == {
        "ok": True,
        "redirect": "/",
        "user": {"id": str(user.pk), "username": "alice"},
    }
    assert client.session[SESSION_KEY] == str(user.pk)
    assert client.session["_auth_user_backend"] == "passkey_auth.backends.PasskeyBackend"
    passkey.refresh_from_db()
    assert passkey.sign_count == 1
    assert passkey.last_used_at is not None
    assert [r["passkey"] for r in received] == [passkey]
    assert received[0]["user"] == user
    assert SESSION_KEY_PREFIX + AUTHENTICATION not in client.session


def test_login_without_user_handle(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    response = complete(client, authenticator.get(begin_login(), include_user_handle=False))
    assert response.status_code == 200


def test_repeated_logins_advance_sign_count(client, user, authenticator, make_passkey, begin_login):
    passkey = make_passkey(user, authenticator)
    for _ in range(3):
        assert complete(client, authenticator.get(begin_login())).status_code == 200
    passkey.refresh_from_db()
    assert passkey.sign_count == 3


def test_authenticator_without_counter_keeps_working(client, user, authenticator, make_passkey, begin_login):
    passkey = make_passkey(user, authenticator)
    for _ in range(2):
        assert complete(client, authenticator.get(begin_login(), increment=0)).status_code == 200
    passkey.refresh_from_db()
    assert passkey.sign_count == 0


def test_cloned_authenticator_is_rejected_and_logged(
    client, user, authenticator, make_passkey, begin_login, caplog
):
    passkey = make_passkey(user, authenticator, sign_count=10)
    authenticator.sign_count = 4  # the clone is behind the original
    with caplog.at_level("WARNING", logger="passkey_auth"):
        response = complete(client, authenticator.get(begin_login()))
    assert response.status_code == 400
    assert response.json()["code"] == "authentication_failed"
    assert "Possible cloned authenticator" in caplog.text
    assert SESSION_KEY not in client.session
    passkey.refresh_from_db()
    assert passkey.sign_count == 10


@pytest.mark.parametrize(
    ("next_url", "expected"),
    [
        ("/dashboard/", "/dashboard/"),
        ("https://evil.example/", "/"),
        ("//evil.example/", "/"),
        (None, "/"),
        (42, "/"),
    ],
)
def test_next_url_is_validated(client, user, authenticator, make_passkey, begin_login, next_url, expected):
    make_passkey(user, authenticator)
    response = complete(client, authenticator.get(begin_login()), next=next_url)
    assert response.json()["redirect"] == expected


def test_login_redirect_url_setting_is_used(client, user, authenticator, make_passkey, begin_login, settings):
    settings.LOGIN_REDIRECT_URL = "/home/"
    make_passkey(user, authenticator)
    assert complete(client, authenticator.get(begin_login())).json()["redirect"] == "/home/"


# Complete: error paths ----------------------------------------------------------------


def assert_failed(response, code="authentication_failed"):
    assert response.status_code == 400, response.content
    assert response.json()["code"] == code


def test_complete_without_begin(client, user, authenticator, make_passkey):
    make_passkey(user, authenticator)
    assert_failed(complete(client, authenticator.get({"challenge": "AAAA"})), "invalid_challenge")


def test_assertion_cannot_be_replayed(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    credential = authenticator.get(begin_login())
    assert complete(client, credential).status_code == 200
    assert_failed(complete(client, credential), "invalid_challenge")


def test_assertion_for_old_challenge_fails(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    stale = authenticator.get(begin_login())
    begin_login()  # a new ceremony replaces the challenge
    assert_failed(complete(client, stale))


def test_unknown_credential(client, user, begin_login):
    assert_failed(complete(client, SoftAuthenticator().get(begin_login())))


def test_wrong_private_key(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    impostor = SoftAuthenticator(credential_id=authenticator.credential_id)
    impostor.user_handle = authenticator.user_handle
    assert_failed(complete(client, impostor.get(begin_login())))


def test_wrong_origin(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    assert_failed(complete(client, authenticator.get(begin_login(), origin="https://evil.example")))


def test_additional_allowed_origin(client, user, authenticator, make_passkey, begin_login, settings):
    settings.PASSKEY_ALLOWED_ORIGINS = ["http://localhost:8000", "http://localhost:3000"]
    make_passkey(user, authenticator)
    response = complete(client, authenticator.get(begin_login(), origin="http://localhost:3000"))
    assert response.status_code == 200


def test_wrong_rp_id(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    options = begin_login()
    options["rpId"] = "example.com"
    assert_failed(complete(client, authenticator.get(options)))


def test_user_verification_required(client, user, make_passkey, begin_login, settings):
    settings.PASSKEY_USER_VERIFICATION = "required"
    authenticator = SoftAuthenticator(user_verified=False)
    make_passkey(user, authenticator)
    assert_failed(complete(client, authenticator.get(begin_login())))


def test_inactive_user_cannot_log_in(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    user.is_active = False
    user.save()
    assert_failed(complete(client, authenticator.get(begin_login())))


def test_user_handle_mismatch_is_rejected(
    client, user, other_user, authenticator, make_passkey, begin_login, caplog
):
    make_passkey(user, authenticator)
    authenticator.user_handle = str(other_user.pk).encode()
    with caplog.at_level("WARNING", logger="passkey_auth"):
        assert_failed(complete(client, authenticator.get(begin_login())))
    assert "user handle does not match" in caplog.text


def test_expired_challenge(client, user, authenticator, make_passkey, begin_login, settings):
    settings.PASSKEY_CHALLENGE_TIMEOUT = 10
    make_passkey(user, authenticator)
    with mock.patch("passkey_auth.challenges._now", return_value=500.0):
        options = begin_login()
    with mock.patch("passkey_auth.challenges._now", return_value=511.0):
        assert_failed(complete(client, authenticator.get(options)), "invalid_challenge")


@pytest.mark.parametrize(
    "body",
    [b"{", b'"string"', json.dumps({"credential": None}).encode(), json.dumps({"credential": []}).encode()],
)
def test_malformed_bodies(client, body):
    response = client.post(
        reverse("passkey_auth:authentication_complete"), data=body, content_type="application/json"
    )
    assert response.status_code == 400


@pytest.mark.parametrize(
    "credential",
    [
        {},
        {"id": ""},
        {"id": 12},
        {"id": "A" * 2000},
        {"id": "AAAA", "response": "nope"},
    ],
)
def test_garbage_credentials_fail_cleanly(client, user, begin_login, credential):
    begin_login()
    assert_failed(complete(client, credential))


def test_garbage_response_for_known_credential(client, user, authenticator, make_passkey, begin_login):
    make_passkey(user, authenticator)
    begin_login()
    credential = {"id": authenticator.credential_id_b64, "rawId": authenticator.credential_id_b64}
    assert_failed(complete(client, credential))


# CSRF ---------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["authentication_begin", "authentication_complete"])
def test_authentication_endpoints_enforce_csrf(name):
    response = post_json(Client(enforce_csrf_checks=True), name, {"credential": {}})
    assert response.status_code == 403


def test_full_login_flow_with_csrf_enforced(user, authenticator, make_passkey):
    make_passkey(user, authenticator)
    client = Client(enforce_csrf_checks=True)
    # The manage page redirects anonymous users to login but still sets the CSRF cookie.
    assert client.get(reverse("passkey_auth:manage")).status_code == 302
    token = client.cookies["csrftoken"].value
    options = post_json(client, "authentication_begin", HTTP_X_CSRFTOKEN=token).json()
    response = post_json(
        client,
        "authentication_complete",
        {"credential": authenticator.get(options)},
        HTTP_X_CSRFTOKEN=token,
    )
    assert response.status_code == 200
