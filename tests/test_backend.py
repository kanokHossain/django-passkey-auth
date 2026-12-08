from unittest import mock

import pytest
from django.contrib.auth import authenticate
from django.test import RequestFactory
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import InvalidAuthenticationResponse

from passkey_auth.backends import PasskeyBackend, sign_count_indicates_clone
from passkey_auth.utils import user_handle_for

pytestmark = pytest.mark.django_db

CHALLENGE = b"challenge-bytes"


@pytest.fixture
def backend():
    return PasskeyBackend()


@pytest.fixture
def rf_request():
    return RequestFactory().post("/")


def verified(new_sign_count):
    return mock.Mock(new_sign_count=new_sign_count)


def credential_for(passkey, user_handle=None):
    return {"id": passkey.credential_id, "response": {"userHandle": user_handle}}


@pytest.mark.parametrize(
    ("stored", "presented", "expected"),
    [
        (0, 0, False),
        (0, 1, False),
        (5, 6, False),
        (5, 5, True),
        (5, 4, True),
        (5, 0, True),
    ],
)
def test_sign_count_indicates_clone(stored, presented, expected):
    assert sign_count_indicates_clone(stored, presented) is expected


def test_ignores_other_credentials(backend, rf_request):
    assert backend.authenticate(rf_request, username="alice", password="x") is None
    assert backend.authenticate(rf_request, passkey_credential={"id": "AA"}) is None
    assert backend.authenticate(rf_request, passkey_challenge=CHALLENGE) is None


def test_rejects_non_dict_credential(backend, rf_request):
    assert backend.authenticate(rf_request, passkey_credential="{}", passkey_challenge=CHALLENGE) is None


def test_password_login_still_works_alongside(user):
    assert authenticate(username="alice", password="correct horse") == user


def test_passes_expected_values_to_verifier(backend, rf_request, user, make_passkey, settings):
    settings.PASSKEY_USER_VERIFICATION = "required"
    passkey = make_passkey(user, sign_count=7)
    with mock.patch(
        "passkey_auth.backends.verify_authentication_response", return_value=verified(8)
    ) as verify:
        result = backend.authenticate(
            rf_request, passkey_credential=credential_for(passkey), passkey_challenge=CHALLENGE
        )
    assert result == user
    assert result.passkey == passkey
    kwargs = verify.call_args.kwargs
    assert kwargs["expected_challenge"] == CHALLENGE
    assert kwargs["expected_rp_id"] == "localhost"
    assert kwargs["expected_origin"] == ["http://localhost:8000"]
    assert kwargs["credential_public_key"] == bytes(passkey.public_key)
    assert kwargs["credential_current_sign_count"] == 0
    assert kwargs["require_user_verification"] is True
    passkey.refresh_from_db()
    assert passkey.sign_count == 8


def test_verification_failure_returns_none(backend, rf_request, user, make_passkey, caplog):
    passkey = make_passkey(user)
    with (
        mock.patch(
            "passkey_auth.backends.verify_authentication_response",
            side_effect=InvalidAuthenticationResponse("Could not verify authentication signature"),
        ),
        caplog.at_level("INFO", logger="passkey_auth"),
    ):
        result = backend.authenticate(
            rf_request, passkey_credential=credential_for(passkey), passkey_challenge=CHALLENGE
        )
    assert result is None
    assert "Could not verify authentication signature" in caplog.text
    passkey.refresh_from_db()
    assert passkey.last_used_at is None


@pytest.mark.parametrize("new_count", [3, 2, 0])
def test_clone_detection_rejects_by_default(backend, rf_request, user, make_passkey, caplog, new_count):
    passkey = make_passkey(user, sign_count=3)
    with (
        mock.patch("passkey_auth.backends.verify_authentication_response", return_value=verified(new_count)),
        caplog.at_level("WARNING", logger="passkey_auth"),
    ):
        result = backend.authenticate(
            rf_request, passkey_credential=credential_for(passkey), passkey_challenge=CHALLENGE
        )
    assert result is None
    assert len(caplog.records) == 1
    record = caplog.records[0]
    assert record.levelname == "WARNING"
    assert "Possible cloned authenticator" in record.getMessage()
    assert passkey.credential_id in record.getMessage()
    passkey.refresh_from_db()
    assert passkey.sign_count == 3


def test_clone_detection_can_warn_only(backend, rf_request, user, make_passkey, caplog, settings):
    settings.PASSKEY_REJECT_CLONED_AUTHENTICATORS = False
    passkey = make_passkey(user, sign_count=3)
    with (
        mock.patch("passkey_auth.backends.verify_authentication_response", return_value=verified(1)),
        caplog.at_level("WARNING", logger="passkey_auth"),
    ):
        result = backend.authenticate(
            rf_request, passkey_credential=credential_for(passkey), passkey_challenge=CHALLENGE
        )
    assert result == user
    assert "Possible cloned authenticator" in caplog.text
    passkey.refresh_from_db()
    assert passkey.sign_count == 1


def test_matching_user_handle_is_accepted(backend, rf_request, user, make_passkey):
    passkey = make_passkey(user)
    handle = bytes_to_base64url(user_handle_for(user))
    with mock.patch("passkey_auth.backends.verify_authentication_response", return_value=verified(1)):
        result = backend.authenticate(
            rf_request,
            passkey_credential=credential_for(passkey, user_handle=handle),
            passkey_challenge=CHALLENGE,
        )
    assert result == user


@pytest.mark.parametrize("make_handle", [lambda pk: bytes_to_base64url(f"{pk}0".encode()), lambda pk: "!!!"])
def test_bad_user_handle_is_rejected(backend, rf_request, user, make_passkey, make_handle):
    passkey = make_passkey(user)
    with mock.patch("passkey_auth.backends.verify_authentication_response") as verify:
        result = backend.authenticate(
            rf_request,
            passkey_credential=credential_for(passkey, user_handle=make_handle(user.pk)),
            passkey_challenge=CHALLENGE,
        )
    assert result is None
    verify.assert_not_called()


def test_get_user(backend, user):
    assert backend.get_user(user.pk) == user
    assert backend.get_user(999_999) is None
    user.is_active = False
    user.save()
    assert backend.get_user(user.pk) is None
