from unittest import mock

import pytest
from django.contrib.sessions.backends.db import SessionStore
from django.test import RequestFactory

from passkey_auth.challenges import (
    AUTHENTICATION,
    REGISTRATION,
    SESSION_KEY_PREFIX,
    ChallengeError,
    pop_challenge,
    store_challenge,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def request_with_session():
    request = RequestFactory().post("/")
    request.session = SessionStore()
    return request


def test_store_and_pop_round_trip(request_with_session):
    store_challenge(request_with_session, REGISTRATION, b"\x01\x02\x03", timeout=60, user_id="7")
    data = pop_challenge(request_with_session, REGISTRATION)
    assert data["challenge"] == b"\x01\x02\x03"
    assert data["user_id"] == "7"


def test_challenge_is_single_use(request_with_session):
    store_challenge(request_with_session, AUTHENTICATION, b"abc", timeout=60)
    pop_challenge(request_with_session, AUTHENTICATION)
    with pytest.raises(ChallengeError, match="No pending challenge"):
        pop_challenge(request_with_session, AUTHENTICATION)


def test_ceremonies_are_isolated(request_with_session):
    store_challenge(request_with_session, REGISTRATION, b"reg", timeout=60)
    with pytest.raises(ChallengeError):
        pop_challenge(request_with_session, AUTHENTICATION)
    assert pop_challenge(request_with_session, REGISTRATION)["challenge"] == b"reg"


def test_new_challenge_replaces_previous(request_with_session):
    store_challenge(request_with_session, AUTHENTICATION, b"first", timeout=60)
    store_challenge(request_with_session, AUTHENTICATION, b"second", timeout=60)
    assert pop_challenge(request_with_session, AUTHENTICATION)["challenge"] == b"second"


def test_expired_challenge_is_rejected_and_removed(request_with_session):
    with mock.patch("passkey_auth.challenges._now", return_value=1000.0):
        store_challenge(request_with_session, AUTHENTICATION, b"abc", timeout=30)
    with (
        mock.patch("passkey_auth.challenges._now", return_value=1031.0),
        pytest.raises(ChallengeError, match="expired"),
    ):
        pop_challenge(request_with_session, AUTHENTICATION)
    assert SESSION_KEY_PREFIX + AUTHENTICATION not in request_with_session


def test_challenge_valid_until_expiry(request_with_session):
    with mock.patch("passkey_auth.challenges._now", return_value=1000.0):
        store_challenge(request_with_session, AUTHENTICATION, b"abc", timeout=30)
    with mock.patch("passkey_auth.challenges._now", return_value=1030.0):
        assert pop_challenge(request_with_session, AUTHENTICATION)["challenge"] == b"abc"


@pytest.mark.parametrize(
    "stored",
    [
        "not-a-dict",
        {"expires_at": 9e18},
        {"challenge": "abc"},
        {"challenge": "abc", "expires_at": "soon"},
        {"challenge": "abc", "expires_at": None},
        {"challenge": 5, "expires_at": 9e18},
    ],
)
def test_malformed_session_data_is_rejected(request_with_session, stored):
    request_with_session.session[SESSION_KEY_PREFIX + AUTHENTICATION] = stored
    with pytest.raises(ChallengeError):
        pop_challenge(request_with_session, AUTHENTICATION)


def test_unknown_ceremony_is_a_programming_error(request_with_session):
    with pytest.raises(ValueError, match="Unknown ceremony"):
        store_challenge(request_with_session, "other", b"x", timeout=1)
