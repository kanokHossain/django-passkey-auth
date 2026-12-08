from __future__ import annotations

import json

import pytest
from django.test import Client
from django.urls import reverse

from passkey_auth.models import Passkey
from passkey_auth.utils import user_handle_for

from .authenticator import SoftAuthenticator


def post_json(client: Client, name: str, data: dict | None = None, **kwargs):
    return client.post(
        reverse(f"passkey_auth:{name}"),
        data=json.dumps(data if data is not None else {}),
        content_type="application/json",
        **kwargs,
    )


@pytest.fixture
def user(django_user_model):
    return django_user_model.objects.create_user(
        username="alice", password="correct horse", first_name="Alice", last_name="Smith"
    )


@pytest.fixture
def other_user(django_user_model):
    return django_user_model.objects.create_user(username="bob", password="battery staple")


@pytest.fixture
def auth_client(client, user):
    client.force_login(user)
    return client


@pytest.fixture
def authenticator():
    return SoftAuthenticator()


@pytest.fixture
def make_passkey():
    def factory(user, authenticator: SoftAuthenticator | None = None, **fields) -> Passkey:
        authenticator = authenticator or SoftAuthenticator()
        authenticator.user_handle = user_handle_for(user)
        defaults = {
            "name": "Laptop",
            "credential_id": authenticator.credential_id_b64,
            "public_key": authenticator._cose_public_key(),
            "sign_count": authenticator.sign_count,
            "transports": ["internal"],
        }
        defaults.update(fields)
        return Passkey.objects.create(user=user, **defaults)

    return factory


@pytest.fixture
def begin_login(client):
    """Start an authentication ceremony and return the options JSON."""

    def run(c: Client | None = None) -> dict:
        response = post_json(c or client, "authentication_begin")
        assert response.status_code == 200
        return response.json()

    return run
