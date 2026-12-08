from io import StringIO

import pytest
from django.contrib import admin
from django.core.management import call_command
from django.db import IntegrityError
from django.urls import reverse

from passkey_auth import __version__
from passkey_auth.models import Passkey
from passkey_auth.utils import decode_base64url, normalize_credential_id, user_handle_for

pytestmark = pytest.mark.django_db


def test_version():
    assert __version__ == "0.1.0"


def test_str(user, make_passkey):
    assert str(make_passkey(user, name="Phone")) == "Phone (alice)"


def test_to_dict_has_no_key_material(user, make_passkey):
    passkey = make_passkey(user, aaguid="abc")
    data = passkey.to_dict()
    assert data["name"] == "Laptop"
    assert data["aaguid"] == "abc"
    assert data["transports"] == ["internal"]
    assert data["last_used_at"] is None
    assert data["created_at"] == passkey.created_at.isoformat()
    assert "public_key" not in data
    assert "sign_count" not in data


def test_to_dict_handles_unsaved_instance():
    data = Passkey(name="x").to_dict()
    assert data["created_at"] is None
    assert data["transports"] == []


def test_credential_id_is_unique(user, other_user, make_passkey):
    passkey = make_passkey(user)
    with pytest.raises(IntegrityError):
        make_passkey(other_user, credential_id=passkey.credential_id)


def test_migrations_are_up_to_date():
    out = StringIO()
    call_command("makemigrations", "passkey_auth", "--check", "--dry-run", stdout=out)
    assert "No changes detected" in out.getvalue()


# Utilities -------------------------------------------------------------------------------


def test_user_handle_is_primary_key_bytes(user):
    assert user_handle_for(user) == str(user.pk).encode()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("AQID", "AQID"),
        ("AQID==", "AQID"),
        ("", None),
        (None, None),
        (123, None),
        ("A", None),
        ("A" * 1400, None),
    ],
)
def test_normalize_credential_id(value, expected):
    assert normalize_credential_id(value) == expected


def test_decode_base64url():
    assert decode_base64url("AQID") == b"\x01\x02\x03"
    assert decode_base64url("") is None


# Admin -----------------------------------------------------------------------------------


def test_admin_is_registered():
    assert isinstance(admin.site._registry[Passkey], admin.ModelAdmin)


def test_admin_pages(admin_client, user, make_passkey):
    passkey = make_passkey(user, name="Desk key")
    changelist = admin_client.get(reverse("admin:passkey_auth_passkey_changelist"))
    assert changelist.status_code == 200
    assert "Desk key" in changelist.content.decode()
    change = admin_client.get(reverse("admin:passkey_auth_passkey_change", args=[passkey.pk]))
    assert change.status_code == 200
    assert admin_client.get(reverse("admin:passkey_auth_passkey_add")).status_code == 403
