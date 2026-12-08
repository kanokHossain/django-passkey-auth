import pytest
from django.contrib.auth import get_user_model
from django.template import Context, Template
from django.test import Client, RequestFactory
from django.urls import reverse

from passkey_auth.models import Passkey

pytestmark = pytest.mark.django_db


# List ----------------------------------------------------------------------------------


def test_list_requires_login(client):
    response = client.get(reverse("passkey_auth:list"))
    assert response.status_code == 401


def test_list_returns_only_own_passkeys(auth_client, user, other_user, make_passkey):
    older = make_passkey(user, name="Old")
    newer = make_passkey(user, name="New")
    make_passkey(other_user, name="Not mine")
    response = auth_client.get(reverse("passkey_auth:list"))
    assert response.status_code == 200
    passkeys = response.json()["passkeys"]
    assert [p["id"] for p in passkeys] == [newer.pk, older.pk]
    assert set(passkeys[0]) == {
        "id",
        "name",
        "credential_id",
        "transports",
        "aaguid",
        "created_at",
        "last_used_at",
    }


def test_list_rejects_post(auth_client):
    assert auth_client.post(reverse("passkey_auth:list")).status_code == 405


# Delete --------------------------------------------------------------------------------


def delete(client, pk, **extra):
    return client.delete(reverse("passkey_auth:delete", args=[pk]), **extra)


def test_delete_own_passkey(auth_client, user, make_passkey):
    passkey = make_passkey(user)
    response = delete(auth_client, passkey.pk)
    assert response.status_code == 204
    assert not Passkey.objects.filter(pk=passkey.pk).exists()


def test_cannot_delete_someone_elses_passkey(auth_client, other_user, make_passkey):
    passkey = make_passkey(other_user)
    response = delete(auth_client, passkey.pk)
    assert response.status_code == 404
    assert response.json()["code"] == "not_found"
    assert Passkey.objects.filter(pk=passkey.pk).exists()


def test_delete_missing_passkey(auth_client):
    assert delete(auth_client, 12345).status_code == 404


def test_delete_requires_login(client, user, make_passkey):
    passkey = make_passkey(user)
    assert delete(client, passkey.pk).status_code == 401
    assert Passkey.objects.filter(pk=passkey.pk).exists()


@pytest.mark.parametrize("method", ["get", "post"])
def test_delete_only_accepts_delete(auth_client, user, make_passkey, method):
    passkey = make_passkey(user)
    response = getattr(auth_client, method)(reverse("passkey_auth:delete", args=[passkey.pk]))
    assert response.status_code == 405


def test_delete_enforces_csrf(user, make_passkey):
    passkey = make_passkey(user)
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    assert delete(client, passkey.pk).status_code == 403
    client.get(reverse("passkey_auth:manage"))
    token = client.cookies["csrftoken"].value
    assert delete(client, passkey.pk, HTTP_X_CSRFTOKEN=token).status_code == 204


def test_csrf_is_enforced_without_middleware(user, make_passkey, settings):
    settings.MIDDLEWARE = [m for m in settings.MIDDLEWARE if "csrf" not in m.lower()]
    passkey = make_passkey(user)
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    assert delete(client, passkey.pk).status_code == 403
    response = client.post(
        reverse("passkey_auth:authentication_begin"), data="{}", content_type="application/json"
    )
    assert response.status_code == 403


def test_passkeys_are_deleted_with_their_user(user, make_passkey):
    make_passkey(user)
    user.delete()
    assert not Passkey.objects.exists()


# Manage page and templates ---------------------------------------------------------------


def test_manage_page_redirects_anonymous_users(client):
    response = client.get(reverse("passkey_auth:manage"))
    assert response.status_code == 302
    assert response["Location"].startswith("/accounts/login/")


def test_manage_page_lists_passkeys(auth_client, user, other_user, make_passkey):
    make_passkey(user, name="Work laptop")
    make_passkey(other_user, name="Bob phone")
    response = auth_client.get(reverse("passkey_auth:manage"))
    assert response.status_code == 200
    content = response.content.decode()
    assert "Work laptop" in content
    assert "Bob phone" not in content
    assert "Never" in content
    assert 'data-passkey-register data-passkey-name-input="#passkey-name"' in content
    assert "/static/passkey_auth/passkey.js" in content
    assert 'data-registration-begin-url="/passkeys/registration/begin/"' in content
    assert "csrftoken" in response.cookies


def test_manage_page_empty_state(auth_client):
    response = auth_client.get(reverse("passkey_auth:manage"))
    assert "You have not added any passkeys yet." in response.content.decode()


def test_login_button_template_renders():
    request = RequestFactory().get("/accounts/login/")
    request.user = get_user_model()()
    html = Template('{% include "passkey_auth/login_button.html" with next="/after/" %}').render(
        Context({"request": request})
    )
    assert 'data-passkey-login data-passkey-next="/after/"' in html
    assert 'data-authentication-begin-url="/passkeys/authentication/begin/"' in html
    assert 'data-authentication-complete-url="/passkeys/authentication/complete/"' in html
    assert 'data-list-url="/passkeys/"' in html
