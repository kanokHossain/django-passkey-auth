# django-passkey-auth

[![CI](https://github.com/kanokHossain/django-passkey-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/kanokHossain/django-passkey-auth/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![Django](https://img.shields.io/badge/django-4.2%20%7C%205.1%20%7C%205.2-0C4B33)](https://www.djangoproject.com/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A reusable Django app that adds passkey (WebAuthn) registration and passwordless login to an existing
Django project. Signed-in users can add passkeys to their account, and anyone with a passkey can then
sign in without a username or password. Cryptographic verification is delegated to
[py_webauthn](https://github.com/duo-labs/py_webauthn); this package supplies the Django parts around it:
a model, JSON endpoints, session-bound challenges, an authentication backend, settings validation,
a small browser helper and optional templates. It works next to your existing password login rather
than replacing it.

## Features

- `Passkey` model with migration and Django admin integration.
- JSON endpoints for registration, usernameless login (discoverable credentials), listing and deletion.
  Every state-changing endpoint is CSRF-protected.
- Single-use challenges stored in the session, bound to the ceremony (and to the user for registration),
  with a configurable expiry.
- `PasskeyBackend` authentication backend: verifies the assertion, checks the user handle, tracks the
  signature counter and logs a warning when a counter goes backwards (possible cloned authenticator).
- Settings validated at runtime and through `manage.py check`, with clear errors when something is missing.
- `passkey_registered` and `passkey_used` signals.
- A dependency-free JavaScript helper (`passkey_auth/passkey.js`) and optional templates for a login
  button and a "manage passkeys" page.
- An example project that runs on `localhost`.
- Tested on Python 3.10 to 3.13 and Django 4.2, 5.1 and 5.2, including end-to-end tests that use a
  software authenticator to produce real signatures.

## How it works

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Browser as Browser (passkey.js)
    participant Django as Django (passkey_auth)
    participant Auth as Authenticator

    Note over User,Auth: Registration (user is already signed in)
    User->>Browser: Click "Add passkey"
    Browser->>Django: POST registration/begin/
    Django->>Django: Store challenge in session (user-bound, expiring)
    Django-->>Browser: PublicKeyCredentialCreationOptions
    Browser->>Auth: navigator.credentials.create()
    Auth-->>Browser: New credential + attestation
    Browser->>Django: POST registration/complete/
    Django->>Django: Pop challenge, verify with py_webauthn, save Passkey
    Django-->>Browser: 201 Created
    Django--)Django: passkey_registered signal

    Note over User,Auth: Passwordless login (no username)
    User->>Browser: Click "Sign in with a passkey"
    Browser->>Django: POST authentication/begin/
    Django->>Django: Store challenge in session (expiring)
    Django-->>Browser: PublicKeyCredentialRequestOptions (empty allow list)
    Browser->>Auth: navigator.credentials.get()
    Auth-->>Browser: Signed assertion + user handle
    Browser->>Django: POST authentication/complete/
    Django->>Django: Pop challenge, PasskeyBackend verifies signature, user handle and sign count
    Django->>Django: django.contrib.auth.login()
    Django-->>Browser: { ok, redirect }
    Django--)Django: passkey_used signal
```

## Installation

The package is not on PyPI yet. Install it from GitHub:

```bash
pip install "git+https://github.com/kanokHossain/django-passkey-auth.git"
```

Requirements: Python 3.10+, Django 4.2+, and `webauthn` (py_webauthn) 2.2 or newer, which is installed
automatically.

## Quick start

### 1. Settings

```python
INSTALLED_APPS = [
    # ...
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
    "passkey_auth",
]

AUTHENTICATION_BACKENDS = [
    "django.contrib.auth.backends.ModelBackend",  # keep password login
    "passkey_auth.backends.PasskeyBackend",
]

PASSKEY_RP_ID = "example.com"  # the domain users see in the address bar
PASSKEY_RP_NAME = "Example"  # shown by the browser and authenticator
PASSKEY_ALLOWED_ORIGINS = ["https://example.com"]  # where the ceremonies may happen
```

Session, authentication and CSRF middleware must be enabled, as in a default Django project. Then create
the table:

```bash
python manage.py migrate
```

### 2. URLs

```python
from django.urls import include, path

urlpatterns = [
    # ...
    path("passkeys/", include("passkey_auth.urls")),
]
```

The app is namespaced as `passkey_auth`. The JavaScript helper defaults to the `/passkeys/` prefix; with
the bundled templates any prefix works, because they pass the reversed URLs to the script.

### 3. Templates

Add the login button to your login page:

```django
{% include "passkey_auth/login_button.html" with next=next %}
```

Link signed-in users to the bundled management page, where they can add and remove passkeys:

```django
<a href="{% url 'passkey_auth:manage' %}">Manage passkeys</a>
```

The management page extends `passkey_auth/base.html`. Override that template in your project to give it
your site's layout; it only needs a `content` block (and optionally a `title` block).

### 4. JavaScript

The bundled templates need no extra JavaScript. To build your own UI, load the helper with the
`passkey_auth/script.html` include (it passes the endpoint URLs to the script) and make sure the page
renders `{% csrf_token %}` or has the CSRF cookie set:

```django
{% csrf_token %}
<input id="passkey-name" placeholder="Passkey name">
<button id="add-passkey" type="button">Add passkey</button>
<button id="passkey-login" type="button">Sign in with a passkey</button>
{% include "passkey_auth/script.html" %}
<script>
  document.getElementById("add-passkey").addEventListener("click", async () => {
    const passkey = await PasskeyAuth.register({
      name: document.getElementById("passkey-name").value,
    });
    console.log("Added", passkey.name);
  });

  document.getElementById("passkey-login").addEventListener("click", async () => {
    try {
      const result = await PasskeyAuth.login({ next: "/dashboard/" });
      window.location.assign(result.redirect);
    } catch (error) {
      // error.code is one of the API error codes below, or "cancelled" / "unsupported"
      alert(error.message);
    }
  });
</script>
```

`window.PasskeyAuth` provides:

| Function | Description |
| --- | --- |
| `isSupported()` | `true` if the browser exposes the WebAuthn API. |
| `register({ name })` | Runs the registration ceremony and resolves to the new passkey. |
| `login({ next })` | Runs the login ceremony and resolves to `{ ok, redirect, user }`. |
| `list()` | Resolves to the signed-in user's passkeys. |
| `remove(id)` | Deletes one of the signed-in user's passkeys. |
| `configure({ urls, csrfToken, csrfCookieName })` | Overrides endpoint URLs or CSRF handling. |
| `bufferToBase64url(buffer)`, `base64urlToBuffer(string)` | Encoding helpers. |

Without writing any JavaScript you can also use data attributes, which the helper wires up on click:
`data-passkey-login` (with optional `data-passkey-next`), `data-passkey-register` (with optional
`data-passkey-name-input="#css-selector"`), `data-passkey-delete="<id>"`, and `data-passkey-status`
for an element that receives error messages.

### 5. Signals

```python
from django.dispatch import receiver

from passkey_auth.signals import passkey_registered, passkey_used


@receiver(passkey_registered)
def on_passkey_registered(
    sender, passkey, user, request, **kwargs
): ...  # for example, email the user that a passkey was added


@receiver(passkey_used)
def on_passkey_used(sender, passkey, user, request, **kwargs): ...
```

## Configuration

| Setting | Required | Default | Description |
| --- | --- | --- | --- |
| `PASSKEY_RP_ID` | Yes | | Relying Party ID: a bare domain such as `example.com` (no scheme, port or path). Use `localhost` for local development. IP addresses are rejected because browsers do not accept them. |
| `PASSKEY_RP_NAME` | Yes | | Human readable site name shown during registration. |
| `PASSKEY_ALLOWED_ORIGINS` | Yes | | List of origins, such as `["https://example.com"]`. Each host must equal the RP ID or be a subdomain of it. Plain `http` is accepted only for `localhost`. |
| `PASSKEY_CHALLENGE_TIMEOUT` | No | `300` | Seconds a challenge stays valid. Also sent to the browser as the ceremony timeout. |
| `PASSKEY_USER_VERIFICATION` | No | `"preferred"` | `"required"`, `"preferred"` or `"discouraged"`. With `"required"`, responses without user verification (PIN, biometrics) are rejected. |
| `PASSKEY_REJECT_CLONED_AUTHENTICATORS` | No | `True` | Reject logins whose signature counter did not increase. Set to `False` to only log the warning. |

Missing or invalid settings raise `ImproperlyConfigured` when an endpoint is used and are reported by
`python manage.py check` (`passkey_auth.E001` to `passkey_auth.E012`), including a check that
`PasskeyBackend` is in `AUTHENTICATION_BACKENDS`.

## API endpoints

Paths below assume the app is included at `/passkeys/`. Request and response bodies are JSON. Requests
that change state need the `X-CSRFToken` header, which the JavaScript helper sends for you.

| Method | Path | Auth | Request body | Success response |
| --- | --- | --- | --- | --- |
| `POST` | `/passkeys/registration/begin/` | Signed in | none | `200` `PublicKeyCredentialCreationOptions` (JSON form) |
| `POST` | `/passkeys/registration/complete/` | Signed in | `{"credential": {...}, "name": "Laptop"}` | `201` `{"passkey": {...}}` |
| `POST` | `/passkeys/authentication/begin/` | Anyone | none | `200` `PublicKeyCredentialRequestOptions` (JSON form) |
| `POST` | `/passkeys/authentication/complete/` | Anyone | `{"credential": {...}, "next": "/path/"}` | `200` `{"ok": true, "redirect": "/path/", "user": {"id": "1", "username": "alice"}}` |
| `GET` | `/passkeys/` | Signed in | none | `200` `{"passkeys": [...]}` |
| `DELETE` | `/passkeys/<id>/` | Signed in | none | `204` (own passkeys only, otherwise `404`) |
| `GET` | `/passkeys/manage/` | Signed in | none | HTML management page |

A passkey is serialized as `id`, `name`, `credential_id`, `transports`, `aaguid`, `created_at` and
`last_used_at`. Key material is never returned.

Errors use the shape `{"error": "Human readable message", "code": "machine_code"}` with these codes:

| Code | Status | Meaning |
| --- | --- | --- |
| `not_authenticated` | 401 | The endpoint needs a signed-in user. |
| `invalid_json` | 400 | The body is not a JSON object. |
| `invalid_credential` | 400 | The `credential` field is missing or not an object. |
| `invalid_challenge` | 400 | No pending challenge, it expired, or it belongs to another user. Start again. |
| `verification_failed` | 400 | The registration response did not verify. |
| `already_registered` | 409 | The credential is already registered. |
| `authentication_failed` | 400 | The login assertion did not verify, or the passkey or user is unknown or inactive. |
| `not_found` | 404 | The passkey does not exist or belongs to someone else. |

The `next` value is only used if it points to the current host (Django's
`url_has_allowed_host_and_scheme`); otherwise `LOGIN_REDIRECT_URL` is returned.

## Security notes

**What is verified.** Registration and login responses are verified by py_webauthn against the challenge
stored in the session, `PASSKEY_RP_ID` (the RP ID hash in the authenticator data),
`PASSKEY_ALLOWED_ORIGINS` (the origin in the client data), the ceremony type, the user presence flag,
and the user verification flag when `PASSKEY_USER_VERIFICATION = "required"`. Login assertions are
checked against the stored public key. Registration asks for `"none"` attestation, so the make and model
of the authenticator are not verified.

**Challenges.** Each challenge is random, stored server-side in the session, single-use (removed on the
first completion attempt, whether it succeeds or fails), scoped to one ceremony, and expires after
`PASSKEY_CHALLENGE_TIMEOUT` seconds. Registration challenges are bound to the user who requested them.
A captured response cannot be replayed.

**User handle.** For discoverable credentials the authenticator returns the user handle it was registered
with. The backend rejects the login if it does not match the owner of the credential. The handle is the
user's primary key encoded as bytes; it contains no email address or other personal data.

**Sign counts and clone detection.** After a valid signature, the backend compares the authenticator's
signature counter with the stored one. If the counter did not increase, the credential may have been
copied to another device: a `WARNING` is logged on the `passkey_auth` logger and, by default, the login is
rejected. Many synced passkeys always report `0`; when both values are `0` no conclusion is drawn.

**Origins and HTTPS.** Browsers only expose WebAuthn in secure contexts: HTTPS, or `http://localhost`
during development. The settings validation enforces the same rule, and requires every origin to belong
to the RP ID. Passkeys are bound to the RP ID, so choose it carefully: changing it later invalidates
existing passkeys.

**Sessions and CSRF.** Successful logins go through `django.contrib.auth.login()`, which rotates the
session key and CSRF token. Every state-changing endpoint is decorated with `csrf_protect`, so it is
protected even if `CsrfViewMiddleware` is missing. Inactive users cannot log in.

**Account recovery.** Adding a passkey requires an existing signed-in session. Consider asking users to
re-enter their password before they add a passkey, and keep a recovery path (password or email reset)
for users who lose their devices.

## Example project

The `example/` directory contains a small project with password login, the passkey login button and the
management page. From a clone of this repository:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
cd example
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open <http://localhost:8000> (use `localhost`, not `127.0.0.1`, because browsers do not accept IP
addresses as an RP ID), sign in with the password you created, choose "Manage your passkeys", and add a
passkey. Sign out, then use "Sign in with a passkey" on the login page.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

ruff check .
ruff format --check .
pytest
node --test tests/js/passkey.test.mjs   # optional, tests the JavaScript helper (Node 18+)
```

The test suite uses a software authenticator (`tests/authenticator.py`) that creates real ES256 key
pairs, attestation objects and signatures, so the registration and login flows are tested end to end
through py_webauthn without mocks. Error paths that are hard to reach with a real authenticator, such as
library exceptions and counter regressions, are tested with the verifier mocked. Coverage is enforced at
95% and is currently 100%.

CI runs the suite on every push and pull request for Python 3.10 to 3.13 against Django 4.2, 5.1 and 5.2.

## Roadmap

- Publish to PyPI.
- Conditional mediation (passkey suggestions in the browser's username autofill).
- Endpoint and UI for renaming passkeys.
- Optional re-authentication step before a passkey can be added.
- Store the backup eligibility and backup state flags, and show friendly authenticator names from AAGUIDs.
- Optional attestation verification for deployments that need to restrict authenticator models.

## License

MIT © Kanok Hossain. See [LICENSE](LICENSE).
