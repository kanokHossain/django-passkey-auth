# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-09

### Added

- `Passkey` model with initial migration and Django admin registration.
- JSON endpoints for passkey registration, usernameless login, listing and deletion, all CSRF-protected.
- Single-use, expiring WebAuthn challenges stored in the session.
- `PasskeyBackend` authentication backend with user handle checks, sign-count tracking and
  clone detection that logs a warning.
- `PASSKEY_RP_ID`, `PASSKEY_RP_NAME` and `PASSKEY_ALLOWED_ORIGINS` settings, validated at runtime
  and through Django system checks.
- Optional settings `PASSKEY_CHALLENGE_TIMEOUT`, `PASSKEY_USER_VERIFICATION` and
  `PASSKEY_REJECT_CLONED_AUTHENTICATORS`.
- `passkey_registered` and `passkey_used` signals.
- Dependency-free JavaScript helper and optional templates for a login button and a passkey management page.
- Example Django project for local testing.

[0.1.0]: https://github.com/kanokHossain/django-passkey-auth/releases/tag/v0.1.0
