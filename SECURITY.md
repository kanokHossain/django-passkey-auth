# Security policy

## Supported versions

Security fixes are released for the latest minor version only.

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report vulnerabilities privately through GitHub:

1. Go to the [Security tab](https://github.com/kanokHossain/django-passkey-auth/security) of this repository.
2. Click **Report a vulnerability**.
3. Describe the issue, the affected version, and steps to reproduce it. A minimal proof of concept helps.

You can expect an acknowledgement within 5 working days. Once the issue is confirmed, a fix and a coordinated
disclosure date will be agreed with you. Reporters are credited in the release notes unless they prefer otherwise.

## Scope

In scope: the `passkey_auth` package, its JavaScript helper and templates.

Out of scope: the `example/` project (it is intentionally configured for local development only),
and vulnerabilities in Django, py_webauthn or browsers themselves, which should be reported upstream.
