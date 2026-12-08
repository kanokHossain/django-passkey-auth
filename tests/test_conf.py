import pytest
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.core.management.base import SystemCheckError
from django.test import override_settings

from passkey_auth.backends import PasskeyBackend
from passkey_auth.checks import check_authentication_backend, check_passkey_settings
from passkey_auth.conf import collect_problems, get_config


class CustomBackend(PasskeyBackend):
    pass


def ids(problems):
    return [p.id for p in problems]


def test_valid_settings_produce_config():
    config = get_config()
    assert config.rp_id == "localhost"
    assert config.rp_name == "Passkey Tests"
    assert config.allowed_origins == ("http://localhost:8000",)
    assert config.challenge_timeout == 300
    assert config.user_verification == "preferred"
    assert config.reject_cloned_authenticators is True


@override_settings(PASSKEY_ALLOWED_ORIGINS=["https://example.com/"], PASSKEY_RP_ID="example.com")
def test_trailing_slash_is_stripped_from_origins():
    assert get_config().allowed_origins == ("https://example.com",)


@override_settings(
    PASSKEY_CHALLENGE_TIMEOUT=60,
    PASSKEY_USER_VERIFICATION="required",
    PASSKEY_REJECT_CLONED_AUTHENTICATORS=False,
)
def test_optional_settings_are_read():
    config = get_config()
    assert config.challenge_timeout == 60
    assert config.user_verification == "required"
    assert config.reject_cloned_authenticators is False


@pytest.mark.parametrize(
    ("setting", "expected_id"),
    [
        ("PASSKEY_RP_ID", "passkey_auth.E001"),
        ("PASSKEY_RP_NAME", "passkey_auth.E003"),
        ("PASSKEY_ALLOWED_ORIGINS", "passkey_auth.E005"),
    ],
)
def test_missing_required_setting(settings, setting, expected_id):
    delattr(settings, setting)
    assert expected_id in ids(collect_problems())
    with pytest.raises(ImproperlyConfigured, match=setting):
        get_config()


@pytest.mark.parametrize(
    "rp_id",
    ["", "   ", 123, "https://example.com", "example.com:443", "example.com/", "127.0.0.1", "::1", " x.com"],
)
def test_invalid_rp_id(settings, rp_id):
    settings.PASSKEY_RP_ID = rp_id
    assert "passkey_auth.E002" in ids(collect_problems())


@pytest.mark.parametrize("rp_name", ["", "  ", 42])
def test_invalid_rp_name(settings, rp_name):
    settings.PASSKEY_RP_NAME = rp_name
    assert ids(collect_problems()) == ["passkey_auth.E004"]


@pytest.mark.parametrize("origins", ["http://localhost:8000", [], (), {"http://localhost:8000"}])
def test_origins_must_be_a_non_empty_list(settings, origins):
    settings.PASSKEY_ALLOWED_ORIGINS = origins
    assert ids(collect_problems()) == ["passkey_auth.E006"]


def test_origin_entries_must_be_strings(settings):
    settings.PASSKEY_ALLOWED_ORIGINS = ["http://localhost:8000", 8000]
    assert ids(collect_problems()) == ["passkey_auth.E006"]


@pytest.mark.parametrize(
    "origin",
    [
        "localhost:8000",
        "ftp://localhost",
        "http://",
        "http://localhost:8000/login",
        "http://localhost:8000?x=1",
        "http://localhost:8000#top",
    ],
)
def test_malformed_origins(settings, origin):
    settings.PASSKEY_ALLOWED_ORIGINS = [origin]
    assert ids(collect_problems()) == ["passkey_auth.E007"]


def test_plain_http_is_rejected_outside_localhost(settings):
    settings.PASSKEY_RP_ID = "example.com"
    settings.PASSKEY_ALLOWED_ORIGINS = ["http://example.com"]
    assert ids(collect_problems()) == ["passkey_auth.E008"]


@pytest.mark.parametrize("origin", ["http://localhost", "http://localhost:3000", "http://app.localhost:8000"])
def test_plain_http_is_allowed_on_localhost(settings, origin):
    settings.PASSKEY_ALLOWED_ORIGINS = [origin]
    assert collect_problems() == []


def test_origin_must_belong_to_rp_id(settings):
    settings.PASSKEY_RP_ID = "example.com"
    settings.PASSKEY_ALLOWED_ORIGINS = [
        "https://example.com",
        "https://login.example.com",
        "https://evil.com",
    ]
    problems = collect_problems()
    assert ids(problems) == ["passkey_auth.E009"]
    assert "evil.com" in problems[0].msg


def test_lookalike_domain_is_not_a_subdomain(settings):
    settings.PASSKEY_RP_ID = "example.com"
    settings.PASSKEY_ALLOWED_ORIGINS = ["https://notexample.com"]
    assert ids(collect_problems()) == ["passkey_auth.E009"]


@pytest.mark.parametrize("timeout", [0, -5, "300", 1.5, True])
def test_invalid_challenge_timeout(settings, timeout):
    settings.PASSKEY_CHALLENGE_TIMEOUT = timeout
    assert ids(collect_problems()) == ["passkey_auth.E010"]


def test_invalid_user_verification(settings):
    settings.PASSKEY_USER_VERIFICATION = "always"
    assert ids(collect_problems()) == ["passkey_auth.E011"]


def test_all_problems_are_reported_together(settings):
    del settings.PASSKEY_RP_ID
    del settings.PASSKEY_RP_NAME
    settings.PASSKEY_USER_VERIFICATION = "nope"
    with pytest.raises(ImproperlyConfigured) as excinfo:
        get_config()
    message = str(excinfo.value)
    assert "PASSKEY_RP_ID is not set" in message
    assert "PASSKEY_RP_NAME is not set" in message
    assert "PASSKEY_USER_VERIFICATION" in message


# System checks --------------------------------------------------------------------


def test_system_checks_pass_with_valid_settings():
    assert check_passkey_settings() == []
    assert check_authentication_backend() == []


def test_system_check_reports_settings_errors(settings):
    del settings.PASSKEY_RP_ID
    errors = check_passkey_settings()
    assert [e.id for e in errors] == ["passkey_auth.E001"]
    assert errors[0].hint


@pytest.mark.django_db
def test_manage_py_check_fails_on_missing_settings(settings):
    del settings.PASSKEY_ALLOWED_ORIGINS
    with pytest.raises(SystemCheckError, match=r"passkey_auth\.E005"):
        call_command("check")


def test_check_requires_backend(settings):
    settings.AUTHENTICATION_BACKENDS = ["django.contrib.auth.backends.ModelBackend"]
    assert [e.id for e in check_authentication_backend()] == ["passkey_auth.E012"]


def test_check_accepts_backend_subclass_and_ignores_broken_paths(settings):
    settings.AUTHENTICATION_BACKENDS = ["does.not.Exist", "tests.test_conf.CustomBackend"]
    assert check_authentication_backend() == []
