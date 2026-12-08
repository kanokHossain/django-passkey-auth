from django.apps import AppConfig


class PasskeyAuthConfig(AppConfig):
    name = "passkey_auth"
    label = "passkey_auth"
    verbose_name = "Passkeys"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self) -> None:
        # Registers the system checks for the PASSKEY_* settings.
        from . import checks  # noqa: F401
