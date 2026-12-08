from django.conf import settings
from django.db import models

# A WebAuthn credential ID is at most 1023 bytes, which is 1364 base64url characters.
MAX_CREDENTIAL_ID_BYTES = 1023
CREDENTIAL_ID_MAX_LENGTH = 1364


class Passkey(models.Model):
    """A WebAuthn public key credential registered to a user."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="passkeys",
    )
    name = models.CharField(max_length=100)
    credential_id = models.CharField(
        max_length=CREDENTIAL_ID_MAX_LENGTH,
        unique=True,
        help_text="Base64url-encoded credential ID, without padding.",
    )
    public_key = models.BinaryField(help_text="COSE-encoded credential public key.")
    sign_count = models.PositiveBigIntegerField(default=0)
    transports = models.JSONField(default=list, blank=True)
    aaguid = models.CharField(max_length=36, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created_at", "-pk")
        verbose_name = "passkey"
        verbose_name_plural = "passkeys"

    def __str__(self) -> str:
        return f"{self.name} ({self.user})"

    def to_dict(self) -> dict:
        """JSON-safe representation used by the API. Never includes key material."""
        return {
            "id": self.pk,
            "name": self.name,
            "credential_id": self.credential_id,
            "transports": list(self.transports or []),
            "aaguid": self.aaguid,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
        }
