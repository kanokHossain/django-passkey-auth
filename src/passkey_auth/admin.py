from django.contrib import admin

from .models import Passkey


@admin.register(Passkey)
class PasskeyAdmin(admin.ModelAdmin):
    list_display = ("name", "user", "created_at", "last_used_at", "sign_count")
    list_filter = ("created_at", "last_used_at")
    search_fields = ("name", "credential_id", "aaguid")
    list_select_related = ("user",)
    raw_id_fields = ("user",)
    readonly_fields = (
        "credential_id",
        "sign_count",
        "transports",
        "aaguid",
        "created_at",
        "last_used_at",
    )
    fields = ("user", "name", *readonly_fields)

    def has_add_permission(self, request):
        # Passkeys can only be created through a WebAuthn registration ceremony.
        return False
