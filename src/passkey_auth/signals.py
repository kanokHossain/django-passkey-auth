from django.dispatch import Signal

#: Sent after a user registers a new passkey.
#: Arguments: ``sender`` (the Passkey class), ``passkey``, ``user``, ``request``.
passkey_registered = Signal()

#: Sent after a passkey is used to log in successfully.
#: Arguments: ``sender`` (the Passkey class), ``passkey``, ``user``, ``request``.
passkey_used = Signal()
