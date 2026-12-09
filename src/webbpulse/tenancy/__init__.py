"""Multi-tenancy: the org model, roles, org-scoped storage and org-bound encryption.

`webbpulse.tenancy.core` is the pure, vendorable core and is what this package exports,
together with the org-bound envelope encryption in `webbpulse.tenancy.sealed` (also
vendorable; `cryptography` is imported only when a value is sealed or opened) and the
shared-key `SharedKmsKeyProvider` from `webbpulse.tenancy.kms` (boto3 is imported only
when it builds a client). `webbpulse.tenancy.store` holds the DynamoDB adapters (the
`dynamodb` extra) and `webbpulse.tenancy.fastapi` the request dependencies (the `fastapi`
extra); import them directly so the core stays free of either.
"""

from webbpulse.tenancy.core import *  # noqa: F403
from webbpulse.tenancy.core import __all__ as _core_all
from webbpulse.tenancy.kms import SharedKmsKeyProvider, tenant_key_alias
from webbpulse.tenancy.sealed import (
    DataKey,
    Envelope,
    EnvelopeOpenFailed,
    InvalidEnvelope,
    KeyProvider,
    LocalKeyProvider,
    encryption_context,
    open_,
    seal,
)

__all__ = [
    *_core_all,
    "DataKey",
    "Envelope",
    "EnvelopeOpenFailed",
    "InvalidEnvelope",
    "KeyProvider",
    "LocalKeyProvider",
    "SharedKmsKeyProvider",
    "encryption_context",
    "open_",
    "seal",
    "tenant_key_alias",
]
