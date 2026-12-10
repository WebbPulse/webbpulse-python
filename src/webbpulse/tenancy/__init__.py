"""Multi-tenancy: the org model, roles, org-scoped storage and org-bound encryption.

`webbpulse.tenancy.core` is the pure, vendorable core and is what this package exports,
together with the org-bound envelope encryption and SealedSecret v1 in
`webbpulse.tenancy.sealed` (also vendorable; `cryptography` is imported only when a value
is sealed or opened), the pooled per-org KEK `PooledKeyProvider` and `TenantKeyring` from
`webbpulse.tenancy.crypto`, the org deletion and crypto-shred in
`webbpulse.tenancy.lifecycle`, and the shared-key `SharedKmsKeyProvider` from
`webbpulse.tenancy.kms` (boto3 is imported only when it builds a client).
`webbpulse.tenancy.store` holds the DynamoDB adapters (the `dynamodb` extra) and
`webbpulse.tenancy.fastapi` the request dependencies (the `fastapi` extra); import them
directly so the core stays free of either.
"""

from webbpulse.tenancy.core import *  # noqa: F403
from webbpulse.tenancy.core import __all__ as _core_all
from webbpulse.tenancy.crypto import PooledKeyProvider, S3SseParams, ShreddableObjectError, TenantKeyring
from webbpulse.tenancy.kms import SharedKmsKeyProvider, tenant_key_alias
from webbpulse.tenancy.lifecycle import delete_org, provision_org_key
from webbpulse.tenancy.sealed import (
    DataKey,
    Envelope,
    EnvelopeOpenFailed,
    InvalidEnvelope,
    KeyProvider,
    LocalKeyProvider,
    SealedObject,
    SealedSecret,
    encryption_context,
    kek_key_id,
    open_,
    open_object,
    open_secret,
    seal,
    seal_object,
    seal_secret,
)

__all__ = [
    *_core_all,
    "DataKey",
    "Envelope",
    "EnvelopeOpenFailed",
    "InvalidEnvelope",
    "KeyProvider",
    "LocalKeyProvider",
    "PooledKeyProvider",
    "S3SseParams",
    "SealedObject",
    "SealedSecret",
    "SharedKmsKeyProvider",
    "ShreddableObjectError",
    "TenantKeyring",
    "delete_org",
    "encryption_context",
    "kek_key_id",
    "open_",
    "open_object",
    "open_secret",
    "provision_org_key",
    "seal",
    "seal_object",
    "seal_secret",
    "tenant_key_alias",
]
