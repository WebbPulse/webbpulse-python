"""A `KeyProvider` that wraps data keys with one shared KMS key per product and environment.

`SharedKmsKeyProvider` calls only `GenerateDataKey` and `Decrypt`, on the one key it is
configured with, by default the PLAT-244 alias `alias/<product>-<env>/tenant`, with the
encryption context `{"org_id", "product", "purpose"}`. It creates no keys, manages no
key lifecycle and turns on no rotation. IAM's `kms:EncryptionContext:org_id` condition
fences each org at the KMS layer as well.

It wraps each value's data key with KMS directly, so it cannot be shredded per org. The
pooled per-org KEK design is `webbpulse.tenancy.crypto.PooledKeyProvider`, which wraps
each value's data key under the org's KEK instead. boto3's KMS client satisfies
`DataKeyKmsClient`. boto3 is imported only when no client is passed and the first call
needs one.

`boto3_kms_client` builds a boto3 KMS client typed as `TenantKmsClient`, which is both the
core `KmsClient` the pooled provider takes and `DataKeyKmsClient`, so a product without the
`mypy_boto3_kms` stubs passes a client that type-checks with no adapter.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, Protocol

from webbpulse.tenancy.core import KmsClient
from webbpulse.tenancy.sealed import (
    DATA_KEY_BYTES,
    ORG_ID_FIELD,
    PRODUCT_FIELD,
    PURPOSE_FIELD,
    DataKey,
    EnvelopeOpenFailed,
    encryption_context,
)

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Mapping

__all__ = [
    "OPEN_FAILURE_CODES",
    "DataKeyKmsClient",
    "SharedKmsKeyProvider",
    "TenantKmsClient",
    "boto3_kms_client",
    "tenant_key_alias",
]

OPEN_FAILURE_CODES: Final = frozenset({"InvalidCiphertextException", "IncorrectKeyException", "AccessDeniedException"})
"""KMS error codes that mean this org may not open this wrapped key, not a transient fault."""


class DataKeyKmsClient(Protocol):
    """The two KMS calls the shared-key provider makes, typed structurally.

    Signatures are boto3's, PascalCase keywords included, so a boto3 KMS client satisfies
    the protocol with no adapter and a test can pass a two-method fake. Without the
    `mypy_boto3_kms` stubs, build it with `boto3_kms_client` so it is typed.
    """

    def generate_data_key(
        self,
        *,
        KeyId: str,
        NumberOfBytes: int,
        EncryptionContext: Mapping[str, str],
    ) -> Mapping[str, object]:
        """Return a fresh data key, plaintext and encrypted under `KeyId`."""
        ...

    def decrypt(
        self,
        *,
        CiphertextBlob: bytes,
        EncryptionContext: Mapping[str, str],
        KeyId: str,
    ) -> Mapping[str, object]:
        """Unwrap a data key, rejecting another key or a mismatched encryption context."""
        ...


def tenant_key_alias(product: str, env: str) -> str:
    """Name the shared tenant key PLAT-244 creates for one product and environment.

    Args:
        product: The product, such as `watchlamp`.
        env: The environment, such as `staging` or `production`.

    Returns:
        `alias/<product>-<env>/tenant`.

    Raises:
        ValueError: When `product` or `env` is empty.
    """
    if not product or not env:
        msg = "The tenant key alias needs a non-empty product and env."
        raise ValueError(msg)
    return f"alias/{product}-{env}/tenant"


class SharedKmsKeyProvider:
    """Issues and unwraps data keys with one shared KMS key, bound to org, product and purpose.

    The KMS encryption context is `{"org_id", "product", "purpose"}` taken from the
    envelope's context, so the additional data given to `seal` must carry this provider's
    `product` and a `purpose`. Other additional-data fields bind the GCM tag only.
    """

    def __init__(
        self,
        *,
        product: str,
        env: str,
        key_id: str | None = None,
        client: DataKeyKmsClient | None = None,
        region_name: str | None = None,
    ) -> None:
        """Bind the provider to one product's shared KMS key.

        Args:
            product: The product the key belongs to, bound into every encryption context.
            env: The environment, which names the default key alias.
            key_id: The shared KMS key's ARN, id or alias. Defaults to
                `alias/<product>-<env>/tenant`.
            client: A KMS client. When omitted, a boto3 client is built on first use.
            region_name: The region for the boto3 client built when `client` is omitted.

        Raises:
            ValueError: When `product` or `env` is empty, or `key_id` is given empty.
        """
        default_key = tenant_key_alias(product, env)
        if key_id is not None and not key_id:
            msg = "SharedKmsKeyProvider needs a non-empty KMS key id when one is given."
            raise ValueError(msg)
        self._key_id = key_id if key_id is not None else default_key
        self._product = product
        self._client = client
        self._region_name = region_name

    @property
    def key_id(self) -> str:
        """The KMS key data keys are generated under."""
        return self._key_id

    def generate_data_key(self, org_id: str, context: Mapping[str, str]) -> DataKey:
        """Return a fresh data key from `GenerateDataKey`, bound to this org and purpose.

        Args:
            org_id: The org the key is bound to.
            context: The envelope's encryption context.

        Returns:
            The data key. Its `key_id` is the ARN KMS reports, so `unwrap` pins `Decrypt`
            to the exact key that wrapped it.

        Raises:
            ValueError: When `org_id` is empty, `context` lacks this org, this product or
                a purpose, or KMS returns a malformed response.
        """
        response = self._kms().generate_data_key(
            KeyId=self._key_id,
            NumberOfBytes=DATA_KEY_BYTES,
            EncryptionContext=self._context(org_id, context),
        )
        plaintext = response.get("Plaintext")
        wrapped = response.get("CiphertextBlob")
        key_arn = response.get("KeyId")
        if not isinstance(plaintext, bytes) or not isinstance(wrapped, bytes) or not isinstance(key_arn, str):
            msg = "KMS GenerateDataKey returned a response without Plaintext, CiphertextBlob and KeyId."
            raise ValueError(msg)  # noqa: TRY004
        return DataKey(plaintext=plaintext, wrapped=wrapped, key_id=key_arn)

    def unwrap(self, org_id: str, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
        """Return the data key from `Decrypt`, pinned to the wrapping key and this org.

        Args:
            org_id: The org the caller is acting for.
            wrapped: The wrapped key from the envelope.
            key_id: The KMS key ARN from the envelope.
            context: The encryption context the caller expects.

        Returns:
            The plaintext data key.

        Raises:
            ValueError: When `org_id` is empty, `context` lacks this org, this product or
                a purpose, or KMS returns a malformed response.
            EnvelopeOpenFailed: When KMS refuses the key, the org, the product or the
                purpose. Throttling and other transient KMS errors propagate as is.
        """
        from botocore.exceptions import ClientError  # noqa: PLC0415

        kms_context = self._context(org_id, context)
        try:
            response = self._kms().decrypt(CiphertextBlob=wrapped, EncryptionContext=kms_context, KeyId=key_id)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in OPEN_FAILURE_CODES:
                msg = f"KMS refused the wrapped data key: {code}"
                raise EnvelopeOpenFailed(msg) from exc
            raise
        plaintext = response.get("Plaintext")
        if not isinstance(plaintext, bytes):
            msg = "KMS Decrypt returned a response without Plaintext."
            raise ValueError(msg)  # noqa: TRY004
        return plaintext

    def _context(self, org_id: str, context: Mapping[str, str]) -> dict[str, str]:
        """The KMS encryption context for one envelope under this provider's product.

        Args:
            org_id: The org the key is bound to.
            context: The envelope's encryption context.

        Returns:
            `{"org_id", "product", "purpose"}` from `context`.

        Raises:
            ValueError: When `context` does not carry `org_id`, this product and a purpose.
        """
        if context.get(ORG_ID_FIELD) != org_id:
            msg = f"The encryption context must carry {ORG_ID_FIELD}={org_id!r}."
            raise ValueError(msg)
        if context.get(PRODUCT_FIELD) != self._product:
            msg = f"The encryption context must carry {PRODUCT_FIELD}={self._product!r}."
            raise ValueError(msg)
        return encryption_context(org_id, product=self._product, purpose=context.get(PURPOSE_FIELD, ""))

    def _kms(self) -> DataKeyKmsClient:
        """The KMS client, building a boto3 one on first use when none was passed.

        Returns:
            The client.
        """
        if self._client is None:
            import boto3  # noqa: PLC0415

            self._client = boto3.client("kms", region_name=self._region_name)
        return self._client


class TenantKmsClient(KmsClient, DataKeyKmsClient, Protocol):
    """Every KMS call the tenancy providers make: the core `KmsClient` and `DataKeyKmsClient`.

    The type `boto3_kms_client` returns, so one client serves both `PooledKeyProvider` and
    `SharedKmsKeyProvider`.
    """


def boto3_kms_client(*, region_name: str | None = None) -> TenantKmsClient:
    """Build a boto3 KMS client typed as `TenantKmsClient`.

    Without the `mypy_boto3_kms` stubs, `boto3.client("kms")` is untyped and pyright reports
    it as partly unknown where a `KmsClient` is expected. This factory gives the client its
    precise type at the package boundary, where the stubs check it, so a product passes it to
    `PooledKeyProvider` or `SharedKmsKeyProvider` with no adapter and no stubs. boto3 is
    imported only when this is called.

    Args:
        region_name: The client's region. Defaults to boto3's own resolution, such as
            `AWS_REGION` in a Lambda.

    Returns:
        A boto3 KMS client.
    """
    import boto3  # noqa: PLC0415

    return boto3.client("kms", region_name=region_name)
