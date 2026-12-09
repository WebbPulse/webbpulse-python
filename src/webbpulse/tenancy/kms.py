"""A `KeyProvider` that wraps data keys with one shared KMS key per product and environment.

`SharedKmsKeyProvider` calls only `GenerateDataKey` and `Decrypt`, on the one key it is
configured with, with the encryption context `{"org_id", "product", "purpose"}`. It
creates no keys, manages no key lifecycle and turns on no rotation. IAM's
`kms:EncryptionContext:org_id` condition fences each org at the KMS layer as well.

It is the default for an org whose `Org.kms_key_arn` is empty: that org's values are
wrapped by the product's shared key. Any `webbpulse.tenancy.core.KmsClient`, boto3's
included, satisfies `DataKeyKmsClient`. boto3 is imported only when no client is passed
and the first call needs one.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, Protocol

from webbpulse.tenancy.sealed import DATA_KEY_BYTES, ORG_ID_FIELD, DataKey, EnvelopeOpenFailed

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Mapping

__all__ = [
    "OPEN_FAILURE_CODES",
    "DataKeyKmsClient",
    "SharedKmsKeyProvider",
    "kms_encryption_context",
]

OPEN_FAILURE_CODES: Final = frozenset({"InvalidCiphertextException", "IncorrectKeyException", "AccessDeniedException"})
"""KMS error codes that mean this org may not open this wrapped key, not a transient fault."""


class DataKeyKmsClient(Protocol):
    """The two KMS calls the shared-key provider makes, typed structurally.

    Signatures are boto3's, PascalCase keywords included, so a boto3 KMS client satisfies
    the protocol with no adapter and a test can pass a two-method fake.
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


def kms_encryption_context(org_id: str, *, product: str, purpose: str) -> dict[str, str]:
    """Build the KMS encryption context for one org, product and purpose.

    Args:
        org_id: The org the data key is bound to.
        product: The product that owns the key, such as `watchlamp`.
        purpose: What the sealed values are, such as `monitor_headers`.

    Returns:
        `{"org_id": ..., "product": ..., "purpose": ...}`.

    Raises:
        ValueError: When `org_id` is empty.
    """
    if not org_id:
        raise ValueError("An envelope must be bound to a non-empty org_id.")
    return {ORG_ID_FIELD: org_id, "product": product, "purpose": purpose}


class SharedKmsKeyProvider:
    """Issues and unwraps data keys with one shared KMS key, bound to org, product and purpose.

    One provider per product and purpose: a value sealed for one purpose will not unwrap
    through a provider built for another.
    """

    def __init__(
        self,
        key_id: str,
        *,
        product: str,
        purpose: str,
        client: DataKeyKmsClient | None = None,
        region_name: str | None = None,
    ) -> None:
        """Bind the provider to one KMS key, product and purpose.

        Args:
            key_id: The shared KMS key's ARN, id or alias.
            product: The product the key belongs to, bound into every encryption context.
            purpose: What this provider seals, bound into every encryption context.
            client: A KMS client. When omitted, a boto3 client is built on first use.
            region_name: The region for the boto3 client built when `client` is omitted.

        Raises:
            ValueError: When `key_id`, `product` or `purpose` is empty.
        """
        if not key_id:
            raise ValueError("SharedKmsKeyProvider needs the KMS key id for this product and environment.")
        if not product:
            raise ValueError("SharedKmsKeyProvider needs a non-empty product.")
        if not purpose:
            raise ValueError("SharedKmsKeyProvider needs a non-empty purpose.")
        self._key_id = key_id
        self._product = product
        self._purpose = purpose
        self._client = client
        self._region_name = region_name

    @property
    def key_id(self) -> str:
        """The KMS key data keys are generated under."""
        return self._key_id

    def generate_data_key(self, org_id: str) -> DataKey:
        """Return a fresh data key from `GenerateDataKey`, bound to this org.

        Args:
            org_id: The org the key is bound to.

        Returns:
            The data key. Its `key_id` is the ARN KMS reports, so `unwrap` pins `Decrypt`
            to the exact key that wrapped it.

        Raises:
            ValueError: When `org_id` is empty or KMS returns a malformed response.
        """
        response = self._kms().generate_data_key(
            KeyId=self._key_id,
            NumberOfBytes=DATA_KEY_BYTES,
            EncryptionContext=self._context(org_id),
        )
        plaintext = response.get("Plaintext")
        wrapped = response.get("CiphertextBlob")
        key_arn = response.get("KeyId")
        if not isinstance(plaintext, bytes) or not isinstance(wrapped, bytes) or not isinstance(key_arn, str):
            raise ValueError("KMS GenerateDataKey returned a response without Plaintext, CiphertextBlob and KeyId.")
        return DataKey(plaintext=plaintext, wrapped=wrapped, key_id=key_arn)

    def unwrap(self, org_id: str, wrapped: bytes, key_id: str) -> bytes:
        """Return the data key from `Decrypt`, pinned to the wrapping key and this org.

        Args:
            org_id: The org the caller is acting for.
            wrapped: The wrapped key from the envelope.
            key_id: The KMS key ARN from the envelope.

        Returns:
            The plaintext data key.

        Raises:
            ValueError: When `org_id` is empty or KMS returns a malformed response.
            EnvelopeOpenFailed: When KMS refuses the key, the org, the product or the
                purpose. Throttling and other transient KMS errors propagate as is.
        """
        from botocore.exceptions import ClientError

        context = self._context(org_id)
        try:
            response = self._kms().decrypt(CiphertextBlob=wrapped, EncryptionContext=context, KeyId=key_id)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code in OPEN_FAILURE_CODES:
                raise EnvelopeOpenFailed(f"KMS refused the wrapped data key: {code}") from exc
            raise
        plaintext = response.get("Plaintext")
        if not isinstance(plaintext, bytes):
            raise ValueError("KMS Decrypt returned a response without Plaintext.")
        return plaintext

    def _context(self, org_id: str) -> dict[str, str]:
        """The encryption context for one org under this provider's product and purpose.

        Args:
            org_id: The org the key is bound to.

        Returns:
            The encryption context.
        """
        return kms_encryption_context(org_id, product=self._product, purpose=self._purpose)

    def _kms(self) -> DataKeyKmsClient:
        """The KMS client, building a boto3 one on first use when none was passed.

        Returns:
            The client.
        """
        if self._client is None:
            import boto3

            self._client = boto3.client("kms", region_name=self._region_name)
        return self._client
