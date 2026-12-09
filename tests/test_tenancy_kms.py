"""Tests for `SharedKmsKeyProvider` against moto's KMS."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING, Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from webbpulse.tenancy.core import KmsClient
from webbpulse.tenancy.kms import DataKeyKmsClient, SharedKmsKeyProvider, tenant_key_alias
from webbpulse.tenancy.sealed import Envelope, EnvelopeOpenFailed, KeyProvider, open_, seal

if TYPE_CHECKING:
    from mypy_boto3_kms import KMSClient

REGION = "us-east-1"
ORG = "01M9CSTD79807C31CYYGK897N9"
OTHER_ORG = "01M9CXXND7YSGM5B902176N6F0"
AAD = {"product": "watchlamp", "purpose": "headers", "monitor_id": "m1"}
CONTEXT = {"org_id": ORG, "product": "watchlamp", "purpose": "headers"}


@pytest.fixture
def kms() -> Iterator[KMSClient]:
    """A moto KMS client."""
    with mock_aws():
        yield boto3.client("kms", region_name=REGION)


@pytest.fixture
def key_arn(kms: KMSClient) -> str:
    """One shared CMK."""
    return kms.create_key()["KeyMetadata"]["Arn"]


def provider_for(kms: KMSClient, key_id: str | None, *, product: str = "watchlamp") -> KeyProvider:
    """Build a shared-key provider on the moto client."""
    return SharedKmsKeyProvider(product=product, env="test", key_id=key_id, client=kms)


def test_round_trip(kms: KMSClient, key_arn: str) -> None:
    """A value sealed with the shared key opens for the same org through its attribute."""
    provider = provider_for(kms, key_arn)
    attribute = seal(provider, ORG, b"Bearer s3cret", aad=AAD).to_attribute()
    envelope = Envelope.from_attribute(attribute)
    assert envelope.key_id == key_arn
    assert open_(provider, ORG, envelope, aad=AAD) == b"Bearer s3cret"


def test_defaults_to_the_tenant_alias_and_records_the_key_arn(kms: KMSClient, key_arn: str) -> None:
    """With no key id the provider uses `alias/<product>-<env>/tenant` and stamps the resolved ARN."""
    kms.create_alias(AliasName="alias/watchlamp-test/tenant", TargetKeyId=key_arn)
    provider = SharedKmsKeyProvider(product="watchlamp", env="test", client=kms)
    assert provider.key_id == "alias/watchlamp-test/tenant"
    envelope = seal(provider, ORG, b"v", aad=AAD)
    assert envelope.key_id == key_arn
    assert open_(provider, ORG, envelope, aad=AAD) == b"v"


def test_another_org_cannot_open(kms: KMSClient, key_arn: str) -> None:
    """KMS and the GCM additional data both refuse another org."""
    provider = provider_for(kms, key_arn)
    envelope = seal(provider, ORG, b"v", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, OTHER_ORG, envelope, aad=AAD)
    with pytest.raises(EnvelopeOpenFailed, match="InvalidCiphertextException"):
        provider.unwrap(OTHER_ORG, envelope.wrapped_key, envelope.key_id, {**CONTEXT, "org_id": OTHER_ORG})


@pytest.mark.parametrize(("product", "purpose"), [("flagvane", "headers"), ("watchlamp", "linear_token")])
def test_another_product_or_purpose_cannot_unwrap(kms: KMSClient, key_arn: str, product: str, purpose: str) -> None:
    """The KMS encryption context binds product and purpose as well as org."""
    envelope = seal(provider_for(kms, key_arn), ORG, b"v", aad=AAD)
    other = provider_for(kms, key_arn, product=product)
    with pytest.raises(EnvelopeOpenFailed, match="InvalidCiphertextException"):
        other.unwrap(ORG, envelope.wrapped_key, envelope.key_id, {**CONTEXT, "product": product, "purpose": purpose})


def test_other_additional_data_cannot_open(kms: KMSClient, key_arn: str) -> None:
    """The data key unwraps, but the ciphertext refuses other additional data."""
    provider = provider_for(kms, key_arn)
    envelope = seal(provider, ORG, b"v", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, ORG, envelope, aad={**AAD, "monitor_id": "m2"})


@pytest.mark.parametrize(
    ("aad", "match"),
    [
        ({"purpose": "headers"}, "product"),
        ({"product": "flagvane", "purpose": "headers"}, "product"),
        ({"product": "watchlamp"}, "purpose"),
    ],
)
def test_seal_requires_this_product_and_a_purpose(
    kms: KMSClient, key_arn: str, aad: dict[str, str], match: str
) -> None:
    """The additional data must carry the provider's product and a purpose before KMS is called."""
    with pytest.raises(ValueError, match=match):
        seal(provider_for(kms, key_arn), ORG, b"v", aad=aad)


def test_tampered_wrapped_key_is_refused(kms: KMSClient, key_arn: str) -> None:
    """A changed KMS ciphertext blob is refused."""
    provider = provider_for(kms, key_arn)
    envelope = seal(provider, ORG, b"v", aad=AAD)
    blob = envelope.wrapped_key
    tampered = Envelope(
        key_id=envelope.key_id,
        wrapped_key=blob[:-1] + bytes([blob[-1] ^ 1]),
        nonce=envelope.nonce,
        ciphertext=envelope.ciphertext,
    )
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, ORG, tampered, aad=AAD)


def test_another_key_is_refused(kms: KMSClient, key_arn: str) -> None:
    """Decrypt is pinned to the key the envelope names."""
    provider = provider_for(kms, key_arn)
    envelope = seal(provider, ORG, b"v", aad=AAD)
    other_arn = kms.create_key()["KeyMetadata"]["Arn"]
    moved = Envelope(
        key_id=other_arn, wrapped_key=envelope.wrapped_key, nonce=envelope.nonce, ciphertext=envelope.ciphertext
    )
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, ORG, moved, aad=AAD)


def test_only_data_key_calls_with_the_full_context(key_arn: str, kms: KMSClient) -> None:
    """The provider calls only GenerateDataKey and Decrypt, on one key, with org, product and purpose."""
    calls: list[tuple[str, dict[str, object]]] = []

    class Recording:
        """Records each call before passing it to moto."""

        def generate_data_key(
            self, *, KeyId: str, NumberOfBytes: int, EncryptionContext: Mapping[str, str]
        ) -> Mapping[str, object]:
            """Record and forward GenerateDataKey."""
            calls.append(("GenerateDataKey", {"KeyId": KeyId, "EncryptionContext": dict(EncryptionContext)}))
            return kms.generate_data_key(KeyId=KeyId, NumberOfBytes=NumberOfBytes, EncryptionContext=EncryptionContext)

        def decrypt(
            self, *, CiphertextBlob: bytes, EncryptionContext: Mapping[str, str], KeyId: str
        ) -> Mapping[str, object]:
            """Record and forward Decrypt."""
            calls.append(("Decrypt", {"KeyId": KeyId, "EncryptionContext": dict(EncryptionContext)}))
            return kms.decrypt(CiphertextBlob=CiphertextBlob, EncryptionContext=EncryptionContext, KeyId=KeyId)

    provider = SharedKmsKeyProvider(product="watchlamp", env="test", key_id=key_arn, client=Recording())
    open_(provider, ORG, seal(provider, ORG, b"v", aad=AAD), aad=AAD)
    assert calls == [
        ("GenerateDataKey", {"KeyId": key_arn, "EncryptionContext": CONTEXT}),
        ("Decrypt", {"KeyId": key_arn, "EncryptionContext": CONTEXT}),
    ]


def test_transient_errors_propagate(key_arn: str) -> None:
    """Throttling is not reported as a refused envelope, so callers can retry it."""

    class Throttled:
        """A client whose Decrypt is throttled."""

        def generate_data_key(
            self, *, KeyId: str, NumberOfBytes: int, EncryptionContext: Mapping[str, str]
        ) -> Mapping[str, object]:
            """Return a fixed data key."""
            return {"Plaintext": bytes(32), "CiphertextBlob": b"blob", "KeyId": KeyId}

        def decrypt(
            self, *, CiphertextBlob: bytes, EncryptionContext: Mapping[str, str], KeyId: str
        ) -> Mapping[str, object]:
            """Raise a throttling error."""
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "Decrypt")

    provider = SharedKmsKeyProvider(product="watchlamp", env="test", key_id=key_arn, client=Throttled())
    envelope = seal(provider, ORG, b"v", aad=AAD)
    with pytest.raises(ClientError, match="ThrottlingException"):
        open_(provider, ORG, envelope, aad=AAD)


def test_malformed_kms_responses_are_refused(key_arn: str) -> None:
    """A response missing its fields raises rather than sealing with garbage."""

    class Empty:
        """A client that returns empty responses."""

        def generate_data_key(
            self, *, KeyId: str, NumberOfBytes: int, EncryptionContext: Mapping[str, str]
        ) -> Mapping[str, object]:
            """Return nothing useful."""
            return {}

        def decrypt(
            self, *, CiphertextBlob: bytes, EncryptionContext: Mapping[str, str], KeyId: str
        ) -> Mapping[str, object]:
            """Return nothing useful."""
            return {}

    provider = SharedKmsKeyProvider(product="watchlamp", env="test", key_id=key_arn, client=Empty())
    with pytest.raises(ValueError, match="GenerateDataKey"):
        provider.generate_data_key(ORG, CONTEXT)
    with pytest.raises(ValueError, match="Decrypt"):
        provider.unwrap(ORG, b"blob", key_arn, CONTEXT)


def test_builds_a_boto3_client_lazily(key_arn: str) -> None:
    """With no client passed, the provider builds one on first use in the given region."""
    provider = SharedKmsKeyProvider(product="watchlamp", env="test", key_id=key_arn, region_name=REGION)
    assert open_(provider, ORG, seal(provider, ORG, b"v", aad=AAD), aad=AAD) == b"v"
    assert provider.key_id == key_arn


def test_import_does_not_load_boto3() -> None:
    """Importing the provider module leaves boto3 unloaded until a client is needed."""
    result = subprocess.run(
        [sys.executable, "-c", "import sys, webbpulse.tenancy.kms; assert 'boto3' not in sys.modules"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("product", "env", "key_id", "match"),
    [("", "test", None, "product"), ("watchlamp", "", None, "env"), ("watchlamp", "test", "", "key id")],
)
def test_constructor_requires_its_bindings(product: str, env: str, key_id: str | None, match: str) -> None:
    """Product and env are required, and a key id, when given, must not be empty."""
    with pytest.raises(ValueError, match=match):
        SharedKmsKeyProvider(product=product, env=env, key_id=key_id)


def test_tenant_key_alias_is_the_plat_244_name() -> None:
    """The default key is the alias PLAT-244 creates per product and environment."""
    assert tenant_key_alias("watchlamp", "production") == "alias/watchlamp-production/tenant"
    with pytest.raises(ValueError, match="env"):
        tenant_key_alias("watchlamp", "")


def test_context_for_another_org_is_refused_before_kms(key_arn: str) -> None:
    """A context naming another org never reaches KMS."""

    class Unreachable:
        """A client that must not be called."""

        def generate_data_key(
            self, *, KeyId: str, NumberOfBytes: int, EncryptionContext: Mapping[str, str]
        ) -> Mapping[str, object]:
            """Fail the test."""
            raise AssertionError("GenerateDataKey")

        def decrypt(
            self, *, CiphertextBlob: bytes, EncryptionContext: Mapping[str, str], KeyId: str
        ) -> Mapping[str, object]:
            """Fail the test."""
            raise AssertionError("Decrypt")

    provider = SharedKmsKeyProvider(product="watchlamp", env="test", key_id=key_arn, client=Unreachable())
    with pytest.raises(ValueError, match="org_id"):
        provider.generate_data_key(OTHER_ORG, CONTEXT)
    with pytest.raises(ValueError, match="org_id"):
        provider.unwrap(OTHER_ORG, b"blob", key_arn, CONTEXT)


def test_core_kms_client_satisfies_the_provider_seam(kms: KMSClient, key_arn: str) -> None:
    """A client typed as the tenancy core's `KmsClient` can back the shared-key provider."""

    class CoreShaped:
        """A client shaped exactly like the core protocol, forwarding to moto."""

        def generate_data_key(self, **kwargs: Any) -> Mapping[str, Any]:
            """Forward GenerateDataKey."""
            return kms.generate_data_key(**kwargs)

        def decrypt(self, **kwargs: Any) -> Mapping[str, Any]:
            """Forward Decrypt."""
            return kms.decrypt(**kwargs)

        def create_key(self, **kwargs: Any) -> Mapping[str, Any]:
            """Refuse: the provider never creates keys."""
            raise AssertionError("create_key")

        def create_alias(self, **kwargs: Any) -> Mapping[str, Any]:
            """Refuse: the provider never creates aliases."""
            raise AssertionError("create_alias")

        def delete_alias(self, **kwargs: Any) -> Mapping[str, Any]:
            """Refuse: the provider never deletes aliases."""
            raise AssertionError("delete_alias")

        def describe_key(self, **kwargs: Any) -> Mapping[str, Any]:
            """Refuse: the provider never describes keys."""
            raise AssertionError("describe_key")

        def schedule_key_deletion(self, **kwargs: Any) -> Mapping[str, Any]:
            """Refuse: the provider never deletes keys."""
            raise AssertionError("schedule_key_deletion")

        def rotate_key_on_demand(self, **kwargs: Any) -> Mapping[str, Any]:
            """Refuse: the provider never rotates keys."""
            raise AssertionError("rotate_key_on_demand")

    core_client: KmsClient = CoreShaped()
    seam: DataKeyKmsClient = core_client
    provider = SharedKmsKeyProvider(product="watchlamp", env="test", key_id=key_arn, client=seam)
    assert open_(provider, ORG, seal(provider, ORG, b"v", aad=AAD), aad=AAD) == b"v"


def test_package_exports_the_envelope_api_beside_the_core() -> None:
    """`webbpulse.tenancy` exports the envelope API and keeps the core's exports."""
    import webbpulse.tenancy as tenancy
    from webbpulse.tenancy import core

    assert set(core.__all__) <= set(tenancy.__all__)
    assert {"KeyProvider", "Envelope", "seal", "open_", "SharedKmsKeyProvider"} <= set(tenancy.__all__)
    assert tenancy.SharedKmsKeyProvider is SharedKmsKeyProvider
