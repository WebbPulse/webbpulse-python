"""Tests for `webbpulse.tenancy.sealed`, the vendorable org-bound envelope core.

The pinned vectors fix the Envelope v1 encoding and its additional-data format. Omnissiah
vendors this module and must read the same bytes, so a change that breaks a vector is a
wire-format break, not a test to update.
"""

from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path

import pytest

from webbpulse.tenancy import sealed
from webbpulse.tenancy.sealed import (
    DATA_KEY_BYTES,
    DataKey,
    Envelope,
    EnvelopeOpenFailed,
    InvalidEnvelope,
    KeyProvider,
    LocalKeyProvider,
    canonical_json,
    encryption_context,
    envelope_aad,
    envelope_context,
    open_,
    seal,
)

ORG = "01M9CSTD79807C31CYYGK897N9"
OTHER_ORG = "01M9CXXND7YSGM5B902176N6F0"
AAD = {"product": "watchlamp", "purpose": "monitor_headers", "table": "monitors"}
CONTEXT = {**AAD, "org_id": ORG}

VECTOR_KEY = bytes(range(32))
"""The fixed wrapping key the sealed vector was made with."""

VECTOR_PLAINTEXT = b"x-api-key: s3cret"
VECTOR_SEALED = (
    "v1.bG9jYWw.6Onq6-zt7u_w8fLzbMOitqCCZ6Xem8XxUrjblxM7WapVbq6yyHzUUt_D4eu-CjN5B2m1I1cTEMmZtQhn"
    ".9PX29_j5-vv8_f7_.E9KQ-FhJhsE4L8mp_iUwak2PH-UQQDXbNUofVhPevItB"
)
"""`VECTOR_PLAINTEXT` sealed for `ORG` with `AAD` under a `LocalKeyProvider(VECTOR_KEY)`."""

VECTOR_ENVELOPE = Envelope(
    key_id="arn:aws:kms:us-east-1:111122223333:key/k",
    wrapped_key=bytes(range(40)),
    nonce=bytes(range(12)),
    ciphertext=bytes(range(100, 132)),
)
VECTOR_ENCODED = (
    "v1.YXJuOmF3czprbXM6dXMtZWFzdC0xOjExMTEyMjIyMzMzMzprZXkvaw"
    ".AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJw"
    ".AAECAwQFBgcICQoL"
    ".ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM"
)


@pytest.fixture
def provider() -> LocalKeyProvider:
    """A local provider around a fresh random key."""
    return LocalKeyProvider.random()


def test_round_trip(provider: LocalKeyProvider) -> None:
    """A sealed value opens for the same org and additional data."""
    envelope = seal(provider, ORG, b"token", aad=AAD)
    assert open_(provider, ORG, envelope, aad=AAD) == b"token"


def test_round_trip_through_the_attribute(provider: LocalKeyProvider) -> None:
    """A value survives encoding to one string attribute and back."""
    attribute = seal(provider, ORG, b"token", aad=AAD).to_attribute()
    assert open_(provider, ORG, Envelope.from_attribute(attribute), aad=AAD) == b"token"


def test_each_seal_uses_a_fresh_data_key_and_nonce(provider: LocalKeyProvider) -> None:
    """Sealing the same value twice gives two different envelopes."""
    first = seal(provider, ORG, b"token", aad=AAD)
    second = seal(provider, ORG, b"token", aad=AAD)
    assert first.wrapped_key != second.wrapped_key
    assert first.nonce != second.nonce


def test_another_org_cannot_open(provider: LocalKeyProvider) -> None:
    """An envelope moved to another org's row does not open."""
    envelope = seal(provider, ORG, b"token", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, OTHER_ORG, envelope, aad=AAD)


@pytest.mark.parametrize(
    "aad",
    [{"table": "monitors", "field": "body"}, {"table": "monitors"}, {**AAD, "extra": "x"}, {}],
)
def test_other_additional_data_cannot_open(provider: LocalKeyProvider, aad: dict[str, str]) -> None:
    """Changed, missing or extra additional data refuses the envelope."""
    envelope = seal(provider, ORG, b"token", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, ORG, envelope, aad=aad)


def test_org_binding_holds_even_when_the_wrap_is_org_blind() -> None:
    """The ciphertext itself binds the org, whatever the provider does."""

    class OrgBlind:
        """A provider that ignores the org, to isolate the GCM additional data."""

        def __init__(self) -> None:
            """Hold one data key."""
            self.key = bytes(DATA_KEY_BYTES)

        def generate_data_key(self, org_id: str, context: Mapping[str, str]) -> DataKey:
            """Return the one data key."""
            return DataKey(plaintext=self.key, wrapped=b"w", key_id="blind")

        def unwrap(self, org_id: str, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
            """Return the one data key."""
            return self.key

    blind: KeyProvider = OrgBlind()
    envelope = seal(blind, ORG, b"token", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(blind, OTHER_ORG, envelope, aad=AAD)


def _flip(raw: bytes) -> bytes:
    """Flip the lowest bit of the first byte."""
    return bytes([raw[0] ^ 1]) + raw[1:]


@pytest.mark.parametrize(
    "tamper",
    [
        lambda e: replace(e, wrapped_key=_flip(e.wrapped_key)),
        lambda e: replace(e, nonce=_flip(e.nonce)),
        lambda e: replace(e, ciphertext=_flip(e.ciphertext)),
        lambda e: replace(e, ciphertext=e.ciphertext[:-1] + bytes([e.ciphertext[-1] ^ 1])),
    ],
    ids=["wrapped_key", "nonce", "ciphertext", "tag"],
)
def test_tampering_is_refused(provider: LocalKeyProvider, tamper: Callable[[Envelope], Envelope]) -> None:
    """Flipping one bit of any stored part refuses the envelope."""
    envelope = seal(provider, ORG, b"token", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, ORG, tamper(envelope), aad=AAD)


def test_another_key_id_is_refused(provider: LocalKeyProvider) -> None:
    """An envelope naming another wrapping key does not open."""
    envelope = seal(provider, ORG, b"token", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, ORG, replace(envelope, key_id="other"), aad=AAD)


def test_another_local_key_cannot_open(provider: LocalKeyProvider) -> None:
    """A provider with a different key refuses the wrapped data key."""
    envelope = seal(provider, ORG, b"token", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(LocalKeyProvider.random(), ORG, envelope, aad=AAD)


def test_a_truncated_wrapped_key_is_refused(provider: LocalKeyProvider) -> None:
    """A wrapped key too short to hold a nonce and tag is refused."""
    envelope = seal(provider, ORG, b"token", aad=AAD)
    with pytest.raises(EnvelopeOpenFailed):
        open_(provider, ORG, replace(envelope, wrapped_key=b"short"), aad=AAD)


def test_aad_may_not_set_org_id(provider: LocalKeyProvider) -> None:
    """The org comes from the caller's argument, never from the additional data."""
    with pytest.raises(ValueError, match="org_id"):
        seal(provider, ORG, b"token", aad={"org_id": OTHER_ORG})


def test_empty_org_is_refused(provider: LocalKeyProvider) -> None:
    """Every seal and open names an org."""
    with pytest.raises(ValueError, match="org_id"):
        seal(provider, "", b"token", aad=AAD)
    envelope = seal(provider, ORG, b"token", aad=AAD)
    with pytest.raises(ValueError, match="org_id"):
        open_(provider, "", envelope, aad=AAD)


def test_a_wrong_length_data_key_is_refused() -> None:
    """A provider that issues a non-AES-256 key cannot seal or open."""

    class Short:
        """A provider issuing a 16-byte key."""

        def generate_data_key(self, org_id: str, context: Mapping[str, str]) -> DataKey:
            """Return a short data key."""
            return DataKey(plaintext=bytes(16), wrapped=b"w", key_id="short")

        def unwrap(self, org_id: str, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
            """Return a short data key."""
            return bytes(16)

    with pytest.raises(ValueError, match="32"):
        seal(Short(), ORG, b"token", aad=AAD)
    envelope = Envelope(key_id="short", wrapped_key=b"w", nonce=bytes(12), ciphertext=bytes(16))
    with pytest.raises(EnvelopeOpenFailed):
        open_(Short(), ORG, envelope, aad=AAD)


def test_data_key_repr_hides_the_plaintext() -> None:
    """A logged data key never shows its plaintext."""
    key = DataKey(plaintext=b"\x07" * DATA_KEY_BYTES, wrapped=b"w", key_id="k")
    assert "plaintext" not in repr(key)
    assert repr(b"\x07" * DATA_KEY_BYTES) not in repr(key)


def test_local_provider_rejects_bad_keys() -> None:
    """The local provider needs a 32-byte key and a key id."""
    with pytest.raises(ValueError, match="32-byte"):
        LocalKeyProvider(bytes(16))
    with pytest.raises(ValueError, match="key id"):
        LocalKeyProvider(bytes(32), key_id="")


def test_local_provider_stamps_its_key_id() -> None:
    """Data keys carry the provider's key id."""
    provider = LocalKeyProvider.random(key_id="dev")
    assert provider.key_id == "dev"
    assert provider.generate_data_key(ORG, CONTEXT).key_id == "dev"


def test_local_wrap_binds_the_whole_context() -> None:
    """A wrapped key issued for one purpose does not unwrap for another, nor for a context naming another org."""
    provider = LocalKeyProvider.random()
    data_key = provider.generate_data_key(ORG, CONTEXT)
    assert provider.unwrap(ORG, data_key.wrapped, data_key.key_id, CONTEXT) == data_key.plaintext
    with pytest.raises(EnvelopeOpenFailed):
        provider.unwrap(ORG, data_key.wrapped, data_key.key_id, {**CONTEXT, "purpose": "linear_token"})
    with pytest.raises(ValueError, match="org_id"):
        provider.generate_data_key(OTHER_ORG, CONTEXT)
    with pytest.raises(ValueError, match="org_id"):
        provider.unwrap(OTHER_ORG, data_key.wrapped, data_key.key_id, CONTEXT)


def test_local_wrap_is_the_sealed_secret_v1_wk_format() -> None:
    """The wrapped key is nonce, GCM ciphertext and tag under the wrapping key, with the canonical context as AAD."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    data_key = LocalKeyProvider(VECTOR_KEY).generate_data_key(ORG, CONTEXT)
    assert len(data_key.wrapped) == 12 + DATA_KEY_BYTES + 16
    nonce, body = data_key.wrapped[:12], data_key.wrapped[12:]
    assert AESGCM(VECTOR_KEY).decrypt(nonce, body, canonical_json(CONTEXT)) == data_key.plaintext


def test_a_kek_backed_local_provider_fits_the_pooled_design() -> None:
    """Built around an org's unwrapped KEK, the local provider stamps the KEK id and only that KEK opens."""
    kid = f"kek/{ORG}/1"
    kek = LocalKeyProvider(bytes(range(32, 64)), key_id=kid)
    envelope = seal(kek, ORG, b"token", aad=AAD)
    assert envelope.key_id == kid
    assert open_(LocalKeyProvider(bytes(range(32, 64)), key_id=kid), ORG, envelope, aad=AAD) == b"token"
    with pytest.raises(EnvelopeOpenFailed):
        open_(LocalKeyProvider(bytes(range(32, 64)), key_id=f"kek/{ORG}/2"), ORG, envelope, aad=AAD)


def test_encryption_context_is_the_plat_241_shape() -> None:
    """The context is exactly org, product and purpose, all required."""
    assert encryption_context(ORG, product="watchlamp", purpose="monitor_headers") == {
        "org_id": ORG,
        "product": "watchlamp",
        "purpose": "monitor_headers",
    }
    for org_id, product, purpose in (("", "p", "x"), (ORG, "", "x"), (ORG, "p", "")):
        with pytest.raises(ValueError, match="non-empty"):
            encryption_context(org_id, product=product, purpose=purpose)


def test_envelope_context_adds_the_org() -> None:
    """The envelope's context is the additional data with the org added, and the AAD is its canonical JSON."""
    assert envelope_context(ORG, AAD) == CONTEXT
    assert envelope_aad(ORG, AAD) == canonical_json(CONTEXT)


def test_vector_opens() -> None:
    """The pinned sealed vector still opens to its plaintext."""
    envelope = Envelope.from_attribute(VECTOR_SEALED)
    assert open_(LocalKeyProvider(VECTOR_KEY), ORG, envelope, aad=AAD) == VECTOR_PLAINTEXT


def test_vector_encoding_is_pinned() -> None:
    """The v1 encoding of fixed fields is byte for byte the pinned string, both ways."""
    assert VECTOR_ENVELOPE.to_attribute() == VECTOR_ENCODED
    assert Envelope.from_attribute(VECTOR_ENCODED) == VECTOR_ENVELOPE


def test_additional_data_format_is_pinned() -> None:
    """The GCM additional data is canonical JSON with org_id added, non-ASCII kept as UTF-8."""
    assert envelope_aad(ORG, {"table": "monitors", "field": "headers", "ü": "é"}) == (
        '{"field":"headers","org_id":"01M9CSTD79807C31CYYGK897N9","table":"monitors","ü":"é"}'.encode()
    )


@pytest.mark.parametrize(
    "value",
    [
        "",
        "v2" + VECTOR_ENCODED[2:],
        VECTOR_ENCODED + ".extra",
        VECTOR_ENCODED.rsplit(".", 1)[0],
        VECTOR_ENCODED.replace("-", "+"),
        VECTOR_ENCODED + "=",
        "v1..AAAA.AAECAwQFBgcICQoL.ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM",
        "v1.a2V5.AAAA.AAECAwQF.ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM",
        "v1.a2V5.AAAA.AAECAwQFBgcICQoL.ZGVm",
        "v1._w.AAAA.AAECAwQFBgcICQoL.ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM",
        "v1.a2V5.AAAB.AAECAwQFBgcICQoL.ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoN",
    ],
)
def test_malformed_attributes_are_refused(value: str) -> None:
    """Unknown versions, wrong part counts, non-canonical base64 and bad lengths are refused."""
    with pytest.raises(InvalidEnvelope):
        Envelope.from_attribute(value)


def test_unknown_version_is_refused_at_construction() -> None:
    """No envelope of an unknown version can be built."""
    with pytest.raises(InvalidEnvelope, match="version"):
        replace(VECTOR_ENVELOPE, version=2)


def test_core_imports_only_stdlib_pydantic_and_cryptography() -> None:
    """Every import in the vendored core is stdlib, pydantic or cryptography."""
    source = Path(sealed.__file__).read_text(encoding="utf-8")
    allowed = set(sys.stdlib_module_names) | {"__future__", "pydantic", "cryptography"}
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "the vendored core must not use relative imports"
            assert node.module is not None
            imported.add(node.module.split(".")[0])
    assert imported <= allowed, f"non-vendorable imports: {sorted(imported - allowed)}"


def test_core_runs_as_a_standalone_copy(tmp_path: Path) -> None:
    """A verbatim copy outside the package seals and opens with webbpulse unimportable."""
    copy = tmp_path / "vendored_sealed.py"
    copy.write_text(Path(sealed.__file__).read_text(encoding="utf-8"), encoding="utf-8")
    script = (
        "import sys\n"
        "sys.modules['webbpulse'] = None\n"
        "import vendored_sealed as s\n"
        "p = s.LocalKeyProvider(bytes(range(32)))\n"
        f"e = s.Envelope.from_attribute({VECTOR_SEALED!r})\n"
        f"assert s.open_(p, {ORG!r}, e, aad={AAD!r}) == {VECTOR_PLAINTEXT!r}\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(tmp_path)!r})\n{script}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert importlib.util.find_spec("webbpulse.tenancy.sealed") is not None
