"""Property tests for the start-key cursor codec in `webbpulse.dynamodb`.

A start key crosses the wire as an opaque token and comes back from an untrusted client,
so the codec is held to three invariants across generated keys: every key survives the
round trip with its types intact, a token minted under one scope is refused under any
other, and no string a client can send raises anything but `InvalidStartKey`.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from webbpulse.dynamodb import InvalidStartKey, decode_start_key, encode_start_key

pytestmark = pytest.mark.property

URL_SAFE = re.compile(r"\A[A-Za-z0-9_-]+\Z")

key_values: st.SearchStrategy[Any] = st.one_of(
    st.text(max_size=60),
    st.integers(min_value=-(10**30), max_value=10**30),
    st.decimals(allow_nan=False, allow_infinity=False, places=None),
    st.binary(max_size=60),
)
start_keys = st.dictionaries(st.text(min_size=1, max_size=20), key_values, min_size=1, max_size=4)
scopes = st.one_of(st.none(), st.text(max_size=40))


@given(key=start_keys, scope=scopes)
def test_a_start_key_survives_the_round_trip(key: dict[str, Any], scope: str | None) -> None:
    """Decoding an encoded key under its own scope gives back an equal key of the same kinds.

    Strings stay strings, numbers come back as `Decimal` and binaries as `bytes`.

    Args:
        key: A `LastEvaluatedKey` of one to four attributes.
        scope: The read the key was minted for, or none.
    """
    token = encode_start_key(key, scope=scope)
    assert token is not None
    assert URL_SAFE.fullmatch(token)

    decoded = decode_start_key(token, scope=scope)

    assert decoded == key
    assert decoded is not None
    for name, value in key.items():
        if isinstance(value, str):
            assert isinstance(decoded[name], str)
        elif isinstance(value, bytes):
            assert isinstance(decoded[name], bytes)
        else:
            assert isinstance(decoded[name], Decimal)


@given(key=start_keys, scope=scopes, other=scopes)
def test_a_start_key_is_refused_under_another_scope(key: dict[str, Any], scope: str | None, other: str | None) -> None:
    """A token minted for one read cannot be resumed against a different one.

    Args:
        key: A `LastEvaluatedKey` of one to four attributes.
        scope: The scope the token is minted under.
        other: The scope the token is presented under.
    """
    assume(scope != other)
    token = encode_start_key(key, scope=scope)

    with pytest.raises(InvalidStartKey):
        decode_start_key(token, scope=other)


@given(token=st.text(max_size=200), scope=scopes)
def test_an_arbitrary_token_decodes_or_raises_invalid_start_key(token: str, scope: str | None) -> None:
    """No client-supplied string escapes the typed error the API maps to a 400.

    Args:
        token: An arbitrary string presented as a cursor.
        scope: The scope the read expects.
    """
    try:
        decoded = decode_start_key(token, scope=scope)
    except InvalidStartKey:
        return

    assert decoded is None or 0 < len(decoded) <= 4
