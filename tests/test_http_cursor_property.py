"""Property tests for the signed page cursor in `webbpulse.http`.

A cursor is state the server hands a client and must trust again when it comes back, so
the codec is held to its contract across generated states: any JSON object survives the
round trip, the encoding is deterministic, and a cursor that was edited, or that was
signed under a different key, is refused with `InvalidCursor`.
"""

from __future__ import annotations

import base64
from typing import Any

import pytest
from hypothesis import assume, example, given
from hypothesis import strategies as st

from webbpulse.http import InvalidCursor, decode_cursor, encode_cursor

pytestmark = pytest.mark.property

json_values: st.SearchStrategy[Any] = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | st.text(max_size=20),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=10), children, max_size=4),
    max_leaves=12,
)
states = st.dictionaries(st.text(max_size=10), json_values, max_size=5)
signing_keys = st.binary(min_size=1, max_size=48)


def _raw(cursor: str) -> bytes:
    """Decode a cursor's unpadded urlsafe base64 into the signed bytes it carries.

    Args:
        cursor: A cursor from `encode_cursor`.

    Returns:
        The payload, separator and signature bytes.
    """
    return base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))


def _cursor(raw: bytes) -> str:
    """Encode signed bytes as a cursor, unpadded urlsafe base64 like `encode_cursor`.

    Args:
        raw: The payload, separator and signature bytes.

    Returns:
        The cursor string.
    """
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


@pytest.mark.xfail(
    strict=True,
    raises=InvalidCursor,
    reason="PLAT-452: decode_cursor splits on the last '.', which a signature byte can be",
)
@given(state=states, key=signing_keys)
@example(state={}, key=b"\x01=")
def test_a_cursor_round_trips_its_state(state: dict[str, Any], key: bytes) -> None:
    """Decoding a cursor under its own key returns the state it was built from.

    Args:
        state: A JSON object.
        key: The signing key.
    """
    cursor = encode_cursor(state, key)

    assert decode_cursor(cursor, key) == state
    assert encode_cursor(state, key) == cursor


@given(state=states, key=signing_keys, other=signing_keys)
def test_a_cursor_signed_under_another_key_is_refused(state: dict[str, Any], key: bytes, other: bytes) -> None:
    """A cursor cannot be replayed against a service holding a different key.

    Args:
        state: A JSON object.
        key: The key the cursor is signed under.
        other: The key the cursor is presented to.
    """
    assume(key != other)
    cursor = encode_cursor(state, key)

    with pytest.raises(InvalidCursor):
        decode_cursor(cursor, other)


@given(state=states, key=signing_keys, data=st.data())
def test_an_edited_cursor_is_refused(state: dict[str, Any], key: bytes, data: st.DataObject) -> None:
    """Changing any byte a cursor carries makes it fail the signature check.

    Args:
        state: A JSON object.
        key: The signing key.
        data: Draws which byte to change and what to change it to.
    """
    raw = bytearray(_raw(encode_cursor(state, key)))
    index = data.draw(st.integers(min_value=0, max_value=len(raw) - 1), label="index")
    flip = data.draw(st.integers(min_value=1, max_value=255), label="flip")
    raw[index] ^= flip

    with pytest.raises(InvalidCursor):
        decode_cursor(_cursor(bytes(raw)), key)


@given(cursor=st.text(max_size=200), key=signing_keys)
def test_an_arbitrary_string_is_refused(cursor: str, key: bytes) -> None:
    """No string a client invents is accepted as a cursor, and none raises another error.

    Args:
        cursor: An arbitrary string presented as a cursor.
        key: The signing key.
    """
    with pytest.raises(InvalidCursor):
        decode_cursor(cursor, key)
