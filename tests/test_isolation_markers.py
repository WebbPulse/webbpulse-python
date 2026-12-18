"""Tests for the pytest-free route markers in `webbpulse.isolation_markers`."""

from __future__ import annotations

import importlib
import sys

import pytest

import webbpulse.e2e.isolation as kit
from webbpulse.isolation_markers import ISOLATION_MARKER, isolation_exempt, isolation_public

MARKERS_MODULE = "webbpulse.isolation_markers"


def test_the_markers_import_with_pytest_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    """A route module in an image without pytest can import and call the markers."""
    monkeypatch.setitem(sys.modules, "pytest", None)
    monkeypatch.delitem(sys.modules, MARKERS_MODULE)
    with pytest.raises(ImportError):
        importlib.import_module("pytest")
    markers = importlib.import_module(MARKERS_MODULE)
    assert markers.isolation_public() == {"x-webbpulse-isolation": {"public": True}}
    assert markers.isolation_exempt("  SCIM bearer token ") == {
        "x-webbpulse-isolation": {"exempt": "SCIM bearer token"}
    }


def test_the_isolation_kit_still_exports_the_markers() -> None:
    """`webbpulse.e2e.isolation` re-exports the same marker helpers and key."""
    assert kit.ISOLATION_MARKER == ISOLATION_MARKER
    assert kit.isolation_public is isolation_public
    assert kit.isolation_exempt is isolation_exempt
    assert {"ISOLATION_MARKER", "isolation_public", "isolation_exempt", "JsonValue"} <= set(kit.__all__)


def test_an_exemption_needs_a_reason() -> None:
    """A blank reason is refused."""
    with pytest.raises(ValueError, match="needs a reason"):
        isolation_exempt("   ")
