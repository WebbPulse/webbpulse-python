"""How the plugin keeps live credentials out of the failure reports pytest writes.

pytest's long traceback prints the arguments of the outermost and innermost frames, and
`--showlocals` prints every local. In this suite those are passwords, admin tokens and the
gate header, and the report goes to a public CI log and to a junit file nothing masks.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    import pytest

__all__ = ["withhold_frame_values"]

VALUE_PRINTING_STYLES: Final[frozenset[str]] = frozenset({"auto", "long"})
VALUE_FREE_STYLE: Final[str] = "short"


def withhold_frame_values(config: pytest.Config) -> None:
    """Make every traceback this run reports leave out argument and local values.

    `auto` and `long` become `short`. `--showlocals` is turned off because `short` honours
    it, and `--full-trace` because it forces `long`. Styles that print no values are kept.

    Args:
        config: The pytest config, changed in place.
    """
    if config.option.tbstyle in VALUE_PRINTING_STYLES:
        config.option.tbstyle = VALUE_FREE_STYLE
    config.option.showlocals = False
    config.option.fulltrace = False
