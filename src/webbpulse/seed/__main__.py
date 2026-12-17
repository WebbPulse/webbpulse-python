"""`python -m webbpulse.seed --profile module:obj [--dry-run] [--report PATH]`.

Exit codes: `EXIT_OK` (0) on success, a no-op and a dry run included; `EXIT_REFUSED` (2)
when the production guard refuses; `EXIT_FAILED` (1) for anything else, argument errors
included. One summary line always goes to stderr. `--report PATH` also writes the Markdown
report there; nothing is written to `GITHUB_STEP_SUMMARY`.
"""

from __future__ import annotations

import sys
from typing import IO, TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Sequence

PROG: Final = "python -m webbpulse.seed"

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_REFUSED: Final = 2


def main(argv: Sequence[str] | None = None, *, stderr: IO[str] | None = None) -> int:
    """Run the CLI and return its exit code.

    Args:
        argv: The arguments, or `None` for `sys.argv[1:]`.
        stderr: Where the summary and diagnostics go, or `None` for `sys.stderr`.

    Returns:
        One of the `EXIT_*` codes.
    """
    raise NotImplementedError


if __name__ == "__main__":
    sys.exit(main())
