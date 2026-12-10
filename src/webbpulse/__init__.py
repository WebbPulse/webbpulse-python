"""Shared infrastructure code for WebbPulse FastAPI services on AWS Lambda.

No module runs AWS calls at import time. Install only what a service needs through the
extras: `fastapi`, `dynamodb`, `otel`, `security`, `testing`.

Under pytest, importing the package registers `webbpulse.e2e` and `webbpulse.testing` for
assertion rewriting, so a product conftest may import from either before it lists them in
`pytest_plugins`. Outside pytest the package never imports pytest.
"""

import sys

from webbpulse._version import __version__

__all__ = ["__version__"]

_ASSERT_REWRITE_MODULES = ("webbpulse.e2e", "webbpulse.testing")


def _register_assert_rewrite() -> None:
    """Mark the shared pytest plugins for assertion rewriting when pytest is running.

    pytest only rewrites a module it has been told about before the module is first
    imported, and a consumer conftest imports `webbpulse.e2e` before its `pytest_plugins`
    line is read. The parent package is always imported first, so registering here comes
    early enough. pytest is imported only if it is already loaded, so a Lambda importing
    the package pays nothing.
    """
    if "pytest" not in sys.modules:
        return
    import pytest

    pytest.register_assert_rewrite(*_ASSERT_REWRITE_MODULES)


_register_assert_rewrite()
