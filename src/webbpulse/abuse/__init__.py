"""Abuse detection and org suspension for multi-tenant products.

`webbpulse.abuse.core` holds the signals, verdicts, the `Detector` protocol and the built-in
sign-up velocity and webhook flood detectors. `webbpulse.abuse.suspension` holds
`SuspensionService`, the one path that suspends or unsuspends an org with an audit event and
an alarm metric. Both are exported here. `webbpulse.abuse.fastapi` holds the operator routes
(the `fastapi` extra); import it directly so this package stays free of FastAPI.
"""

from webbpulse.abuse.core import *  # noqa: F403
from webbpulse.abuse.core import __all__ as _core_all
from webbpulse.abuse.suspension import *  # noqa: F403
from webbpulse.abuse.suspension import __all__ as _suspension_all

__all__ = [*_core_all, *_suspension_all]
