"""Multi-tenancy: the org model, roles and org-scoped storage shared by every product.

`webbpulse.tenancy.core` is the pure, vendorable core and is what this package exports.
`webbpulse.tenancy.store` holds the DynamoDB adapters (the `dynamodb` extra) and
`webbpulse.tenancy.fastapi` the request dependencies (the `fastapi` extra); import them
directly so the core stays free of either.
"""

from webbpulse.tenancy.core import *  # noqa: F403
from webbpulse.tenancy.core import __all__ as __all__
