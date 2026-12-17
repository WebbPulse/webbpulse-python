"""A `requests` session that SigV4-signs OTLP/HTTP exports for the X-Ray OTLP endpoint.

Imported lazily by `webbpulse.otel` only when an X-Ray endpoint is configured, so a process
that never exports to X-Ray never loads `requests` or botocore's signer. It replaces the
`AwsAuthSession` from `aws-opentelemetry-distro`, whose hard dependency on the OTLP/gRPC
exporter put about 40 MB of `grpcio` into every Lambda zip built with the `aws-otel` extra.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Final, Protocol

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import BotoCoreError

if TYPE_CHECKING:
    from botocore.credentials import ReadOnlyCredentials

_log = logging.getLogger("webbpulse.otel")

XRAY_SIGNING_SERVICE: Final = "xray"
"""The SigV4 service name the X-Ray OTLP endpoint verifies signatures against."""

_OTLP_CONTENT_TYPE: Final = "application/x-protobuf"


class SigningCredentials(Protocol):
    """A source of credentials that hands one consistent snapshot to each signature."""

    def get_frozen_credentials(self) -> ReadOnlyCredentials:
        """The access key id, secret and session token to sign one request with."""
        ...


class SigV4Session(requests.Session):
    """A `requests` session that adds a SigV4 `Authorization` header to every request.

    The OTLP/HTTP span exporter sends each batch through this session's `request`. The body
    and content type are signed; the exporter's other headers ride along unsigned, which the
    endpoint accepts. A request that cannot be signed is logged and sent unsigned, so the
    endpoint's 403 reaches the exporter's own failure path instead of raising into it.

    Attributes:
        region: the region the signature is scoped to.
        service: the SigV4 service name, `xray` for the X-Ray OTLP endpoint.
    """

    def __init__(
        self,
        credentials: SigningCredentials,
        region: str,
        service: str = XRAY_SIGNING_SERVICE,
    ) -> None:
        """Hold the credentials, region and service every request is signed with.

        Args:
            credentials: read once per signature; pass an object that resolves fresh
                values itself, since this session never caches them.
            region: the signing region, normally taken from the endpoint host.
            service: the signing service name.
        """
        super().__init__()
        self._credentials = credentials
        self.region: str = region
        self.service: str = service

    def request(  # type: ignore[override]
        self,
        method: str | bytes,
        url: str | bytes,
        **kwargs: Any,
    ) -> requests.Response:
        """Sign the request with SigV4, then send it through the plain `requests` session.

        Each signature reads one frozen snapshot of the credentials, so the access key id in
        `Credential=` always matches the secret the signing key was derived from.

        Args:
            method: the HTTP method.
            url: the endpoint URL.
            **kwargs: passed through to `requests.Session.request`. `data`, the serialized
                OTLP body, is covered by the signature; `headers` is copied, never mutated.

        Returns:
            The endpoint's response.
        """
        method_name = method.decode() if isinstance(method, bytes) else method
        url_text = url.decode() if isinstance(url, bytes) else url
        merged: dict[str, str] = dict(kwargs.pop("headers", None) or {})
        content_type = merged.get("Content-Type", _OTLP_CONTENT_TYPE)
        unsigned = AWSRequest(
            method=method_name,
            url=url_text,
            data=kwargs.get("data"),
            headers={"Content-Type": content_type},
        )
        try:
            frozen = self._credentials.get_frozen_credentials()
            SigV4Auth(frozen, self.service, self.region).add_auth(unsigned)
        except BotoCoreError as error:
            _log.exception("Could not SigV4-sign the span export; sending it unsigned.", extra={"error": str(error)})
        else:
            merged.update(dict(unsigned.headers.items()))
        return super().request(method_name, url_text, headers=merged, **kwargs)
