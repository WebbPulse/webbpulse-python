"""Tests for `StripeMeterEventGateway` against a fake Stripe transport; no request leaves the process."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import parse_qsl, urlsplit

import pytest
import stripe

from webbpulse.billing.metering import StripeMeterEventGateway, UnknownMeter

API_KEY = "rk_" + "test_" + "metering-key-value"
START = datetime(2026, 12, 9, tzinfo=UTC)
END = datetime(2026, 12, 10, tzinfo=UTC)


class FakeMeterApi(stripe.HTTPClient):
    """A Stripe transport answering meter events, meters and event summaries."""

    name: ClassVar[str] = "fake-meter-api"

    def __init__(self) -> None:
        """Start with one meter and no events."""
        super().__init__()
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.event_error: tuple[int, dict[str, Any]] | None = None

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str] | None,
        post_data: Any = None,
        *,
        _usage: list[str] | None = None,
    ) -> tuple[str, int, Mapping[str, str]]:
        """Answer one request the way Stripe would."""
        parts = urlsplit(url)
        fields = dict(parse_qsl(parts.query)) | dict(parse_qsl(post_data or ""))
        self.requests.append((method, parts.path, fields))
        status, body = self._answer(parts.path, fields)
        return json.dumps(body), status, {}

    def _answer(self, path: str, fields: dict[str, str]) -> tuple[int, dict[str, Any]]:
        """The status and body of one request."""
        if path == "/v1/billing/meter_events":
            if self.event_error is not None:
                return self.event_error
            return 200, {"object": "billing.meter_event", "identifier": fields["identifier"]}
        if path == "/v1/billing/meters":
            meter = {"id": "mtr_runs", "object": "billing.meter", "event_name": "tf_runs", "status": "active"}
            return 200, {"object": "list", "data": [meter], "has_more": False, "url": path}
        if path == "/v1/billing/meters/mtr_runs/event_summaries":
            data = [
                {"id": f"s{index}", "object": "billing.meter_event_summary", "aggregated_value": value}
                for index, value in enumerate((3.0, 4.0))
            ]
            return 200, {"object": "list", "data": data, "has_more": False, "url": path}
        return 404, {"error": {"type": "invalid_request_error", "message": f"No route {path}"}}


def gateway(api: FakeMeterApi) -> StripeMeterEventGateway:
    """A gateway over the fake transport with retries off."""
    return StripeMeterEventGateway(stripe.StripeClient(API_KEY, http_client=api, max_network_retries=0))


def test_send_posts_the_meter_event_with_identifier_and_timestamp() -> None:
    """The event carries the customer, a string value, the identifier and an epoch timestamp."""
    api = FakeMeterApi()
    gateway(api).send_meter_event(
        event_name="tf_runs", customer_id="cus_1", value=12, identifier="org:tf.runs:hour", timestamp=START
    )
    [(method, path, fields)] = api.requests
    assert (method, path) == ("post", "/v1/billing/meter_events")
    assert fields == {
        "event_name": "tf_runs",
        "payload[stripe_customer_id]": "cus_1",
        "payload[value]": "12",
        "identifier": "org:tf.runs:hour",
        "timestamp": str(int(START.timestamp())),
    }


def test_a_duplicate_identifier_is_not_an_error_but_others_are() -> None:
    """Stripe refusing a duplicate is success; any other refusal propagates."""
    api = FakeMeterApi()
    api.event_error = (400, {"error": {"type": "invalid_request_error", "code": "duplicate_meter_event"}})
    gateway(api).send_meter_event(event_name="tf_runs", customer_id="cus_1", value=1, identifier="i", timestamp=START)
    api.event_error = (400, {"error": {"type": "invalid_request_error", "code": "resource_missing"}})
    with pytest.raises(stripe.InvalidRequestError):
        gateway(api).send_meter_event(
            event_name="tf_runs", customer_id="cus_1", value=1, identifier="i", timestamp=START
        )


def test_totals_sum_event_summaries_and_cache_the_meter_id() -> None:
    """The meter id is looked up once by event name and the summaries are summed."""
    api = FakeMeterApi()
    meters = gateway(api)
    assert meters.meter_event_total(event_name="tf_runs", customer_id="cus_1", start=START, end=END) == 7
    assert meters.meter_event_total(event_name="tf_runs", customer_id="cus_1", start=START, end=END) == 7
    paths = [path for _, path, _ in api.requests]
    assert paths.count("/v1/billing/meters") == 1
    summary_fields = api.requests[-1][2]
    assert summary_fields["customer"] == "cus_1"
    assert summary_fields["start_time"] == str(int(START.timestamp()))
    assert summary_fields["end_time"] == str(int(END.timestamp()))
    with pytest.raises(UnknownMeter):
        meters.meter_event_total(event_name="tf_nope", customer_id="cus_1", start=START, end=END)
