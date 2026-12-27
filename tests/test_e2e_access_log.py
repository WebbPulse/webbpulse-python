"""Tests for parsing access log entries and finding one by request id.

The routeKey in the access log is the whole verification: a 200 proves something answered,
and only the log entry says which route matched. Delivery lags, so the lookup waits within a
budget and reports a miss as a miss rather than as a routing failure.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from webbpulse.e2e import runwide
from webbpulse.e2e.access_log import (
    FILTER_PATTERN_MAX_CHARS,
    LOOKBACK_MILLISECONDS,
    MAX_FALLBACK_READS,
    WINDOW_MARGIN_MILLISECONDS,
    AccessLogLookup,
    logs_client,
    logs_client_config,
    parse_entry,
)
from webbpulse.e2e.client import RequestRecord

REGION = "us-west-2"
LOG_GROUP = "/aws/apigateway/example-staging-api"


def pattern_ids(kwargs: dict[str, Any]) -> set[str] | None:
    """The request ids a `filterPattern` names, or None for an unfiltered read."""
    pattern = str(kwargs.get("filterPattern", ""))
    return set(re.findall(r'"([^"]+)"', pattern)) if pattern else None


def line(**overrides: Any) -> str:
    """One access log message in the JSON format the stage's access log format sets."""
    payload = {
        "requestId": "req-1",
        "routeKey": "POST /api/build-lists",
        "path": "/api/build-lists",
        "httpMethod": "POST",
        "status": "201",
        "integrationStatus": "201",
        "integrationErrorMessage": "",
    }
    payload.update({key: value for key, value in overrides.items()})
    return json.dumps(payload)


class Clock:
    """A monotonic clock a test drives by hand, with a sleeper that advances it."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0

    def __call__(self) -> float:
        """The current time."""
        return self.now

    def sleep(self, seconds: float) -> None:
        """Advance the clock instead of waiting."""
        self.now += seconds


class FakeLogs:
    """A CloudWatch Logs stand-in that hands back scripted pages of events."""

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        """Hold one response per `filter_log_events` call, repeating the last."""
        self.responses = responses
        self.calls: list[dict[str, Any]] = []

    def filter_log_events(self, **kwargs: Any) -> dict[str, Any]:
        """Return the next scripted response, recording the call."""
        self.calls.append(kwargs)
        index = min(len(self.calls) - 1, len(self.responses) - 1)
        return self.responses[index]


class TestParseEntry:
    """Tests for reading one access log line."""

    def test_reads_the_fields_the_assertions_use(self) -> None:
        """The request id, route key, path, method and statuses all land."""
        entry = parse_entry(line())
        assert entry is not None
        assert entry.request_id == "req-1"
        assert entry.route_key == "POST /api/build-lists"
        assert entry.path == "/api/build-lists"
        assert entry.method == "POST"
        assert entry.status == 201
        assert entry.integration_status == 201

    def test_an_explicit_route_key_counts_as_matched(self) -> None:
        """A declared route key means the gateway matched a route rather than answering itself."""
        entry = parse_entry(line())
        assert entry is not None
        assert entry.matched_a_route

    def test_the_default_route_key_does_not_count_as_matched(self) -> None:
        """`$default` is the gateway answering, which is the fall-through the cut must not hit."""
        entry = parse_entry(line(routeKey="$default"))
        assert entry is not None
        assert not entry.matched_a_route

    def test_a_catch_all_route_key_is_still_reported_verbatim(self) -> None:
        """A `{proxy+}` key is a real match, and the caller compares it against the expectation."""
        entry = parse_entry(line(routeKey="ANY /api/{proxy+}"))
        assert entry is not None
        assert entry.route_key == "ANY /api/{proxy+}"

    def test_an_invoked_integration_is_reported_as_invoked(self) -> None:
        """A parsed `integrationStatus` means AWS Lambda was called, whatever the function answered."""
        entry = parse_entry(line(status="401", integrationStatus="200", integrationLatency="14"))
        assert entry is not None
        assert entry.integration_invoked

    def test_a_gateway_refusal_never_invoked_the_integration(self) -> None:
        """A real authorizer refusal logs `-` for both integration fields and fills in its own."""
        entry = parse_entry(
            line(
                status="403",
                integrationStatus="-",
                integrationLatency="-",
                authorizerError="Forbidden",
                errorMessage="Forbidden",
                errorType="ACCESS_DENIED",
                integrationErrorMessage="-",
            )
        )
        assert entry is not None
        assert entry.integration_status == 0
        assert not entry.integration_invoked
        assert entry.authorizer_error == "Forbidden"
        assert entry.error_type == "ACCESS_DENIED"
        assert entry.integration_error == ""

    def test_an_integration_latency_alone_counts_as_invoked(self) -> None:
        """A format that omits `integrationStatus` still proves the invocation by its latency."""
        entry = parse_entry(line(integrationStatus="-", integrationLatency="12"))
        assert entry is not None
        assert entry.integration_invoked

    def test_the_unset_placeholders_read_as_empty(self) -> None:
        """A clean request carries `-` in every optional field, which is not a value."""
        entry = parse_entry(line(authorizerError="-", errorType="-", integrationErrorMessage="-"))
        assert entry is not None
        assert entry.authorizer_error == ""
        assert entry.error_type == ""
        assert entry.integration_error == ""

    def test_an_integration_error_is_kept(self) -> None:
        """The integration error is what distinguishes a 500 from the gateway's own refusal."""
        entry = parse_entry(line(status="500", integrationErrorMessage="Internal server error"))
        assert entry is not None
        assert entry.integration_error == "Internal server error"

    def test_the_raw_payload_is_kept_for_a_failure_message(self) -> None:
        """A failing assertion prints the whole line, so nothing is lost in the parse."""
        entry = parse_entry(line(authorizerError="Unauthorized"))
        assert entry is not None
        assert entry.raw["authorizerError"] == "Unauthorized"

    @pytest.mark.parametrize("message", ["", "not json", "[]", '"a string"', "null"])
    def test_an_unparseable_line_is_skipped(self, message: str) -> None:
        """A line in another format is skipped, so it cannot lose the entry that follows it."""
        assert parse_entry(message) is None

    def test_a_line_with_no_request_id_is_skipped(self) -> None:
        """Without a request id there is nothing to correlate, so the line is not an entry."""
        assert parse_entry(json.dumps({"routeKey": "GET /api/parts"})) is None

    def test_a_missing_status_reads_as_zero_rather_than_raising(self) -> None:
        """A field the format omits is zero, so one stage's format change is not a crash."""
        entry = parse_entry(json.dumps({"requestId": "req-1"}))
        assert entry is not None
        assert entry.status == 0
        assert entry.route_key == ""


class TestLookupTiming:
    """Tests for the bounded wait around delivery lag."""

    def test_an_entry_present_on_the_first_read_returns_at_once(self) -> None:
        """No sleeping when the entry has already been delivered."""
        clock = Clock()
        lookup = AccessLogLookup(
            FakeLogs([{"events": [{"message": line()}]}]),
            LOG_GROUP,
            wait_seconds=0.0,
            sleeper=clock.sleep,
            clock=clock,
        )
        entry = lookup.find("req-1")
        assert entry is not None
        assert clock.now == 0.0

    def test_it_polls_until_the_entry_arrives(self) -> None:
        """Delivery is per stream and lags, so an empty first read is retried."""
        clock = Clock()
        lookup = AccessLogLookup(
            FakeLogs([{"events": []}, {"events": []}, {"events": [{"message": line()}]}]),
            LOG_GROUP,
            poll_seconds=5.0,
            sleeper=clock.sleep,
            clock=clock,
        )
        entry = lookup.find("req-1")
        assert entry is not None
        assert clock.now == 10.0

    def test_a_miss_inside_the_budget_returns_none(self) -> None:
        """A never-delivered entry is a miss, not an exception and not a routing verdict.

        The HTTP probe already proved the request reached the API, so the caller decides
        whether an undelivered log line is a failure for that particular assertion.
        """
        clock = Clock()
        lookup = AccessLogLookup(
            FakeLogs([{"events": []}]),
            LOG_GROUP,
            wait_seconds=20.0,
            poll_seconds=5.0,
            sleeper=clock.sleep,
            clock=clock,
        )
        assert lookup.find("req-1") is None
        assert clock.now == pytest.approx(20.0)

    def test_an_empty_request_id_never_calls_cloudwatch(self) -> None:
        """A response with no request id header is not worth a two minute wait."""
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        assert lookup.find("") is None
        assert client.calls == []

    def test_a_second_lookup_is_served_from_the_cache(self) -> None:
        """One read can deliver several entries, so the second id costs no extra call."""
        client = FakeLogs([{"events": [{"message": line()}, {"message": line(requestId="req-2")}]}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        assert lookup.find("req-1") is not None
        assert lookup.find("req-2") is not None
        assert len(client.calls) == 1

    def test_every_page_of_a_read_is_consumed(self) -> None:
        """A paged response is followed, since the wanted entry can be on the second page."""
        client = FakeLogs(
            [
                {"events": [{"message": line(requestId="other")}], "nextToken": "t1"},
                {"events": [{"message": line()}]},
            ]
        )
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        assert lookup.find("req-1") is not None
        assert client.calls[1]["nextToken"] == "t1"

    def test_the_request_id_is_the_filter_pattern_of_the_fallback(self) -> None:
        """Filtering server side keeps a busy stage's log group from being read whole.

        The fallback read is the one that filters. The group's own lookups scan the window
        the probes opened, which is the read that serves every id at once.
        """
        client = FakeLogs([{"events": [{"message": line()}]}])
        AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0).find("req-1", start_time_ms=1_000)
        assert client.calls[0]["filterPattern"] == '"req-1"'
        assert client.calls[0]["logGroupName"] == LOG_GROUP


class TestAgainstCloudwatch:
    """Tests against moto's CloudWatch Logs backend, so the call shape is the real one."""

    def test_it_finds_an_entry_written_to_a_real_log_group(self) -> None:
        """The lookup works against a genuine `filter_log_events`, filter pattern included.

        The timestamps are current rather than fixed, because CloudWatch refuses events too
        far outside the retention window and a fixed literal would start being dropped once
        it aged past it.
        """
        now_ms = int(time.time() * 1000)
        with mock_aws():
            client = boto3.client("logs", region_name=REGION)
            client.create_log_group(logGroupName=LOG_GROUP)
            client.create_log_stream(logGroupName=LOG_GROUP, logStreamName="stream-1")
            client.put_log_events(
                logGroupName=LOG_GROUP,
                logStreamName="stream-1",
                logEvents=[
                    {"timestamp": now_ms, "message": line(requestId="other")},
                    {"timestamp": now_ms + 1, "message": line()},
                ],
            )
            lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
            entry = lookup.find("req-1", start_time_ms=now_ms - 60_000)
            assert entry is not None
            assert entry.route_key == "POST /api/build-lists"

    def test_a_missing_entry_is_a_miss_not_an_error(self) -> None:
        """An id nothing logged returns None once the budget runs out."""
        clock = Clock()
        now_ms = int(time.time() * 1000)
        with mock_aws():
            client = boto3.client("logs", region_name=REGION)
            client.create_log_group(logGroupName=LOG_GROUP)
            lookup = AccessLogLookup(
                client,
                LOG_GROUP,
                wait_seconds=10.0,
                poll_seconds=5.0,
                sleeper=clock.sleep,
                clock=clock,
            )
            assert lookup.find("req-absent", start_time_ms=now_ms - 60_000) is None


class TestUnsetPlaceholder:
    """API Gateway renders an unset `$context` variable as `-`, which is not a value.

    The access log format names every field it wants, so the gateway always writes every
    field. One that has no value for this request is written as a literal `-`, and a healthy
    request therefore carries `"integrationErrorMessage":"-"`. Reading that as an error
    message fails the route cut assertion on exactly the requests that worked.
    """

    def test_a_dash_integration_error_reads_as_no_error(self) -> None:
        """A successful request logging `-` for its integration error has no error."""
        entry = parse_entry(line(integrationErrorMessage="-", integrationLatency="42"))
        assert entry is not None
        assert entry.integration_error == ""
        assert not entry.integration_error

    def test_a_real_integration_error_survives(self) -> None:
        """A genuine integration error message is still reported."""
        entry = parse_entry(line(integrationErrorMessage="Internal Server Error"))
        assert entry is not None
        assert entry.integration_error == "Internal Server Error"

    def test_a_dash_route_key_reads_as_no_route(self) -> None:
        """A request the gateway answered itself logs `-` for its route key."""
        entry = parse_entry(line(routeKey="-"))
        assert entry is not None
        assert entry.route_key == ""
        assert not entry.matched_a_route

    def test_a_dash_is_empty_for_every_string_field(self) -> None:
        """Path and method read `-` as empty too, not as a one-character value."""
        entry = parse_entry(line(path="-", httpMethod="-"))
        assert entry is not None
        assert entry.path == ""
        assert entry.method == ""

    def test_a_dash_request_id_is_not_an_entry(self) -> None:
        """An entry whose request id is the placeholder is unusable, so it is skipped."""
        assert parse_entry(line(requestId="-")) is None

    def test_a_dash_falls_through_to_the_next_key(self) -> None:
        """A field with alternates takes the first that is neither empty nor the placeholder."""
        entry = parse_entry(line(path="-", rawPath="/api/build-lists"))
        assert entry is not None
        assert entry.path == "/api/build-lists"

    def test_a_path_that_is_only_a_dash_segment_survives(self) -> None:
        """A real path merely containing a dash is untouched."""
        entry = parse_entry(line(path="/api/build-lists/a-b-c"))
        assert entry is not None
        assert entry.path == "/api/build-lists/a-b-c"


class TestWindowScan:
    """Tests for reading the whole delivery window instead of one request id at a time.

    The suite probes every live route up front and then asks for all of their entries, so
    one unfiltered scan of the window serves every id. Before this, 147 routes each waited
    out their own roughly half-minute delivery lag.
    """

    def test_a_scan_caches_every_entry_in_the_window(self) -> None:
        """One unfiltered read serves every id the probes produced."""
        client = FakeLogs(
            [
                {
                    "events": [
                        {"message": line()},
                        {"message": line(requestId="req-2")},
                        {"message": line(requestId="req-3")},
                    ]
                }
            ]
        )
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        assert lookup.scan_window() == 3
        assert len(client.calls) == 1
        assert "filterPattern" not in client.calls[0]

    def test_the_window_starts_before_the_first_probe(self) -> None:
        """The gateway timestamps an entry when it finishes, so the window takes a margin."""
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        lookup.open_window(1_000_000)
        lookup.scan_window()
        assert client.calls[0]["startTime"] == 1_000_000 - WINDOW_MARGIN_MILLISECONDS

    def test_the_earliest_probe_wins_a_second_window(self) -> None:
        """Opening the window twice keeps the earlier start, so no probe falls outside it."""
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        lookup.open_window(2_000_000)
        lookup.open_window(1_000_000)
        lookup.scan_window()
        assert client.calls[0]["startTime"] == 1_000_000 - WINDOW_MARGIN_MILLISECONDS

    def test_every_page_of_a_scan_is_consumed(self) -> None:
        """A window busier than one page is followed to its end."""
        client = FakeLogs(
            [
                {"events": [{"message": line()}], "nextToken": "t1"},
                {"events": [{"message": line(requestId="req-2")}]},
            ]
        )
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        assert lookup.scan_window() == 2
        assert client.calls[1]["nextToken"] == "t1"

    def test_find_scans_the_window_rather_than_filtering(self) -> None:
        """A lookup with no explicit window takes the scan, so the next id costs nothing."""
        client = FakeLogs([{"events": [{"message": line()}, {"message": line(requestId="req-2")}]}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        assert lookup.find("req-1") is not None
        assert lookup.find("req-2") is not None
        assert len(client.calls) == 1
        assert "filterPattern" not in client.calls[0]

    def test_one_delivery_lag_is_paid_for_the_whole_group(self) -> None:
        """The first miss waits; the entries that arrive with it are then free.

        This is the whole point of the change. The first id polls until delivery, and every
        id delivered in that same scan is served from the cache with no further wait.
        """
        clock = Clock()
        delivered = {
            "events": [{"message": line()}, {"message": line(requestId="req-2")}, {"message": line(requestId="req-3")}]
        }
        client = FakeLogs([{"events": []}, {"events": []}, delivered])
        lookup = AccessLogLookup(
            client,
            LOG_GROUP,
            poll_seconds=5.0,
            sleeper=clock.sleep,
            clock=clock,
        )
        assert lookup.find("req-1") is not None
        first_wait = clock.now
        assert lookup.find("req-2") is not None
        assert lookup.find("req-3") is not None
        assert clock.now == first_wait


class TestRescanThrottle:
    """Tests for the one-scan-per-poll-interval throttle shared by every caller.

    147 lookups that all miss must cost one CloudWatch read between them rather than one
    each, or batching the probes would just move the cost from sleeping to throttling.
    """

    def test_a_second_scan_inside_the_poll_interval_is_reused(self) -> None:
        """A scan that already ran within the poll interval is not repeated."""
        clock = Clock()
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(client, LOG_GROUP, poll_seconds=5.0, sleeper=clock.sleep, clock=clock)
        lookup.scan_window()
        lookup.scan_window()
        assert len(client.calls) == 1

    def test_a_scan_after_the_poll_interval_reads_again(self) -> None:
        """Past the interval the window is read again, since delivery may have caught up."""
        clock = Clock()
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(client, LOG_GROUP, poll_seconds=5.0, sleeper=clock.sleep, clock=clock)
        lookup.scan_window()
        clock.sleep(5.0)
        lookup.scan_window()
        assert len(client.calls) == 2

    def test_forcing_a_scan_ignores_the_throttle(self) -> None:
        """A caller that needs a fresh read can ask for one."""
        clock = Clock()
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(client, LOG_GROUP, poll_seconds=5.0, sleeper=clock.sleep, clock=clock)
        lookup.scan_window()
        lookup.scan_window(force=True)
        assert len(client.calls) == 2

    def test_a_run_of_unforced_scans_costs_one_read_between_them(self) -> None:
        """Several unforced scans inside one poll interval share the one read.

        This is the throttle the bulk probe path relies on. `find` deliberately does not use
        it: a throttled read inside a wait loop returns the same stale cache while still
        costing the caller a full poll interval of sleep.
        """
        clock = Clock()
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(
            client, LOG_GROUP, wait_seconds=0.0, poll_seconds=5.0, sleeper=clock.sleep, clock=clock
        )
        for _ in range(10):
            lookup.scan_window()
        assert len(client.calls) == 1

    def test_a_lookup_never_spends_the_budget_on_a_throttled_no_op(self) -> None:
        """Every wait loop iteration does a real read rather than re-reading a stale cache.

        The regression this pins: `find` used the throttled scan, so a lookup entering the
        loop just after another case had scanned slept the poll interval, read nothing, and
        repeated. Two CarModPicker cases spent 61 and 43 seconds that way.
        """
        clock = Clock()
        client = FakeLogs([{"events": []} for _ in range(20)])
        lookup = AccessLogLookup(
            client,
            LOG_GROUP,
            wait_seconds=60.0,
            poll_seconds=5.0,
            settle_seconds=20.0,
            sleeper=clock.sleep,
            clock=clock,
        )
        lookup.scan_window()
        before = len(client.calls)
        assert lookup.find("req-never-delivered") is None
        assert len(client.calls) > before

    def test_a_settled_window_gives_up_rather_than_waiting_out_the_budget(self) -> None:
        """An entry still absent after the settle period is not waited on any longer."""
        clock = Clock()
        client = FakeLogs([{"events": []} for _ in range(50)])
        lookup = AccessLogLookup(
            client,
            LOG_GROUP,
            wait_seconds=600.0,
            poll_seconds=5.0,
            settle_seconds=20.0,
            sleeper=clock.sleep,
            clock=clock,
        )
        assert lookup.find("req-never-delivered") is None
        assert clock.now < 600.0

    def test_a_miss_inside_the_budget_is_still_a_miss(self) -> None:
        """The throttle does not turn a never-delivered entry into anything but None."""
        clock = Clock()
        client = FakeLogs([{"events": []}])
        lookup = AccessLogLookup(
            client, LOG_GROUP, wait_seconds=20.0, poll_seconds=5.0, sleeper=clock.sleep, clock=clock
        )
        assert lookup.find("req-1") is None
        assert clock.now == pytest.approx(20.0)


class TestFilteredFallback:
    """Tests for the per-request-id read kept for a lookup outside the window."""

    def test_an_explicit_window_takes_the_filtered_read(self) -> None:
        """A caller naming its own start time is a one-off diagnostic, not the group."""
        client = FakeLogs([{"events": [{"message": line()}]}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        assert lookup.find("req-1", start_time_ms=1_000) is not None
        assert client.calls[0]["filterPattern"] == '"req-1"'
        assert client.calls[0]["startTime"] == 1_000

    def test_read_one_can_be_called_directly(self) -> None:
        """The narrow read stays available for a single lookup outside the window."""
        client = FakeLogs([{"events": [{"message": line()}]}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        entry = lookup.read_one("req-1")
        assert entry is not None
        assert client.calls[0]["filterPattern"] == '"req-1"'

    def test_the_filtered_read_fills_the_same_cache(self) -> None:
        """An id found by the fallback is not read twice."""
        client = FakeLogs([{"events": [{"message": line()}]}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        lookup.read_one("req-1")
        assert lookup.find("req-1") is not None
        assert len(client.calls) == 1

    def test_the_cached_ids_are_reportable(self) -> None:
        """A diagnostic can ask what the window delivered without reading it again."""
        client = FakeLogs([{"events": [{"message": line()}, {"message": line(requestId="req-2")}]}])
        lookup = AccessLogLookup(client, LOG_GROUP, wait_seconds=0.0)
        lookup.scan_window()
        assert lookup.cached_ids == frozenset({"req-1", "req-2"})


class TestSettleIsPerLookup:
    """The settle clock belongs to one `find` call, not to the lookup as a whole."""

    def test_a_late_entry_asked_for_after_an_earlier_miss_still_gets_its_grace(self) -> None:
        """A lookup that begins long after another id's first miss is not given up on at once."""
        clock = Clock()
        delivered = {
            "events": [
                {
                    "message": json.dumps(
                        {
                            "requestId": "req-late",
                            "routeKey": "GET /late",
                            "status": "200",
                            "integrationLatency": "1",
                        }
                    ),
                    "timestamp": 1_000,
                }
            ]
        }
        pages: list[dict[str, Any]] = (
            [{"events": []} for _ in range(8)] + [delivered] + [{"events": []} for _ in range(10)]
        )
        client = FakeLogs(pages)
        lookup = AccessLogLookup(
            client,
            LOG_GROUP,
            wait_seconds=600.0,
            poll_seconds=5.0,
            settle_seconds=20.0,
            sleeper=clock.sleep,
            clock=clock,
        )
        assert lookup.find("req-never-delivered") is None
        assert clock.now >= 20.0
        entry = lookup.find("req-late")
        assert entry is not None
        assert entry.route_key == "GET /late"


class DelayedLogs:
    """A CloudWatch Logs stand-in whose events become visible only once a fake clock passes their delivery time."""

    def __init__(self, clock: Clock, delivered_at: float | None, request_ids: list[str]) -> None:
        """Deliver every one of `request_ids` at `delivered_at`, or never when it is None."""
        self.clock = clock
        self.delivered_at = delivered_at
        self.request_ids = request_ids
        self.calls: list[dict[str, Any]] = []

    def filter_log_events(self, **kwargs: Any) -> dict[str, Any]:
        """The events delivered by now, narrowed to the filter pattern when one is set."""
        self.calls.append(kwargs)
        if self.delivered_at is None or self.clock.now < self.delivered_at:
            return {"events": []}
        wanted = pattern_ids(kwargs)
        return {
            "events": [
                {"message": line(requestId=request_id), "timestamp": 1_000}
                for request_id in self.request_ids
                if wanted is None or request_id in wanted
            ]
        }


class TestCorrelateWaitsForDelivery:
    """The run-wide sweep waits out delivery lag when its first scan correlates nothing."""

    def lookup(self, client: DelayedLogs, clock: Clock) -> AccessLogLookup:
        """A lookup on the default budget, driven by the fake clock."""
        return AccessLogLookup(client, LOG_GROUP, sleeper=clock.sleep, clock=clock)

    def test_a_run_whose_lines_land_at_45_seconds_is_correlated(self) -> None:
        """Lines delivered 45 seconds after the sweep starts are found by a rescan."""
        clock = Clock()
        client = DelayedLogs(clock, 45.0, ["req-1", "req-2"])
        entries = self.lookup(client, clock).correlate(["req-1", "", "req-2"])
        assert [entry.request_id for entry in entries] == ["req-1", "req-2"]
        assert 45.0 <= clock.now < 60.0

    def test_a_run_whose_lines_never_land_comes_back_empty_within_the_budget(self) -> None:
        """Nothing delivered inside the wait budget returns no entries after a bounded wait."""
        clock = Clock()
        client = DelayedLogs(clock, None, ["req-1"])
        entries = self.lookup(client, clock).correlate(["req-1"])
        assert entries == ()
        assert clock.now == pytest.approx(120.0)

    def test_lines_already_delivered_cost_no_wait(self) -> None:
        """A first scan that correlates anything returns without sleeping."""
        clock = Clock()
        client = DelayedLogs(clock, 0.0, ["req-1"])
        entries = self.lookup(client, clock).correlate(["req-1"])
        assert [entry.request_id for entry in entries] == ["req-1"]
        assert clock.now == 0.0
        assert len(client.calls) == 1

    def test_no_request_ids_reads_nothing(self) -> None:
        """A run with no recorded ids makes no CloudWatch read and no wait."""
        clock = Clock()
        client = DelayedLogs(clock, 0.0, [])
        assert self.lookup(client, clock).correlate(["", ""]) == ()
        assert client.calls == []


def throttled() -> ClientError:
    """The error CloudWatch raises when FilterLogEvents is over its request quota."""
    return ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}},
        "FilterLogEvents",
    )


class ThrottlingLogs:
    """A CloudWatch Logs stand-in that throttles its first calls, then serves every request id."""

    def __init__(self, throttles: int, request_ids: list[str], error: ClientError | None = None) -> None:
        """Raise `error` on the first `throttles` calls, a throttle unless told otherwise."""
        self.throttles = throttles
        self.request_ids = request_ids
        self.error = error or throttled()
        self.calls: list[dict[str, Any]] = []

    def filter_log_events(self, **kwargs: Any) -> dict[str, Any]:
        """Raise while throttling, then return the events narrowed to the filter pattern."""
        self.calls.append(kwargs)
        if len(self.calls) <= self.throttles:
            raise self.error
        wanted = pattern_ids(kwargs)
        return {
            "events": [
                {"message": line(requestId=request_id), "timestamp": 1_000}
                for request_id in self.request_ids
                if wanted is None or request_id in wanted
            ]
        }


class Sleeps:
    """A sleeper that records every pause instead of waiting."""

    def __init__(self) -> None:
        """Start with no pauses."""
        self.pauses: list[float] = []

    def __call__(self, seconds: float) -> None:
        """Record the pause."""
        self.pauses.append(seconds)


class TestThrottling:
    """FilterLogEvents throttling is backed off within a bound, and surfaces once past it."""

    def test_a_throttled_sweep_still_completes_the_run_wide_checks(self) -> None:
        """Three throttles then a clean read still correlates the run and reaches a passing verdict."""
        client = ThrottlingLogs(3, ["req-1", "req-2"])
        sleeps = Sleeps()
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=sleeps)
        entries = lookup.correlate(["req-1", "req-2"])
        assert [entry.request_id for entry in entries] == ["req-1", "req-2"]
        assert sleeps.pauses == [1.0, 2.0, 4.0]
        requests = [
            RequestRecord(method="POST", path="/api/build-lists", status=201, request_id="req-1"),
            RequestRecord(method="POST", path="/api/build-lists", status=201, request_id="req-2"),
        ]
        served = [("POST", "/api/build-lists")]
        verdicts = runwide.controller_verdicts(
            requests,
            entries,
            runwide.coverage_for(served, requests, {}),
            {},
        )
        assert verdicts.failures == ()

    def test_throttling_past_the_bound_surfaces_as_a_failure(self) -> None:
        """A throttle that outlasts every retry raises, which the controller reports as a failure."""
        client = ThrottlingLogs(100, ["req-1"])
        sleeps = Sleeps()
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=sleeps, throttle_retries=4)
        with pytest.raises(ClientError, match="ThrottlingException"):
            lookup.correlate(["req-1"])
        assert len(client.calls) == 5
        assert sleeps.pauses == [1.0, 2.0, 4.0, 8.0]

    def test_the_backoff_is_capped(self) -> None:
        """Doubling stops at the cap, so a long throttle never sleeps unboundedly per retry."""
        client = ThrottlingLogs(6, ["req-1"])
        sleeps = Sleeps()
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=sleeps, throttle_backoff_seconds=8.0)
        lookup.scan_window(force=True)
        assert sleeps.pauses == [8.0, 16.0, 20.0, 20.0, 20.0, 20.0]

    def test_an_error_other_than_a_throttle_is_not_retried(self) -> None:
        """An access denial is raised on the first call rather than waited on."""
        denied = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "FilterLogEvents")
        client = ThrottlingLogs(1, ["req-1"], error=denied)
        sleeps = Sleeps()
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=sleeps)
        with pytest.raises(ClientError, match="AccessDeniedException"):
            lookup.read_one("req-1")
        assert len(client.calls) == 1
        assert sleeps.pauses == []

    def test_a_throttled_filtered_read_is_retried(self) -> None:
        """The per-id read backs off on a throttle the same way the window scan does."""
        client = ThrottlingLogs(2, ["req-1"])
        sleeps = Sleeps()
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=sleeps)
        entry = lookup.read_one("req-1")
        assert entry is not None
        assert sleeps.pauses == [1.0, 2.0]

    def test_ids_the_scan_missed_are_read_in_one_batch(self) -> None:
        """Ids the scan did not cache share one OR'd filtered read rather than one read each."""
        client = FakeLogs([{"events": [{"message": line(requestId="req-1")}]}, {"events": []}])
        sleeps = Sleeps()
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=sleeps, read_pace_seconds=0.5)
        lookup.correlate(["req-1", "req-2", "req-3", "req-4"])
        assert sleeps.pauses == []
        assert [call.get("filterPattern") for call in client.calls[1:]] == ['?"req-2" ?"req-3" ?"req-4"']

    def test_a_single_missed_id_is_a_plain_quoted_term(self) -> None:
        """One missing id is filtered exactly as `read_one` filters it."""
        client = FakeLogs([{"events": [{"message": line(requestId="req-1")}]}, {"events": []}])
        AccessLogLookup(client, LOG_GROUP, sleeper=Sleeps()).correlate(["req-1", "req-2"])
        assert client.calls[1]["filterPattern"] == '"req-2"'


class WindowedLogs:
    """A CloudWatch Logs stand-in holding timestamped events, served only from `startTime` on."""

    def __init__(self, events: dict[str, int]) -> None:
        """Hold one event per request id, at its epoch-millisecond timestamp."""
        self.events = events
        self.calls: list[dict[str, Any]] = []

    def filter_log_events(self, **kwargs: Any) -> dict[str, Any]:
        """The events at or after `startTime`, narrowed to the filter pattern when one is set."""
        self.calls.append(kwargs)
        wanted = pattern_ids(kwargs)
        return {
            "events": [
                {"message": line(requestId=request_id), "timestamp": timestamp}
                for request_id, timestamp in self.events.items()
                if timestamp >= int(kwargs["startTime"]) and (wanted is None or request_id in wanted)
            ]
        }


NOW_MS = 1_800_000_000_000


class TestCorrelateCoversTheWholeRun:
    """The run-wide sweep reads from the run's first request, not the last two minutes."""

    def test_entries_older_than_the_lookback_still_correlate(self) -> None:
        """A 20 minute run is matched whole when the sweep is told when its first request went out."""
        first_sent = NOW_MS - 20 * 60_000
        client = WindowedLogs({"old": first_sent + 500, "middle": NOW_MS - 5 * 60_000, "recent": NOW_MS - 30_000})
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=Sleeps(), now_ms=lambda: NOW_MS)
        entries = lookup.correlate(["old", "middle", "recent"], since_ms=first_sent)
        assert [entry.request_id for entry in entries] == ["old", "middle", "recent"]
        assert len(client.calls) == 1
        assert client.calls[0]["startTime"] == first_sent - WINDOW_MARGIN_MILLISECONDS

    def test_the_controller_path_opens_the_window_from_the_worker_files(self, tmp_path: Any) -> None:
        """Send times written by two workers reach the controller's sweep and widen its window."""
        directory = runwide.run_directory("run-1", base=str(tmp_path))
        early = NOW_MS - 15 * 60_000
        runwide.write_worker_records(
            directory, "gw0", [RequestRecord(method="GET", path="/a", status=200, request_id="a", sent_at_ms=early)]
        )
        runwide.write_worker_records(
            directory,
            "gw1",
            [RequestRecord(method="GET", path="/b", status=200, request_id="b", sent_at_ms=NOW_MS - 10_000)],
        )
        requests = runwide.read_worker_records(directory)
        client = WindowedLogs({"a": early + 200, "b": NOW_MS - 9_000})
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=Sleeps(), now_ms=lambda: NOW_MS)
        entries = lookup.correlate(
            (request.request_id for request in requests), since_ms=runwide.earliest_sent_at_ms(requests)
        )
        assert {entry.request_id for entry in entries} == {"a", "b"}

    def test_without_a_send_time_the_lookback_still_applies(self) -> None:
        """No send time keeps the old window, so a single lookup outside a run is unchanged."""
        client = WindowedLogs({"recent": NOW_MS - 1_000})
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=Sleeps(), now_ms=lambda: NOW_MS)
        lookup.correlate(["recent"])
        assert client.calls[0]["startTime"] == NOW_MS - LOOKBACK_MILLISECONDS

    def test_the_fallback_reads_are_bounded_however_many_ids_miss(self) -> None:
        """Two thousand ids missing from the scan cost at most the capped batches, never one read each."""
        missing = [f"req-{index:05d}-abcdefghij" for index in range(2_000)]
        client = WindowedLogs({"seen": NOW_MS - 1_000})
        sleeps = Sleeps()
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=sleeps, now_ms=lambda: NOW_MS)
        entries = lookup.correlate(["seen", *missing], since_ms=NOW_MS - 60_000)
        assert [entry.request_id for entry in entries] == ["seen"]
        assert len(client.calls) == 1 + MAX_FALLBACK_READS
        assert sleeps.pauses == [0.25] * (MAX_FALLBACK_READS - 1)
        assert all(len(str(call["filterPattern"])) <= FILTER_PATTERN_MAX_CHARS for call in client.calls[1:])

    def test_a_batch_finds_every_id_it_names(self) -> None:
        """Ids delivered only to the filtered read are all correlated by their shared batch."""
        client = FakeLogs([{"events": []}, {"events": [{"message": line(requestId=f"r{i}")} for i in range(3)]}])
        lookup = AccessLogLookup(client, LOG_GROUP, sleeper=Sleeps(), wait_seconds=0.0)
        entries = lookup.correlate(["r0", "r1", "r2"])
        assert [entry.request_id for entry in entries] == ["r0", "r1", "r2"]


class TestLogsClient:
    """The library builds its CloudWatch Logs client for the shared request quota."""

    def test_the_config_uses_adaptive_retries_with_a_raised_ceiling(self) -> None:
        """Adaptive mode with ten attempts, rather than botocore's default of three."""
        assert vars(logs_client_config())["retries"] == {"mode": "adaptive", "max_attempts": 10}

    def test_the_client_is_built_with_the_config(self) -> None:
        """A client built from a real session carries the adaptive retry configuration."""
        session = boto3.session.Session(region_name=REGION, aws_access_key_id="a", aws_secret_access_key="b")
        retries = vars(vars(logs_client(session))["meta"].config)["retries"]
        assert retries["mode"] == "adaptive"
        assert retries["total_max_attempts"] == 11
