"""Find the API Gateway access log entry for one request and read what served it.

The routeKey in the access log is the whole verification. A probe that returns 200 proves
something answered; only the log entry says which route key matched and which integration
ran, and that distinction is what separates a landed cut from a request falling through a
`{proxy+}` catch-all.

Delivery is per stream and can lag, so the lookup is a bounded wait rather than a single
read. A miss inside the budget is reported as a miss rather than as a routing failure: the
HTTP probe already proved the request reached the API.

The suite probes every live route up front and then asks for all of their entries, so the
lookup reads the whole delivery window in one unfiltered scan and serves every id from that
one cache. One group of 147 routes then pays one delivery lag rather than 147 of them. A
rescan is throttled to one per poll interval across all callers, so a run of misses costs
one CloudWatch read rather than one each.

FilterLogEvents has a low per-account request quota that every concurrent run in the
account shares, so a throttled read is expected rather than exceptional. The client is built
with adaptive retries, every read backs off on a throttle within a bounded budget before it
gives up, and the fallback reads of one sweep are batched, capped and paced rather than
fired once per id.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from webbpulse.pagination import PageResult, PageSource, iter_all

if TYPE_CHECKING:
    from botocore.config import Config

__all__ = [
    "DEFAULT_SETTLE_SECONDS",
    "AccessLogEntry",
    "AccessLogLookup",
    "FilterLogEventsClient",
    "log_field",
    "logs_client",
    "logs_client_config",
    "parse_entry",
]

UNSET_PLACEHOLDER = "-"

DEFAULT_WAIT_SECONDS = 120.0
DEFAULT_POLL_SECONDS = 5.0
DEFAULT_SETTLE_SECONDS = 20.0
LOOKBACK_MILLISECONDS = 120_000
WINDOW_MARGIN_MILLISECONDS = 10_000
SCAN_PAGE_LIMIT = 10_000
CLIENT_MAX_ATTEMPTS = 10
DEFAULT_THROTTLE_RETRIES = 6
DEFAULT_THROTTLE_BACKOFF_SECONDS = 1.0
THROTTLE_BACKOFF_CAP_SECONDS = 20.0
DEFAULT_READ_PACE_SECONDS = 0.25
FILTER_PATTERN_MAX_CHARS = 1024
MAX_FALLBACK_READS = 8
THROTTLING_ERROR_CODES = frozenset(
    {"ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded"}
)


class FilterLogEventsClient(Protocol):
    """The one CloudWatch Logs call the lookup makes."""

    def filter_log_events(self, **kwargs: Any) -> Mapping[str, Any]:
        """One page of `FilterLogEvents`."""
        ...


def logs_client_config() -> Config:
    """The botocore client configuration every access log lookup's client is built with.

    Adaptive retries rate-limit the client itself once CloudWatch starts throttling, and the
    higher attempt ceiling rides out a burst that the default of three attempts gave up on.

    Returns:
        A botocore `Config` with adaptive retries and `CLIENT_MAX_ATTEMPTS` attempts.
    """
    from botocore.config import Config  # noqa: PLC0415

    return Config(retries={"mode": "adaptive", "max_attempts": CLIENT_MAX_ATTEMPTS})


def logs_client(session: Any) -> FilterLogEventsClient:
    """A CloudWatch Logs client from `session`, configured for the shared FilterLogEvents quota.

    Args:
        session: A boto3 `Session` to build the client from.

    Returns:
        The `logs` client, built with `logs_client_config()`.
    """
    client: FilterLogEventsClient = session.client("logs", config=logs_client_config())
    return client


def _is_throttling(error: Exception) -> bool:
    """Whether `error` is a botocore client error CloudWatch raised for a throttled request.

    Args:
        error: The exception a `filter_log_events` call raised.

    Returns:
        True when the error code is one of `THROTTLING_ERROR_CODES`.
    """
    from botocore.exceptions import ClientError  # noqa: PLC0415

    if not isinstance(error, ClientError):
        return False
    return str(error.response.get("Error", {}).get("Code", "")) in THROTTLING_ERROR_CODES


@dataclass(frozen=True)
class AccessLogEntry:
    """One parsed access log line.

    `status` is the gateway's own status, which is what the caller saw.

    `integration_status` is `$context.integrationStatus`, the status AWS Lambda returned for
    the invocation and not the status the function's own handler returned. For a Lambda proxy
    integration it is 200 whenever the function ran at all, whichever status the function
    answered with, so a product 401, 403, 404 or 422 all log it as 200. A gateway-side refusal
    never invokes the function and logs a literal `-`, which parses here as 0. The function's
    own status is `$context.integration.status`, which the platform-modules `http-api` default
    access log format does not emit, so this entry cannot see it.

    `integration_error` is `$context.integrationErrorMessage` alone, empty on a clean request.
    `authorizer_error` and `error_type` are the gateway's own refusal fields, kept for a
    failure message rather than for a verdict.
    """

    request_id: str
    route_key: str
    path: str
    method: str
    status: int
    integration_status: int
    integration_error: str
    authorizer_error: str
    error_type: str
    raw: Mapping[str, Any]

    @property
    def matched_a_route(self) -> bool:
        """Whether the gateway matched a declared route rather than answering itself."""
        return bool(self.route_key) and self.route_key != "$default"

    @property
    def integration_invoked(self) -> bool:
        """Whether the integration ran at all, rather than the gateway answering by itself.

        True when `integrationStatus` parsed to a non-zero value or an integration latency was
        recorded. Either one means AWS Lambda was called; both are `-` on a refusal the
        authorizer or the gateway made before any invocation.
        """
        return bool(self.integration_status) or bool(log_field(self.raw, "integrationLatency"))


def log_field(payload: Mapping[str, Any], *keys: str) -> str:
    """The first non-empty string field among `keys`, with API Gateway's `-` read as empty.

    An access log format names `$context` variables, and the gateway renders one that is
    unset for the request as a literal `-` rather than omitting the field or writing an
    empty string. A healthy request therefore carries `"integrationErrorMessage":"-"`, which
    a plain truthiness check reads as an error message and reports as a failed integration.
    """
    for key in keys:
        value = str(payload.get(key) or "").strip()
        if value and value != UNSET_PLACEHOLDER:
            return value
    return ""


def parse_entry(message: str) -> AccessLogEntry | None:
    """Parse one access log message, or None when it is not the JSON format the stage sets.

    A line that does not parse is skipped rather than raised on, because a stage can carry
    more than one format across a format change and one unreadable line must not lose the
    entry that follows it.
    """
    try:
        payload = json.loads(message)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None

    def _int(key: str) -> int:
        raw = payload.get(key)
        try:
            return int(str(raw))
        except (TypeError, ValueError):
            return 0

    request_id = log_field(payload, "requestId", "requestid")
    if not request_id:
        return None
    return AccessLogEntry(
        request_id=request_id,
        route_key=log_field(payload, "routeKey"),
        path=log_field(payload, "path", "rawPath"),
        method=log_field(payload, "httpMethod", "method"),
        status=_int("status"),
        integration_status=_int("integrationStatus"),
        integration_error=log_field(payload, "integrationErrorMessage"),
        authorizer_error=log_field(payload, "authorizerError"),
        error_type=log_field(payload, "errorType"),
        raw=payload,
    )


def _filter_batches(request_ids: Sequence[str]) -> list[str]:
    """Filter patterns that each match any of a run of `request_ids`, within the pattern limit.

    A single id is its quoted term alone; several are OR'd as `?"a" ?"b"`, packed until the
    next term would pass `FILTER_PATTERN_MAX_CHARS`.

    Args:
        request_ids: The ids to match.

    Returns:
        One pattern per batch, in the ids' order.
    """
    batches: list[list[str]] = []
    length = 0
    for request_id in request_ids:
        term = f'?"{request_id}"'
        if batches and length + 1 + len(term) <= FILTER_PATTERN_MAX_CHARS:
            batches[-1].append(term)
            length += 1 + len(term)
        else:
            batches.append([term])
            length = len(term)
    return [batch[0][1:] if len(batch) == 1 else " ".join(batch) for batch in batches]


class AccessLogLookup:
    """Finds access log entries by request id, with a bounded wait for delivery."""

    def __init__(
        self,
        client: FilterLogEventsClient,
        log_group: str,
        *,
        wait_seconds: float = DEFAULT_WAIT_SECONDS,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
        settle_seconds: float = DEFAULT_SETTLE_SECONDS,
        throttle_retries: int = DEFAULT_THROTTLE_RETRIES,
        throttle_backoff_seconds: float = DEFAULT_THROTTLE_BACKOFF_SECONDS,
        read_pace_seconds: float = DEFAULT_READ_PACE_SECONDS,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        now_ms: Callable[[], int] = lambda: int(time.time() * 1000),
    ) -> None:
        """Bind the lookup to one CloudWatch Logs client and access log group.

        `settle_seconds` is how long a miss is treated as delivery lag. Past it a scan that
        still does not carry the id is taken as evidence the entry is not coming, and the
        lookup gives up rather than spending the rest of `wait_seconds`.

        `throttle_retries` is how many times one read is retried after CloudWatch throttles
        it, sleeping `throttle_backoff_seconds` doubled on each retry and capped at
        `THROTTLE_BACKOFF_CAP_SECONDS`. `read_pace_seconds` is the pause between two batched
        fallback reads of one sweep, so a run of them stays under the shared request quota.
        """
        self._client = client
        self._throttle_retries = throttle_retries
        self._throttle_backoff_seconds = throttle_backoff_seconds
        self._read_pace_seconds = read_pace_seconds
        self._log_group = log_group
        self._wait_seconds = wait_seconds
        self._poll_seconds = poll_seconds
        self._settle_seconds = settle_seconds
        self._sleep = sleeper
        self._clock = clock
        self._now_ms = now_ms
        self._cache: dict[str, AccessLogEntry] = {}
        self._window_start_ms: int | None = None
        self._last_scan_at: float | None = None

    @property
    def log_group(self) -> str:
        """The access log group this looks in."""
        return self._log_group

    @property
    def cached_ids(self) -> frozenset[str]:
        """Every request id a scan or a read has already parsed, for a diagnostic."""
        return frozenset(self._cache)

    def open_window(self, first_probe_ms: int) -> None:
        """Declare the delivery window every later lookup scans, from the first probe.

        The suite probes every route before it asks for any entry, so the window is opened
        once with the timestamp of that first probe and each scan reads from there. A
        margin is taken off the front because the gateway timestamps an entry when it
        finishes the request, not when the probe was sent.
        """
        start = first_probe_ms - WINDOW_MARGIN_MILLISECONDS
        if self._window_start_ms is None or start < self._window_start_ms:
            self._window_start_ms = start

    def _window_start(self) -> int:
        """The start of the scan window, falling back to a lookback when none was opened."""
        if self._window_start_ms is not None:
            return self._window_start_ms
        return self._now_ms() - LOOKBACK_MILLISECONDS

    def scan_window(self, *, force: bool = False) -> int:
        """Read the whole delivery window unfiltered and cache every entry it parses.

        Returns how many entries the cache holds afterwards. Throttled to one scan per poll
        interval across every caller unless `force` is set, so 147 lookups that all miss
        cost one CloudWatch read between them rather than one each.
        """
        now = self._clock()
        if not force and self._last_scan_at is not None and now - self._last_scan_at < self._poll_seconds:
            return len(self._cache)
        self._last_scan_at = now
        request = {"logGroupName": self._log_group, "startTime": self._window_start(), "limit": SCAN_PAGE_LIMIT}
        self._absorb(iter_all(self._log_pages(request), reason="completeness-check"))
        return len(self._cache)

    def _log_pages(self, request: Mapping[str, Any]) -> PageSource[Mapping[str, Any], str]:
        """`FilterLogEvents` as a page source, its cursor the response's `nextToken`.

        Args:
            request: The request parameters, sent with every page.

        Returns:
            A source that reads the events after a `nextToken`, or the first page from `None`.
        """

        def read_page(token: str | None) -> PageResult[Mapping[str, Any], str]:
            """One page of events after `token`.

            Args:
                token: The `nextToken` to resume from, or `None` for the first page.

            Returns:
                The page's events and its `nextToken`, `None` at the end.
            """
            response = self._filter_log_events({**request, "nextToken": token} if token else request)
            next_token = response.get("nextToken")
            return PageResult(
                items=list(response.get("events", [])), next_cursor=str(next_token) if next_token else None
            )

        return read_page

    def _filter_log_events(self, kwargs: Mapping[str, Any]) -> Mapping[str, Any]:
        """One `filter_log_events` page, retried with a bounded backoff while CloudWatch throttles it.

        Args:
            kwargs: The `FilterLogEvents` request parameters.

        Returns:
            The response page.

        Raises:
            botocore.exceptions.ClientError: The throttle outlasted `throttle_retries`, or the
                read failed for any other reason, which is never retried here.
        """
        attempt = 0
        while True:
            try:
                return self._client.filter_log_events(**kwargs)
            except Exception as error:
                if attempt >= self._throttle_retries or not _is_throttling(error):
                    raise
            self._sleep(min(self._throttle_backoff_seconds * 2**attempt, THROTTLE_BACKOFF_CAP_SECONDS))
            attempt += 1

    def _absorb(self, events: Any) -> None:
        """Cache every event that parses as an access log entry."""
        for event in events:
            entry = parse_entry(str(event.get("message", "")))
            if entry is not None:
                self._cache[entry.request_id] = entry

    def read_one(self, request_id: str, *, start_time_ms: int | None = None) -> AccessLogEntry | None:
        """One `filter_log_events` pass filtered to a single request id, caching what it parses.

        The narrow read the window scan replaced for the suite. It stays available as the
        fallback for a single lookup outside the window, where scanning the whole delivery
        window would read a busy stage's log group whole for one id.
        """
        start = start_time_ms if start_time_ms is not None else self._window_start()
        request = {
            "logGroupName": self._log_group,
            "startTime": start,
            "filterPattern": f'"{request_id}"',
            "limit": 100,
        }
        self._absorb(iter_all(self._log_pages(request), reason="completeness-check"))
        return self._cache.get(request_id)

    def find(self, request_id: str, *, start_time_ms: int | None = None) -> AccessLogEntry | None:
        """The access log entry for one request id, or None once the budget runs out.

        The cache is consulted first, then the delivery window is scanned, and only then
        does the bounded wait begin. A `start_time_ms` names a window this lookup was not
        opened for, so that call takes the per-id filtered read instead of the scan.

        Every iteration forces a real read. The unforced scan is throttled across all
        callers, so a lookup entering the loop while another case had just scanned spent its
        whole budget on no-op reads of a stale cache: it slept the poll interval, scanned
        nothing, and repeated. That is what made two cases cost 61 and 43 seconds while the
        rest cost milliseconds, and why the two differed at all, since where in the throttle
        window a case happened to start decided how much budget it burned.

        The loop also stops as soon as a scan that began after the request can be shown to
        have completed without it. Delivery lag is a reason to wait again; a window already
        read past that point is evidence the entry is not coming, and waiting the rest of
        the budget cannot turn that into a hit. The settle clock starts at this lookup's
        own first miss, never at another id's, so a late entry asked for after an earlier
        miss still gets its full grace.

        None means "not delivered inside the budget", not "the request did not happen". The
        caller decides whether that is a failure, which it is for a route cut assertion and
        is not for a diagnostic.
        """
        if not request_id:
            return None
        cached = self._cache.get(request_id)
        if cached is not None:
            return cached

        deadline = self._clock() + self._wait_seconds
        first_missed_at: float | None = None
        while True:
            started_at = self._clock()
            entry = self._read(request_id, start_time_ms)
            if entry is not None:
                return entry
            if first_missed_at is None:
                first_missed_at = started_at
            elif started_at - first_missed_at >= self._settle_seconds:
                return None
            remaining = deadline - self._clock()
            if remaining <= 0:
                return None
            self._sleep(min(self._poll_seconds, remaining))

    def correlate(self, request_ids: Iterable[str], *, since_ms: int | None = None) -> tuple[AccessLogEntry, ...]:
        """The entries for `request_ids`, from one window scan and a bounded wait when it finds none.

        The run-wide sweep's lookup. One forced scan serves every id that has already been
        delivered. When that scan carries none of them, the run is younger than the delivery
        lag: API Gateway takes about 45 seconds to deliver an access log line, and a short
        suite reaches the sweep before its first line lands. The wait then rescans every poll
        interval until any of the ids appears or `wait_seconds` runs out.

        The settle rule `find` applies is not used here. It reads a miss after a later scan as
        evidence the entry is not coming, which holds once the window carries the run's other
        entries and does not hold while it carries none of them. A run whose entries never land
        still comes back empty once the budget is spent, and the caller fails on that.

        `since_ms` is the earliest request's send time in epoch milliseconds. It opens the
        window there before the first scan, so a caller that never probed through this lookup,
        such as the xdist controller, still reads the whole run rather than the default
        lookback's last two minutes.

        Ids the scans did not cache are read in batches, each one `FilterLogEvents` call whose
        pattern ORs as many ids as fit in `FILTER_PATTERN_MAX_CHARS`, with `read_pace_seconds`
        between batches. At most `MAX_FALLBACK_READS` batches are read; ids past the cap stay
        uncorrelated, so a sweep never costs one paced read per request.

        Args:
            request_ids: The run's request ids; empty ones are ignored.
            since_ms: The earliest request's send time, or None to keep the current window.

        Returns:
            The entries found, in the order of `request_ids`.
        """
        ids = [request_id for request_id in request_ids if request_id]
        if not ids:
            return ()
        if since_ms is not None:
            self.open_window(since_ms)
        self.scan_window(force=True)
        if not any(request_id in self._cache for request_id in ids):
            self._await_any(ids)
        self._read_batches([request_id for request_id in dict.fromkeys(ids) if request_id not in self._cache])
        return tuple(entry for entry in (self._cache.get(request_id) for request_id in ids) if entry is not None)

    def _read_batches(self, missing: Sequence[str]) -> None:
        """Read `missing` ids in OR'd filter batches, capped at `MAX_FALLBACK_READS` and paced.

        Args:
            missing: The ids no scan has cached, without duplicates.
        """
        for index, pattern in enumerate(_filter_batches(missing)[:MAX_FALLBACK_READS]):
            if index:
                self._sleep(self._read_pace_seconds)
            request = {
                "logGroupName": self._log_group,
                "startTime": self._window_start(),
                "filterPattern": pattern,
                "limit": SCAN_PAGE_LIMIT,
            }
            self._absorb(iter_all(self._log_pages(request), reason="completeness-check"))

    def _await_any(self, request_ids: Sequence[str]) -> None:
        """Rescan the window every poll interval until one of `request_ids` is cached or the budget ends."""
        deadline = self._clock() + self._wait_seconds
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                return
            self._sleep(min(self._poll_seconds, remaining))
            self.scan_window(force=True)
            if any(request_id in self._cache for request_id in request_ids):
                return

    def _read(self, request_id: str, start_time_ms: int | None) -> AccessLogEntry | None:
        """One attempt at an id, always a real read rather than a throttled no-op.

        The window scan is forced here. Leaving it throttled meant an attempt could return
        the same stale cache it was handed a moment earlier while still costing the caller a
        full poll interval of sleep.
        """
        if start_time_ms is not None:
            return self.read_one(request_id, start_time_ms=start_time_ms)
        self.scan_window(force=True)
        return self._cache.get(request_id)
