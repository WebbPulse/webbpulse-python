"""Tests for deferring an SQS record with `RetryLater`.

Covers what is sent back to the queue and when, that a deferred record is never reported as
failed, that waits longer than SQS allows are carried across several sends without running
the handler, and that real failures, expired deferrals and refused sends are still reported
so the queue's redrive policy applies to them.
"""

from __future__ import annotations

import json
import random
from typing import TYPE_CHECKING, Any, NoReturn

import pytest

from webbpulse import events
from webbpulse.events import (
    RETRY_ATTRIBUTE,
    RETRY_LATER_MAX_AGE_SECONDS,
    SQS_MAX_DELAY_SECONDS,
    RetryLater,
    handle_records,
    original_message_id,
    requeue_record,
)
from webbpulse.testing import FakeQueue

if TYPE_CHECKING:
    from collections.abc import Mapping

NOW = 1_800_000_000

QUEUE_ARN = "arn:aws:sqs:us-west-2:432410731887:jobs"

QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/432410731887/jobs"


class Clock:
    """A settable stand-in for the `time` module the events module reads."""

    def __init__(self) -> None:
        """Start at `NOW`."""
        self.now = float(NOW)

    def time(self) -> float:
        """The current moment, in epoch seconds."""
        return self.now


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """A fixed clock and no jitter, so every delay is exact."""
    fixed = Clock()
    monkeypatch.setattr(events, "time", fixed)
    monkeypatch.setattr(random, "uniform", lambda low, _high: low)
    return fixed


def sqs_record(body: str = '{"job":1}', *, arn: str = QUEUE_ARN, **attributes: dict[str, str]) -> dict[str, Any]:
    """One SQS record as Lambda delivers it."""
    return {
        "messageId": "m-1",
        "attributes": {"SentTimestamp": str(NOW * 1000), "AWSTraceHeader": "Root=1-abc"},
        "receiptHandle": "r-1",
        "eventSource": "aws:sqs",
        "eventSourceARN": arn,
        "body": body,
        "messageAttributes": attributes,
    }


def received(request: Mapping[str, Any]) -> dict[str, Any]:
    """The record Lambda would deliver for one recorded `send_message` request."""
    record = {**sqs_record(request["MessageBody"]), "messageId": "m-copy"}
    record["attributes"] = {"SentTimestamp": str((NOW + 999_999) * 1000)}
    record["messageAttributes"] = {
        name: {"dataType": value["DataType"], "stringValue": value["StringValue"]}
        for name, value in request["MessageAttributes"].items()
    }
    return record


def retry_state(request: Mapping[str, Any]) -> dict[str, Any]:
    """The retry attribute of one recorded `send_message` request, parsed."""
    state: dict[str, Any] = json.loads(request["MessageAttributes"][RETRY_ATTRIBUTE]["StringValue"])
    return state


def limited(after: float | None = None) -> Any:
    """A handler that always asks to be run again after `after` seconds."""

    def handler(_record: Mapping[str, Any]) -> NoReturn:
        """Raise the deferral."""
        msg = "the upstream is rate limited"
        raise RetryLater(msg, after=after)

    return handler


def unreachable(_record: Mapping[str, Any]) -> NoReturn:
    """A handler that must not run."""
    pytest.fail("the handler ran before the record was due")


def test_a_deferred_record_goes_back_to_its_queue_and_is_not_reported() -> None:
    """The wait costs no receive, because the received copy succeeds."""
    queue = FakeQueue()

    answer = handle_records({"Records": [sqs_record()]}, limited(120), client=queue)

    assert answer == {"batchItemFailures": []}
    (request,) = queue.requests
    assert request["QueueUrl"] == QUEUE_URL
    assert request["MessageBody"] == '{"job":1}'
    assert request["DelaySeconds"] == 120
    assert retry_state(request)["not_before"] == NOW + 120


def test_a_real_failure_is_still_reported_beside_a_deferral() -> None:
    """Only the record that raised something else counts toward the dead letter queue."""
    queue = FakeQueue()
    broken = {**sqs_record("broken"), "messageId": "m-2"}

    def handler(record: Mapping[str, Any]) -> None:
        """Fail one record and defer the other."""
        if record["body"] == "broken":
            msg = "a bug"
            raise ValueError(msg)
        limited(5)(record)

    answer = handle_records({"Records": [sqs_record(), broken]}, handler, client=queue)

    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-2"}]}
    assert len(queue.requests) == 1


def test_a_wait_longer_than_sqs_allows_is_carried_without_running_the_handler(clock: Clock) -> None:
    """An hour's limit takes several sends, and the handler runs only once the hour is up."""
    queue = FakeQueue()
    handle_records({"Records": [sqs_record()]}, limited(3600), client=queue)
    assert queue.requests[-1]["DelaySeconds"] == SQS_MAX_DELAY_SECONDS

    for _ in range(3):
        clock.now += SQS_MAX_DELAY_SECONDS
        answer = handle_records({"Records": [received(queue.requests[-1])]}, unreachable, client=queue)
        assert answer == {"batchItemFailures": []}
    assert retry_state(queue.requests[-1])["count"] == 1

    clock.now += SQS_MAX_DELAY_SECONDS
    handled: list[str] = []
    handle_records(
        {"Records": [received(queue.requests[-1])]}, lambda record: handled.append(record["body"]), client=queue
    )
    assert handled == ['{"job":1}']
    assert len(queue.requests) == 4


def test_an_unnamed_wait_backs_off_to_the_cap(clock: Clock) -> None:
    """Without a delay from the upstream, each deferral waits twice as long, up to 15 minutes."""
    queue = FakeQueue()
    record = sqs_record()
    delays: list[int] = []
    for _ in range(6):
        handle_records({"Records": [record]}, limited(), client=queue)
        delays.append(queue.requests[-1]["DelaySeconds"])
        clock.now += delays[-1]
        record = received(queue.requests[-1])

    assert delays == [60, 120, 240, 480, 900, 900]


def test_a_record_deferred_for_a_day_counts_as_failed(clock: Clock) -> None:
    """A limit that never lifts ends in the dead letter queue rather than looping for ever."""
    queue = FakeQueue()
    handle_records({"Records": [sqs_record()]}, limited(60), client=queue)
    again = received(queue.requests[-1])

    clock.now += RETRY_LATER_MAX_AGE_SECONDS
    answer = handle_records({"Records": [again]}, limited(60), client=queue)

    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-copy"}]}
    assert len(queue.requests) == 1


def test_a_refused_send_reports_the_record() -> None:
    """A record that could not be sent back is never lost."""
    answer = handle_records({"Records": [sqs_record()]}, limited(60), client=FakeQueue(failing=1))

    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-1"}]}


def test_an_early_record_that_cannot_be_sent_back_is_handled() -> None:
    """Handling a record early is safer than dropping it."""
    record = sqs_record()
    record["messageAttributes"] = {
        RETRY_ATTRIBUTE: {
            "dataType": "String",
            "stringValue": json.dumps({"id": "m-0", "since": NOW, "not_before": NOW + 60, "count": 1}),
        }
    }
    handled: list[str] = []

    handle_records({"Records": [record]}, lambda item: handled.append(item["messageId"]), client=FakeQueue(failing=1))

    assert handled == ["m-1"]


@pytest.mark.parametrize(
    "arn", [f"{QUEUE_ARN}.fifo", "arn:aws:dynamodb:us-west-2:432410731887:table/t/stream/2026", ""]
)
def test_a_source_that_takes_no_delay_keeps_its_own_retry(arn: str) -> None:
    """A FIFO queue and a stream report the record, which keeps their order."""
    queue = FakeQueue()

    answer = handle_records({"Records": [sqs_record(arn=arn)]}, limited(60), client=queue)

    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-1"}]}
    assert queue.requests == []


def test_the_copy_keeps_the_attributes_and_the_trace() -> None:
    """String and binary attributes survive, in the shape `send_message` takes."""
    queue = FakeQueue()
    record = sqs_record(
        kind={"dataType": "String", "stringValue": "sync"},
        blob={"dataType": "Binary", "binaryValue": "aGk="},
    )

    assert requeue_record(record, after=10, client=queue)

    attributes = queue.requests[0]["MessageAttributes"]
    assert attributes["kind"] == {"DataType": "String", "StringValue": "sync"}
    assert attributes["blob"] == {"DataType": "Binary", "BinaryValue": b"hi"}
    trace = queue.requests[0]["MessageSystemAttributes"]["AWSTraceHeader"]
    assert trace == {"DataType": "String", "StringValue": "Root=1-abc"}


@pytest.mark.parametrize("after", [-5.0, 0.0])
def test_a_wait_that_has_already_passed_still_waits_a_moment(after: float) -> None:
    """A reset in the past never becomes a tight loop."""
    queue = FakeQueue()

    requeue_record(sqs_record(), after=after, client=queue)

    assert queue.requests[0]["DelaySeconds"] == 1


def test_every_copy_keeps_the_first_message_id_and_queue_time(clock: Clock) -> None:
    """A handler can spot a repeat, and the day's limit runs from when the job was first queued."""
    queue = FakeQueue()
    record = sqs_record()
    for _ in range(3):
        handle_records({"Records": [record]}, limited(60), client=queue)
        clock.now += 60
        record = received(queue.requests[-1])

    assert record["messageId"] != "m-1"
    assert original_message_id(record) == "m-1"
    assert retry_state(queue.requests[-1])["since"] == NOW


def test_time_spent_queued_before_the_first_deferral_counts(clock: Clock) -> None:
    """A record already a day old is reported the first time it is deferred."""
    clock.now += RETRY_LATER_MAX_AGE_SECONDS
    queue = FakeQueue()

    answer = handle_records({"Records": [sqs_record()]}, limited(60), client=queue)

    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-1"}]}
    assert queue.requests == []


def test_an_unreadable_retry_attribute_starts_afresh() -> None:
    """A value nobody here wrote neither stops the record nor is trusted."""
    record = sqs_record()
    record["messageAttributes"] = {RETRY_ATTRIBUTE: {"dataType": "String", "stringValue": "not json"}}
    handled: list[str] = []

    handle_records({"Records": [record]}, lambda item: handled.append(original_message_id(item)), client=FakeQueue())

    assert handled == ["m-1"]


@pytest.mark.parametrize(("after", "most"), [(1, 10), (120, 30), (3600, 60)])
def test_deferrals_are_spread(monkeypatch: pytest.MonkeyPatch, after: float, most: float) -> None:
    """Records limited together come back across a window rather than at one moment."""
    asked: list[tuple[float, float]] = []

    def uniform(low: float, high: float) -> float:
        """Record the window and take its far end."""
        asked.append((low, high))
        return high

    monkeypatch.setattr(random, "uniform", uniform)
    queue = FakeQueue()

    requeue_record(sqs_record(), after=after, client=queue)

    assert asked == [(0, most)]
    assert retry_state(queue.requests[0])["not_before"] == NOW + after + most


def test_a_wait_past_the_day_is_cut_short_for_one_last_try(clock: Clock) -> None:
    """A record 23 hours in that asks for another day is tried at the day's end, then reported."""
    clock.now += RETRY_LATER_MAX_AGE_SECONDS - 3600
    queue = FakeQueue()
    handle_records({"Records": [sqs_record()]}, limited(RETRY_LATER_MAX_AGE_SECONDS), client=queue)
    assert retry_state(queue.requests[-1])["not_before"] == NOW + RETRY_LATER_MAX_AGE_SECONDS

    clock.now += 3600
    answer = handle_records({"Records": [received(queue.requests[-1])]}, limited(60), client=queue)

    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-copy"}]}
    assert len(queue.requests) == 1


def test_a_record_is_not_held_past_the_day(clock: Clock) -> None:
    """A written moment beyond the limit, from whatever wrote it, does not keep a record circling."""
    record = sqs_record()
    state = {"id": "m-0", "since": NOW, "not_before": NOW + 10 * RETRY_LATER_MAX_AGE_SECONDS, "count": 1}
    record["messageAttributes"] = {RETRY_ATTRIBUTE: {"dataType": "String", "stringValue": json.dumps(state)}}
    clock.now += RETRY_LATER_MAX_AGE_SECONDS
    queue = FakeQueue()
    handled: list[str] = []

    handle_records({"Records": [record]}, lambda item: handled.append(item["messageId"]), client=queue)

    assert handled == ["m-1"]
    assert queue.requests == []


def test_a_badly_encoded_attribute_does_not_fail_the_batch() -> None:
    """A consumer that never defers is untouched by it, and one that does reports only that record."""
    record = sqs_record(blob={"dataType": "Binary", "binaryValue": "not base64!"})
    other = {**sqs_record(), "messageId": "m-2"}
    event = {"Records": [record, other]}
    queue = FakeQueue()
    handled: list[str] = []

    assert handle_records(event, lambda item: handled.append(item["messageId"])) == {"batchItemFailures": []}
    assert handled == ["m-1", "m-2"]

    answer = handle_records(event, limited(60), client=queue)
    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-1"}]}
    assert len(queue.requests) == 1


@pytest.mark.parametrize("value", ["[]", "null", '{"id":1}', '{"id":"a","since":Infinity,"not_before":1,"count":1}'])
def test_a_malformed_retry_attribute_is_ignored(value: str) -> None:
    """Whatever the attribute holds, the record is handled."""
    record = sqs_record()
    record["messageAttributes"] = {RETRY_ATTRIBUTE: {"dataType": "String", "stringValue": value}}
    handled: list[str] = []

    handle_records({"Records": [record]}, lambda item: handled.append(original_message_id(item)))

    assert handled == ["m-1"]


def stated(**changes: int) -> dict[str, Any]:
    """A record whose retry attribute holds these values over ordinary ones."""
    state = {"id": "m-0", "since": NOW, "not_before": NOW, "count": 1, **changes}
    record = sqs_record()
    record["messageAttributes"] = {RETRY_ATTRIBUTE: {"dataType": "String", "stringValue": json.dumps(state)}}
    return record


@pytest.mark.parametrize("field", ["since", "not_before", "count"])
@pytest.mark.parametrize("value", [10**400, -(10**400)], ids=["huge", "negative"])
def test_an_absurd_retry_value_does_not_stop_its_neighbour(field: str, value: int) -> None:
    """One record's retry state cannot fail the batch, whichever number is out of range."""
    other = {**sqs_record(), "messageId": "m-2"}
    handled: list[str] = []

    def handler(record: Mapping[str, Any]) -> None:
        """Defer the odd record and finish the other."""
        if record["messageId"] == "m-1":
            limited()(record)
        handled.append(record["messageId"])

    handle_records({"Records": [stated(**{field: value}), other]}, handler, client=FakeQueue())

    assert handled == ["m-2"]


def test_a_start_in_the_future_still_meets_the_days_limit(clock: Clock) -> None:
    """A first queue time ahead of now is read as now, so the record is not deferred for ever."""
    queue = FakeQueue()
    handle_records({"Records": [stated(since=NOW + 10 * RETRY_LATER_MAX_AGE_SECONDS)]}, limited(60), client=queue)
    assert retry_state(queue.requests[-1])["since"] == NOW

    clock.now += RETRY_LATER_MAX_AGE_SECONDS
    answer = handle_records({"Records": [received(queue.requests[-1])]}, limited(60), client=queue)

    assert answer == {"batchItemFailures": [{"itemIdentifier": "m-copy"}]}
