"""The DynamoDB Streams entrypoint that purges a deleted user's identity rows.

Identity Lambdas run behind the AWS Lambda Web Adapter, which posts a non-HTTP invocation
as a JSON body to its pass-through path and returns the response body as the function's
result. That makes a stream handler an ordinary route: this module mounts one, and
`build_identity_router` includes it wherever the purge flow can run.

The route itself is `webbpulse.events.register_stream_consumer`, which owns the path, the
gateway guard and the batch item failure envelope. What is identity's own is here: reading
the deleted user's id out of a record's keys, and the purge itself.

`UserPurge` is that purge as plain callables, `purge_record(record)` and `handle(event)`, for
a zip worker that is handed the users stream's event directly and dispatches it by
`eventSourceARN` alongside its other consumers. The route is a thin wrapper over it.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final, Protocol

from webbpulse.events import (
    DEFAULT_EVENTS_PATH,
    EVENTS_PATH_ENV,
    LWA_PASS_THROUGH_PATH_ENV,
    arrived_through_api_gateway,
    events_path,
    handle_records,
    record_id,
    register_stream_consumer,
)

if TYPE_CHECKING:  # pragma: no cover
    from fastapi import APIRouter

__all__ = [
    "DEFAULT_EVENTS_PATH",
    "DEFAULT_USERS_KEY_ATTRIBUTE",
    "EVENTS_PATH_ENV",
    "LWA_PASS_THROUGH_PATH_ENV",
    "REMOVE_EVENT_NAME",
    "USERS_KEY_ATTRIBUTE_ENV",
    "UserPurge",
    "UserPurger",
    "arrived_through_api_gateway",
    "events_path",
    "register_user_purge_events",
    "users_key_attribute",
]

_log = logging.getLogger(__name__)

DEFAULT_USERS_KEY_ATTRIBUTE: Final = "id"

USERS_KEY_ATTRIBUTE_ENV: Final = "IDENTITY_USERS_KEY_ATTRIBUTE"

REMOVE_EVENT_NAME: Final = "REMOVE"

PURGE_BATCH_LOG_EVENT: Final = "identity.purge_batch"


def users_key_attribute() -> str:
    """The attribute of the users table's key that holds the user id.

    `IDENTITY_USERS_KEY_ATTRIBUTE`, defaulting to `id`, which is what the identity standard
    names as the users table's hash key.
    """
    return os.environ.get(USERS_KEY_ATTRIBUTE_ENV, "").strip() or DEFAULT_USERS_KEY_ATTRIBUTE


def _user_id_from_record(record: Mapping[str, Any], *, key_attribute: str) -> str:
    """The deleted user's id from one stream record's `dynamodb.Keys`, or an empty string.

    Reads the DynamoDB attribute-value shape the stream sends, `{"S": "<id>"}`, and accepts
    a plain string for a caller that has already unwrapped it.
    """
    keys = record.get("dynamodb", {}).get("Keys", {})
    if not isinstance(keys, Mapping):
        return ""
    value = keys.get(key_attribute)
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, Mapping):
        for wrapped in value.values():
            if isinstance(wrapped, str):
                return wrapped.strip()
    return ""


class UserPurger(Protocol):
    """Anything that deletes every identity row for one user, as `IdentityFlows` does."""

    def purge_user(self, user_id: str, /) -> object:
        """Delete every identity row for the user, raising when the purge should be retried."""
        ...


class UserPurge:
    """The deleted-user purge as plain callables over the users table's stream records.

    Built from an `IdentityFlows`, or anything else with `purge_user`. Only `REMOVE` records
    purge, since an insert or an update to a users row says nothing about identity data.
    """

    def __init__(self, purger: UserPurger, *, key_attribute: str | None = None) -> None:
        """Bind the purge to a purger and the users table's key attribute.

        Args:
            purger: What deletes the rows, usually the product's `IdentityFlows`.
            key_attribute: The users table key attribute holding the user id. Defaults to
                `users_key_attribute()`, read once here.
        """
        self._purger = purger
        self.key_attribute = key_attribute or users_key_attribute()

    def purge_record(self, record: Mapping[str, Any]) -> None:
        """Purge the user one `REMOVE` record deleted.

        A record whose keys carry no user id under the key attribute is logged and skipped,
        since retrying it can never succeed. The caller filters on `eventName`; `handle`
        does that for a whole event.

        Args:
            record: One DynamoDB Streams record.

        Raises:
            Exception: Whatever the purge raised, so the event source mapping retries the
                record.
        """
        user_id = _user_id_from_record(record, key_attribute=self.key_attribute)
        if not user_id:
            _log.warning(
                "A REMOVE record carried no user id under the configured key attribute.",
                extra={
                    "event": "identity.purge_record_unreadable",
                    "key_attribute": self.key_attribute,
                    "event_id": record_id(record),
                },
            )
            return
        try:
            self._purger.purge_user(user_id)
        except Exception:
            _log.exception(
                "Purging a deleted user failed; the event source mapping will retry this record.",
                extra={
                    "event": "identity.purge_failed",
                    "user_id": user_id,
                    "event_id": record_id(record),
                },
            )
            raise

    def handle(self, event: Any) -> dict[str, list[dict[str, str]]]:
        """Purge every user one users stream batch deleted.

        Args:
            event: The Lambda event from the users table's event source mapping.

        Returns:
            The `ReportBatchItemFailures` envelope naming the records whose purge raised.
        """
        return handle_records(
            event,
            self.purge_record,
            event_names={REMOVE_EVENT_NAME},
            log_event=PURGE_BATCH_LOG_EVENT,
        )


def register_user_purge_events(router: APIRouter, flows: UserPurger) -> None:
    """Mount the stream route that purges a deleted user's identity rows.

    The route is unauthenticated by design and reachable only through the adapter's
    pass-through, so a request carrying an API Gateway context or request id gets a 404
    rather than a refusal that would confirm the route exists. It runs `UserPurge` and
    returns the `ReportBatchItemFailures` shape, so the event source mapping retries only
    the records that raised rather than the whole batch.

    Args:
        router: The router the route is mounted on.
        flows: What deletes the rows, usually the product's `IdentityFlows`.
    """
    register_stream_consumer(
        router,
        UserPurge(flows).purge_record,
        event_names={REMOVE_EVENT_NAME},
        log_event=PURGE_BATCH_LOG_EVENT,
    )
