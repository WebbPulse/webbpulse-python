"""A monthly allowance of an amount per tenant, on the shared `<prefix>-rate-limits` table.

`webbpulse.ratelimit` counts requests. `MonthlyAllowance` counts an amount that differs from
call to call, such as the bytes of each file handed out, against a limit for the UTC calendar
month. `take` is one conditional `UpdateItem`: it adds the amount only if the month's total
stays within the limit, so two calls racing for the last of an allowance cannot both have it,
and a refused call counts nothing. With `overshoot` the call that passes the limit is allowed
and only later ones are refused, which suits amounts that should not fail while anything is
left, and still passes the limit by one amount at most. The limit is an argument rather than stored, so an upgrade
or an added seat takes effect on the next call.

Each month has its own item, which the table's TTL removes after the month ends. Every take
for one tenant writes that one item, so this suits amounts taken a few hundred times a second
per tenant at most.

`AllowanceDecision.crossed` tells a caller that this call is the one that passed a share of
the limit. Takes are serialised by the item, so exactly one call sees it for a given limit,
which lets a product warn once without storing that it did.

A DynamoDB failure refuses the call, or allows it uncounted with `on_error="open"`. `take`
never raises for one. A call already refused stays refused when the total cannot be read
afterwards, and its `used` is None. On Lambda an allowance that fails closed raises when it is built if its
table is missing or not granted.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from webbpulse.dynamodb import ConditionFailed, Repository
from webbpulse.ratelimit import RATE_LIMIT_TABLE, TTL_ATTRIBUTE, OnError, verify_rate_limit_table

__all__ = ["AllowanceDecision", "MonthlyAllowance", "month_resets_at"]

_log = logging.getLogger(__name__)

_USED_ATTRIBUTE: Final = "used"

_TTL_GRACE_SECONDS: Final = 60

_DECEMBER: Final = 12


def month_resets_at(now: datetime | None = None) -> datetime:
    """When the UTC calendar month holding a moment ends and every allowance starts again.

    Args:
        now: The moment, the current time by default.

    Returns:
        The first instant of the next month, in UTC.

    Raises:
        ValueError: When `now` has no timezone.
    """
    moment = _utc(now)
    year, month = (moment.year + 1, 1) if moment.month == _DECEMBER else (moment.year, moment.month + 1)
    return datetime(year, month, 1, tzinfo=UTC)


def _utc(now: datetime | None) -> datetime:
    """A moment in UTC, the current time when there is none."""
    moment = datetime.now(UTC) if now is None else now
    if moment.tzinfo is None:
        msg = "now must have a timezone."
        raise ValueError(msg)
    return moment.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class AllowanceDecision:
    """Whether one call may have its amount, and where the month stands.

    Attributes:
        allowed: Whether the call may go ahead.
        amount: The amount the call asked for.
        limit: The month's limit the call was judged against.
        used: The month's total after this call, or None when it could not be read.
        resets_at: When the next month starts, in UTC.
        failed: Whether DynamoDB could not be used, so `on_error` decided and nothing was
            knowingly counted.
    """

    allowed: bool
    amount: int
    limit: int
    used: int | None
    resets_at: datetime
    failed: bool = False

    def crossed(self, percent: int) -> bool:
        """Whether this call took the month's total to `percent` of the limit or past it.

        Args:
            percent: The share of the limit, from 1 to 100.

        Returns:
            True for the one call that passed the mark, False for those before and after it,
            and False for a refused or uncounted call.

        Raises:
            ValueError: When `percent` is outside 1 to 100.
        """
        if not 1 <= percent <= 100:
            msg = f"percent must be from 1 to 100, got {percent}."
            raise ValueError(msg)
        if not self.allowed or self.used is None:
            return False
        mark = self.limit * percent
        return (self.used - self.amount) * 100 < mark <= self.used * 100


class MonthlyAllowance(Repository):
    """Takes amounts from each tenant's allowance for the UTC calendar month.

    Rows share the `<prefix>-rate-limits` table with `webbpulse.ratelimit` under keys starting
    `<namespace>#`, and carry the same `expires_at` TTL.
    """

    logical_name = RATE_LIMIT_TABLE

    def __init__(self, namespace: str, *, on_error: OnError = "closed", **kwargs: Any) -> None:
        """Bind the allowance to what it counts.

        Args:
            namespace: What is counted, such as `downloads`. Two allowances on one table need
                different namespaces.
            on_error: What a call gets when it cannot be counted: `closed` refuses it, `open`
                allows it.
            **kwargs: `Repository`'s own arguments.

        Raises:
            ValueError: When `namespace` is empty or holds a `#`.
            RateLimitTableUnavailableError: On Lambda, when no table prefix is set, or the
                allowance fails closed and its table is missing or not granted.
        """
        if not namespace or "#" in namespace:
            msg = f"namespace must be non-empty and hold no '#', got {namespace!r}."
            raise ValueError(msg)
        super().__init__(**kwargs)
        self.namespace = namespace
        self.on_error: OnError = on_error
        verify_rate_limit_table(self, on_error=on_error)

    def take(
        self, tenant: str, amount: int, *, limit: int, overshoot: bool = False, now: datetime | None = None
    ) -> AllowanceDecision:
        """Take `amount` from the tenant's month if it fits within `limit`.

        Args:
            tenant: Whose allowance it is, such as a workspace id.
            amount: How much to take. Zero is allowed and writes nothing.
            limit: The month's limit, zero or more.
            overshoot: Whether to allow the call while any of the limit is left, rather than
                only when all of `amount` fits.
            now: The moment of the call, the current time by default.

        Returns:
            The decision. A refused call took nothing.

        Raises:
            ValueError: When `tenant` is empty, `amount` or `limit` is negative, or `now` has
                no timezone.
        """
        if amount < 0 or limit < 0:
            msg = f"amount and limit must not be negative, got {amount} and {limit}."
            raise ValueError(msg)
        key, resets_at = self._month(tenant, now)
        try:
            if amount == 0:
                return AllowanceDecision(True, amount, limit, self._read(key), resets_at)
            room = limit - (1 if overshoot else amount)
            used = self._add(key, amount, room, resets_at) if room >= 0 else None
            if used is not None:
                return AllowanceDecision(True, amount, limit, used, resets_at)
        except Exception as exc:
            allowed = self.on_error == "open"
            _log.warning(
                "Monthly allowance check failed; %s the call.",
                "allowing" if allowed else "refusing",
                extra={
                    "event": "allowance.failed",
                    "allowance_namespace": self.namespace,
                    "allowance_failed_open": allowed,
                    "tenant": tenant,
                    "error_type": type(exc).__name__,
                },
            )
            return AllowanceDecision(allowed, amount, limit, None, resets_at, failed=True)
        return AllowanceDecision(False, amount, limit, self._read_if_possible(key), resets_at)

    def used(self, tenant: str, *, now: datetime | None = None) -> int:
        """The tenant's total so far this month.

        Args:
            tenant: Whose allowance it is.
            now: The moment to read for, the current time by default.

        Returns:
            The total, zero when nothing was taken. The read is eventually consistent, so it
            can trail a take made in the last moment.

        Raises:
            ValueError: When `tenant` is empty or `now` has no timezone.
        """
        return self._read(self._month(tenant, now)[0])

    def _month(self, tenant: str, now: datetime | None) -> tuple[str, datetime]:
        """The key of the month holding `now`, and when the next month starts."""
        if not tenant:
            msg = "tenant must not be empty."
            raise ValueError(msg)
        moment = _utc(now)
        return f"{self.namespace}#{tenant}#{moment:%Y-%m}", month_resets_at(moment)

    def _read(self, key: str) -> int:
        """The total one month's item holds."""
        item = self.get({"pk": key})
        return 0 if item is None else int(item.get(_USED_ATTRIBUTE, 0))

    def _read_if_possible(self, key: str) -> int | None:
        """The total one month's item holds, or None when it cannot be read."""
        try:
            return self._read(key)
        except Exception as exc:
            _log.warning(
                "Monthly allowance total could not be read after a refusal.",
                extra={
                    "event": "allowance.read_failed",
                    "allowance_namespace": self.namespace,
                    "error_type": type(exc).__name__,
                },
            )
            return None

    def _add(self, key: str, amount: int, room: int, resets_at: datetime) -> int | None:
        """Add `amount` if the total is at most `room`, answering the new total, or None when it is not."""
        try:
            item = self.update(
                {"pk": key},
                update_expression="ADD #used :amount SET #ttl = if_not_exists(#ttl, :ttl)",
                expression_names={"#used": _USED_ATTRIBUTE, "#ttl": TTL_ATTRIBUTE},
                expression_values={
                    ":amount": amount,
                    ":room": room,
                    ":ttl": int(resets_at.timestamp()) + _TTL_GRACE_SECONDS,
                },
                condition="attribute_not_exists(#used) OR #used <= :room",
                return_values="UPDATED_NEW",
            )
        except ConditionFailed:
            return None
        return int((item or {})[_USED_ATTRIBUTE])
