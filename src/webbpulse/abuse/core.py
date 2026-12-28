"""Abuse signals, verdicts, the `Detector` protocol and the built-in detectors.

A product records what an org did as `Signal`s, gathers the ones in a time range into a
`SignalWindow`, and asks each `Detector` for a `Verdict` on it. A verdict allows, flags for
an operator, or asks for the org to be suspended, and carries the reason a person reads in
the audit log. `SuspensionService` in `webbpulse.abuse.suspension` acts on the verdicts.

Two built-ins ship here. `SignupVelocityDetector` counts sign-ups across orgs per IP or per
card fingerprint on a `webbpulse.ratelimit.RateLimiter`, so many orgs from one source trip it
even though each org sees only its own sign-up. `WebhookFloodDetector` counts the webhook
deliveries in the org's own window, per source.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final, Literal, Protocol

from webbpulse.ratelimit import RateLimitDecision
from webbpulse.tenancy.core import OrgId

__all__ = [
    "CARD_FINGERPRINT_ATTRIBUTE",
    "IP_ATTRIBUTE",
    "SIGNUP_SIGNAL",
    "SIGNUP_VELOCITY_NAMESPACE",
    "SOURCE_ATTRIBUTE",
    "WEBHOOK_SIGNAL",
    "Detector",
    "Signal",
    "SignalWindow",
    "SignupKey",
    "SignupVelocityDetector",
    "VelocityCounter",
    "Verdict",
    "VerdictAction",
    "WebhookFloodDetector",
]

SIGNUP_SIGNAL: Final = "signup"
"""The kind of the signal a product records when an org signs up."""

WEBHOOK_SIGNAL: Final = "webhook"
"""The kind of the signal a product records for each inbound webhook delivery to an org."""

IP_ATTRIBUTE: Final = "ip"
"""The signal attribute holding the client IP."""

CARD_FINGERPRINT_ATTRIBUTE: Final = "card_fingerprint"
"""The signal attribute holding the payment card fingerprint, such as Stripe's."""

SOURCE_ATTRIBUTE: Final = "source"
"""The signal attribute naming where a webhook came from, such as a repository or endpoint."""

SIGNUP_VELOCITY_NAMESPACE: Final = "abuse-signup"
"""The `RateLimiter` namespace sign-up velocity counts under, apart from every request limit."""

VerdictAction = Literal["allow", "flag", "suspend"]
"""What a detector asks for: nothing, an operator's attention, or the org's suspension."""

SignupKey = Literal["ip", "card_fingerprint"]
"""Which sign-up attribute a `SignupVelocityDetector` counts by."""

_SIGNUP_KEY_LABELS: Final[Mapping[SignupKey, str]] = {"ip": "IP address", "card_fingerprint": "card"}


@dataclass(frozen=True, slots=True)
class Signal:
    """One thing an org did that a detector may weigh.

    Attributes:
        kind: What happened, such as `SIGNUP_SIGNAL`, `WEBHOOK_SIGNAL` or a product's own kind.
        occurred_at: When it happened, timezone-aware.
        attributes: Its detail, such as `IP_ATTRIBUTE` or `SOURCE_ATTRIBUTE`.
    """

    kind: str
    occurred_at: datetime
    attributes: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Refuse a signal with no kind or a naive timestamp.

        Raises:
            ValueError: When `kind` is blank or `occurred_at` has no timezone.
        """
        if not self.kind.strip():
            msg = "A signal needs a kind."
            raise ValueError(msg)
        if self.occurred_at.tzinfo is None:
            msg = "A signal's occurred_at must be timezone-aware."
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class SignalWindow:
    """The signals one org produced in `[start, end)`.

    Attributes:
        start: The first instant the window covers, timezone-aware.
        end: The instant the window stops, timezone-aware and after `start`.
        signals: The org's signals inside the window.
    """

    start: datetime
    end: datetime
    signals: tuple[Signal, ...] = ()

    def __post_init__(self) -> None:
        """Refuse a naive or empty window, or a signal that falls outside it.

        Raises:
            ValueError: When a bound is naive, `end` is not after `start`, or a signal lies
                outside `[start, end)`.
        """
        if self.start.tzinfo is None or self.end.tzinfo is None:
            msg = "A signal window's bounds must be timezone-aware."
            raise ValueError(msg)
        if self.end <= self.start:
            msg = "A signal window must end after it starts."
            raise ValueError(msg)
        for signal in self.signals:
            if not self.start <= signal.occurred_at < self.end:
                msg = "Every signal must fall inside its window."
                raise ValueError(msg)

    @property
    def seconds(self) -> int:
        """The window's length in whole seconds, at least one."""
        return max(int((self.end - self.start).total_seconds()), 1)

    def of_kind(self, kind: str) -> tuple[Signal, ...]:
        """The window's signals of one kind, in the order given.

        Args:
            kind: The signal kind.

        Returns:
            The matching signals.
        """
        return tuple(signal for signal in self.signals if signal.kind == kind)


@dataclass(frozen=True, slots=True)
class Verdict:
    """One detector's answer about one org.

    Attributes:
        detector: The detector's name, a fixed identifier used as a metric dimension.
        action: What the detector asks for.
        reason: Why, for the audit log and the operator. Never a secret or raw PII.
    """

    detector: str
    action: VerdictAction
    reason: str = ""

    def __post_init__(self) -> None:
        """Refuse a nameless verdict, or a flag or suspension with no reason.

        Raises:
            ValueError: When `detector` is blank, or `action` is not `allow` and `reason` is blank.
        """
        if not self.detector.strip():
            msg = "A verdict needs its detector's name."
            raise ValueError(msg)
        if self.action != "allow" and not self.reason.strip():
            msg = "A flag or suspension verdict needs a reason."
            raise ValueError(msg)

    @classmethod
    def allow(cls, detector: str) -> Verdict:
        """A verdict that asks for nothing.

        Args:
            detector: The detector's name.

        Returns:
            The `allow` verdict.
        """
        return cls(detector=detector, action="allow")


class Detector(Protocol):
    """Judges one org's signal window. A product registers its own beside the built-ins."""

    @property
    def name(self) -> str:
        """A fixed, code-controlled identifier, used as a metric dimension and in the audit log."""
        ...

    async def evaluate(self, org_id: OrgId, window: SignalWindow) -> Verdict:
        """Judge the org's window.

        Args:
            org_id: The org the window belongs to.
            window: The org's signals.

        Returns:
            The verdict, named for this detector.
        """
        ...


class VelocityCounter(Protocol):
    """A fixed-window counter that counts before it decides; `RateLimiter` satisfies it."""

    def check(
        self,
        identity: str,
        *,
        limit: int,
        window_seconds: int,
        now: float | None = None,
    ) -> RateLimitDecision:
        """Count one event against `identity` and decide whether it is within `limit`.

        Args:
            identity: What the event is counted against.
            limit: How many events the window allows.
            window_seconds: The window's length.
            now: The event's epoch time, or the counter's clock when `None`.

        Returns:
            The decision, with `failed_open` or `failed_closed` set when the counter could not be
            reached.
        """
        ...


class SignupVelocityDetector:
    """Trips when more than `limit` orgs sign up from one IP or one card within `window_seconds`.

    Each sign-up signal in the window is counted once on a `VelocityCounter` shared by every
    org, keyed by the IP or card fingerprint, so evaluate a window holding a sign-up once,
    when the sign-up happens. A sign-up without the attribute is skipped, and a counter that
    cannot be reached allows rather than suspending on an outage, whichever way it fails.
    """

    def __init__(
        self,
        counter: VelocityCounter,
        *,
        key: SignupKey,
        limit: int,
        window_seconds: int,
        action: VerdictAction = "suspend",
        name: str | None = None,
    ) -> None:
        """Bind the detector to its counter and threshold.

        Args:
            counter: The shared counter, typically a `RateLimiter` under
                `SIGNUP_VELOCITY_NAMESPACE`.
            key: Whether sign-ups are counted per IP or per card fingerprint.
            limit: How many sign-ups from one key the window allows.
            window_seconds: The counting window.
            action: What a trip asks for, `suspend` or `flag`.
            name: The detector's name; `signup_velocity_<key>` by default.

        Raises:
            ValueError: When `limit` or `window_seconds` is below 1, or `action` is `allow`.
        """
        if limit < 1 or window_seconds < 1:
            msg = "A sign-up velocity limit and window must both be at least 1."
            raise ValueError(msg)
        if action == "allow":
            msg = "A detector that trips must flag or suspend."
            raise ValueError(msg)
        self.counter = counter
        self.key: SignupKey = key
        self.limit = limit
        self.window_seconds = window_seconds
        self.action: VerdictAction = action
        self._name = name or f"signup_velocity_{key}"

    @property
    def name(self) -> str:
        """The detector's name."""
        return self._name

    async def evaluate(self, org_id: OrgId, window: SignalWindow) -> Verdict:
        """Count the window's sign-ups by key and trip when any key is over the limit.

        Args:
            org_id: The org that signed up.
            window: The org's signals, holding its sign-up.

        Returns:
            The verdict.
        """
        tripped = False
        for signal in window.of_kind(SIGNUP_SIGNAL):
            value = signal.attributes.get(self.key, "").strip()
            if not value:
                continue
            decision = await asyncio.to_thread(
                self.counter.check,
                f"{self.key}:{value}",
                limit=self.limit,
                window_seconds=self.window_seconds,
                now=signal.occurred_at.timestamp(),
            )
            if not (decision.allowed or decision.failed_open or decision.failed_closed):
                tripped = True
        if not tripped:
            return Verdict.allow(self.name)
        label = _SIGNUP_KEY_LABELS[self.key]
        return Verdict(
            detector=self.name,
            action=self.action,
            reason=f"More than {self.limit} sign-ups from one {label} within {self.window_seconds}s.",
        )


class WebhookFloodDetector:
    """Trips when one source delivers more than `limit` webhooks to the org within its window.

    Deliveries are grouped by `SOURCE_ATTRIBUTE`; those without one count together.
    """

    def __init__(self, *, limit: int, action: VerdictAction = "suspend", name: str = "webhook_flood") -> None:
        """Bind the detector to its threshold.

        Args:
            limit: How many deliveries from one source a window allows.
            action: What a trip asks for, `suspend` or `flag`.
            name: The detector's name.

        Raises:
            ValueError: When `limit` is below 1 or `action` is `allow`.
        """
        if limit < 1:
            msg = "A webhook flood limit must be at least 1."
            raise ValueError(msg)
        if action == "allow":
            msg = "A detector that trips must flag or suspend."
            raise ValueError(msg)
        self.limit = limit
        self.action: VerdictAction = action
        self._name = name

    @property
    def name(self) -> str:
        """The detector's name."""
        return self._name

    async def evaluate(self, org_id: OrgId, window: SignalWindow) -> Verdict:
        """Count the window's webhook deliveries per source and trip on the busiest one.

        Args:
            org_id: The org the deliveries went to.
            window: The org's signals.

        Returns:
            The verdict.
        """
        counts = Counter(signal.attributes.get(SOURCE_ATTRIBUTE, "") for signal in window.of_kind(WEBHOOK_SIGNAL))
        busiest = max(counts.values(), default=0)
        if busiest <= self.limit:
            return Verdict.allow(self.name)
        return Verdict(
            detector=self.name,
            action=self.action,
            reason=(
                f"{busiest} webhook deliveries from one source within {window.seconds}s, "
                f"over the limit of {self.limit}."
            ),
        )
