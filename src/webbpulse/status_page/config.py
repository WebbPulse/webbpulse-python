"""The status page's configuration, read from the environment the Terraform module sets.

Every variable is a string in Lambda's environment. `StatusPageConfig.from_environ` parses
them once, so a missing or malformed value fails the first invoke loudly instead of
publishing a half-configured page.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from webbpulse.status_page.models import ComponentKey

ENV_PREFIX: Final = "STATUS_PAGE_"

MAX_COMPONENTS: Final = 49
"""The most components a page takes, so one publish's pointer, `CURRENT` and transition writes fit one transaction."""
ALARM_ARN_PATTERN: Final = r"^arn:aws[a-z-]*:cloudwatch:[a-z0-9-]+:\d{12}:alarm:.+$"
"""A CloudWatch alarm ARN; the alarm name is everything after `alarm:`."""

type AlarmArn = Annotated[str, StringConstraints(pattern=ALARM_ARN_PATTERN)]
"""A CloudWatch alarm ARN, validated against `ALARM_ARN_PATTERN`."""

type NonEmpty = Annotated[str, StringConstraints(min_length=1)]
"""A required, non-empty string."""


def alarm_name(arn: str) -> str:
    """The alarm name inside a CloudWatch alarm ARN.

    Args:
        arn: An ARN matching `ALARM_ARN_PATTERN`.

    Returns:
        The name, which may itself contain colons.
    """
    return arn.split(":alarm:", 1)[1]


def alarm_region(arn: str) -> str:
    """The region inside a CloudWatch alarm ARN.

    Args:
        arn: An ARN matching `ALARM_ARN_PATTERN`.

    Returns:
        The region, the fourth field of the ARN.
    """
    return arn.split(":", 4)[3]


class ComponentSpec(BaseModel):
    """One component on the page, in display order, and the alarms that decide its health."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    key: ComponentKey
    name: NonEmpty
    description: str | None
    alarm_arns: tuple[AlarmArn, ...]


class StatusPageConfig(BaseModel):
    """Everything one status page deployment is configured with."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: NonEmpty
    title: NonEmpty
    url: Annotated[str, StringConstraints(pattern=r"^https?://\S+$")]
    bucket: NonEmpty
    distribution_id: NonEmpty
    invalidate_on_change: Literal["true", "false"]
    cache_max_age_seconds: Annotated[int, Field(ge=0)]
    table_name: NonEmpty
    history_days: Annotated[int, Field(ge=1)]
    components: Annotated[tuple[ComponentSpec, ...], Field(min_length=1, max_length=MAX_COMPONENTS)]

    @field_validator("components", mode="before")
    @classmethod
    def _parse_components(cls, value: object) -> object:
        """Decode the components from the JSON string the environment carries.

        Args:
            value: The raw `STATUS_PAGE_COMPONENTS` value, or an already decoded list.

        Returns:
            The decoded value, for pydantic to validate.
        """
        if isinstance(value, str):
            return json.loads(value)
        return value

    @model_validator(mode="after")
    def _keys_are_unique(self) -> Self:
        """Refuse two components with one key, since every lookup is by key.

        Returns:
            The validated config.

        Raises:
            ValueError: When a key repeats.
        """
        keys = [component.key for component in self.components]
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        if duplicates:
            msg = f"STATUS_PAGE_COMPONENTS repeats the keys {duplicates}."
            raise ValueError(msg)
        return self

    @property
    def invalidates(self) -> bool:
        """Whether a change to the page creates a CloudFront invalidation."""
        return self.invalidate_on_change == "true"

    @property
    def cache_control(self) -> str:
        """The `Cache-Control` header every object is written with."""
        return f"public, max-age={self.cache_max_age_seconds}"

    @property
    def component_keys(self) -> frozenset[str]:
        """Every configured component key."""
        return frozenset(component.key for component in self.components)

    @classmethod
    def from_environ(cls, environ: Mapping[str, str]) -> StatusPageConfig:
        """Read the `STATUS_PAGE_*` variables.

        Args:
            environ: The process environment, or a stand-in for it.

        Returns:
            The parsed config.

        Raises:
            pydantic.ValidationError: When a variable is missing or malformed.
        """
        values = {field: environ.get(f"{ENV_PREFIX}{field.upper()}") for field in cls.model_fields}
        return cls.model_validate({key: value for key, value in values.items() if value is not None})
