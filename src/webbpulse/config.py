"""Settings base and the Secrets Manager JSON secret loader.

`BaseServiceSettings` is the pydantic-settings base every service subclasses: it maps
free-text environment aliases, mirrors a product's legacy field names onto its own fields,
parses CORS origins as CSV or JSON, normalises the AWS region, derives base URLs and resolves
secrets from the environment or the app secret. `load_json_secret` reads one JSON secret,
cached per ARN. Neither reads AWS at import time.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from functools import lru_cache
from typing import TYPE_CHECKING, Any, ClassVar, Literal, NamedTuple, get_args

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

if TYPE_CHECKING:  # pragma: no cover
    from mypy_boto3_secretsmanager.client import SecretsManagerClient

__all__ = [
    "DEFAULT_ENVIRONMENT_ALIASES",
    "DEFAULT_OAUTH_CLIENT_SECRET_KEYS",
    "DEPLOYED_ENVIRONMENTS",
    "RATE_LIMIT_FREE_ENVIRONMENTS",
    "BaseServiceSettings",
    "BaseUrls",
    "Environment",
    "MissingSecretsError",
    "SecretNotJsonObjectError",
    "fetch_json_secret",
    "load_json_secret",
    "rate_limits_apply",
    "read_json_secret",
    "reset_secret_cache",
    "split_csv",
]

Environment = Literal["local", "test", "staging", "production"]

APP_SECRETS_ARN_ENV = "APP_SECRETS_ARN"

RATE_LIMIT_FREE_ENVIRONMENTS: frozenset[str] = frozenset({"local", "staging"})

DEPLOYED_ENVIRONMENTS: frozenset[Environment] = frozenset({"staging", "production"})
"""The environments that run in a cloud account rather than on a workstation or CI runner."""

DEFAULT_ENVIRONMENT_ALIASES: Mapping[str, Environment] = {
    "development": "local",
    "dev": "local",
    "local": "local",
    "test": "test",
    "testing": "test",
    "stage": "staging",
    "staging": "staging",
    "production": "production",
    "prod": "production",
}
"""The free-text environment spellings every product accepts, keyed lower case."""

DEFAULT_OAUTH_CLIENT_SECRET_KEYS: Mapping[str, str] = {
    "google": "OAUTH_GOOGLE_CLIENT_SECRET",
    "github": "OAUTH_GITHUB_CLIENT_SECRET",
}
"""Each OAuth provider and the secret name holding its client secret."""

_CANONICAL_ENVIRONMENTS: Mapping[str, Environment] = {name: name for name in get_args(Environment)}

_LOG_LEVELS = frozenset({"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"})

_UNSET_REGIONS = frozenset({"", "auto"})


class SecretNotJsonObjectError(ValueError):
    """Raised when a secret's value is not a JSON object and so cannot become settings."""


class MissingSecretsError(ValueError):
    """Raised by `require_secrets` naming every secret that resolved to nothing.

    Attributes:
        missing: The missing secret names, sorted.
    """

    def __init__(self, missing: Sequence[str]) -> None:
        """Build the error from the names that did not resolve.

        Args:
            missing: Every secret name that resolved to nothing.
        """
        self.missing: tuple[str, ...] = tuple(sorted(missing))
        super().__init__(
            "Missing required secret(s) (set them as environment variables or in the "
            f"APP_SECRETS_ARN secret): {', '.join(self.missing)}"
        )


class BaseUrls(NamedTuple):
    """The public origins of a product's SPA and API, neither with a trailing slash."""

    frontend: str
    api: str


def _parse_origins(value: str) -> list[str]:
    """Parse an origin list written as CSV or as a JSON list of strings.

    Args:
        value: The raw text.

    Returns:
        The origins, stripped, with empty entries dropped.

    Raises:
        ValueError: When the text looks like JSON but is not a list of strings.
    """
    stripped = value.strip()
    if not stripped.startswith("["):
        return split_csv(stripped)
    parsed: object = json.loads(stripped)
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        msg = "cors_allow_origins JSON must be a list of strings"
        raise ValueError(msg)
    return [item.strip() for item in parsed if item.strip()]


def rate_limits_apply(environment: str) -> bool:
    """Whether a deployment named `environment` rate limits its callers at all.

    Staging never does: reaching it already takes the access gate, and the full e2e suite
    runs there at whatever speed it can. Local never does either: a local stack is one
    developer or one CI runner sharing a single source IP bucket, so the limiter would pace
    a run it protects nothing from. Test and production keep their limits, so the limiter is
    exercised in the suite and applies everywhere a stranger can reach.
    """
    return environment.strip().lower() not in RATE_LIMIT_FREE_ENVIRONMENTS


def split_csv(value: str) -> list[str]:
    """Split a comma separated environment value into a list, dropping empty entries."""
    return [part.strip() for part in value.split(",") if part.strip()]


class _CsvOrJsonEnvSource(PydanticBaseSettingsSource):
    """Wrap a settings source so list fields accept CSV as well as JSON.

    Only the decoding of a complex value is overridden; everything else is delegated to the
    wrapped source.
    """

    def __init__(self, wrapped: PydanticBaseSettingsSource) -> None:
        """Wrap `wrapped`, capturing its real JSON decoder before any rebinding."""
        self._wrapped = wrapped
        self._decode_json = wrapped.decode_complex_value
        super().__init__(wrapped.settings_cls)

    def decode_complex_value(self, field_name: str, field: Any, value: Any) -> Any:
        """Decode a complex value, treating a non-JSON-looking string as CSV."""
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if not stripped.startswith(("[", "{", '"')):
                return split_csv(stripped)
        return self._decode_json(field_name, field, value)

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        """Delegate field lookup to the wrapped source."""
        return self._wrapped.get_field_value(field, field_name)

    def __call__(self) -> dict[str, Any]:
        """Run the wrapped source with this decoder installed on it for the call."""
        self._wrapped.decode_complex_value = self.decode_complex_value  # type: ignore[method-assign]
        try:
            return self._wrapped()
        finally:
            self._wrapped.decode_complex_value = self._decode_json  # type: ignore[method-assign]


class BaseServiceSettings(BaseSettings):
    """Base settings for a WebbPulse service.

    Subclass it, add the service's own fields, and instantiate the subclass behind an
    `lru_cache` so construction happens on first use rather than at import.
    """

    environment_aliases: ClassVar[Mapping[str, Environment]] = DEFAULT_ENVIRONMENT_ALIASES
    """Free-text environment spellings, keyed lower case, mapped before `environment` validates."""

    unknown_environment: ClassVar[Environment | None] = None
    """Where a spelling outside `environment_aliases` lands. `None` rejects it instead."""

    legacy_field_map: ClassVar[Mapping[str, str]] = {}
    """A subclass's own field names mapped to the base field each one feeds.

    An explicitly supplied legacy field wins over the base field; an unsupplied one supplies
    its default only when the base field was not supplied either.
    """

    localhost_origins: ClassVar[Sequence[str]] = ()
    """Origins added to `cors_allow_origins` when the environment was explicitly a local
    spelling, never for an unrecognised one that `unknown_environment` sent to `local`."""

    secret_names: ClassVar[frozenset[str] | None] = None
    """When set, the only names `require_secrets` accepts. `None` accepts any name."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: Environment = Field(
        default="production",
        description=(
            "Which deployment this is. Drives defaults elsewhere, never behaviour here. Unset "
            "reads as `production`, so a deployment that forgets it keeps its rate limits and "
            "production checks; a local stack or test suite sets `local` or `test` explicitly."
        ),
    )
    service_name: str = Field(
        default="webbpulse",
        description="Logical service name. Becomes the OpenTelemetry service.name.",
    )
    log_level: str = Field(
        default="INFO",
        description="Root log level, one of the standard logging level names.",
    )
    app_secrets_arn: str = Field(
        default="",
        description=(
            "ARN of the single Secrets Manager JSON secret for this service and "
            "environment. Empty locally, where secrets come from the environment."
        ),
    )
    cors_allow_origins: list[str] = Field(
        default_factory=list,
        description="Exact origins allowed by CORS. Never '*' when credentials are sent.",
    )
    cors_allow_credentials: bool = Field(
        default=True,
        description="Whether CORS permits cookies. Both apps authenticate by cookie.",
    )
    origin_verify_header: str = Field(
        default="",
        description=(
            "Name of the header a CloudFront `/api/*` behavior adds as a custom origin header, "
            "whose value is the `ORIGIN_VERIFY_SECRET` secret. When both are set and a request "
            "carries the header with that value, `webbpulse.http.client_ip` trusts the viewer "
            "IP CloudFront reports. Empty disables it, so only API Gateway's `sourceIp` counts."
        ),
    )
    aws_region: str | None = Field(
        default=None,
        validation_alias=AliasChoices("aws_region", "AWS_REGION", "AWS_DEFAULT_REGION"),
        description=(
            "Region for AWS clients, from AWS_REGION or else AWS_DEFAULT_REGION. Blank or "
            "`auto` reads as unset, so boto3 falls back to its own resolution."
        ),
    )

    @model_validator(mode="before")
    @classmethod
    def _apply_legacy_fields_and_aliases(cls, data: Any) -> Any:
        """Mirror legacy fields onto base fields, then map the environment alias.

        Runs before field validation, so every mirrored value goes through the base field's
        own validators and an aliased environment never meets the `Literal` raw.

        Args:
            data: The merged input from every settings source.

        Returns:
            The input with base fields filled and the environment mapped.
        """
        if not isinstance(data, dict):
            return data
        merged: dict[str, Any] = dict(data)
        for legacy, base in cls.legacy_field_map.items():
            if legacy in merged:
                merged[base] = merged[legacy]
            elif base not in merged and legacy in cls.model_fields:
                default = cls.model_fields[legacy].get_default(call_default_factory=True)
                if default is not None:
                    merged[base] = default
        raw = merged.get("environment")
        if not isinstance(raw, str):
            return merged
        key = raw.strip().lower()
        mapped = cls.environment_aliases.get(key) or _CANONICAL_ENVIRONMENTS.get(key)
        explicitly_local = mapped == "local"
        if mapped is None:
            mapped = cls.unknown_environment
        if mapped is None:
            return merged
        merged["environment"] = mapped
        if explicitly_local and cls.localhost_origins:
            current = merged.get("cors_allow_origins", [])
            origins = _parse_origins(current) if isinstance(current, str) else list(current)
            merged["cors_allow_origins"] = sorted({*origins, *cls.localhost_origins})
        return merged

    @field_validator("cors_allow_origins", mode="before")
    @classmethod
    def _parse_cors_allow_origins(cls, value: object) -> object:
        """Accept a CSV string or a JSON list string as well as a list.

        Args:
            value: The raw value.

        Returns:
            A list of origins for a string, or the value unchanged.
        """
        if isinstance(value, str):
            return _parse_origins(value)
        return value

    @field_validator("aws_region", mode="before")
    @classmethod
    def _normalise_aws_region(cls, value: object) -> object:
        """Read a blank region or the placeholder `auto` as unset.

        Args:
            value: The raw value.

        Returns:
            `None` for an unset region, the stripped region otherwise.
        """
        if isinstance(value, str):
            stripped = value.strip()
            return None if stripped.lower() in _UNSET_REGIONS else stripped
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalise_log_level(cls, value: object) -> object:
        """Accept `info` and `INFO` alike, and reject a level that logging cannot use."""
        if not isinstance(value, str):
            return value
        upper = value.strip().upper()
        if upper not in _LOG_LEVELS:
            msg = f"log_level must be one of {sorted(_LOG_LEVELS)}, got {value!r}"
            raise ValueError(msg)
        return upper

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        """Parse list-valued environment and dotenv variables as CSV as well as JSON.

        The source decodes complex values before any validator runs, so the CSV form has to
        be handled at the source layer.
        """
        return (
            init_settings,
            _CsvOrJsonEnvSource(env_settings),
            _CsvOrJsonEnvSource(dotenv_settings),
            file_secret_settings,
        )

    @property
    def is_production(self) -> bool:
        """True in production only. Staging is not production."""
        return self.environment == "production"

    @property
    def is_deployed(self) -> bool:
        """True in staging and production: anywhere that is not a workstation or CI runner.

        Use this, not `is_production`, for behaviour every cloud deployment shares, such as
        `Secure` cookies or hiding error detail.
        """
        return self.environment in DEPLOYED_ENVIRONMENTS

    def base_urls(
        self,
        host: str,
        *,
        frontend_prefix: str = "",
        local_frontend: str = "http://localhost:4000",
        local_api: str = "http://localhost:8000",
    ) -> BaseUrls:
        """The SPA and API origins for this environment, derived from the product's host.

        Production serves the SPA at `https://<frontend_prefix><host>` and the API at
        `https://api.<host>`; staging at `https://staging.<host>` and
        `https://api.staging.<host>`. Local and test use the local origins.

        Args:
            host: The product's production apex host, such as `standupless.dev`.
            frontend_prefix: A prefix for the production SPA host only, such as `www.`.
            local_frontend: The SPA origin for local and test.
            local_api: The API origin for local and test.

        Returns:
            The frontend and API origins, without trailing slashes.
        """
        if self.environment == "production":
            return BaseUrls(f"https://{frontend_prefix}{host}", f"https://api.{host}")
        if self.environment == "staging":
            return BaseUrls(f"https://staging.{host}", f"https://api.staging.{host}")
        return BaseUrls(local_frontend.rstrip("/"), local_api.rstrip("/"))

    def resolve_secret(self, name: str) -> str | None:
        """Resolve one secret, from the environment first and the app secret second.

        The app secret is the JSON secret `app_secrets_arn` (or the `APP_SECRETS_ARN`
        variable) names, read through `webbpulse.security.app_secrets` and so cached per
        process. It is read only when the environment does not supply the name.

        Args:
            name: The secret's name, the same in the environment and in the JSON secret.

        Returns:
            The value, or `None` when neither supplies a non-empty one.

        Raises:
            SecretNotJsonObjectError: When the app secret is not a JSON object.
        """
        from_env = os.environ.get(name, "")
        if from_env:
            return from_env
        arn = self.app_secrets_arn or os.environ.get(APP_SECRETS_ARN_ENV, "")
        if not arn:
            return None
        from webbpulse.security import app_secrets  # noqa: PLC0415

        return app_secrets(arn, region_name=self.aws_region).get(name) or None

    def require_secrets(self, *names: str) -> None:
        """Raise unless every named secret resolves to a non-empty value.

        Call it at the point of use rather than at import, so a function that never uses a
        secret needs neither the secret nor the IAM grant to read it.

        Args:
            *names: The secret names to check.

        Raises:
            ValueError: When `secret_names` is set and a name is not in it.
            MissingSecretsError: Naming every secret that resolved to nothing.
        """
        if self.secret_names is not None:
            unknown = sorted(name for name in names if name not in self.secret_names)
            if unknown:
                msg = f"Unknown secret(s): {', '.join(unknown)}"
                raise ValueError(msg)
        missing = [name for name in names if self.resolve_secret(name) is None]
        if missing:
            raise MissingSecretsError(missing)

    def oauth_client_secrets(
        self,
        keys: Mapping[str, str] = DEFAULT_OAUTH_CLIENT_SECRET_KEYS,
    ) -> dict[str, str]:
        """The OAuth client secrets that resolve, keyed by provider, possibly empty.

        An empty result is correct where no provider is configured: the identity router
        then declares no OAuth route.

        Args:
            keys: Each provider mapped to the secret name holding its client secret.

        Returns:
            Each provider whose secret resolved, mapped to that secret.
        """
        resolved = {provider: self.resolve_secret(name) for provider, name in keys.items()}
        return {provider: value for provider, value in resolved.items() if value is not None}

    @property
    def rate_limiting_enabled(self) -> bool:
        """Whether this deployment rate limits, by the `rate_limits_apply` convention.

        Wire every limiter the service has through this, so staging turns all of them off
        together and a product never needs a per-environment variable to do it.
        """
        return rate_limits_apply(self.environment)

    def load_secrets(self) -> dict[str, Any]:
        """Load this service's JSON secret, or return `{}` when no ARN is configured.

        Local development and tests set no ARN and read their configuration from the
        environment, so an empty result is the normal path there rather than an error.
        """
        arn = self.app_secrets_arn or os.environ.get(APP_SECRETS_ARN_ENV, "")
        if not arn:
            return {}
        return load_json_secret(arn)


@lru_cache(maxsize=1)
def _secrets_client(region_name: str | None) -> SecretsManagerClient:
    """Create the Secrets Manager client once per process, keyed on region."""
    import boto3  # noqa: PLC0415

    client: SecretsManagerClient = boto3.client("secretsmanager", region_name=region_name)
    return client


def read_json_secret(arn: str, client: Any) -> dict[str, Any]:
    """Fetch `arn` through `client` and parse its value as a JSON object, uncached.

    The uncached half of `load_json_secret`, for a caller holding its own client. Raises
    `SecretNotJsonObjectError` when the value is not a JSON object.
    """
    response = client.get_secret_value(SecretId=arn)
    raw = response.get("SecretString")
    if raw is None:
        msg = f"Secret {arn} holds binary data, not a JSON object."
        raise SecretNotJsonObjectError(msg)

    try:
        parsed: object = json.loads(raw)
    except json.JSONDecodeError as exc:
        msg = f"Secret {arn} is not valid JSON: {exc}"
        raise SecretNotJsonObjectError(msg) from exc

    if not isinstance(parsed, dict):
        msg = f"Secret {arn} parsed as {type(parsed).__name__}, expected a JSON object."
        raise SecretNotJsonObjectError(msg)
    return parsed


def fetch_json_secret(arn: str, region_name: str | None = None) -> dict[str, Any]:
    """Fetch one secret through the shared Secrets Manager client, bypassing the secret cache.

    The client is still built once per process and region; only the value is read afresh.
    For a caller that keeps its own cache with its own expiry, such as
    `webbpulse.security.app_secrets`.

    Args:
        arn: The secret to read.
        region_name: Region for the shared client.

    Returns:
        The secret value parsed as a JSON object.

    Raises:
        SecretNotJsonObjectError: When the value is not a JSON object.
    """
    return read_json_secret(arn, _secrets_client(region_name))


@lru_cache(maxsize=8)
def load_json_secret(arn: str, region_name: str | None = None) -> dict[str, Any]:
    """Fetch one Secrets Manager secret and parse its value as a JSON object.

    Cached per `(arn, region_name)` for the life of the process. Raises
    `SecretNotJsonObjectError` when the value is not a JSON object.
    """
    return read_json_secret(arn, _secrets_client(region_name))


def reset_secret_cache() -> None:
    """Clear the secret and client caches. For tests, and for a credential rotation test."""
    load_json_secret.cache_clear()
    _secrets_client.cache_clear()
