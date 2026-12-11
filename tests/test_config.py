"""Tests for `webbpulse.config`."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar

import boto3
import pytest
from moto import mock_aws
from pydantic_settings import SettingsConfigDict
from pytest import MonkeyPatch

from webbpulse import security
from webbpulse.config import (
    DEFAULT_OAUTH_CLIENT_SECRET_KEYS,
    RATE_LIMIT_FREE_ENVIRONMENTS,
    BaseServiceSettings,
    BaseUrls,
    Environment,
    MissingSecretsError,
    SecretNotJsonObjectError,
    load_json_secret,
    rate_limits_apply,
    reset_secret_cache,
)


@pytest.fixture(autouse=True)
def _clear_secret_cache() -> Any:
    """The secret cache is process wide, so it must not leak between tests."""
    reset_secret_cache()
    yield
    reset_secret_cache()


class ServiceSettings(BaseServiceSettings):
    """A subclass, because that is how the base is meant to be used."""

    table_prefix: str = "webbpulse-test"


def test_defaults_fail_closed_to_production(monkeypatch: MonkeyPatch) -> None:
    """An unset environment reads as production, so a forgotten variable keeps every check on."""
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    settings = ServiceSettings()
    assert settings.environment == "production"
    assert settings.is_production is True
    assert settings.rate_limiting_enabled is True
    assert settings.log_level == "INFO"
    assert settings.app_secrets_arn == ""
    assert settings.cors_allow_origins == []


def test_local_is_still_available_when_set(monkeypatch: MonkeyPatch) -> None:
    """A local stack that names itself keeps the local, non-production behaviour."""
    monkeypatch.setenv("ENVIRONMENT", "local")
    settings = ServiceSettings()
    assert settings.environment == "local"
    assert settings.is_production is False
    assert settings.rate_limiting_enabled is False


def test_environment_is_read_from_the_environment(monkeypatch: MonkeyPatch) -> None:
    """ENVIRONMENT=production sets `environment` and flips `is_production`."""
    monkeypatch.setenv("ENVIRONMENT", "production")
    settings = ServiceSettings()
    assert settings.environment == "production"
    assert settings.is_production is True


def test_staging_is_not_production(monkeypatch: MonkeyPatch) -> None:
    """Guarding on `is_production` must not accidentally include staging."""
    monkeypatch.setenv("ENVIRONMENT", "staging")
    assert ServiceSettings().is_production is False


def test_an_unknown_environment_is_rejected(monkeypatch: MonkeyPatch) -> None:
    """An environment name outside the allowed set and the alias map raises."""
    monkeypatch.setenv("ENVIRONMENT", "qa")
    with pytest.raises(ValueError, match="environment"):
        ServiceSettings()


@pytest.mark.parametrize("given,expected", [("debug", "DEBUG"), ("Warning", "WARNING")])
def test_log_level_is_normalised(monkeypatch: MonkeyPatch, given: str, expected: str) -> None:
    """A log level of any case is upper cased."""
    monkeypatch.setenv("LOG_LEVEL", given)
    assert ServiceSettings().log_level == expected


def test_an_invalid_log_level_is_rejected(monkeypatch: MonkeyPatch) -> None:
    """A typo here would otherwise silently fall back and lose every log line below it."""
    monkeypatch.setenv("LOG_LEVEL", "VERBOSE")
    with pytest.raises(ValueError, match="log_level"):
        ServiceSettings()


def test_cors_origins_accept_a_comma_separated_string(monkeypatch: MonkeyPatch) -> None:
    """Terraform passes a plain string in an environment variable, not a JSON list."""
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", "https://a.example, https://b.example")
    assert ServiceSettings().cors_allow_origins == ["https://a.example", "https://b.example"]


def test_cors_origins_accept_a_json_list(monkeypatch: MonkeyPatch) -> None:
    """A JSON list in CORS_ALLOW_ORIGINS parses into a list of origins."""
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", '["https://a.example"]')
    assert ServiceSettings().cors_allow_origins == ["https://a.example"]


def test_cors_origins_empty_string_is_no_origins(monkeypatch: MonkeyPatch) -> None:
    """A blank CORS_ALLOW_ORIGINS means no allowed origins, not one empty origin."""
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", "  ")
    assert ServiceSettings().cors_allow_origins == []


def test_load_json_secret_returns_the_parsed_object() -> None:
    """`load_json_secret` returns the secret string parsed as a JSON object."""
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-west-2")
        arn = client.create_secret(Name="webbpulse-test/app", SecretString=json.dumps({"SECRET_KEY": "s3cret"}))["ARN"]
        assert load_json_secret(arn, "us-west-2") == {"SECRET_KEY": "s3cret"}


def test_load_json_secret_is_cached_per_arn() -> None:
    """On Lambda this cache is what keeps a warm invoke from calling Secrets Manager."""
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-west-2")
        arn = client.create_secret(Name="cached/app", SecretString='{"a": "1"}')["ARN"]

        assert load_json_secret(arn, "us-west-2") == {"a": "1"}
        client.put_secret_value(SecretId=arn, SecretString='{"a": "2"}')
        assert load_json_secret(arn, "us-west-2") == {"a": "1"}, "the cached value must be reused"

        reset_secret_cache()
        assert load_json_secret(arn, "us-west-2") == {"a": "2"}


def test_a_non_json_secret_raises() -> None:
    """A secret whose string is not JSON raises `SecretNotJsonObjectError`."""
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-west-2")
        arn = client.create_secret(Name="plain/app", SecretString="not json")["ARN"]
        with pytest.raises(SecretNotJsonObjectError, match="not valid JSON"):
            load_json_secret(arn, "us-west-2")


def test_a_json_array_secret_raises() -> None:
    """A JSON array parses but cannot be merged into settings, so it must fail loudly."""
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-west-2")
        arn = client.create_secret(Name="array/app", SecretString="[1, 2]")["ARN"]
        with pytest.raises(SecretNotJsonObjectError, match="expected a JSON object"):
            load_json_secret(arn, "us-west-2")


def test_load_secrets_is_empty_without_an_arn(monkeypatch: MonkeyPatch) -> None:
    """Local development and tests configure from the environment, which is not an error."""
    monkeypatch.delenv("APP_SECRETS_ARN", raising=False)
    assert ServiceSettings().load_secrets() == {}


def test_load_secrets_reads_the_configured_arn(monkeypatch: MonkeyPatch) -> None:
    """`load_secrets` reads the secret named by APP_SECRETS_ARN."""
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-west-2")
        arn = client.create_secret(Name="wired/app", SecretString='{"K": "V"}')["ARN"]
        monkeypatch.setenv("APP_SECRETS_ARN", arn)
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
        assert ServiceSettings().load_secrets() == {"K": "V"}


def test_importing_the_module_calls_no_aws(monkeypatch: MonkeyPatch) -> None:
    """Importing the module and constructing settings must make no boto3 client."""
    import boto3 as boto3_module

    def explode(*args: Any, **kwargs: Any) -> Any:
        """Fail if boto3 builds a client during import or construction."""
        msg = "boto3.client must not be called during import or construction."
        raise AssertionError(msg)

    monkeypatch.setattr(boto3_module, "client", explode)
    ServiceSettings()


def test_staging_and_local_are_the_rate_limit_free_environments() -> None:
    """The convention every limiter follows: staging and local never limit, the rest always do."""
    assert frozenset({"local", "staging"}) == RATE_LIMIT_FREE_ENVIRONMENTS
    for free in ("staging", " Staging ", "local", " LOCAL "):
        assert rate_limits_apply(free) is False
    for environment in ("test", "production"):
        assert rate_limits_apply(environment) is True


def test_rate_limiting_enabled_follows_the_environment(monkeypatch: MonkeyPatch) -> None:
    """`rate_limiting_enabled` is the convention read through the settings object."""
    monkeypatch.setenv("ENVIRONMENT", "staging")
    assert ServiceSettings().rate_limiting_enabled is False
    monkeypatch.setenv("ENVIRONMENT", "production")
    assert ServiceSettings().rate_limiting_enabled is True


class LegacySettings(BaseServiceSettings):
    """A product that keeps its own uppercase spellings, as STUP, CAR, PORT and TF do."""

    legacy_field_map: ClassVar[Mapping[str, str]] = {
        "ENVIRONMENT": "environment",
        "LOG_LEVEL": "log_level",
        "CORS_ORIGINS": "cors_allow_origins",
        "PROJECT_NAME": "service_name",
    }
    unknown_environment: ClassVar[Environment | None] = "local"
    localhost_origins: ClassVar[Sequence[str]] = ("http://localhost:5173",)

    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    CORS_ORIGINS: str = ""
    PROJECT_NAME: str = "legacy"


class CaseSensitiveSettings(BaseServiceSettings):
    """A product whose settings are case sensitive and name the environment differently."""

    model_config = SettingsConfigDict(case_sensitive=True, extra="ignore")
    legacy_field_map: ClassVar[Mapping[str, str]] = {"APP_ENVIRONMENT": "environment"}

    APP_ENVIRONMENT: str = "development"


@pytest.fixture
def _clean_environment(monkeypatch: MonkeyPatch) -> None:
    """Remove every variable these tests read, so the host's own values cannot leak in."""
    for name in (
        "ENVIRONMENT",
        "APP_ENVIRONMENT",
        "LOG_LEVEL",
        "CORS_ORIGINS",
        "CORS_ALLOW_ORIGINS",
        "PROJECT_NAME",
        "SERVICE_NAME",
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "APP_SECRETS_ARN",
        "OAUTH_GOOGLE_CLIENT_SECRET",
        "OAUTH_GITHUB_CLIENT_SECRET",
        "ALPHA",
        "BETA",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.usefixtures("_clean_environment")
@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("dev", "local"),
        ("development", "local"),
        (" Local ", "local"),
        ("testing", "test"),
        ("stage", "staging"),
        ("STAGING", "staging"),
        ("prod", "production"),
        ("Production", "production"),
    ],
)
def test_environment_aliases_map_onto_the_literal(monkeypatch: MonkeyPatch, given: str, expected: str) -> None:
    """Every product's free-text spellings land on the base class's four environments."""
    monkeypatch.setenv("ENVIRONMENT", given)
    assert ServiceSettings().environment == expected


@pytest.mark.usefixtures("_clean_environment")
def test_environment_aliases_apply_to_init_kwargs() -> None:
    """The alias map applies to every source, not only the environment."""
    assert ServiceSettings(environment="prod").environment == "production"  # type: ignore[arg-type]


@pytest.mark.usefixtures("_clean_environment")
def test_a_subclass_can_extend_the_alias_map(monkeypatch: MonkeyPatch) -> None:
    """`environment_aliases` is a class variable a product can replace."""

    class QaSettings(BaseServiceSettings):
        """A product that calls its staging deployment `qa`."""

        environment_aliases: ClassVar[Mapping[str, Environment]] = {"qa": "staging"}

    monkeypatch.setenv("ENVIRONMENT", "qa")
    assert QaSettings().environment == "staging"


@pytest.mark.usefixtures("_clean_environment")
def test_unknown_environment_lands_on_the_configured_fallback(monkeypatch: MonkeyPatch) -> None:
    """With `unknown_environment` set, an unrecognised spelling falls back rather than raising."""
    monkeypatch.setenv("ENVIRONMENT", "typo")
    settings = LegacySettings()
    assert settings.environment == "local"
    assert settings.ENVIRONMENT == "typo"


@pytest.mark.usefixtures("_clean_environment")
def test_legacy_fields_mirror_onto_the_base_fields(monkeypatch: MonkeyPatch) -> None:
    """Each legacy field feeds its base field through the base field's own validation."""
    monkeypatch.setenv("ENVIRONMENT", "prod")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv("CORS_ORIGINS", "https://b.example, https://a.example")
    monkeypatch.setenv("PROJECT_NAME", "Legacy API")
    settings = LegacySettings()
    assert settings.environment == "production"
    assert settings.ENVIRONMENT == "prod"
    assert settings.log_level == "DEBUG"
    assert settings.cors_allow_origins == ["https://b.example", "https://a.example"]
    assert settings.service_name == "Legacy API"


@pytest.mark.usefixtures("_clean_environment")
def test_an_unset_legacy_field_supplies_its_default() -> None:
    """A legacy field's default feeds the base field when neither was supplied."""
    settings = LegacySettings()
    assert settings.environment == "local"
    assert settings.service_name == "legacy"


@pytest.mark.usefixtures("_clean_environment")
def test_an_unset_legacy_field_does_not_override_a_supplied_base_field(monkeypatch: MonkeyPatch) -> None:
    """The base field set on its own keeps its value when the legacy field is left unset."""
    monkeypatch.setenv("SERVICE_NAME", "from-base")
    assert LegacySettings().service_name == "from-base"


@pytest.mark.usefixtures("_clean_environment")
def test_a_supplied_legacy_field_wins_over_the_base_field(monkeypatch: MonkeyPatch) -> None:
    """When both are supplied the legacy spelling wins, as the product copies did."""
    monkeypatch.setenv("SERVICE_NAME", "from-base")
    monkeypatch.setenv("PROJECT_NAME", "from-legacy")
    assert LegacySettings().service_name == "from-legacy"


@pytest.mark.usefixtures("_clean_environment")
def test_a_mirrored_value_is_still_validated(monkeypatch: MonkeyPatch) -> None:
    """A bad legacy value fails the base field's validation rather than slipping past it."""
    monkeypatch.setenv("LOG_LEVEL", "VERBOSE")
    with pytest.raises(ValueError, match="log_level"):
        LegacySettings()


@pytest.mark.usefixtures("_clean_environment")
def test_a_case_sensitive_subclass_mirrors_its_own_environment_name(monkeypatch: MonkeyPatch) -> None:
    """STUP and CAR read `APP_ENVIRONMENT` with case sensitive settings."""
    monkeypatch.setenv("APP_ENVIRONMENT", "staging")
    settings = CaseSensitiveSettings()
    assert settings.environment == "staging"
    assert settings.is_deployed is True
    assert settings.is_production is False


@pytest.mark.usefixtures("_clean_environment")
def test_localhost_origins_are_added_for_an_explicit_local_spelling(monkeypatch: MonkeyPatch) -> None:
    """A workstation stack answers its own dev server."""
    monkeypatch.setenv("ENVIRONMENT", "dev")
    monkeypatch.setenv("CORS_ORIGINS", "https://a.example")
    assert LegacySettings().cors_allow_origins == ["http://localhost:5173", "https://a.example"]


@pytest.mark.usefixtures("_clean_environment")
@pytest.mark.parametrize("environment", ["production", "staging", "test", "typo"])
def test_localhost_origins_are_excluded_elsewhere(monkeypatch: MonkeyPatch, environment: str) -> None:
    """Deployed stacks, tests and an unrecognised spelling that fell back to local stay closed."""
    monkeypatch.setenv("ENVIRONMENT", environment)
    monkeypatch.setenv("CORS_ORIGINS", "https://a.example")
    assert LegacySettings().cors_allow_origins == ["https://a.example"]


@pytest.mark.usefixtures("_clean_environment")
def test_cors_origins_accept_csv_and_json_through_init() -> None:
    """The CSV and JSON forms parse wherever the value comes from, not only the environment."""
    assert ServiceSettings(cors_allow_origins="https://a.example,https://b.example").cors_allow_origins == [  # type: ignore[arg-type]
        "https://a.example",
        "https://b.example",
    ]
    assert ServiceSettings(cors_allow_origins='["https://a.example"]').cors_allow_origins == [  # type: ignore[arg-type]
        "https://a.example"
    ]


@pytest.mark.usefixtures("_clean_environment")
def test_cors_origins_reject_json_that_is_not_a_list_of_strings() -> None:
    """A JSON value of the wrong shape is an error rather than one odd origin."""
    with pytest.raises(ValueError, match="list of strings"):
        ServiceSettings(cors_allow_origins="[1, 2]")  # type: ignore[arg-type]


@pytest.mark.usefixtures("_clean_environment")
@pytest.mark.parametrize(
    ("environment", "deployed", "production"),
    [("local", False, False), ("test", False, False), ("staging", True, False), ("production", True, True)],
)
def test_is_deployed_includes_staging_and_is_production_does_not(
    monkeypatch: MonkeyPatch, environment: str, deployed: bool, production: bool
) -> None:
    """`is_deployed` means not local; `is_production` means production only."""
    monkeypatch.setenv("ENVIRONMENT", environment)
    settings = ServiceSettings()
    assert settings.is_deployed is deployed
    assert settings.is_production is production


@pytest.mark.usefixtures("_clean_environment")
@pytest.mark.parametrize(
    ("variables", "expected"),
    [
        ({}, None),
        ({"AWS_REGION": "auto"}, None),
        ({"AWS_REGION": " "}, None),
        ({"AWS_DEFAULT_REGION": "us-east-1"}, "us-east-1"),
        ({"AWS_REGION": "us-west-2", "AWS_DEFAULT_REGION": "us-east-1"}, "us-west-2"),
    ],
)
def test_aws_region_prefers_aws_region_and_reads_auto_as_unset(
    monkeypatch: MonkeyPatch, variables: dict[str, str], expected: str | None
) -> None:
    """AWS_REGION wins, AWS_DEFAULT_REGION is the fallback, and `auto` means unset."""
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    assert ServiceSettings().aws_region == expected


@pytest.mark.usefixtures("_clean_environment")
def test_aws_region_reads_through_a_case_sensitive_subclass(monkeypatch: MonkeyPatch) -> None:
    """The uppercase variable names match exactly when settings are case sensitive."""
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")
    assert CaseSensitiveSettings().aws_region == "eu-west-1"


@pytest.mark.usefixtures("_clean_environment")
@pytest.mark.parametrize(
    ("environment", "expected"),
    [
        ("production", BaseUrls("https://www.example.com", "https://api.example.com")),
        ("staging", BaseUrls("https://staging.example.com", "https://api.staging.example.com")),
        ("local", BaseUrls("http://localhost:4000", "http://localhost:8000")),
        ("test", BaseUrls("http://localhost:4000", "http://localhost:8000")),
    ],
)
def test_base_urls_follow_the_environment(monkeypatch: MonkeyPatch, environment: str, expected: BaseUrls) -> None:
    """Origins derive from the product host by environment."""
    monkeypatch.setenv("ENVIRONMENT", environment)
    assert ServiceSettings().base_urls("example.com", frontend_prefix="www.") == expected


@pytest.mark.usefixtures("_clean_environment")
def test_base_urls_unpack_as_a_pair_and_take_local_overrides(monkeypatch: MonkeyPatch) -> None:
    """The result unpacks as `(frontend, api)`, and local origins are configurable."""
    monkeypatch.setenv("ENVIRONMENT", "local")
    frontend, api = ServiceSettings().base_urls(
        "example.com", local_frontend="http://localhost:5173/", local_api="http://localhost:9000"
    )
    assert (frontend, api) == ("http://localhost:5173", "http://localhost:9000")


@pytest.fixture
def _app_secret(monkeypatch: MonkeyPatch) -> Any:
    """Create a moto app secret holding ALPHA and the Google OAuth secret, and point at it."""
    security.reset_secret_cache()
    with mock_aws():
        client = boto3.client("secretsmanager", region_name="us-west-2")
        arn = client.create_secret(
            Name="svc/app",
            SecretString=json.dumps({"ALPHA": "from-secret", "OAUTH_GOOGLE_CLIENT_SECRET": "g-secret", "EMPTY": ""}),
        )["ARN"]
        monkeypatch.setenv("APP_SECRETS_ARN", arn)
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
        yield arn
    security.reset_secret_cache()


@pytest.mark.usefixtures("_clean_environment")
def test_resolve_secret_is_none_without_env_or_arn() -> None:
    """No environment value and no ARN resolves to nothing, without touching AWS."""
    assert ServiceSettings().resolve_secret("ALPHA") is None


@pytest.mark.usefixtures("_clean_environment", "_app_secret")
def test_resolve_secret_reads_the_app_secret() -> None:
    """A name the environment lacks comes from the app secret."""
    settings = ServiceSettings()
    assert settings.resolve_secret("ALPHA") == "from-secret"
    assert settings.resolve_secret("EMPTY") is None
    assert settings.resolve_secret("ABSENT") is None


@pytest.mark.usefixtures("_clean_environment", "_app_secret")
def test_resolve_secret_prefers_the_environment(monkeypatch: MonkeyPatch) -> None:
    """The environment wins over the app secret."""
    monkeypatch.setenv("ALPHA", "from-env")
    assert ServiceSettings().resolve_secret("ALPHA") == "from-env"


@pytest.mark.usefixtures("_clean_environment")
def test_resolve_secret_does_not_read_the_secret_when_the_environment_has_it(monkeypatch: MonkeyPatch) -> None:
    """An environment value means no Secrets Manager call at all."""
    import boto3 as boto3_module

    def explode(*args: Any, **kwargs: Any) -> Any:
        """Fail if a Secrets Manager client is built."""
        msg = "no client expected"
        raise AssertionError(msg)

    monkeypatch.setattr(boto3_module, "client", explode)
    monkeypatch.setenv("APP_SECRETS_ARN", "arn:aws:secretsmanager:us-west-2:1:secret:never")
    monkeypatch.setenv("ALPHA", "from-env")
    assert ServiceSettings().resolve_secret("ALPHA") == "from-env"


@pytest.mark.usefixtures("_clean_environment", "_app_secret")
def test_require_secrets_names_every_missing_secret() -> None:
    """One error lists every missing name, so a deploy fixes them in one pass."""
    with pytest.raises(MissingSecretsError) as raised:
        ServiceSettings().require_secrets("BETA", "ALPHA", "ABSENT")
    assert raised.value.missing == ("ABSENT", "BETA")
    assert "ABSENT, BETA" in str(raised.value)
    assert "from-secret" not in str(raised.value)


@pytest.mark.usefixtures("_clean_environment", "_app_secret")
def test_require_secrets_passes_when_everything_resolves(monkeypatch: MonkeyPatch) -> None:
    """Names from either source satisfy it."""
    monkeypatch.setenv("BETA", "from-env")
    ServiceSettings().require_secrets("ALPHA", "BETA")


@pytest.mark.usefixtures("_clean_environment")
def test_require_secrets_rejects_names_outside_secret_names(monkeypatch: MonkeyPatch) -> None:
    """With `secret_names` declared, a misspelt name is an error rather than a missing secret."""

    class DeclaredSettings(BaseServiceSettings):
        """A product that declares its secret names."""

        secret_names: ClassVar[frozenset[str] | None] = frozenset({"ALPHA"})

    monkeypatch.setenv("ALPHA", "x")
    DeclaredSettings().require_secrets("ALPHA")
    with pytest.raises(ValueError, match="Unknown secret"):
        DeclaredSettings().require_secrets("ALPAH")


@pytest.mark.usefixtures("_clean_environment", "_app_secret")
def test_oauth_client_secrets_merge_the_environment_over_the_secret(monkeypatch: MonkeyPatch) -> None:
    """Each provider resolves independently; one with no secret anywhere is left out."""
    assert ServiceSettings().oauth_client_secrets() == {"google": "g-secret"}
    monkeypatch.setenv("OAUTH_GITHUB_CLIENT_SECRET", "gh-env")
    monkeypatch.setenv("OAUTH_GOOGLE_CLIENT_SECRET", "g-env")
    assert ServiceSettings().oauth_client_secrets() == {"google": "g-env", "github": "gh-env"}


@pytest.mark.usefixtures("_clean_environment")
def test_oauth_client_secrets_are_empty_when_nothing_is_configured() -> None:
    """No provider configured means no OAuth route, which is correct rather than an error."""
    assert ServiceSettings().oauth_client_secrets() == {}
    assert DEFAULT_OAUTH_CLIENT_SECRET_KEYS == {
        "google": "OAUTH_GOOGLE_CLIENT_SECRET",
        "github": "OAUTH_GITHUB_CLIENT_SECRET",
    }


@pytest.mark.usefixtures("_clean_environment")
def test_oauth_client_secrets_take_a_custom_key_map(monkeypatch: MonkeyPatch) -> None:
    """A product with other providers passes its own map."""
    monkeypatch.setenv("ALPHA", "a")
    assert ServiceSettings().oauth_client_secrets({"alpha": "ALPHA", "beta": "BETA"}) == {"alpha": "a"}
