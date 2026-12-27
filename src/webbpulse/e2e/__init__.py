"""The `webbpulse.e2e` pytest plugin: fixtures for post-deploy tests against a real stage.

Enable it from a product's `e2e/conftest.py`:

    pytest_plugins = ["webbpulse.e2e"]

and collect the generic suite from `e2e/test_shared.py` by importing its groups and the
parametrisation hook:

    from webbpulse.e2e.suite import (
        TestAccessLogHealth,
        TestBrowser,
        TestCoverage,
        TestFrontend,
        TestHygiene,
        TestIdentity,
        TestReachability,
        TestRouteCoverage,
        TestRouteCut,
        pytest_generate_tests,
    )

The suite's session fixtures come from `webbpulse.e2e.suite_fixtures`, which this plugin
registers through `pytest_plugins`.

The product conftest supplies the two things the plugin cannot know: `openapi_document`,
from its own app factory so the document describes exactly the deployed commit, and
`cors_request_headers`, the header list the shared TypeScript client sends. Everything else
comes from the `E2E_*` environment variables the reusable workflow sets.

Nothing in here prints a gate value, a password or a token.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import pytest

from webbpulse.config import rate_limits_apply

from . import runwide
from .access_log import AccessLogEntry, AccessLogLookup, logs_client
from .browser import RUN_PASSWORDS_KEY, register_trace_secret
from .client import DEFAULT_PER_MINUTE, READ_ONLY_SIGNED_IN_MARKER, E2EClient, ReadOnlyViolation, RequestRecord
from .document import build_openapi_document, identity_document_environment
from .ephemeral import (
    CREATE_PATH,
    Credentials,
    EphemeralUser,
    attempt_ephemeral_user,
    describe_delete_failure,
    sweep_ephemeral_users,
)
from .gate import GateCookies
from .gateway import (
    Authorizer,
    IdentityRouteKeys,
    Operation,
    Route,
    download_package,
    fetch_authorizers,
    fetch_routes,
    gate_authorizer_ids,
    operations_from_openapi,
    routes_from_openapi,
)
from .gateway import gate_identity_route_keys as gate_identity_route_keys_from
from .identity import IdentitySession, StepUpFailed, login, mint, step_up
from .journeys import (
    Click,
    ExpectText,
    ExpectUrl,
    ExpectVisible,
    Fill,
    Goto,
    Journey,
    LoginForm,
    Record,
    RouteSpec,
)
from .masking import install_capture_manager
from .reporting import withhold_frame_values
from .xdist import SHARED_STATE_GROUP, GroupingPlugin, worker_id

__all__ = [
    "CREATE_PATH",
    "DURABLE_FALLBACK_HEADER",
    "DURABLE_FALLBACK_KEY",
    "E2E_PREFIX",
    "GATE_HEADER",
    "LOCAL_ACCESS_LOG_REASON",
    "LOCAL_ENVIRONMENT",
    "LOCAL_GATEWAY_REASON",
    "NO_ENVIRONMENT_REASON",
    "PRODUCTION_GATED",
    "READ_ONLY_REASON",
    "READ_ONLY_SIGNED_IN",
    "READ_ONLY_SIGNED_IN_MARKER",
    "RUN_WIDE_GROUPS",
    "SHARED_STATE_GROUP",
    "SIGNED_IN_FIXTURES",
    "SUITE_REQUESTS_KEY",
    "WEB_ONLY",
    "WEB_ONLY_REASON",
    "WRITES_MARKER",
    "Click",
    "Credentials",
    "E2EEnvironment",
    "EphemeralUser",
    "ExpectText",
    "ExpectUrl",
    "ExpectVisible",
    "Fill",
    "GateCookies",
    "Goto",
    "Journey",
    "LoginForm",
    "MissingEnvironment",
    "ReadOnlyViolation",
    "Record",
    "RouteSpec",
    "StepUpFailed",
    "access_log_health",
    "build_openapi_document",
    "environment_for_collection",
    "identity_document_environment",
    "pytest_addhooks",
    "register_trace_secret",
    "step_up",
    "suite_requests",
]

pytest_plugins = ["webbpulse.e2e.gate", "webbpulse.e2e.browser", "webbpulse.e2e.suite_fixtures"]

_REQUIRED = (
    "E2E_ENVIRONMENT",
    "E2E_API_BASE_URL",
    "E2E_WEB_BASE_URL",
    "E2E_AWS_REGION",
    "E2E_API_ID",
    "E2E_ACCESS_LOG_GROUP",
    "E2E_RUN_ID",
)

LOCAL_ENVIRONMENT = "local"

_GATEWAY_REQUIRED = ("E2E_API_ID", "E2E_ACCESS_LOG_GROUP")

_API_REQUIRED = ("E2E_API_BASE_URL", "E2E_API_ID", "E2E_ACCESS_LOG_GROUP", "E2E_RUN_ID")

WEB_ONLY = "E2E_WEB_ONLY"

WEB_ONLY_REASON = (
    f"{WEB_ONLY} is set, so this is a web-only run against a product with no API. "
    "This case needs the API, its gateway or its access log, so a web-only run cannot make it."
)

LOCAL_GATEWAY_REASON = "gateway only, runs post deploy"

LOCAL_ACCESS_LOG_REASON = "the access log is gateway only, runs post deploy"

NO_ENVIRONMENT_REASON = (
    "E2E_ENVIRONMENT is unset, so the suite has no deployed stage to run against. "
    "The reusable e2e.yml workflow sets the E2E_* variables; locally, see the "
    "webbpulse-python e2e Standupless document."
)

_USER_REQUIRED = ("E2E_USER_EMAIL", "E2E_USER_PASSWORD")

_MINT_REQUIRED = ("E2E_KMS_KEY_ID", "E2E_ISSUER", "E2E_AUDIENCE")

_WEB_GATE = (
    "E2E_GATE_SIGNING_KEY_SSM_PARAMETER",
    "E2E_GATE_KEY_PAIR_ID",
    "E2E_GATE_COOKIE_DOMAIN",
)

PRODUCTION_GATED = "E2E_PRODUCTION_GATED"

READ_ONLY_SIGNED_IN = "E2E_READ_ONLY_SIGNED_IN"

SIGNED_IN_FIXTURES: tuple[str, ...] = ("user_session", "credentials")

BROWSER_NAMES = ("chromium", "firefox", "webkit")
DEFAULT_BROWSER_TIMEOUT_MS = 15000

RUN_WIDE_GROUPS: tuple[str, ...] = ("TestAccessLogHealth", "TestRouteCoverage")

SUITE_REQUESTS_KEY: pytest.StashKey[list[RequestRecord]] = pytest.StashKey()

DURABLE_FALLBACK_KEY: pytest.StashKey[list[str]] = pytest.StashKey()

DURABLE_FALLBACK_HEADER = "webbpulse e2e durable user fallback"

GATE_HEADER = "x-origin-verify"
E2E_PREFIX = "e2e-"
STALE_SECONDS = 3600


class MissingEnvironment(RuntimeError):
    """One or more `E2E_*` variables are unset, named individually.

    A suite that starts with a missing base URL fails every test with a connection error and
    buries the one line that explains it, so this refuses at collection and says which
    variables to set.
    """


def _truthy(value: str) -> bool:
    """Whether an environment variable's string means yes."""
    return value.strip().lower() in ("1", "true", "yes", "on")


def _positive_int(value: str, default: int) -> int:
    """One variable read as a positive integer, falling back when absent or unparseable."""
    try:
        parsed = int(value.strip())
    except (AttributeError, ValueError):
        return default
    return parsed if parsed > 0 else default


@dataclass(frozen=True)
class E2EEnvironment:
    """Everything the suite needs about the environment under test, from `E2E_*`.

    `read_only` is set from `E2E_READ_ONLY` and is what a production run uses: production has
    no durable e2e user, so `user_email` and `user_password` are empty there and every case
    that would sign in, write or mutate is skipped with one reason.

    `user_email` and `user_password` may also be empty when `mint_enabled` is true, because
    the run can create its own ephemeral user. `durable_credentials` raises for whatever still
    needs the durable user.

    `gate_ssm_parameter` is empty in a production with no gate. `legacy_route_names` is
    the list of strings that must not appear in the deployed bundle. The three
    `gate_signing_key_ssm_parameter`, `gate_key_pair_id` and `gate_cookie_domain` fields
    describe the web gate and are all set together or all empty.

    `production_gated` is set from `E2E_PRODUCTION_GATED` in production only, and declares
    that production sits behind the web gate too. The parse accepts it only alongside
    `read_only` and the three web gate variables, so it mints gate cookies and nothing else.

    `read_only_signed_in` is set from `E2E_READ_ONLY_SIGNED_IN`, and only on a read-only run
    that also has `E2E_USER_EMAIL` and `E2E_USER_PASSWORD`; the parse refuses the opt-in
    without them. It lets the cases marked `e2e_signed_in_read_only` sign in as the durable
    e2e user through a client that refuses every write, so a production run can measure
    signed-in pages. Outside a read-only run the variable is ignored.

    The opt-in is safe only under these conditions, which the plugin cannot check. The user
    is server-side viewer-only in one dedicated synthetic workspace, and the read-only
    client and browser guard are defence in depth on top of that, never the control. Its
    credentials live only in the `production` GitHub Environment with deploy branch `main`,
    are never reachable from a `pull_request` or fork trigger, and are injected only into the
    signed-in step. They are rotated at least every 90 days, through stdin. MFA and SSO for
    the workspace are never weakened for it, and the workspace holds synthetic data only.

    `rate_limit_per_minute` is only the fallback the pacer uses for answers that carry no
    `X-RateLimit-Remaining-Minute` header, and it is read from `E2E_RATE_LIMIT_PER_MINUTE`.
    It is ignored entirely where the target does not rate limit.

    `is_web_only` is true only when a product opts in with `E2E_WEB_ONLY` outside a local
    stack: a frontend-only product has no API, so `api_base_url`, `api_id`,
    `access_log_group` and `run_id` may all be empty, the run signs in as nobody, and every
    fixture that needs the API skips with `WEB_ONLY_REASON`. An empty `E2E_API_BASE_URL`
    without the opt-in is a missing variable like any other, never an inferred web-only
    run, and the opt-in alongside any API variable is refused. The web gate rules are
    unchanged.

    `browser_channel` is the Playwright channel named by `E2E_BROWSER_CHANNEL`, such as
    `chromium` for Chrome for Testing or `chrome` for an installed Google Chrome. Empty keeps
    Playwright's default, which for a headless Chromium is the headless shell. A channel is a
    Chromium build, so the parse refuses one alongside any other `E2E_BROWSER`.
    """

    environment: str
    api_base_url: str
    web_base_url: str
    aws_region: str
    api_id: str
    access_log_group: str
    user_email: str
    user_password: str = field(repr=False)
    run_id: str
    gate_ssm_parameter: str = ""
    gate_signing_key_ssm_parameter: str = ""
    gate_key_pair_id: str = ""
    gate_cookie_domain: str = ""
    browser_name: str = "chromium"
    headless: bool = True
    browser_channel: str = ""
    browser_artifacts_dir: str = ""
    browser_timeout_ms: int = DEFAULT_BROWSER_TIMEOUT_MS
    read_only: bool = False
    read_only_signed_in: bool = False
    production_gated: bool = False
    mint_enabled: bool = False
    kms_key_id: str = ""
    issuer: str = ""
    audience: str = ""
    legacy_route_names: tuple[str, ...] = ()
    rate_limit_per_minute: int = DEFAULT_PER_MINUTE

    @property
    def signs_in(self) -> bool:
        """Whether this run may sign in as the durable e2e user.

        False in read-only mode, which is what a production run is: production has no e2e
        user, so there is no credential to sign in with and nothing that needs one can run.
        """
        return not self.read_only and not self.is_web_only

    @property
    def is_web_only(self) -> bool:
        """Whether this run drives a frontend-only product, with no API behind it.

        Returns:
            True when `api_base_url` is empty, which the parse allows only on a run outside a
            local stack that opted in with `E2E_WEB_ONLY`.
        """
        return not self.api_base_url

    @property
    def signs_in_read_only(self) -> bool:
        """Whether this read-only run signs its marked cases in through a client that cannot write.

        Returns:
            True only on a read-only run that opted in with `E2E_READ_ONLY_SIGNED_IN`.
        """
        return self.read_only and self.read_only_signed_in

    @property
    def is_production(self) -> bool:
        """Whether this is the production stage, which refuses minting and is gated only on opt-in."""
        return self.environment.lower() == "production"

    @property
    def is_local(self) -> bool:
        """Whether this run drives a stack built from source on the runner, with no AWS.

        A local stack has no API Gateway, no CloudWatch access log, no access gate and no
        KMS key, so `api_id`, `access_log_group`, the gate variables and the mint variables
        are all empty and nothing here may construct an AWS client. What it does have is
        the two base URLs, a run id and a user the product seeds itself.
        """
        return self.environment.lower() == LOCAL_ENVIRONMENT

    @property
    def rate_limited(self) -> bool:
        """Whether the target paces callers, by the same convention the services deploy with.

        Staging is never rate limited, so the suite runs there at full speed; everywhere
        else the client paces itself under the per-IP minute limit.
        """
        return rate_limits_apply(self.environment)

    @property
    def has_web_gate(self) -> bool:
        """Whether this environment sits behind the CloudFront web gate."""
        return bool(self.gate_signing_key_ssm_parameter)

    @property
    def resource_prefix(self) -> str:
        """The name prefix every resource this run creates carries, so leftovers are findable."""
        return f"{E2E_PREFIX}{self.run_id}-"

    def durable_credentials(self) -> Credentials:
        """The durable e2e user's credentials, refused by name when either is unset.

        A run that mints parses without them, so this is where a run that ends up needing the
        durable user finds out, before any login is attempted.

        Returns:
            The credentials read from `E2E_USER_EMAIL` and `E2E_USER_PASSWORD`.

        Raises:
            MissingEnvironment: `E2E_USER_EMAIL` or `E2E_USER_PASSWORD` is unset or empty.
        """
        values = zip(_USER_REQUIRED, (self.user_email, self.user_password), strict=True)
        missing = [name for name, value in values if not value.strip()]
        if missing:
            msg = (
                "This run has no ephemeral user, so it needs the durable e2e user, but these "
                f"environment variables are unset or empty: {', '.join(missing)}. Set them, or make "
                "the ephemeral user available: E2E_MINT_ENABLED=true, a key this run may sign with "
                "and a deployment that offers the ephemeral user route. When minting is on, the "
                "warnings summary says why the ephemeral user was not created."
            )
            raise MissingEnvironment(msg)
        return Credentials(email=self.user_email, password=self.user_password)

    @classmethod
    def from_environ(cls, environ: Mapping[str, str] | None = None) -> E2EEnvironment:
        """Build the environment from `E2E_*`, naming every missing variable at once.

        Every missing name is reported together rather than one per run, because a workflow
        that is wired wrong is usually wired wrong in more than one place.

        The durable user's variables are required only on a run that signs in and cannot mint.

        Args:
            environ: The variables to read, `os.environ` when omitted.

        Returns:
            The parsed environment.

        Raises:
            MissingEnvironment: A required variable is unset or empty, or a set of variables
                contradicts itself.
        """
        source = os.environ if environ is None else environ
        read_only = _truthy(source.get("E2E_READ_ONLY", ""))
        is_local = source.get("E2E_ENVIRONMENT", "").strip().lower() == LOCAL_ENVIRONMENT
        web_only = _truthy(source.get(WEB_ONLY, ""))
        if web_only:
            _refuse_web_only_with_api(source, is_local=is_local)
        optional = _API_REQUIRED if web_only else _GATEWAY_REQUIRED if is_local else ()
        required = tuple(name for name in _REQUIRED if name not in optional)
        missing = [name for name in required if not source.get(name, "").strip()]
        read_only_signed_in = read_only and _truthy(source.get(READ_ONLY_SIGNED_IN, ""))
        mint_enabled = _truthy(source.get("E2E_MINT_ENABLED", "")) and not is_local and not web_only
        if read_only_signed_in:
            _require_read_only_credentials(source)
        elif not read_only and not web_only and not mint_enabled:
            missing.extend(name for name in _USER_REQUIRED if not source.get(name, "").strip())
        if mint_enabled:
            missing.extend(name for name in _MINT_REQUIRED if not source.get(name, "").strip())
        if missing:
            msg = (
                "The webbpulse.e2e plugin needs these environment variables and they are "
                f"unset or empty: {', '.join(sorted(set(missing)))}. The reusable e2e.yml "
                "workflow sets them from its inputs; locally, see the webbpulse-python e2e Standupless document."
            )
            if "E2E_API_BASE_URL" in missing:
                msg += (
                    f" A frontend-only product with no API sets {WEB_ONLY}=true instead of "
                    "leaving E2E_API_BASE_URL empty."
                )
            raise MissingEnvironment(msg)

        gate_values = {name: source.get(name, "").strip() for name in _WEB_GATE}
        set_names = sorted(name for name, value in gate_values.items() if value)
        if set_names and len(set_names) != len(_WEB_GATE):
            msg = (
                "The staging web gate variables must be set together or left entirely "
                f"empty. Set: {', '.join(set_names)}. Unset or empty: "
                f"{', '.join(sorted(set(_WEB_GATE) - set(set_names)))}. A partial set mints "
                "no session, so every browser case would be answered by the gate's redirect "
                "to the hosted UI rather than by the app."
            )
            raise MissingEnvironment(msg)

        production_gated = _production_gated(source, read_only=read_only, gate_set=bool(set_names))

        browser_name = source.get("E2E_BROWSER", "").strip().lower() or "chromium"
        if browser_name not in BROWSER_NAMES:
            msg = f"E2E_BROWSER is {browser_name!r}, which is not one of {', '.join(BROWSER_NAMES)}."
            raise MissingEnvironment(msg)
        browser_channel = source.get("E2E_BROWSER_CHANNEL", "").strip().lower()
        if browser_channel and browser_name != "chromium":
            msg = (
                f"E2E_BROWSER_CHANNEL is {browser_channel!r}, but a Playwright channel is a "
                f"Chromium build and E2E_BROWSER is {browser_name!r}."
            )
            raise MissingEnvironment(msg)

        raw_legacy = source.get("E2E_LEGACY_ROUTE_NAMES", "")
        legacy = tuple(name.strip() for name in raw_legacy.split(",") if name.strip())
        return cls(
            environment=source["E2E_ENVIRONMENT"].strip(),
            api_base_url=source.get("E2E_API_BASE_URL", "").strip().rstrip("/"),
            web_base_url=source["E2E_WEB_BASE_URL"].strip().rstrip("/"),
            aws_region=source["E2E_AWS_REGION"].strip(),
            api_id=source.get("E2E_API_ID", "").strip(),
            access_log_group=source.get("E2E_ACCESS_LOG_GROUP", "").strip(),
            user_email=source.get("E2E_USER_EMAIL", "").strip(),
            user_password=source.get("E2E_USER_PASSWORD", ""),
            run_id=source.get("E2E_RUN_ID", "").strip(),
            gate_ssm_parameter=source.get("E2E_GATE_SSM_PARAMETER", "").strip(),
            gate_signing_key_ssm_parameter=gate_values["E2E_GATE_SIGNING_KEY_SSM_PARAMETER"],
            gate_key_pair_id=gate_values["E2E_GATE_KEY_PAIR_ID"],
            gate_cookie_domain=gate_values["E2E_GATE_COOKIE_DOMAIN"],
            browser_name=browser_name,
            headless=_truthy(source.get("E2E_HEADLESS", "true")),
            browser_channel=browser_channel,
            browser_artifacts_dir=source.get("E2E_BROWSER_ARTIFACTS_DIR", "").strip(),
            browser_timeout_ms=_positive_int(source.get("E2E_BROWSER_TIMEOUT_MS", ""), DEFAULT_BROWSER_TIMEOUT_MS),
            read_only=read_only,
            read_only_signed_in=read_only_signed_in,
            production_gated=production_gated,
            mint_enabled=mint_enabled,
            kms_key_id=source.get("E2E_KMS_KEY_ID", "").strip(),
            issuer=source.get("E2E_ISSUER", "").strip().rstrip("/"),
            audience=source.get("E2E_AUDIENCE", "").strip(),
            legacy_route_names=legacy,
            rate_limit_per_minute=_positive_int(source.get("E2E_RATE_LIMIT_PER_MINUTE", ""), DEFAULT_PER_MINUTE),
        )


def _require_read_only_credentials(source: Mapping[str, str]) -> None:
    """Refuse a read-only sign-in opt-in that names no durable e2e user.

    Args:
        source: The environment being parsed.

    Raises:
        MissingEnvironment: `E2E_USER_EMAIL` or `E2E_USER_PASSWORD` is unset or empty.
    """
    missing = [name for name in _USER_REQUIRED if not source.get(name, "").strip()]
    if not missing:
        return
    msg = (
        f"{READ_ONLY_SIGNED_IN} is set on a read-only run, so the cases marked "
        f"{READ_ONLY_SIGNED_IN_MARKER} sign in as the durable e2e user, but these are unset or "
        f"empty: {', '.join(missing)}. Pass the production e2e user's credentials, or unset "
        f"{READ_ONLY_SIGNED_IN} to run the anonymous smoke."
    )
    raise MissingEnvironment(msg)


def _refuse_web_only_with_api(source: Mapping[str, str], *, is_local: bool) -> None:
    """Refuse a web-only opt-in on a run that has, or names, an API.

    A local stack is built from the product's own backend, so it always has an API. An
    opt-in alongside the API's base URL, id or access log group is a workflow wired for an
    API product, and reading it as web-only would skip every API case and go quietly green.

    Args:
        source: The environment being parsed.
        is_local: Whether the run drives a local stack.

    Raises:
        MissingEnvironment: The run is local, or `E2E_API_BASE_URL`, `E2E_API_ID` or
            `E2E_ACCESS_LOG_GROUP` is set.
    """
    if is_local:
        msg = (
            f"{WEB_ONLY} is set on a local stack, which is built from the product's own "
            f"backend and always has an API. Unset {WEB_ONLY} and set E2E_API_BASE_URL."
        )
        raise MissingEnvironment(msg)
    stray = [name for name in ("E2E_API_BASE_URL", *_GATEWAY_REQUIRED) if source.get(name, "").strip()]
    if stray:
        msg = (
            f"{WEB_ONLY} is set but {', '.join(stray)} is set too. A web-only run has no API "
            f"at all, so this is an API product: unset {WEB_ONLY}, or clear the API variables "
            "for a frontend-only product."
        )
        raise MissingEnvironment(msg)


def _skip_without_api(env: E2EEnvironment) -> None:
    """Skip the requesting fixture when the run is web-only and so has no API.

    Args:
        env: The environment under test.
    """
    if env.is_web_only:
        pytest.skip(WEB_ONLY_REASON)


def _production_gated(source: Mapping[str, str], *, read_only: bool, gate_set: bool) -> bool:
    """Whether a production run declared its web gate, refusing any declaration it cannot honour.

    The flag means nothing outside production, where the gate cookies are minted whenever the
    web gate variables are set. In production it is accepted only for the anonymous read-only
    smoke with all three web gate variables set, so declaring the gate unlocks the cookie
    mint alone and never a sign in, a write or an ephemeral user.
    """
    if not _truthy(source.get(PRODUCTION_GATED, "")):
        return False
    if source.get("E2E_ENVIRONMENT", "").strip().lower() != "production":
        return False
    if not read_only:
        msg = (
            f"{PRODUCTION_GATED} is set, which production accepts only for the anonymous "
            "read-only smoke. Set E2E_READ_ONLY=true, or unset the flag: gate cookies in "
            "production must never come with a sign in, a write or an ephemeral user."
        )
        raise MissingEnvironment(msg)
    if not gate_set:
        msg = (
            f"{PRODUCTION_GATED} is set but the web gate variables are empty: "
            f"{', '.join(_WEB_GATE)}. Without them no session is minted, so every browser "
            "case would be answered by the gate's redirect rather than by the app."
        )
        raise MissingEnvironment(msg)
    return True


WRITES_MARKER = "e2e_writes"
READ_ONLY_REASON = (
    "E2E_READ_ONLY is set, so this run is an anonymous read-only smoke. This case signs in "
    "as the durable e2e user, writes, or mutates state, and production has no e2e user."
)


def pytest_addhooks(pluginmanager: Any) -> None:
    """Register this plugin's own hook specifications."""
    from . import hookspecs  # noqa: PLC0415

    pluginmanager.add_hookspecs(hookspecs)


GROUPING_PLUGIN_NAME = "webbpulse-e2e-xdist-grouping"


def pytest_configure(config: pytest.Config) -> None:
    """Register the `e2e_writes` and `e2e_signed_in_read_only` markers and the xdist grouping pass.

    The grouping is its own `tryfirst` plugin so it runs ahead of xdist's worker hook, which
    reads the group markers, while the rest of this plugin's collection hook keeps its order
    relative to a product's conftest.

    Any run but a local one also reports failures without argument or local values, since a
    deployed environment's credentials are live and its CI log is public.

    The capture manager is handed to `masking`, so a credential the suite creates is masked
    in the GitHub Actions log at once rather than only when a captured case fails.
    """
    install_capture_manager(config.pluginmanager.getplugin("capturemanager"))
    if not _local_from_environ():
        withhold_frame_values(config)
    if not config.pluginmanager.has_plugin(GROUPING_PLUGIN_NAME):
        config.pluginmanager.register(GroupingPlugin(), GROUPING_PLUGIN_NAME)
    config.addinivalue_line(
        "markers",
        f"{WRITES_MARKER}: this case signs in as the e2e user, writes, or mutates state. "
        "Skipped when E2E_READ_ONLY is set.",
    )
    config.addinivalue_line(
        "markers",
        f"{READ_ONLY_SIGNED_IN_MARKER}: this case signs in as the durable e2e user but sends no "
        f"write. When E2E_READ_ONLY and {READ_ONLY_SIGNED_IN} are both set, it runs signed in, "
        "even if it also carries e2e_writes, and every other signed-in case is skipped. Its "
        "API client refuses every method but GET, HEAD and OPTIONS, and its browser context "
        "aborts any other request to the API origin except the login and refresh POSTs and "
        "records no trace or screenshot. A write made outside those two paths, such as "
        "through a boto3 client, is not intercepted. A no-op outside a read-only run. Safe "
        "only when the user is server-side viewer-only in one dedicated synthetic workspace, "
        "with the client and browser guard as defence in depth only; its credentials live "
        "only in the production GitHub Environment with deploy branch main, never on a "
        "pull_request or fork trigger, and are injected only into the signed-in step; they "
        "are rotated at least every 90 days via stdin; MFA and SSO for the workspace are not "
        "weakened; and the workspace holds synthetic data only.",
    )
    config.addinivalue_line(
        "markers",
        "xdist_group(name): pytest-xdist `--dist loadgroup` scheduling group. Registered "
        "here so `--strict-markers` accepts it whether or not xdist is installed.",
    )


LOCAL_SKIPPED_GROUPS: Mapping[str, str] = {
    "TestRouteCut": (
        "the route cut is a gateway concern: it needs the deployed route table, the "
        f"forwarded request context and the CloudWatch access log. {LOCAL_GATEWAY_REASON}."
    ),
}

LOCAL_SKIPPED_CASES: Mapping[str, str] = {
    "test_authorizer_matches_the_operation": (
        f"a local stack has no gateway authorizers to compare an operation against. {LOCAL_GATEWAY_REASON}."
    ),
}


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Order the run-wide groups, then skip what this environment cannot run.

    The shared-state `xdist_group` markers are applied earlier, by `GroupingPlugin`, on every
    collection distributed or not: an `xdist_group` marker is inert without xdist.

    One place rather than a conditional in each case, so a product that marks a new mutating
    test gets the production skip for free and cannot accidentally ship one that runs there,
    and a local run skips every gateway case by group name without the case knowing. The
    environment is read directly rather than through the `e2e_env` fixture because
    collection happens before any fixture runs.
    """
    _arrange_run_wide_groups(config, items)
    if _local_from_environ():
        _skip_gateway_only_cases(items)
    if not _read_only_from_environ():
        return
    signed_in = _read_only_signed_in_from_environ()
    skip = pytest.mark.skip(reason=READ_ONLY_REASON)
    for item in items:
        if _skips_in_read_only(item, signed_in=signed_in):
            item.add_marker(skip)


def _skips_in_read_only(item: pytest.Item, *, signed_in: bool) -> bool:
    """Whether a read-only run skips this case.

    Without the opt-in, only the `e2e_writes` cases are skipped here, and `user_session`
    skips the rest at setup. With it, a case marked `e2e_signed_in_read_only` always runs,
    and any other case that signs in is skipped here, because `user_session` signs in on
    this run and would otherwise hand them the durable user.

    Args:
        item: The collected case.
        signed_in: Whether the run opted in with `E2E_READ_ONLY_SIGNED_IN`.

    Returns:
        True when the case must be skipped.
    """
    if signed_in and item.get_closest_marker(READ_ONLY_SIGNED_IN_MARKER) is not None:
        return False
    if item.get_closest_marker(WRITES_MARKER) is not None:
        return True
    fixtures = getattr(item, "fixturenames", ())
    return signed_in and any(name in fixtures for name in SIGNED_IN_FIXTURES)


def _arrange_run_wide_groups(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Order the whole-run groups last in a serial run, or skip them on an xdist worker.

    `TestAccessLogHealth` and `TestRouteCoverage` measure the run rather than one request,
    so they are only meaningful once everything that sends requests has finished. A serial
    run can give them that by ordering: they are moved to the end of the collection, health
    before coverage, and they stay tests so the report reads as it always has. Product test
    files that sort after the shared one would otherwise run after coverage was measured.

    A distributed run cannot, because the other workers are still sending requests while
    this one runs. There both groups are skipped on the worker and the controller reaches
    the same verdicts from every worker's records once the session finishes.
    """
    if runwide.xdist_worker(config):
        skip = pytest.mark.skip(reason=runwide.WORKER_SKIP_REASON)
        for item in items:
            if _owning_group(item) in RUN_WIDE_GROUPS:
                item.add_marker(skip)
        return
    if runwide.xdist_is_active(config):
        return
    ordered = [item for item in items if _owning_group(item) not in RUN_WIDE_GROUPS]
    for group in RUN_WIDE_GROUPS:
        ordered.extend(item for item in items if _owning_group(item) == group)
    items[:] = ordered


def _skip_gateway_only_cases(items: Sequence[pytest.Item]) -> None:
    """Skip the cases that only a deployed gateway can answer, by group and by name.

    Matched on the class name and the function name rather than on a marker, because the
    groups are the plugin's own and a product re-exporting them must not have to mark
    anything. A product case of its own is never touched: its class is not one of these.
    """
    for item in items:
        group = _owning_group(item)
        reason = LOCAL_SKIPPED_GROUPS.get(group) if group else None
        if reason is None:
            reason = LOCAL_SKIPPED_CASES.get(item.originalname if isinstance(item, pytest.Function) else item.name)
        if reason is not None:
            item.add_marker(pytest.mark.skip(reason=reason))


def _owning_group(item: pytest.Item) -> str:
    """The name of the suite class a case belongs to, or "" for a module level case."""
    cls = getattr(item, "cls", None)
    return "" if cls is None else str(cls.__name__)


def environment_for_collection(
    environ: Mapping[str, str] | None = None,
) -> E2EEnvironment | None:
    """The environment if `E2E_*` is set, or None when it is not, never raising.

    Collection happens before any fixture runs and before pytest can report a skip, so a
    `pytest_generate_tests` that parametrises from the environment raises `MissingEnvironment`
    at collection on any shell that has not exported `E2E_*`. That turns an unconfigured
    local run, and every `--collect-only` on a product's whole test tree, into a collection
    error naming variables the run never needed.

    Returning None instead lets the caller parametrise a placeholder and mark it skipped, so
    the cases are collected, named and reported as skipped for want of an environment. Only
    the unconfigured case is absorbed: a partially or wrongly configured environment still
    raises, because that is a wiring mistake the run should fail on rather than skip past.
    """
    source = os.environ if environ is None else environ
    if not source.get("E2E_ENVIRONMENT", "").strip():
        return None
    return E2EEnvironment.from_environ(source)


def _read_only_from_environ() -> bool:
    """Whether `E2E_READ_ONLY` is set, readable at collection with no fixture."""
    return _truthy(os.environ.get("E2E_READ_ONLY", ""))


def _read_only_signed_in_from_environ() -> bool:
    """Whether a read-only run opted in to signing its marked cases in, readable at collection."""
    return _read_only_from_environ() and _truthy(os.environ.get(READ_ONLY_SIGNED_IN, ""))


def _local_from_environ() -> bool:
    """Whether `E2E_ENVIRONMENT` is local, readable at collection with no fixture."""
    return os.environ.get("E2E_ENVIRONMENT", "").strip().lower() == LOCAL_ENVIRONMENT


@pytest.fixture(scope="session")
def e2e_env() -> E2EEnvironment:
    """The environment under test, parsed from `E2E_*`, or a skip when there is none.

    An unconfigured shell skips rather than erroring, so running a product's whole test tree
    without the e2e variables reports the suite as skipped for want of an environment rather
    than as dozens of errors about a fixture. A partially configured one still raises,
    because that is a wiring mistake and skipping past it is how a suite goes quietly green
    against nothing.
    """
    env = environment_for_collection()
    if env is None:
        pytest.skip(NO_ENVIRONMENT_REASON)
    return env


@pytest.fixture(scope="session")
def boto3_session(e2e_env: E2EEnvironment) -> Any:
    """One boto3 session for the run, pinned to the environment's region."""
    import boto3  # noqa: PLC0415

    return boto3.session.Session(region_name=e2e_env.aws_region)


@pytest.fixture(scope="session")
def gate_headers(e2e_env: E2EEnvironment, request: pytest.FixtureRequest) -> Mapping[str, str]:
    """The `x-origin-verify` header staging requires, read from SSM and never printed.

    Production and a local stack have no gate and yield an empty mapping without reading
    SSM, so neither builds a boto3 session at all: `boto3_session` is requested only on the
    path that actually calls AWS. A staging run whose parameter is unset fails here rather
    than answering 401 to every probe, which is the failure mode the prior art warns about
    loudest: the gate's 401 reads exactly like a broken route.
    """
    _skip_without_api(e2e_env)
    if not e2e_env.gate_ssm_parameter:
        if not e2e_env.is_production and not e2e_env.is_local:
            pytest.fail(
                "E2E_GATE_SSM_PARAMETER is empty in a non-production environment. Staging "
                "sits behind the access gate, so every request below would be answered by "
                "the gate with a 401 rather than by the API, and the whole suite would read "
                "as broken routing that is really a missing credential."
            )
        return {}
    boto3_session = request.getfixturevalue("boto3_session")
    client = boto3_session.client("ssm")
    response = client.get_parameter(Name=e2e_env.gate_ssm_parameter, WithDecryption=True)
    value = str(response["Parameter"]["Value"])
    return {GATE_HEADER: value}


@pytest.fixture(scope="session")
def anon(
    e2e_env: E2EEnvironment,
    gate_headers: Mapping[str, str],
    request: pytest.FixtureRequest,
) -> Iterator[E2EClient]:
    """A client carrying the gate header and no identity.

    Its `records` list is the whole session's, because `with_token` hands every clone the
    same list, so a reference to it is stashed on the config here. That is what
    `pytest_sessionfinish` reads: session finish runs after every fixture has been torn
    down, so it cannot ask for one, and under xdist the worker has to write its own records
    out for the controller to aggregate.
    """
    _skip_without_api(e2e_env)
    client = E2EClient(
        base_url=e2e_env.api_base_url,
        gate_headers=gate_headers,
        per_minute=e2e_env.rate_limit_per_minute if e2e_env.rate_limited else 0,
    )
    request.config.stash[SUITE_REQUESTS_KEY] = client.records
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def admin_mint_token(e2e_env: E2EEnvironment, request: pytest.FixtureRequest) -> str:
    """A minted token carrying the admin role, or empty when this run cannot mint.

    The key that signs it is the staging KMS key the e2e workflow alone may use, so holding
    this token is the whole authorisation for creating and deleting an ephemeral user.
    Returns the empty string rather than skipping, because the caller falls back to the
    durable user instead of failing. That is the local path: a local stack has no KMS key,
    so minting is off, this is empty and the run signs in as the user the product seeded.

    `boto3_session` is requested only once minting is known to be on, so a run that cannot
    mint constructs no AWS client.

    The subject is this run's own id rather than a real user: the ephemeral routes read only
    the `roles` claim, so no subject has to resolve to a stored row.

    A mint that was asked for and failed warns before falling back, naming the exception
    type and message. A silent fallback made a broken key or a missing permission look like
    an ordinary durable-user run. The token itself never reaches the warning.
    """
    if not e2e_env.mint_enabled or e2e_env.read_only:
        return ""
    boto3_session = request.getfixturevalue("boto3_session")
    try:
        return mint(
            kms_client=boto3_session.client("kms"),
            key_id=e2e_env.kms_key_id,
            environment=e2e_env.environment,
            issuer=e2e_env.issuer,
            audience=e2e_env.audience,
            subject=f"{E2E_PREFIX}{e2e_env.run_id}-admin",
            expires_in=3600,
            extra_claims={"roles": ["admin"]},
        )
    except Exception as error:
        request.config.issue_config_time_warning(
            UserWarning(
                f"Minting the admin token failed with {type(error).__name__}: {error}. This run "
                "falls back to the durable user, so it creates no ephemeral user and shares the "
                "account with every other run against this environment."
            ),
            stacklevel=2,
        )
        return ""


@pytest.fixture(scope="session")
def ephemeral_user_attributes() -> Mapping[str, Any]:
    """The attributes this run's ephemeral user is created with, empty by default.

    Override it in a product's `e2e/conftest.py` to have `ephemeral_user` create a user
    whose row already carries what the product's authorisation reads, rather than
    reimplementing the whole fixture to pass one argument:

        @pytest.fixture(scope="session")
        def ephemeral_user_attributes() -> dict[str, object]:
            return {"is_admin": True, "email_verified": True}

    A product that grants write scopes only to an admin or a verified row needs this, since
    a user created with no attributes holds read scopes alone and every write case would be
    refused. The mapping reaches `attempt_ephemeral_user` as `attributes=` and nothing else
    reads it, so a product may put anything its own create route accepts in it.
    """
    return {}


@pytest.fixture(scope="session")
def ephemeral_user(
    request: pytest.FixtureRequest,
    e2e_env: E2EEnvironment,
    anon: E2EClient,
    admin_mint_token: str,
    ephemeral_user_attributes: Mapping[str, Any],
) -> Iterator[EphemeralUser | None]:
    """This run's own login user, created at session start and deleted at session end.

    None whenever the run cannot have one: a read-only run signs in as nobody, and a run
    that cannot mint holds no admin token to authorise the route with. None is also what a
    deployment that does not offer the route gives back, and every caller then falls back to
    the durable user.

    Under xdist each worker holds its own session, so each creates and deletes a user of its
    own. The run id is suffixed with the worker id to keep the addresses apart; one worker
    per user means a worker that dies takes only its own user with it, and no lock file or
    cross-worker handshake is needed.

    Deletion failures are warnings rather than failures. The account's address carries the
    ephemeral marker, `e2e-<run>@e2e.invalid`, and `e2e_hygiene` asks the deployment to sweep
    marked users older than three hours at the start of every run, so a later run against a
    backend that offers the sweep route collects anything left behind.

    The user is created with whatever `ephemeral_user_attributes` yields, so a product that
    needs an admin or verified row overrides that one fixture rather than this whole one.

    The user's password is stashed on the config, so a failed browser case's trace is scrubbed
    of it however the case typed it.

    A run that could mint and still ends up on the durable user warns, through
    `_note_durable_fallback`, so the fallback reaches the terminal summary even under xdist.
    """
    if e2e_env.read_only:
        yield None
        return
    if not admin_mint_token:
        if e2e_env.mint_enabled:
            _note_durable_fallback(request.config, "minting the admin token failed, see the mint warning.")
        yield None
        return
    run_id = f"{e2e_env.run_id}-{worker_id(request.config)}"
    attempt = attempt_ephemeral_user(
        anon,
        run_id=run_id,
        admin_token=admin_mint_token,
        attributes=dict(ephemeral_user_attributes),
    )
    user = attempt if isinstance(attempt, EphemeralUser) else None
    if isinstance(attempt, str):
        _note_durable_fallback(request.config, attempt)
    if user is not None:
        request.config.stash.setdefault(RUN_PASSWORDS_KEY, set()).add(user.credentials.password)
    try:
        yield user
    finally:
        failure = describe_delete_failure(anon, user, admin_token=admin_mint_token) if user is not None else ""
        if user is not None and failure:
            request.config.issue_config_time_warning(
                UserWarning(
                    f"The ephemeral e2e user {user.user_id} could not be deleted: {failure} It "
                    "carries the ephemeral marker, so a later run's start sweep collects it once "
                    "it is three hours old, where the deployment offers the sweep route."
                ),
                stacklevel=2,
            )


def _note_durable_fallback(config: pytest.Config, reason: str) -> None:
    """Warn that this worker runs as the shared durable user, and keep the warning for the summary.

    The warning is issued at once for a serial run's own warnings summary, and stashed so
    `pytest_sessionfinish` can hand it to the controller of a distributed run through the
    run directory, where the controller prints every worker's in the terminal summary.
    """
    message = (
        f"Worker {worker_id(config)} could mint but runs as the shared durable e2e user rather "
        f"than its own ephemeral user, so it may race other runs against that account: {reason}"
    )
    config.issue_config_time_warning(UserWarning(message), stacklevel=2)
    config.stash.setdefault(DURABLE_FALLBACK_KEY, []).append(message)


@pytest.fixture(scope="session")
def credentials(e2e_env: E2EEnvironment, ephemeral_user: EphemeralUser | None) -> Credentials:
    """The credentials this run signs in with: its own user where it has one.

    The single place that decides between the ephemeral user and the durable one, so every
    caller, the API login and the browser form alike, follows the same choice without
    knowing which it got.

    Args:
        e2e_env: The parsed environment.
        ephemeral_user: This run's own user, or None where it has none.

    Returns:
        The ephemeral user's credentials, else the durable user's. Both fields may be empty
        only on a run that signs in as nobody.

    Raises:
        MissingEnvironment: The run signs in, has no ephemeral user, and `E2E_USER_EMAIL` or
            `E2E_USER_PASSWORD` is unset or empty.
    """
    if ephemeral_user is not None:
        return ephemeral_user.credentials
    if e2e_env.signs_in or e2e_env.signs_in_read_only:
        return e2e_env.durable_credentials()
    return Credentials(email=e2e_env.user_email, password=e2e_env.user_password)


@pytest.fixture(scope="session")
def user_session(e2e_env: E2EEnvironment, anon: E2EClient, credentials: Credentials) -> IdentitySession:
    """This run's login user, signed in through the real login route.

    Skips in read-only mode rather than attempting a login with no credential. The marker
    already skips every case the plugin ships that would reach here, so this is the backstop
    that catches a product case which forgot the marker: it can only skip, never sign in.

    A read-only run that opted in with `E2E_READ_ONLY_SIGNED_IN` signs in instead, with a
    session whose client refuses every write. Collection has already skipped every case
    that requests this fixture without the `e2e_signed_in_read_only` marker.

    A refused login fails at once and names the user, ephemeral or durable.
    """
    if e2e_env.signs_in:
        return login(anon, credentials.email, credentials.password, ephemeral=credentials.ephemeral)
    if not e2e_env.signs_in_read_only:
        pytest.skip(READ_ONLY_REASON)
    return login(anon, credentials.email, credentials.password, read_only=True)


@pytest.fixture
def stepped_up_session(user_session: IdentitySession, credentials: Credentials) -> IdentitySession:
    """This run's login user with a fresh `auth_time`, for a route behind `require_recent_auth`.

    Steps up through the password path on every use, so the login is recent whatever the
    route's `max_age`. Updates the shared session in place: a fresher login weakens no other case.
    """
    return step_up(user_session, credentials.password)


@pytest.fixture(scope="session")
def api(user_session: IdentitySession) -> E2EClient:
    """The authenticated client, sharing the anonymous client's pacer and gate header."""
    return user_session.client


@pytest.fixture(scope="session")
def minted_subject(user_session: IdentitySession) -> str:
    """The durable e2e user's real subject: the `sub` claim of the session's access token.

    A minted token names a subject the application has to resolve to a stored user, so a
    synthetic string is refused at that step whatever the claim under test says. Read from
    the access token rather than from a login response field, because `sub` is what the
    authorizer forwards and what the application maps.

    Skips rather than fails on a session whose token carries no `sub`: a token naming no
    real subject makes every mint case fail for the wrong reason.
    """
    subject = user_session.user_id
    if not subject:
        pytest.skip(
            "the durable e2e user's access token carries no `sub` claim, so a minted token "
            "would name no real subject and the API would reject it before reading any "
            "other claim."
        )
    return subject


@pytest.fixture(scope="session")
def minted_token(
    e2e_env: E2EEnvironment,
    request: pytest.FixtureRequest,
    minted_subject: str,
) -> Callable[..., str]:
    """Mint an access token through KMS without a login, staging only.

    The subject defaults to `minted_subject`, which is the `sub` claim of the durable e2e
    user's own access token, and an explicit `subject=` still overrides it. A made-up
    subject names no real user, so the API rejects the token on subject resolution and every
    mint case passes or fails for a reason that has nothing to do with the claim it was
    testing: a token minted with the wrong audience would be refused even with the right one.

    Skips rather than fails when `E2E_MINT_ENABLED` is unset, which is every environment
    but staging. `mint_test_token` refuses production independently of that flag, so the
    skip and the package's refusal are two separate checks on the same thing. Needing the
    durable user means read-only production skips here as well, which is correct: there is
    no real subject to mint for.
    """
    if not e2e_env.mint_enabled:
        pytest.skip("E2E_MINT_ENABLED is not set, so no token is minted in this environment")
    kms = request.getfixturevalue("boto3_session").client("kms")

    def _mint(
        claims: Mapping[str, Any] | None = None,
        *,
        subject: str | None = None,
        audience: str | None = None,
        expires_in: int = 600,
        now: int | None = None,
    ) -> str:
        """Mint one token, overriding the audience or expiry to exercise a rejection."""
        return mint(
            kms_client=kms,
            key_id=e2e_env.kms_key_id,
            environment=e2e_env.environment,
            issuer=e2e_env.issuer,
            audience=e2e_env.audience if audience is None else audience,
            subject=subject or minted_subject,
            expires_in=expires_in,
            extra_claims=claims,
            now=now,
        )

    return _mint


@pytest.fixture(scope="session")
def gateway_routes(request: pytest.FixtureRequest, e2e_env: E2EEnvironment) -> tuple[Route, ...]:
    """Every live route on the API, with its integration target and authorizer id.

    Reuses the list the suite's collection already read where there is one, so a run makes
    one `get-routes` call rather than two against the same stage. On a local stack the
    cached list was synthesized from the product's own OpenAPI document and no AWS call is
    made here either.
    """
    _skip_without_api(e2e_env)
    cached = request.config.pluginmanager.get_plugin("webbpulse-e2e-collection")
    routes = getattr(cached, "routes", None)
    if routes is None:
        if e2e_env.is_local:
            routes = routes_from_openapi(request.getfixturevalue("openapi_document"))
        else:
            routes = fetch_routes(request.getfixturevalue("boto3_session").client("apigatewayv2"), e2e_env.api_id)
    if not routes:
        pytest.fail(
            f"apigatewayv2 get-routes returned no routes for api {e2e_env.api_id}. Every "
            "assertion below is derived from that list, so an empty one would pass "
            "vacuously rather than say the api id is wrong."
        )
    return routes


@pytest.fixture(scope="session")
def gateway_authorizers(e2e_env: E2EEnvironment, request: pytest.FixtureRequest) -> tuple[Authorizer, ...]:
    """Every authorizer declared on the API, which is how the gate is told apart from identity.

    Empty on a local stack, which has no gateway and so no authorizers, and no AWS client
    is constructed to find that out.
    """
    _skip_without_api(e2e_env)
    if e2e_env.is_local:
        return ()
    boto3_session = request.getfixturevalue("boto3_session")
    return fetch_authorizers(boto3_session.client("apigatewayv2"), e2e_env.api_id)


@pytest.fixture(scope="session")
def gate_authorizers(gateway_authorizers: Sequence[Authorizer]) -> frozenset[str]:
    """Ids of the access gate authorizers on this API, empty in production.

    The gate authorizer is recognised from the API configuration itself, by REQUEST type
    plus the module's own `-access-gate-origin-verify` naming, so no environment variable
    has to name it.
    """
    return gate_authorizer_ids(gateway_authorizers)


@pytest.fixture(scope="session")
def gate_identity_route_keys(
    e2e_env: E2EEnvironment,
    gateway_authorizers: Sequence[Authorizer],
    request: pytest.FixtureRequest,
) -> IdentityRouteKeys:
    """The route keys on which the staging access gate enforces an identity token.

    Read from `E2E_IDENTITY_ROUTE_KEYS` when it names any, as a JSON array of route keys or
    a comma or newline separated list of them, each `METHOD /path`. Otherwise read from the
    gate authorizer's deployed package through the e2e role, which needs
    `lambda:GetFunction` on the authorizer function. Production and a local stack have no
    gate and build no AWS client here. A malformed variable fails the run rather than
    quietly skipping the cases that depend on it.
    """
    _skip_without_api(e2e_env)
    if e2e_env.is_local:
        return IdentityRouteKeys(None, "a local stack has no access gate")
    try:
        return gate_identity_route_keys_from(
            os.environ,
            gateway_authorizers,
            lambda: request.getfixturevalue("boto3_session").client("lambda"),
            download_package,
        )
    except ValueError as error:
        pytest.fail(str(error))


@pytest.fixture(scope="session")
def route_keys(gateway_routes: Sequence[Route]) -> tuple[str, ...]:
    """The live route keys alone, which is what the precedence matcher takes."""
    return tuple(route.route_key for route in gateway_routes)


@pytest.fixture(scope="session")
def access_log(e2e_env: E2EEnvironment, request: pytest.FixtureRequest) -> AccessLogLookup:
    """A lookup that finds an access log entry by request id, with a bounded wait.

    A local stack has no CloudWatch access log, so this skips rather than building a logs
    client against an account the run has no credentials for. Every case that asks for it
    is a gateway case that the local collection hook has already skipped; this is the
    backstop for a product case that asks for it anyway.
    """
    _skip_without_api(e2e_env)
    if e2e_env.is_local:
        pytest.skip(LOCAL_ACCESS_LOG_REASON)
    boto3_session = request.getfixturevalue("boto3_session")
    return AccessLogLookup(logs_client(boto3_session), e2e_env.access_log_group)


@pytest.fixture(scope="session")
def suite_requests(anon: E2EClient) -> Sequence[RequestRecord]:
    """Every request this run made, gathered once the rest of the session has finished.

    Requested by the health and coverage cases, which run last. `with_token` hands each
    clone the same `records` list, so the anonymous client's list is the whole run's,
    authenticated requests included, and one fixture sees everything without any case
    having to register itself.

    The list is live rather than copied, so a case that reads it during the run sees what
    has been sent so far rather than a stale snapshot.
    """
    return anon.records


@pytest.fixture(scope="session")
def access_log_health(
    e2e_env: E2EEnvironment,
    access_log: AccessLogLookup,
    suite_requests: Sequence[RequestRecord],
) -> Sequence[AccessLogEntry]:
    """The access log entries for this run's own requests, correlated by request id.

    Scanned as one window rather than one lookup per request: the run's entries all land in
    the same delivery window, so a single forced scan costs one CloudWatch read for the
    whole suite where per-id lookups would cost hundreds. When that scan carries none of
    this run's ids, the sweep waits for delivery within the lookup's budget and rescans,
    because a short suite reaches this point before the gateway has delivered its lines.

    Only this run's ids are returned. The log group carries every request the stage served,
    including other suites and real traffic, and failing this run for someone else's 5xx
    would make the check unactionable.
    """
    if not e2e_env.access_log_group:
        pytest.skip(
            "E2E_ACCESS_LOG_GROUP is unset, so there is no access log to sweep. The sweep "
            "reads the gateway's own record of this run, which nothing else can substitute."
        )
    return access_log.correlate(
        (record.request_id for record in suite_requests),
        since_ms=runwide.earliest_sent_at_ms(suite_requests),
    )


@pytest.fixture(scope="session")
def openapi_document(e2e_env: E2EEnvironment) -> Mapping[str, Any]:
    """The deployed commit's OpenAPI document, which the product conftest must override.

    The plugin cannot produce it: only the product's own app factory knows the document,
    and taking it from anywhere else would describe a different commit than the one running.
    A web-only product has no API and so no document, and skips rather than failing.
    `build_openapi_document` builds one offline from the product's app factory.
    """
    _skip_without_api(e2e_env)
    pytest.fail(
        "The webbpulse.e2e plugin needs an `openapi_document` fixture from the product's "
        "e2e/conftest.py, built from its own app factory so the document describes exactly "
        "the deployed commit. See the webbpulse-python e2e Standupless document."
    )


@pytest.fixture(scope="session")
def openapi_operations(openapi_document: Mapping[str, Any]) -> tuple[Operation, ...]:
    """Every operation in the product's OpenAPI document."""
    operations = operations_from_openapi(openapi_document)
    if not operations:
        pytest.fail(
            "The product's openapi_document declares no operations, so the coverage suite would pass vacuously."
        )
    return operations


@pytest.fixture(scope="session")
def cors_request_headers() -> tuple[str, ...]:
    """The header names the shared TypeScript client sends, from the product conftest.

    Defaults to the ones every product sends, so a conftest that does not override it still
    catches the common case; a product whose client sends more must override it.
    """
    return ("authorization", "content-type")


@pytest.fixture(scope="session")
def http(e2e_env: E2EEnvironment, gate_cookies: GateCookies | None) -> Iterator[Any]:
    """A plain httpx client for the web origin, carrying the gate cookies where there are any.

    Without them a staging fetch of the shell follows the gate's 302 to the Cognito hosted
    UI and the shell assertions read as a broken deploy. The cookie values are handed to
    httpx and never printed.
    """
    import httpx  # noqa: PLC0415

    cookies = dict(gate_cookies.as_httpx_cookies()) if gate_cookies is not None else {}
    client = httpx.Client(timeout=30.0, follow_redirects=True, cookies=cookies)
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def created_resources() -> list[Any]:
    """Handles for everything this run created, so the session end can delete them.

    A plain list rather than a registry: products append whatever their own cleanup hook
    understands, and the plugin never has to know the shape.
    """
    return []


@pytest.fixture(scope="session", autouse=True)
def e2e_hygiene(
    request: pytest.FixtureRequest,
    e2e_env: E2EEnvironment,
    created_resources: list[Any],
) -> Iterator[None]:
    """Sweep stale `e2e-` resources at session start and this run's at session end.

    Products register their own callables through the `pytest_e2e_cleanup` hook. The start
    pass is given an empty `created` list and is expected to delete anything older than an
    hour whose name carries the `e2e-` prefix; the end pass is given everything this run
    appended to `created_resources`.

    A hook that raises is reported as a warning rather than failing the suite: a leftover is
    worth knowing about and is never a reason to lose the result of the tests that already
    ran.

    The start pass also asks the deployment to delete ephemeral users an earlier run failed
    to, through `_sweep_ephemeral_users`.

    In read-only mode the hook is not invoked at all, in either phase. The run creates
    nothing, so there is nothing of its own to delete, and the start sweep deletes resources,
    which is exactly what a read-only run must not do.
    """
    if e2e_env.read_only:
        yield
        return
    hook = request.config.hook.pytest_e2e_cleanup
    _warn_on_leftovers(request, _call_cleanup(hook, e2e_env, "start", []), "start")
    _sweep_ephemeral_users(request, e2e_env)
    yield
    _warn_on_leftovers(request, _call_cleanup(hook, e2e_env, "end", created_resources), "end")


def _sweep_ephemeral_users(request: pytest.FixtureRequest, env: E2EEnvironment) -> None:
    """Ask the deployment to delete leftover ephemeral users, once per run, never failing it.

    Only the first worker sweeps, `master` for a serial run and `gw0` under xdist, so a
    distributed run makes one call rather than one per worker. A run that cannot mint holds
    no admin token and skips the call. The request goes through an unrecorded client, so the
    run-wide access log and coverage checks never judge it, and an older backend that has no
    sweep route answers a status `sweep_ephemeral_users` reads as "no sweep here". Any other
    failure is a warning.
    """
    if env.read_only or not env.mint_enabled:
        return
    if worker_id(request.config) not in {"master", "gw0"}:
        return
    token = request.getfixturevalue("admin_mint_token")
    if not token:
        return
    anon = request.getfixturevalue("anon")
    failure = sweep_ephemeral_users(anon.unrecorded(None), admin_token=token)
    if failure:
        request.config.issue_config_time_warning(
            UserWarning(f"Sweeping leftover ephemeral e2e users failed: {failure}"),
            stacklevel=2,
        )


def _call_cleanup(hook: Any, env: E2EEnvironment, phase: str, created: Sequence[Any]) -> list[Any]:
    """Run every registered cleanup hook, turning a raise into a reportable leftover."""
    try:
        return list(hook(env=env, phase=phase, created=list(created)))
    except Exception as error:
        return [f"{type(error).__name__}: {error}"]


def _warn_on_leftovers(request: pytest.FixtureRequest, results: Sequence[Any], phase: str) -> None:
    """Turn what a cleanup hook reported into warnings, never into test failures."""
    for result in results:
        if not result:
            continue
        request.config.issue_config_time_warning(
            UserWarning(f"pytest_e2e_cleanup reported leftovers at the {phase} of the session: {result}"),
            stacklevel=2,
        )


CONTROLLER_VERDICTS_KEY: pytest.StashKey[runwide.RunWideVerdicts] = pytest.StashKey()

RUN_WIDE_HEADER = "webbpulse e2e run-wide checks"


def pytest_unconfigure(config: pytest.Config) -> None:
    """Forget the capture manager, so a later mask outside this session writes directly.

    Args:
        config: The pytest config being torn down.
    """
    del config
    install_capture_manager(None)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Write this worker's requests out, or reach the run-wide verdicts on the controller.

    Only ever does one of the two. On an xdist worker it writes the records the `anon`
    fixture stashed to the run's shared directory and stops; the worker cannot judge the run
    because it holds only part of it. On the controller of a distributed run it reads every
    worker's file and reaches the verdicts the skipped groups would have reached, then sets
    the exit status when any of them failed, because a controller-side failure is invisible
    to pytest's own count of failed tests. A serial run does neither: the groups ran as
    tests and already reported themselves.
    """
    config = session.config
    worker = runwide.xdist_worker(config)
    run_id = runwide.run_id_from_environ()
    if not run_id:
        return
    directory = runwide.run_directory(run_id)
    if worker:
        records = config.stash.get(SUITE_REQUESTS_KEY, None) or []
        runwide.write_worker_records(directory, worker, records)
        fallback_notes: list[str] = config.stash.get(DURABLE_FALLBACK_KEY, [])
        runwide.write_worker_warnings(directory, worker, fallback_notes)
        return
    if not runwide.xdist_is_active(config):
        return
    fallbacks = runwide.read_worker_warnings(directory)
    if fallbacks:
        config.stash.setdefault(DURABLE_FALLBACK_KEY, []).extend(fallbacks)
    verdicts = _controller_verdicts(config, directory)
    if verdicts is None:
        return
    config.stash[CONTROLLER_VERDICTS_KEY] = verdicts
    if verdicts.failed:
        session.exitstatus = int(pytest.ExitCode.TESTS_FAILED)


def _controller_verdicts(config: pytest.Config, directory: Any) -> runwide.RunWideVerdicts | None:
    """Every run-wide verdict for a distributed run, or None when it cannot be reached.

    Builds what the fixtures would have built, from the environment rather than from a
    fixture, because session finish runs after every fixture has been torn down. The OpenAPI
    document comes through the same module level `e2e_openapi_document()` in the product's
    conftest that collection already uses, so the controller and the workers describe the
    same commit. The expected-unavailable declaration is resolved through the same helper
    the `expected_unavailable` fixture uses, so the 5xx sweep excuses the same routes in
    both modes; a declaration that does not parse is reported as a controller failure here
    rather than as the `UsageError` the fixture raises, because no fixture is left to raise it.

    Returns None when the run had no environment to test against, which is the unconfigured
    shell the collection hook already skips the whole suite on.
    """
    from .suite import _product_openapi_document  # noqa: PLC0415

    env = environment_for_collection()
    if env is None:
        return None
    requests = runwide.read_worker_records(directory)
    try:
        allowlist = runwide.normalise_allowlist(config.hook.pytest_e2e_uncovered_routes(env=env))
        expected_unavailable = runwide.expected_unavailable_from_config(config, env)
        operations = operations_from_openapi(_product_openapi_document(config))
        entries, note = _controller_access_log(env, requests)
    except Exception as error:
        return runwide.RunWideVerdicts(
            failures=(f"the run-wide checks could not be made on the controller: {type(error).__name__}: {error}",),
            notes=(),
        )
    finally:
        runwide.remove_run_directory(directory)
    served = [(operation.method, operation.path) for operation in operations]
    coverage = runwide.coverage_for(served, requests, allowlist)
    return runwide.controller_verdicts(
        requests,
        entries,
        coverage,
        allowlist,
        access_log_note=note,
        expected_unavailable=expected_unavailable,
    )


def _controller_access_log(
    env: E2EEnvironment,
    requests: Sequence[runwide.RecordedRequest],
) -> tuple[tuple[AccessLogEntry, ...] | None, str]:
    """This run's access log entries, or None and the reason the sweep was not made.

    Built the way the `access_log_health` fixture builds it, from one forced window scan
    opened at the earliest request any worker recorded and correlated by request id with the
    same bounded wait for delivery, and skipped on exactly
    the same condition: an unset `E2E_ACCESS_LOG_GROUP`, which is a local stack and anything
    else with no log to read.
    """
    if not env.access_log_group:
        return None, (
            "E2E_ACCESS_LOG_GROUP is unset, so the access log sweep was not made. Route "
            "coverage below was still measured."
        )
    import boto3  # noqa: PLC0415

    session = boto3.session.Session(region_name=env.aws_region)
    lookup = AccessLogLookup(logs_client(session), env.access_log_group)
    entries = lookup.correlate(
        (request.request_id for request in requests),
        since_ms=runwide.earliest_sent_at_ms(requests),
    )
    return entries, ""


def pytest_terminal_summary(terminalreporter: Any) -> None:
    """Print the controller's run-wide verdicts, in the same words the tests use.

    Only a distributed run prints the verdicts: a serial run ran the groups as tests and
    the report already carries them. The messages are the ones the shared check functions
    return, so a failure reads the same whichever mode found it.

    Every durable user fallback is printed first, in either mode, since under xdist the
    controller is the only place a worker's fallback is guaranteed to be seen.
    """
    fallbacks = terminalreporter.config.stash.get(DURABLE_FALLBACK_KEY, None) or []
    if fallbacks:
        terminalreporter.write_sep("=", DURABLE_FALLBACK_HEADER)
        for message in fallbacks:
            terminalreporter.write_line(f"WARNING {message}")
    verdicts = terminalreporter.config.stash.get(CONTROLLER_VERDICTS_KEY, None)
    if verdicts is None:
        return
    terminalreporter.write_sep("=", RUN_WIDE_HEADER)
    for note in verdicts.notes:
        terminalreporter.write_line(f"SKIPPED {note}")
    for failure in verdicts.failures:
        terminalreporter.write_line(f"FAILED {failure}")
    if not verdicts.failed:
        terminalreporter.write_line("PASSED the access log sweep and the route coverage measured across every worker")
