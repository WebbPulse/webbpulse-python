"""A small, synchronous GitHub App client: the App JWT, installation tokens, and write-backs.

`GitHubAppSettings` is the one configuration shape every product reads from its `app`
secret, and `load_github_app_settings` resolves it from the environment and that secret.
`GitHubAppClient` signs the App JWT, exchanges it for an installation access token cached
per installation until shortly before it expires, and makes the handful of calls a product
reports through: check runs, commit statuses and issue comments. It also reads an
installation's own record, the repositories it covers, and the installation a repository
belongs to. Through an installation it reads repositories, accounts, commits, comparisons,
pull requests with their commits, files and reviews, pull requests by base branch, GitHub native
stacks of pull requests, check runs and check suites, deployments and their statuses, issue
comments, tags and releases, and downloads repository archives and release assets. A pull
request carries its place in a native stack, and `parse_pull_request_event` reads a
`pull_request` webhook payload, the `stacked` action included, into the same model;
`parse_pull_request` and `parse_stack` read REST answers a caller fetched itself. It links
pull requests into a native stack and appends to one. It
creates, updates, reads and lists issues, creates and updates releases, manages a repository's
labels, and adds and removes the labels on an issue. A repository is named
`owner/name`, or by its numeric id when the call names its installation, which survives a
rename. Reads retry a transport failure, a 5xx or a refused token with
backoff, and listings page to a bounded number of pages. `convert_manifest_code` finishes
the App manifest flow, before any App configuration exists. `GitHubUserAccess` is the one
user-side call: it proves, with the user authorization `code` GitHub sends after an install,
which of the App's installations that person can reach. Binding installations to orgs
and routing webhooks by installation live in `webbpulse.integrations.github_install`; nothing
here knows any product's naming.

Every failure is a `GitHubError` subclass chosen by status, so a caller can tell a missing
repository from a rate limit without reading status codes. A rate limit is surfaced, never
slept through: `GitHubRateLimited.retry_after` always names a wait (see `_retry_after`). A
`GitHubCallHook` handed to the client sees every API call before it is made and every answer,
so a consumer can meter calls against its own budget. Only a 2xx is success: redirects
are never followed, and a 3xx raises `GitHubRedirected`. The App private key and every
token stay out of reprs, exception messages and log lines.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Final, Literal, Protocol, Self, TypedDict
from urllib.parse import quote, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

__all__ = [
    "ACCEPT",
    "API_ROOT",
    "API_VERSION",
    "APP_JWT_BACKDATE_SECONDS",
    "APP_JWT_TTL_SECONDS",
    "ASSET_HOSTS",
    "DEFAULT_MAX_PAGES",
    "DEFAULT_TIMEOUT_SECONDS",
    "OAUTH_TOKEN_URL",
    "READ_ATTEMPTS",
    "READ_BACKOFF_SECONDS",
    "SECONDARY_RATE_LIMIT_SECONDS",
    "SETTINGS_KEYS",
    "TARBALL_HOSTS",
    "TOKEN_REFRESH_MARGIN_SECONDS",
    "USER_INSTALLATION_MAX_PAGES",
    "AppInstallation",
    "AppManifestConversion",
    "CheckRun",
    "CheckRunConclusion",
    "CheckRunOutput",
    "CheckRunStatus",
    "CheckSuite",
    "Commit",
    "CommitComparison",
    "CommitState",
    "CommitStatus",
    "Deployment",
    "DeploymentStatus",
    "Download",
    "GitHubAppClient",
    "GitHubAppSettings",
    "GitHubCall",
    "GitHubCallHook",
    "GitHubDownloadTooLarge",
    "GitHubError",
    "GitHubForbidden",
    "GitHubNotConfigured",
    "GitHubNotFound",
    "GitHubOAuthClient",
    "GitHubRateLimited",
    "GitHubRedirected",
    "GitHubUnauthorized",
    "GitHubUnavailable",
    "GitHubUnprocessable",
    "GitHubUser",
    "GitHubUserAccess",
    "InstallationToken",
    "InstallationTokenSource",
    "Issue",
    "IssueComment",
    "IssueState",
    "IssueStateFilter",
    "IssueStateReason",
    "Label",
    "PullRequest",
    "PullRequestEvent",
    "PullRequestFile",
    "PullRequestReview",
    "PullRequestReviewUser",
    "PullRequestStack",
    "PullRequestStateFilter",
    "Release",
    "ReleaseAsset",
    "Repository",
    "Stack",
    "StackMember",
    "Tag",
    "convert_manifest_code",
    "load_github_app_settings",
    "parse_pull_request",
    "parse_pull_request_event",
    "parse_stack",
]

_log = logging.getLogger(__name__)

API_ROOT: Final = "https://api.github.com"

ACCEPT: Final = "application/vnd.github+json"

API_VERSION: Final = "2022-11-28"

APP_JWT_TTL_SECONDS: Final = 540
"""Nine minutes from now. GitHub refuses an App JWT whose `exp` is more than ten ahead."""

APP_JWT_BACKDATE_SECONDS: Final = 60
"""How far `iat` is backdated, so a clock slightly ahead of GitHub's is not refused."""

TOKEN_REFRESH_MARGIN_SECONDS: Final = 300
"""A cached installation token is replaced once it has less than this left to live."""

DEFAULT_TIMEOUT_SECONDS: Final = 10.0

DEFAULT_MAX_PAGES: Final = 10
"""How many pages of 100 a listing reads unless the caller names another bound."""

READ_ATTEMPTS: Final = 3
"""How many times a read or a download is tried before its last failure is raised."""

READ_BACKOFF_SECONDS: Final = 0.5
"""The wait before the second attempt of a read, doubling for each attempt after it."""

SECONDARY_RATE_LIMIT_SECONDS: Final = 60.0
"""The wait after a rate limit that names no delay, the minute GitHub's documentation asks for."""

_PRIMARY_RESET_FLOOR_SECONDS: Final = 1.0

TARBALL_HOSTS: Final = frozenset({"codeload.github.com"})
"""Where a repository archive redirect may point. Anything else is refused."""

ASSET_HOSTS: Final = frozenset(
    {"objects.githubusercontent.com", "release-assets.githubusercontent.com", "github-releases.githubusercontent.com"}
)
"""Where a release asset redirect may point. Anything else is refused."""

SETTINGS_KEYS: Final = (
    "GITHUB_APP_ID",
    "GITHUB_PRIVATE_KEY",
    "GITHUB_APP_INSTALLATION_ID",
    "GITHUB_CLIENT_ID",
    "GITHUB_CLIENT_SECRET",
    "GITHUB_WEBHOOK_SECRET",
)
"""Every key `GitHubAppSettings` reads, as it is spelled in the `app` secret."""

_REQUIRED_KEYS: Final = ("GITHUB_APP_ID", "GITHUB_PRIVATE_KEY")

_REPOSITORY_PATTERN: Final = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_ORGANIZATION_PATTERN: Final = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")

_SHA_PATTERN: Final = re.compile(r"^[0-9a-fA-F]{7,64}$")

_REPOSITORY_ID_PATTERN: Final = re.compile(r"^[1-9][0-9]*$")

_SOURCED_INSTALLATION: Final = ""
"""The installation key of a `token_source` client with none pinned: the token's own, unnamed."""

_COLOR_PATTERN: Final = re.compile(r"^[0-9a-fA-F]{6}$")

_MANIFEST_CODE_PATTERN: Final = re.compile(r"^[A-Za-z0-9_-]+$")

OAUTH_TOKEN_URL: Final = "https://github.com/login/oauth/access_token"
"""Where a user authorization `code` is exchanged for a user access token."""

USER_INSTALLATION_MAX_PAGES: Final = 20
"""How many pages of 100 of a user's installations are read before an id counts as unreachable."""

_OAUTH_CODE_PATTERN: Final = re.compile(r"^[A-Za-z0-9_-]{1,256}$")

_OAUTH_TOKEN_PATH: Final = "/login/oauth/access_token"

_USER_INSTALLATIONS_PATH: Final = "/user/installations"


_PAGE_SIZE: Final = 100

_REF_REFUSED: Final = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|//|^/|/$|^-")

_REDIRECTS: Final = frozenset({301, 302, 303, 307, 308})

_DOWNLOAD_CHUNK_BYTES: Final = 1024 * 1024

_MESSAGE_LIMIT: Final = 200

CheckRunStatus = Literal["queued", "in_progress", "completed"]

CheckRunConclusion = Literal[
    "action_required", "cancelled", "failure", "neutral", "success", "skipped", "stale", "timed_out"
]

CommitState = Literal["error", "failure", "pending", "success"]

IssueState = Literal["open", "closed"]

IssueStateFilter = Literal["open", "closed", "all"]

IssueStateReason = Literal["completed", "not_planned", "reopened"]

PullRequestStateFilter = Literal["open", "closed", "all"]


class GitHubError(Exception):
    """GitHub did not answer, or answered with a status the call cannot succeed on.

    `status_code` is 0 when nothing came back. `github_message` is the `message` field of
    GitHub's error body, truncated, and never carries a credential.
    """

    def __init__(
        self,
        message: str,
        *,
        method: str = "",
        path: str = "",
        status_code: int = 0,
        github_message: str = "",
    ) -> None:
        """Record the call that failed alongside the human-readable message."""
        super().__init__(message)
        self.method = method
        self.path = path
        self.status_code = status_code
        self.github_message = github_message


class GitHubNotConfigured(GitHubError):
    """The environment and the `app` secret lack a usable GitHub App configuration."""


class GitHubUnavailable(GitHubError):
    """A transport failure or a 5xx: worth retrying later."""


class GitHubUnauthorized(GitHubError):
    """A 401: the App JWT or the installation token was refused."""


class GitHubForbidden(GitHubError):
    """A 403 that is not a rate limit: the App lacks a permission the call needs."""


class GitHubNotFound(GitHubError):
    """A 404: the resource is missing, or the App or installation cannot see it."""


class GitHubUnprocessable(GitHubError):
    """A 422: GitHub rejected the request body."""


class GitHubRedirected(GitHubError):
    """A 3xx: GitHub pointed the call elsewhere, most often because the repository was renamed or moved.

    The client this module builds never follows a redirect, for any method; one a caller
    hands in keeps its own setting, and only its final answer is judged. A followed 307 or 308 would replay a write
    with the bearer token against a URL the caller never chose, and a followed 301 on a
    write turns into a GET whose answer looks like success, so a caller would record a post
    that never happened. Raising keeps success meaning the call did what was asked;
    `location` is where GitHub pointed, so a caller can refresh its stored owner and name,
    or address the repository by id, and call again.
    """

    def __init__(self, message: str, *, location: str = "", **kwargs: Any) -> None:
        """Record where GitHub pointed alongside the failed call."""
        super().__init__(message, **kwargs)
        self.location = location


class GitHubDownloadTooLarge(GitHubError):
    """A download outgrew the byte limit the caller set, so it was abandoned part way."""


class GitHubRateLimited(GitHubError):
    """A 429, or a 403 that GitHub's rate limit headers or its body call a primary or secondary limit.

    `retry_after` is the number of seconds to wait before calling again. The client always
    sets it: `Retry-After` when GitHub sent a readable one; else, with the primary budget
    spent, the time until `X-RateLimit-Reset` and at least one second; else
    `SECONDARY_RATE_LIMIT_SECONDS`. A 403 whose body says "secondary rate limit" is one even
    with no rate limit header at all.
    """

    def __init__(self, message: str, *, retry_after: float | None = None, **kwargs: Any) -> None:
        """Record how long to wait alongside the failed call."""
        super().__init__(message, **kwargs)
        self.retry_after = retry_after


class GitHubAppSettings(BaseModel):
    """The standard GitHub App configuration, keyed as the `app` secret spells it.

    The App id and private key are required. `installation_id` pins every repository call to
    one installation; without it the client looks the installation up per repository. The
    OAuth client pair and the webhook secret are carried for the product and unused by the
    client. Secret values are `SecretStr`, so they print masked, and validation errors never
    echo an input.
    """

    model_config = ConfigDict(frozen=True, populate_by_name=True, hide_input_in_errors=True, extra="ignore")

    app_id: str = Field(alias="GITHUB_APP_ID", min_length=1)
    private_key: SecretStr = Field(alias="GITHUB_PRIVATE_KEY")
    installation_id: int | None = Field(default=None, alias="GITHUB_APP_INSTALLATION_ID", gt=0)
    client_id: str | None = Field(default=None, alias="GITHUB_CLIENT_ID")
    client_secret: SecretStr | None = Field(default=None, alias="GITHUB_CLIENT_SECRET")
    webhook_secret: SecretStr | None = Field(default=None, alias="GITHUB_WEBHOOK_SECRET")

    @field_validator("app_id", mode="before")
    @classmethod
    def _strip_app_id(cls, value: object) -> object:
        """Accept a numeric App id and trim whitespace around a string one."""
        return str(value).strip() if isinstance(value, int | str) else value

    @field_validator("private_key")
    @classmethod
    def _parse_private_key(cls, value: SecretStr) -> SecretStr:
        """Refuse anything that is not an unencrypted PKCS#1 or PKCS#8 PEM private key."""
        try:
            load_pem_private_key(value.get_secret_value().encode(), password=None)
        except (ValueError, TypeError):
            msg = "GITHUB_PRIVATE_KEY is not an unencrypted PEM private key"
            raise ValueError(msg) from None
        return value


def _present(values: Mapping[str, Any]) -> dict[str, str]:
    """The standard keys that carry a non-empty value, matched without regard to case."""
    by_upper = {str(name).upper(): value for name, value in values.items()}
    found: dict[str, str] = {}
    for key in SETTINGS_KEYS:
        value = by_upper.get(key)
        if value is not None and str(value).strip():
            found[key] = str(value)
    return found


def load_github_app_settings(
    secret_arn: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    client: Any = None,
    region_name: str | None = None,
) -> GitHubAppSettings:
    """Resolve `GitHubAppSettings` from the environment, then the `app` secret.

    Each key resolves on its own: a non-empty environment variable wins over the secret key
    of the same name, so a local run can override a deployed value. The secret is read
    through `webbpulse.security.app_secrets`, defaulting to `APP_SECRETS_ARN`; with no ARN
    only the environment is read. Raises `GitHubNotConfigured` naming the missing or invalid
    keys, never their values.
    """
    from webbpulse.security import app_secrets  # noqa: PLC0415

    merged = _present(app_secrets(secret_arn, client=client, region_name=region_name))
    merged.update(_present(os.environ if environ is None else environ))
    missing = [key for key in _REQUIRED_KEYS if key not in merged]
    if missing:
        msg = f"the GitHub App configuration is missing {', '.join(missing)}"
        raise GitHubNotConfigured(msg)
    try:
        return GitHubAppSettings.model_validate(merged)
    except ValidationError as exc:
        names = sorted({str(error["loc"][0]) for error in exc.errors() if error["loc"]})
        msg = f"the GitHub App configuration has invalid {', '.join(names)}"
        raise GitHubNotConfigured(msg) from None


@dataclass(frozen=True, slots=True)
class CheckRunOutput:
    """The `output` object of a check run: a title, a Markdown summary and optional detail."""

    title: str
    summary: str
    text: str | None = None

    def as_json(self) -> dict[str, str]:
        """The object as GitHub takes it, leaving out an absent `text`."""
        body = {"title": self.title, "summary": self.summary}
        if self.text is not None:
            body["text"] = self.text
        return body


@dataclass(frozen=True, slots=True)
class CheckRun:
    """A check run as GitHub answered it.

    `app_id` is the App that created it, which a listing needs to tell this App's runs apart.
    `check_suite_id` is the suite it belongs to; an Actions job's check run belongs to its
    workflow run's suite.
    """

    id: int
    status: str
    conclusion: str | None
    html_url: str
    name: str = ""
    head_sha: str = ""
    external_id: str | None = None
    app_id: int | None = None
    check_suite_id: int | None = None


@dataclass(frozen=True, slots=True)
class CheckSuite:
    """A check suite as GitHub answered it.

    An Actions workflow run is one check suite, and its `conclusion` follows the run's latest
    attempt. `conclusion` is None until the suite completes.
    """

    id: int
    status: str
    conclusion: str | None
    head_sha: str = ""
    head_branch: str | None = None
    app_id: int | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class CommitStatus:
    """A commit status as GitHub answered it."""

    id: int
    state: str
    context: str


@dataclass(frozen=True, slots=True)
class IssueComment:
    """An issue or pull request comment as GitHub answered it.

    `user_type` is `Bot` for a comment an App posted, `User` for a person's.
    """

    id: int
    html_url: str
    body: str = ""
    user_login: str = ""
    user_type: str = ""


@dataclass(frozen=True, slots=True)
class Label:
    """A repository label as GitHub answered it, its color as six lowercase hex digits."""

    name: str
    color: str = ""
    description: str | None = None
    id: int = 0


@dataclass(frozen=True, slots=True)
class Issue:
    """An issue as GitHub answered it.

    The issues API answers pull requests too; `pull_request` is True for one. `assignees`
    and `user_login` are GitHub logins, and `state_reason` says why a closed issue closed.
    """

    number: int
    title: str
    state: str
    html_url: str
    id: int = 0
    body: str = ""
    labels: tuple[Label, ...] = ()
    assignees: tuple[str, ...] = ()
    user_login: str = ""
    state_reason: str | None = None
    pull_request: bool = False
    created_at: datetime | None = None
    updated_at: datetime | None = None
    closed_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class Commit:
    """A commit as GitHub answered it, its parents' shas in order."""

    sha: str
    message: str
    parents: tuple[str, ...]
    html_url: str


@dataclass(frozen=True, slots=True)
class CommitComparison:
    """How `head` relates to `base`: `status` is `identical`, `ahead`, `behind` or `diverged`."""

    status: str
    ahead_by: int
    behind_by: int
    total_commits: int


@dataclass(frozen=True, slots=True)
class PullRequestStack:
    """Where a pull request sits in a GitHub native stack, read from its `stack` field.

    `base_ref` is the stack's base, the trunk the bottom pull request targets, and not the
    pull request's own `base_ref`, which stays the branch directly below it. `position` counts
    from 1 at the bottom, and `size` is how many pull requests the stack holds.
    """

    base_ref: str
    position: int
    size: int


@dataclass(frozen=True, slots=True)
class PullRequest:
    """A pull request as GitHub answered it.

    `mergeable` is None while GitHub is still computing the merge, and `merge_commit_sha`
    names the test merge commit of an open pull request or the merge of a merged one.
    `stack` is None when the pull request is in no native stack. `mergeable_state` is GitHub's,
    such as `clean` or `blocked`, and None when the answer has none, as a listing's does.
    `head_repo_full_name` is the `owner/name` the head branch lives in, None when that
    repository is gone or the answer does not say.
    """

    number: int
    state: str
    html_url: str
    head_sha: str
    head_ref: str
    base_ref: str
    merge_commit_sha: str | None
    mergeable: bool | None
    merged_at: datetime | None
    draft: bool
    stack: PullRequestStack | None = None
    mergeable_state: str | None = None
    head_repo_full_name: str | None = None


@dataclass(frozen=True, slots=True)
class PullRequestEvent:
    """A `pull_request` webhook delivery: its action and the pull request it carries.

    `action` is GitHub's, such as `opened`, `synchronize` or `stacked`, the action a pull
    request gets when it is linked into a native stack.
    """

    action: str
    pull_request: PullRequest


@dataclass(frozen=True, slots=True)
class StackMember:
    """One pull request in a native stack, as the stacks endpoints describe it."""

    number: int
    open: bool
    merged: bool
    head_ref: str
    head_sha: str


@dataclass(frozen=True, slots=True)
class Stack:
    """A GitHub native stack of pull requests, bottom first, onto the trunk `base_ref`."""

    number: int
    base_ref: str
    open: bool
    members: tuple[StackMember, ...]

    @property
    def pending(self) -> tuple[StackMember, ...]:
        """The members still open and unmerged, bottom first.

        Returns:
            The open members in stack order.
        """
        return tuple(member for member in self.members if member.open and not member.merged)


@dataclass(frozen=True, slots=True)
class PullRequestFile:
    """One file a pull request changes, with the path it had before a rename."""

    filename: str
    status: str
    previous_filename: str | None


class PullRequestReviewUser(TypedDict):
    """The account that submitted a review, `<app>[bot]` for an App."""

    login: str


class PullRequestReview(TypedDict):
    """The fields of a pull request review, named and typed as GitHub's REST API answers them.

    `state` is `APPROVED`, `CHANGES_REQUESTED`, `COMMENTED`, `DISMISSED` or `PENDING`. `user` is
    None when the account is gone, and `submitted_at` when the review is still pending.
    """

    user: PullRequestReviewUser | None
    body: str | None
    state: str
    commit_id: str | None
    submitted_at: str | None


@dataclass(frozen=True, slots=True)
class Tag:
    """A tag and the commit it names, dereferenced even for an annotated tag."""

    name: str
    sha: str


@dataclass(frozen=True, slots=True)
class ReleaseAsset:
    """A file attached to a release."""

    id: int
    name: str
    size: int
    content_type: str


@dataclass(frozen=True, slots=True)
class Release:
    """A release as GitHub answered it, a draft included when the App can see drafts.

    `published_at` is None for a draft.
    """

    id: int
    tag_name: str
    name: str
    draft: bool
    prerelease: bool
    html_url: str
    assets: tuple[ReleaseAsset, ...]
    body: str = ""
    target_commitish: str = ""
    created_at: datetime | None = None
    published_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class Deployment:
    """A deployment as GitHub answered it.

    `ref` is the branch, tag or sha that was asked to deploy, and `sha` the commit it named.
    """

    id: int
    sha: str
    ref: str
    environment: str
    task: str = ""
    description: str | None = None
    creator_login: str = ""
    created_at: datetime | None = None
    updated_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class DeploymentStatus:
    """One status of a deployment as GitHub answered it.

    `state` is one of `error`, `failure`, `inactive`, `in_progress`, `queued`, `pending` or
    `success`. An Actions deployment's `log_url` links the job that ran it.
    """

    id: int
    state: str
    environment: str = ""
    description: str | None = None
    target_url: str | None = None
    log_url: str | None = None
    environment_url: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class GitHubUser:
    """A GitHub account as GitHub answered it. `login` can be renamed; `id` never changes."""

    id: int
    login: str
    type: str = ""
    name: str | None = None
    html_url: str = ""
    avatar_url: str = ""


@dataclass(frozen=True, slots=True)
class Repository:
    """A repository as GitHub answered it. `id` survives a rename or transfer; `full_name` does not."""

    id: int
    name: str
    full_name: str
    owner_login: str
    html_url: str = ""
    default_branch: str = ""
    private: bool = False
    archived: bool = False


@dataclass(frozen=True, slots=True)
class Download:
    """What a download wrote: its size in bytes and its hex SHA-256."""

    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class AppInstallation:
    """An installation of this App as GitHub reports it to the App.

    `permissions` maps each permission to `read` or `write`. `suspended_at` is set while an
    account admin has suspended the App on this installation. `created_at` is when the
    account installed the App, which an install callback compares with its `state` so a
    redirect cannot claim an installation made before the flow started.
    """

    id: int
    app_id: int
    account_login: str
    account_type: str
    account_avatar_url: str
    repository_selection: str
    html_url: str
    permissions: Mapping[str, str]
    suspended_at: datetime | None
    created_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class AppManifestConversion:
    """The App GitHub created from a manifest, with the credentials it hands back only once.

    `pem`, `client_secret` and `webhook_secret` are `SecretStr`, so they print masked. Store
    them in the `app` secret as `GITHUB_PRIVATE_KEY`, `GITHUB_CLIENT_SECRET` and
    `GITHUB_WEBHOOK_SECRET`, with `id` as `GITHUB_APP_ID` and `client_id` as `GITHUB_CLIENT_ID`.
    """

    id: int
    slug: str
    name: str
    html_url: str
    owner_login: str
    client_id: str
    client_secret: SecretStr
    webhook_secret: SecretStr | None
    pem: SecretStr

    def app_secret_values(self) -> dict[str, str]:
        """Return the credentials keyed by their `app` secret names, ready for `SecretStore.set_many`."""
        values = {
            "GITHUB_APP_ID": str(self.id),
            "GITHUB_PRIVATE_KEY": self.pem.get_secret_value(),
            "GITHUB_CLIENT_ID": self.client_id,
            "GITHUB_CLIENT_SECRET": self.client_secret.get_secret_value(),
        }
        if self.webhook_secret is not None:
            values["GITHUB_WEBHOOK_SECRET"] = self.webhook_secret.get_secret_value()
        return values


@dataclass(frozen=True, slots=True)
class GitHubCall:
    """One call the client makes to the GitHub API, as a `GitHubCallHook` sees it.

    `path` is the API path without its query. `installation_id` is the installation the call
    runs as, or None for a call made with the App JWT, which GitHub meters separately.
    """

    method: str
    path: str
    installation_id: int | None


class GitHubCallHook(Protocol):
    """Sees every call a `GitHubAppClient` makes to the API, to meter it against a budget.

    `before_call` runs before the request is sent, every retry included; raising there
    refuses the call, and the exception reaches the caller unchanged. `after_call` runs with
    every answer GitHub gave, a refusal included, before the client judges it, and never
    when GitHub did not answer. A download's redirect to an asset host is not an API call
    and is not seen.
    """

    def before_call(self, call: GitHubCall) -> None:
        """Run before `call` is sent, raising to refuse it.

        Args:
            call: The call about to be made.
        """

    def after_call(self, call: GitHubCall, status_code: int, headers: Mapping[str, str]) -> None:
        """Run with the answer GitHub gave `call`.

        Args:
            call: The call that was made.
            status_code: The status GitHub answered.
            headers: The answer's headers, such as `x-ratelimit-remaining`, read case-insensitively.
        """


@dataclass(slots=True)
class _CachedToken:
    """An installation token and the epoch second it expires at."""

    token: str = field(repr=False)
    expires_at: float


@dataclass(frozen=True, slots=True)
class InstallationToken:
    """An installation access token with the epoch second GitHub says it expires at.

    `token` is left out of the repr. `expires_at` is None when GitHub answered no parseable
    expiry, in which case the client never caches the token.
    """

    token: str = field(repr=False)
    expires_at: float | None


InstallationTokenSource = Callable[[], InstallationToken]
"""Hands a client an installation token minted elsewhere, called before every call that needs one."""


def _identifier(value: int | str, what: str) -> str:
    """A positive integer id rendered for a URL path, refusing anything else."""
    number = int(value)
    if number <= 0:
        msg = f"{what} must be a positive integer"
        raise ValueError(msg)
    return str(number)


def _repository(value: str) -> str:
    """An `owner/name` repository, refusing anything that could escape its path segment."""
    if not _REPOSITORY_PATTERN.fullmatch(value) or ".." in value:
        msg = "repository must be 'owner/name'"
        raise ValueError(msg)
    return value


def _repository_path(value: str) -> str:
    """The API path of a repository named `owner/name` or by its numeric id.

    Args:
        value: The repository as `owner/name`, or its id as decimal digits.

    Returns:
        `/repos/owner/name` or `/repositories/{id}`.

    Raises:
        ValueError: When `value` is neither.
    """
    if _REPOSITORY_ID_PATTERN.fullmatch(value):
        return f"/repositories/{value}"
    return f"/repos/{_repository(value)}"


def _label_name(value: str) -> str:
    """A label name quoted to fill exactly one path segment.

    Args:
        value: The label's name.

    Returns:
        The name with every reserved character percent-encoded.

    Raises:
        ValueError: When the name is empty.
    """
    if not value:
        msg = "a label name must not be empty"
        raise ValueError(msg)
    return quote(value, safe="")


def _color(value: str) -> str:
    """A label color as the six lowercase hex digits GitHub takes, a leading `#` dropped.

    Args:
        value: The color, as `rrggbb` or `#rrggbb`.

    Returns:
        The six hex digits, lowercased.

    Raises:
        ValueError: When the color is not six hex digits.
    """
    color = value.removeprefix("#")
    if not _COLOR_PATTERN.fullmatch(color):
        msg = "color must be six hex digits, such as 'd73a4a'"
        raise ValueError(msg)
    return color.lower()


def _since(value: datetime) -> str:
    """A timezone-aware instant as the UTC ISO 8601 string GitHub's `since` takes.

    Args:
        value: The instant.

    Returns:
        The instant as `YYYY-MM-DDTHH:MM:SSZ`.

    Raises:
        ValueError: When `value` is naive.
    """
    if value.tzinfo is None:
        msg = "since must be timezone-aware"
        raise ValueError(msg)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha(value: str) -> str:
    """A hex commit sha, refusing anything else."""
    if not _SHA_PATTERN.fullmatch(value):
        msg = "sha must be a hex commit sha"
        raise ValueError(msg)
    return value


def _ref(value: str) -> str:
    """A branch, tag or sha, refusing what git forbids in a ref or could escape its path."""
    if not value or _REF_REFUSED.search(value):
        msg = "ref must be a branch, tag or commit sha"
        raise ValueError(msg)
    return value


def _head(value: str) -> str:
    """A head filter as `owner:branch`, refusing anything else."""
    owner, separator, branch = value.partition(":")
    if not separator or not _ORGANIZATION_PATTERN.fullmatch(owner):
        msg = "head must be owner:branch"
        raise ValueError(msg)
    return f"{owner}:{_ref(branch)}"


def _numbers(values: Sequence[int]) -> list[int]:
    """Pull request numbers for a stack request, refusing an empty list or a number that is not positive."""
    if not values:
        msg = "pull_requests needs at least one pull request"
        raise ValueError(msg)
    return [int(_identifier(value, "pull_request")) for value in values]


def _expiry(value: Any) -> float | None:
    """The epoch second an ISO 8601 `expires_at` names, or None when it does not parse."""
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def _timestamp(value: Any) -> datetime | None:
    """An ISO 8601 timestamp, or None when it is absent or does not parse."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _github_message(response: httpx.Response) -> str:
    """The `message` field of an error body, truncated, or empty when there is none."""
    try:
        body = response.json()
    except ValueError:
        return ""
    if isinstance(body, dict):
        return str(body.get("message", ""))[:_MESSAGE_LIMIT]
    return ""


def _seconds(raw: str | None) -> float | None:
    """A header's non-negative number of seconds.

    Args:
        raw: The header's value, or None when it is absent.

    Returns:
        The number, or None when it is absent, unreadable or negative.
    """
    if raw is None:
        return None
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if value >= 0 else None


def _retry_after(response: httpx.Response, now: float) -> float:
    """How many seconds to wait after a rate limit, in the order GitHub documents its signals.

    Args:
        response: The rate limited answer.
        now: The current epoch second.

    Returns:
        A readable `Retry-After`; else, with `X-RateLimit-Remaining` at 0 and a readable
        `X-RateLimit-Reset`, the time until the reset and at least one second; else
        `SECONDARY_RATE_LIMIT_SECONDS`.
    """
    asked = _seconds(response.headers.get("retry-after"))
    if asked is not None:
        return asked
    reset = _seconds(response.headers.get("x-ratelimit-reset"))
    if response.headers.get("x-ratelimit-remaining") == "0" and reset is not None:
        return max(reset - now, _PRIMARY_RESET_FLOOR_SECONDS)
    return SECONDARY_RATE_LIMIT_SECONDS


def _secondary_limit(response: httpx.Response) -> bool:
    """Whether an error body says a secondary rate limit was hit, which may come with no header at all.

    Args:
        response: The refused answer.

    Returns:
        True when the body's `message` mentions a secondary rate limit.
    """
    try:
        body = response.json()
    except ValueError:
        return False
    message = body.get("message") if isinstance(body, dict) else None
    return isinstance(message, str) and "secondary rate limit" in message.lower()


def _is_rate_limited(response: httpx.Response) -> bool:
    """Whether a 403 or 429 is GitHub's primary or secondary rate limit.

    Args:
        response: The refused answer.

    Returns:
        True for a 429, and for a 403 with `X-RateLimit-Remaining` at 0, a `Retry-After`, or a
        body that names a secondary rate limit.
    """
    if response.status_code == 429:
        return True
    if response.status_code != 403:
        return False
    if response.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in response.headers:
        return True
    return _secondary_limit(response)


def _error_for(response: httpx.Response, method: str, path: str, now: float) -> GitHubError:
    """The `GitHubError` subclass a failed response maps to."""
    status = response.status_code
    context: dict[str, Any] = {
        "method": method,
        "path": path,
        "status_code": status,
        "github_message": _github_message(response),
    }
    message = f"{method} {path} answered {status}"
    if 300 <= status < 400:
        return GitHubRedirected(f"{message}, a redirect", location=response.headers.get("location", ""), **context)
    if _is_rate_limited(response):
        return GitHubRateLimited(message, retry_after=_retry_after(response, now), **context)
    if status >= 500:
        return GitHubUnavailable(message, **context)
    kinds: dict[int, type[GitHubError]] = {
        401: GitHubUnauthorized,
        403: GitHubForbidden,
        404: GitHubNotFound,
        422: GitHubUnprocessable,
    }
    return kinds.get(status, GitHubError)(message, **context)


class GitHubAppClient:
    """One GitHub App's client, holding its credentials and its token and installation caches.

    Build one per process and reuse it: installation tokens are cached on the instance, so a
    warm Lambda makes one token exchange per installation an hour rather than one per call.
    A caller that wants no token outliving its unit of work builds one per unit instead.

    A repository call runs as the installation named by its `installation_id` argument, else
    the pinned `installation_id` the client was built with, else the installation GitHub
    reports for that repository, looked up once and cached. Closing the client closes the
    `httpx.Client` it built, never one it was handed.

    Reads and downloads are tried `read_attempts` times, waiting `read_backoff_seconds` and
    then twice as long each time, when GitHub does not answer, answers a 5xx, or refuses the
    installation token (which is then minted afresh). Writes are never retried, since a
    write GitHub applied but did not confirm would be applied twice.

    `call_hook` sees every API call before it is sent and every answer GitHub gives, so a
    consumer can meter the installation's budget and refuse a call by raising from
    `before_call`. An `httpx.Client` handed in with its own `event_hooks` works too, but sees
    the token exchanges and asset downloads alongside the API calls, with no installation.

    A caller that already holds an installation token, and not the App's credentials, builds
    the client with `token_source` in place of `app_id` and `private_key`. Every installation
    call then runs with the token `token_source` hands back, called before each call so the
    caller keeps the token fresh; the client caches none of it. Such a client has no App JWT,
    so the App-level calls raise `GitHubNotConfigured`, and its calls reach the call hook with
    the pinned `installation_id`, or None when none was pinned.
    """

    def __init__(
        self,
        *,
        app_id: int | str = "",
        private_key: str = "",
        installation_id: int | str | None = None,
        api_url: str = API_ROOT,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
        refresh_margin_seconds: float = TOKEN_REFRESH_MARGIN_SECONDS,
        clock: Callable[[], float] = time.time,
        read_attempts: int = READ_ATTEMPTS,
        read_backoff_seconds: float = READ_BACKOFF_SECONDS,
        sleep: Callable[[float], None] = time.sleep,
        call_hook: GitHubCallHook | None = None,
        token_source: InstallationTokenSource | None = None,
    ) -> None:
        """Hold the App id and private key PEM, or a token source, and an optional pinned installation.

        Raises:
            ValueError: When neither the App credentials nor `token_source` are given, when
                both are, or when `read_attempts` is below 1.
        """
        if token_source is not None:
            if str(app_id).strip() or private_key.strip():
                msg = "token_source replaces app_id and private_key; give one or the other"
                raise ValueError(msg)
        elif not str(app_id).strip():
            msg = "app_id is required"
            raise ValueError(msg)
        elif not private_key.strip():
            msg = "private_key is required"
            raise ValueError(msg)
        if read_attempts < 1:
            msg = "read_attempts must be at least 1"
            raise ValueError(msg)
        self._app_id = str(app_id).strip()
        self._private_key = private_key
        self._installation_id = None if installation_id is None else _identifier(installation_id, "installation_id")
        self._api_url = api_url.rstrip("/")
        self._owns_client = client is None
        self._client = client if client is not None else httpx.Client(timeout=timeout, follow_redirects=False)
        self._refresh_margin = refresh_margin_seconds
        self._clock = clock
        self._read_attempts = read_attempts
        self._read_backoff = read_backoff_seconds
        self._sleep = sleep
        self._call_hook = call_hook
        self._token_source = token_source
        self._tokens: dict[str, _CachedToken] = {}
        self._installations: dict[str, str] = {}
        self._lock = threading.Lock()

    @classmethod
    def from_settings(cls, settings: GitHubAppSettings, **kwargs: Any) -> Self:
        """Build a client from the standard settings, passing any other option through."""
        return cls(
            app_id=settings.app_id,
            private_key=settings.private_key.get_secret_value(),
            installation_id=settings.installation_id,
            **kwargs,
        )

    def __repr__(self) -> str:
        """Name the App, the pinned installation and the API root, and nothing secret."""
        return (
            f"GitHubAppClient(app_id={self._app_id!r}, installation_id={self._installation_id!r}, "
            f"api_url={self._api_url!r})"
        )

    def __enter__(self) -> Self:
        """Use the client as a context manager that closes it on exit."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the client on leaving the block."""
        self.close()

    def close(self) -> None:
        """Close the underlying `httpx.Client` when this instance built it."""
        if self._owns_client:
            self._client.close()

    def app_jwt(self) -> str:
        """A fresh RS256 App JWT, `iat` backdated a minute and `exp` nine minutes out.

        Raises:
            GitHubNotConfigured: When the client was built on a `token_source`.
            GitHubError: When the private key cannot sign.
        """
        if self._token_source is not None:
            msg = "a client built on a token_source has no App credentials"
            raise GitHubNotConfigured(msg)
        now = int(self._clock())
        claims = {
            "iat": now - APP_JWT_BACKDATE_SECONDS,
            "exp": now + APP_JWT_TTL_SECONDS,
            "iss": self._app_id,
        }
        try:
            return jwt.encode(claims, self._private_key, algorithm="RS256")
        except (ValueError, TypeError, jwt.PyJWTError):
            msg = "the App private key could not sign the App JWT"
            raise GitHubError(msg) from None

    def installation_token(self, installation_id: int | str) -> str:
        """An installation access token, from the cache while it has time left, else minted."""
        return self.installation_access_token(installation_id).token

    def installation_access_token(self, installation_id: int | str) -> InstallationToken:
        """An installation access token with its expiry, from the cache while it has time left, else minted.

        Raises `GitHubError` when the exchange fails or answers no token.
        """
        key = _identifier(installation_id, "installation_id")
        with self._lock:
            cached = self._tokens.get(key)
            if cached is not None and cached.expires_at - self._refresh_margin > self._clock():
                return InstallationToken(token=cached.token, expires_at=cached.expires_at)
            body = self._call("POST", f"/app/installations/{key}/access_tokens", token=self.app_jwt())
            token = str(body.get("token", "")) if isinstance(body, dict) else ""
            if not token:
                msg = "the installation token exchange answered no token"
                raise GitHubError(msg)
            expires_at = _expiry(body.get("expires_at"))
            if expires_at is None:
                self._tokens.pop(key, None)
            else:
                self._tokens[key] = _CachedToken(token=token, expires_at=expires_at)
            return InstallationToken(token=token, expires_at=expires_at)

    def organization_installation(self, organization: str) -> int:
        """The id of this App's installation on `organization`, read with the App JWT.

        Raises `GitHubNotFound` when the App is not installed on the organization.
        """
        if not _ORGANIZATION_PATTERN.fullmatch(organization):
            msg = "organization must be a GitHub login"
            raise ValueError(msg)
        body = self._call("GET", f"/orgs/{organization}/installation", token=self.app_jwt())
        found = body.get("id") if isinstance(body, dict) else None
        if not isinstance(found, int) or found <= 0:
            msg = "the organization installation read answered no id"
            raise GitHubError(msg)
        return found

    def repository_installation(self, repository: str) -> int:
        """The id of the installation covering `repository`, read with the App JWT and cached."""
        name = _repository(repository)
        cache_key = name.lower()
        with self._lock:
            cached = self._installations.get(cache_key)
        if cached is not None:
            return int(cached)
        body = self._call("GET", f"/repos/{name}/installation", token=self.app_jwt())
        found = body.get("id") if isinstance(body, dict) else None
        if not isinstance(found, int) or found <= 0:
            msg = "the repository installation read answered no id"
            raise GitHubError(msg)
        with self._lock:
            self._installations[cache_key] = str(found)
        return found

    def get_app_installation(self, installation_id: int | str) -> AppInstallation:
        """One of this App's installations, read with the App JWT.

        Raises `GitHubNotFound` when the id names no installation of this App, which is what
        makes an installation id from an unauthenticated redirect trustworthy once read.
        """
        key = _identifier(installation_id, "installation_id")
        path = f"/app/installations/{key}"
        try:
            body = self._call("GET", path, token=self.app_jwt())
        except GitHubNotFound as exc:
            msg = f"installation {key} is not an installation of this App"
            raise GitHubNotFound(
                msg,
                method=exc.method,
                path=exc.path,
                status_code=exc.status_code,
                github_message=exc.github_message,
            ) from None
        if not isinstance(body, dict):
            msg = "the installation read answered no object"
            raise GitHubError(msg, method="GET", path=path)
        account = body.get("account")
        account = account if isinstance(account, dict) else {}
        permissions = body.get("permissions")
        return AppInstallation(
            id=int(body.get("id", key)),
            app_id=int(body.get("app_id", 0)),
            account_login=str(account.get("login", "")),
            account_type=str(account.get("type", "")),
            account_avatar_url=str(account.get("avatar_url", "")),
            repository_selection=str(body.get("repository_selection", "")),
            html_url=str(body.get("html_url", "")),
            permissions={str(k): str(v) for k, v in permissions.items()} if isinstance(permissions, dict) else {},
            suspended_at=_timestamp(body.get("suspended_at")),
            created_at=_timestamp(body.get("created_at")),
        )

    def list_installation_repositories(self, installation_id: int | str) -> list[dict[str, Any]]:
        """Every repository an installation covers, paged to the end."""
        key = _identifier(installation_id, "installation_id")
        repositories: list[dict[str, Any]] = []
        page = 1
        while True:
            body = self._as_installation(
                key,
                None,
                "GET",
                "/installation/repositories",
                params={"per_page": _PAGE_SIZE, "page": page},
            )
            batch = body.get("repositories", []) if isinstance(body, dict) else []
            repositories.extend(item for item in batch if isinstance(item, dict))
            if len(batch) < _PAGE_SIZE:
                return repositories
            page += 1

    def create_check_run(
        self,
        repository: str,
        *,
        name: str,
        head_sha: str,
        status: CheckRunStatus = "completed",
        conclusion: CheckRunConclusion | None = None,
        output: CheckRunOutput | None = None,
        details_url: str | None = None,
        external_id: str | None = None,
        installation_id: int | str | None = None,
    ) -> CheckRun:
        """Create a check run on `head_sha`. A completed one needs a conclusion."""
        if status == "completed" and conclusion is None:
            msg = "a completed check run needs a conclusion"
            raise ValueError(msg)
        payload: dict[str, Any] = {"name": name, "head_sha": head_sha, "status": status}
        payload.update(_check_run_fields(conclusion, output, details_url, external_id))
        body = self._repository_call(repository, installation_id, "POST", "/check-runs", json=payload)
        return _check_run(body)

    def update_check_run(
        self,
        repository: str,
        check_run_id: int | str,
        *,
        status: CheckRunStatus | None = None,
        conclusion: CheckRunConclusion | None = None,
        output: CheckRunOutput | None = None,
        details_url: str | None = None,
        external_id: str | None = None,
        installation_id: int | str | None = None,
    ) -> CheckRun:
        """Update an existing check run, sending only the fields given."""
        payload: dict[str, Any] = {} if status is None else {"status": status}
        payload.update(_check_run_fields(conclusion, output, details_url, external_id))
        run = _identifier(check_run_id, "check_run_id")
        body = self._repository_call(repository, installation_id, "PATCH", f"/check-runs/{run}", json=payload)
        return _check_run(body)

    def create_commit_status(
        self,
        repository: str,
        sha: str,
        *,
        state: CommitState,
        context: str,
        description: str | None = None,
        target_url: str | None = None,
        installation_id: int | str | None = None,
    ) -> CommitStatus:
        """Set the commit status named `context` on `sha`."""
        payload: dict[str, Any] = {"state": state, "context": context}
        if description is not None:
            payload["description"] = description
        if target_url is not None:
            payload["target_url"] = target_url
        body = self._repository_call(repository, installation_id, "POST", f"/statuses/{_sha(sha)}", json=payload)
        mapping = body if isinstance(body, dict) else {}
        return CommitStatus(
            id=int(mapping.get("id", 0)),
            state=str(mapping.get("state", state)),
            context=str(mapping.get("context", context)),
        )

    def create_issue_comment(
        self,
        repository: str,
        issue_number: int | str,
        body: str,
        *,
        installation_id: int | str | None = None,
    ) -> IssueComment:
        """Post a comment on an issue or pull request."""
        number = _identifier(issue_number, "issue_number")
        answer = self._repository_call(
            repository, installation_id, "POST", f"/issues/{number}/comments", json={"body": body}
        )
        return _issue_comment(answer)

    def update_issue_comment(
        self,
        repository: str,
        comment_id: int | str,
        body: str,
        *,
        installation_id: int | str | None = None,
    ) -> IssueComment:
        """Replace the body of a comment the App already posted."""
        comment = _identifier(comment_id, "comment_id")
        answer = self._repository_call(
            repository, installation_id, "PATCH", f"/issues/comments/{comment}", json={"body": body}
        )
        return _issue_comment(answer)

    def create_issue(
        self,
        repository: str,
        *,
        title: str,
        body: str | None = None,
        labels: Sequence[str] = (),
        assignees: Sequence[str] = (),
        installation_id: int | str | None = None,
    ) -> Issue:
        """Open an issue.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            title: The issue's title.
            body: The issue's Markdown body, left out when None.
            labels: Names of labels to put on it; GitHub creates any that do not exist.
            assignees: Logins to assign it to.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The issue as GitHub answered it.

        Raises:
            GitHubError: The subclass for whatever GitHub refused.
        """
        payload: dict[str, Any] = {"title": title}
        if body is not None:
            payload["body"] = body
        if labels:
            payload["labels"] = list(labels)
        if assignees:
            payload["assignees"] = list(assignees)
        answer = self._repository_call(repository, installation_id, "POST", "/issues", json=payload)
        return _issue(answer)

    def update_issue(
        self,
        repository: str,
        number: int | str,
        *,
        title: str | None = None,
        body: str | None = None,
        state: IssueState | None = None,
        state_reason: IssueStateReason | None = None,
        labels: Sequence[str] | None = None,
        assignees: Sequence[str] | None = None,
        installation_id: int | str | None = None,
    ) -> Issue:
        """Change an issue, sending only the fields given.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            number: The issue's number.
            title: A new title.
            body: A new Markdown body.
            state: `open` or `closed`.
            state_reason: Why the state changed, such as `not_planned`.
            labels: The issue's full new label set; an empty sequence clears it.
            assignees: The issue's full new assignee logins; an empty sequence clears them.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The issue as GitHub answered it.

        Raises:
            ValueError: When no field is given.
            GitHubError: The subclass for whatever GitHub refused.
        """
        fields: dict[str, Any] = {"title": title, "body": body, "state": state, "state_reason": state_reason}
        payload = {name: value for name, value in fields.items() if value is not None}
        if labels is not None:
            payload["labels"] = list(labels)
        if assignees is not None:
            payload["assignees"] = list(assignees)
        if not payload:
            msg = "update_issue needs at least one field to change"
            raise ValueError(msg)
        suffix = f"/issues/{_identifier(number, 'number')}"
        return _issue(self._repository_call(repository, installation_id, "PATCH", suffix, json=payload))

    def get_issue(self, repository: str, number: int | str, *, installation_id: int | str | None = None) -> Issue:
        """One issue, or pull request, by number.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            number: The issue's number.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The issue as GitHub answered it.

        Raises:
            GitHubNotFound: When there is no such issue, or the App cannot see it.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        return _issue(self._read(repository, installation_id, f"/issues/{_identifier(number, 'number')}"))

    def list_issues(
        self,
        repository: str,
        *,
        state: IssueStateFilter = "open",
        labels: Sequence[str] = (),
        since: datetime | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> Iterator[Issue]:
        """Iterate a repository's issues, newest first, reading each page of 100 as it is reached.

        GitHub lists pull requests here too, marked by `Issue.pull_request`.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            state: `open`, `closed` or `all`.
            labels: Names an issue must carry every one of.
            since: Only issues updated at or after this timezone-aware instant.
            max_pages: The most pages to read.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            An iterator of issues that calls GitHub lazily as it is consumed.

        Raises:
            ValueError: When `max_pages` is below 1, `since` is naive or the repository is malformed.
        """
        if max_pages < 1:
            msg = "max_pages must be at least 1"
            raise ValueError(msg)
        _repository_path(repository)
        params: dict[str, Any] = {"state": state}
        if labels:
            params["labels"] = ",".join(labels)
        if since is not None:
            params["since"] = _since(since)
        pages = self._pages(repository, installation_id, "/issues", max_pages=max_pages, params=params)
        return (_issue(item) for item in pages)

    def list_labels(
        self, repository: str, *, max_pages: int = DEFAULT_MAX_PAGES, installation_id: int | str | None = None
    ) -> list[Label]:
        """Every label of a repository, up to `max_pages` pages of 100.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            max_pages: The most pages to read.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The labels, in GitHub's order.

        Raises:
            GitHubError: The subclass for whatever GitHub refused.
        """
        return [_label(item) for item in self._read_pages(repository, installation_id, "/labels", max_pages=max_pages)]

    def create_label(
        self,
        repository: str,
        name: str,
        color: str,
        *,
        description: str | None = None,
        installation_id: int | str | None = None,
    ) -> Label:
        """Create a repository label.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            name: The label's name.
            color: Six hex digits, with or without a leading `#`.
            description: A short description; GitHub refuses one over 100 characters.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The label as GitHub answered it.

        Raises:
            ValueError: When the name is empty or the color is not six hex digits.
            GitHubUnprocessable: When a label of that name already exists.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        _label_name(name)
        payload: dict[str, Any] = {"name": name, "color": _color(color)}
        if description is not None:
            payload["description"] = description
        return _label(self._repository_call(repository, installation_id, "POST", "/labels", json=payload))

    def update_label(
        self,
        repository: str,
        name: str,
        *,
        new_name: str | None = None,
        color: str | None = None,
        description: str | None = None,
        installation_id: int | str | None = None,
    ) -> Label:
        """Rename, recolor or describe a repository label, sending only the fields given.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            name: The label's current name.
            new_name: A new name.
            color: A new color, six hex digits with or without a leading `#`.
            description: A new description; an empty string clears it.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The label as GitHub answered it.

        Raises:
            ValueError: When no field is given, a name is empty or the color is malformed.
            GitHubNotFound: When the repository has no label called `name`.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        segment = _label_name(name)
        payload: dict[str, Any] = {}
        if new_name is not None:
            _label_name(new_name)
            payload["new_name"] = new_name
        if color is not None:
            payload["color"] = _color(color)
        if description is not None:
            payload["description"] = description
        if not payload:
            msg = "update_label needs at least one field to change"
            raise ValueError(msg)
        answer = self._repository_call(repository, installation_id, "PATCH", f"/labels/{segment}", json=payload)
        return _label(answer)

    def delete_label(self, repository: str, name: str, *, installation_id: int | str | None = None) -> None:
        """Delete a repository label, taking it off every issue that carries it.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            name: The label's name.
            installation_id: The installation to call as, or None to resolve it.

        Raises:
            ValueError: When the name is empty.
            GitHubNotFound: When the repository has no label called `name`.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        segment = _label_name(name)
        self._repository_call(repository, installation_id, "DELETE", f"/labels/{segment}")

    def add_labels(
        self,
        repository: str,
        number: int | str,
        names: Sequence[str],
        *,
        installation_id: int | str | None = None,
    ) -> list[Label]:
        """Add labels to an issue or pull request, keeping the ones it already carries.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            number: The issue's number.
            names: The labels to add; GitHub creates any that do not exist.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            Every label the issue carries afterwards.

        Raises:
            ValueError: When `names` is empty or holds an empty name.
            GitHubError: The subclass for whatever GitHub refused.
        """
        if not names:
            msg = "add_labels needs at least one label name"
            raise ValueError(msg)
        for name in names:
            _label_name(name)
        suffix = f"/issues/{_identifier(number, 'number')}/labels"
        answer = self._repository_call(repository, installation_id, "POST", suffix, json={"labels": list(names)})
        return _labels(answer)

    def remove_label(
        self, repository: str, number: int | str, name: str, *, installation_id: int | str | None = None
    ) -> list[Label]:
        """Take one label off an issue or pull request.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            number: The issue's number.
            name: The label to remove.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            Every label the issue still carries.

        Raises:
            ValueError: When the name is empty.
            GitHubNotFound: When the issue does not carry the label.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        suffix = f"/issues/{_identifier(number, 'number')}/labels/{_label_name(name)}"
        return _labels(self._repository_call(repository, installation_id, "DELETE", suffix))

    def get_commit(self, repository: str, ref: str, *, installation_id: int | str | None = None) -> Commit:
        """The commit `ref` names, a sha, branch or tag."""
        body = self._read(repository, installation_id, f"/commits/{quote(_ref(ref), safe='/')}")
        return _commit(body)

    def compare_commits(
        self, repository: str, base: str, head: str, *, installation_id: int | str | None = None
    ) -> CommitComparison:
        """How `head` relates to `base`, each a sha, branch or tag."""
        spec = f"{quote(_ref(base), safe='/')}...{quote(_ref(head), safe='/')}"
        body = self._read(repository, installation_id, f"/compare/{spec}", params={"per_page": 1})
        mapping = _object(body)
        return CommitComparison(
            status=str(mapping.get("status", "")),
            ahead_by=_int(mapping.get("ahead_by")),
            behind_by=_int(mapping.get("behind_by")),
            total_commits=_int(mapping.get("total_commits")),
        )

    def get_pull_request(
        self, repository: str, number: int | str, *, installation_id: int | str | None = None
    ) -> PullRequest:
        """One pull request by number."""
        body = self._read(repository, installation_id, f"/pulls/{_identifier(number, 'number')}")
        return _pull_request(body)

    def list_pull_requests(
        self,
        repository: str,
        *,
        base: str | None = None,
        head: str | None = None,
        state: PullRequestStateFilter = "open",
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[PullRequest]:
        """The pull requests whose base branch is `base`, following every page up to `max_pages`.

        A native stack's upper pull requests each name the branch below as their base, so
        listing by a pull request's head branch finds the pull requests stacked directly on it.
        `head` instead, or as well, keeps only the pull requests from one head branch, named
        `owner:branch` as GitHub filters it.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            base: The base branch name, or None for any base.
            head: The head branch as `owner:branch`, or None for any head.
            state: `open`, `closed` or `all`.
            max_pages: The most pages of 100 to read.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The pull requests, in GitHub's order.

        Raises:
            ValueError: When `base` is not a valid branch name, `head` is not `owner:branch`,
                `max_pages` is below 1 or the repository is malformed.
        """
        params: dict[str, str] = {"state": state}
        if base is not None:
            params["base"] = _ref(base)
        if head is not None:
            params["head"] = _head(head)
        listed = self._read_pages(repository, installation_id, "/pulls", params=params, max_pages=max_pages)
        return [_pull_request(item) for item in listed]

    def list_stacks(
        self,
        repository: str,
        *,
        pull_request: int | str | None = None,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[Stack]:
        """The repository's native stacks, or only the one holding `pull_request`.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            pull_request: A pull request number to find the stack of, or None for every stack.
            max_pages: The most pages of 100 to read.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The stacks, in GitHub's order; empty when the pull request is in none.

        Raises:
            ValueError: When `pull_request` is not a positive number, `max_pages` is below 1 or
                the repository is malformed.
        """
        params: dict[str, Any] = {}
        if pull_request is not None:
            params["pull_request"] = _identifier(pull_request, "pull_request")
        listed = self._read_pages(repository, installation_id, "/stacks", params=params, max_pages=max_pages)
        return [_stack(item) for item in listed]

    def get_stack(self, repository: str, number: int | str, *, installation_id: int | str | None = None) -> Stack:
        """One native stack by its number.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            number: The stack number.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The stack.

        Raises:
            ValueError: When `number` is not a positive number or the repository is malformed.
        """
        body = self._read(repository, installation_id, f"/stacks/{_identifier(number, 'number')}")
        return _stack(body)

    def create_stack(
        self, repository: str, pull_requests: Sequence[int], *, installation_id: int | str | None = None
    ) -> Stack:
        """Link open pull requests, bottom first, into a new native stack.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            pull_requests: The pull request numbers, bottom first.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The new stack.

        Raises:
            ValueError: When `pull_requests` is empty or holds a number that is not positive,
                or the repository is malformed.
        """
        body = {"pull_requests": _numbers(pull_requests)}
        return _stack(self._repository_call(repository, installation_id, "POST", "/stacks", json=body))

    def add_to_stack(
        self,
        repository: str,
        number: int | str,
        pull_requests: Sequence[int],
        *,
        installation_id: int | str | None = None,
    ) -> Stack:
        """Append open pull requests, bottom first, to the top of native stack `number`.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            number: The stack number.
            pull_requests: The pull request numbers, bottom first.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The stack after the append.

        Raises:
            ValueError: When `number` or any pull request is not a positive number,
                `pull_requests` is empty, or the repository is malformed.
        """
        suffix = f"/stacks/{_identifier(number, 'number')}/add"
        body = {"pull_requests": _numbers(pull_requests)}
        return _stack(self._repository_call(repository, installation_id, "POST", suffix, json=body))

    def list_pull_request_commits(
        self,
        repository: str,
        number: int | str,
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[Commit]:
        """The commits of a pull request, oldest first. GitHub lists at most 250."""
        suffix = f"/pulls/{_identifier(number, 'number')}/commits"
        return [_commit(item) for item in self._read_pages(repository, installation_id, suffix, max_pages=max_pages)]

    def list_pull_request_files(
        self,
        repository: str,
        number: int | str,
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[PullRequestFile]:
        """The files a pull request changes. GitHub lists at most 3000."""
        suffix = f"/pulls/{_identifier(number, 'number')}/files"
        return [
            PullRequestFile(
                filename=str(item.get("filename", "")),
                status=str(item.get("status", "")),
                previous_filename=_optional_str(item.get("previous_filename")),
            )
            for item in self._read_pages(repository, installation_id, suffix, max_pages=max_pages)
        ]

    def list_pull_request_reviews(
        self,
        repository: str,
        number: int | str,
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[PullRequestReview]:
        """Every review of a pull request, oldest first, or an error when any could be missing.

        A caller decides from the latest review, so unlike the other listings this one reads on
        to an empty page and never answers a partial list.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            number: The pull request number.
            max_pages: The most pages of 100 to read, the empty last one included.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The reviews.

        Raises:
            GitHubError: GitHub refused a page, a page was not a list of reviews, or the
                listing did not end within `max_pages`.
        """
        suffix = f"/pulls/{_identifier(number, 'number')}/reviews"
        reviews: list[PullRequestReview] = []
        for page in range(1, max_pages + 1):
            params = {"per_page": _PAGE_SIZE, "page": page}
            body = self._read(repository, installation_id, suffix, params=params)
            if not isinstance(body, list):
                msg = f"GitHub answered page {page} of the reviews of {repository}#{number} without a list"
                raise GitHubError(msg)
            if not body:
                return reviews
            reviews.extend(_pull_request_review(item) for item in body)
        msg = f"the reviews of {repository}#{number} do not end within {max_pages} pages"
        raise GitHubError(msg)

    def list_commit_pull_requests(
        self,
        repository: str,
        sha: str,
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[PullRequest]:
        """The pull requests `sha` belongs to, merged ones included."""
        suffix = f"/commits/{_sha(sha)}/pulls"
        listed = self._read_pages(repository, installation_id, suffix, max_pages=max_pages)
        return [_pull_request(item) for item in listed]

    def list_check_runs(
        self,
        repository: str,
        ref: str,
        *,
        check_name: str | None = None,
        app_id: int | str | None = None,
        latest: bool = True,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[CheckRun]:
        """The check runs on `ref`, narrowed by name and creating App when given.

        `latest` keeps GitHub's default of the newest run per name; False lists every run.
        """
        params: dict[str, Any] = {"filter": "latest" if latest else "all"}
        if check_name is not None:
            params["check_name"] = check_name
        if app_id is not None:
            params["app_id"] = _identifier(app_id, "app_id")
        suffix = f"/commits/{quote(_ref(ref), safe='/')}/check-runs"
        listed = self._read_pages(
            repository, installation_id, suffix, params=params, key="check_runs", max_pages=max_pages
        )
        return [_check_run(item) for item in listed]

    def list_issue_comments(
        self,
        repository: str,
        issue_number: int | str,
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[IssueComment]:
        """The comments on an issue or pull request, oldest first."""
        suffix = f"/issues/{_identifier(issue_number, 'issue_number')}/comments"
        listed = self._read_pages(repository, installation_id, suffix, max_pages=max_pages)
        return [_issue_comment(item) for item in listed]

    def list_tags(
        self, repository: str, *, max_pages: int = DEFAULT_MAX_PAGES, installation_id: int | str | None = None
    ) -> list[Tag]:
        """The repository's tags, each with the commit it names."""
        found: list[Tag] = []
        for item in self._read_pages(repository, installation_id, "/tags", max_pages=max_pages):
            name = str(item.get("name") or "")
            sha = str(_object(item.get("commit")).get("sha") or "")
            if name and sha:
                found.append(Tag(name=name, sha=sha))
        return found

    def list_releases(
        self, repository: str, *, max_pages: int = DEFAULT_MAX_PAGES, installation_id: int | str | None = None
    ) -> list[Release]:
        """The repository's releases, newest first."""
        listed = self._read_pages(repository, installation_id, "/releases", max_pages=max_pages)
        return [_release(item) for item in listed]

    def get_release_by_tag(self, repository: str, tag: str, *, installation_id: int | str | None = None) -> Release:
        """The published release at `tag`. Raises `GitHubNotFound` when there is none."""
        body = self._read(repository, installation_id, f"/releases/tags/{quote(_ref(tag), safe='')}")
        return _release(body)

    def create_release(
        self,
        repository: str,
        *,
        tag_name: str,
        target_commitish: str | None = None,
        name: str | None = None,
        body: str | None = None,
        draft: bool = False,
        prerelease: bool = False,
        installation_id: int | str | None = None,
    ) -> Release:
        """Publish a release at `tag_name`, creating the tag at `target_commitish` when it does not exist.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            tag_name: The tag the release is for.
            target_commitish: The branch or sha a new tag is made at; GitHub's default branch when None.
            name: The release's title, left out when None.
            body: The release notes in Markdown, left out when None.
            draft: Whether the release is an unpublished draft.
            prerelease: Whether the release is marked as a pre-release.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The release as GitHub answered it.

        Raises:
            ValueError: When `tag_name` or `target_commitish` is not a valid ref.
            GitHubUnprocessable: When a release already holds the tag.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        payload: dict[str, Any] = {"tag_name": _ref(tag_name), "draft": draft, "prerelease": prerelease}
        if target_commitish is not None:
            payload["target_commitish"] = _ref(target_commitish)
        if name is not None:
            payload["name"] = name
        if body is not None:
            payload["body"] = body
        return _release(self._repository_call(repository, installation_id, "POST", "/releases", json=payload))

    def update_release(
        self,
        repository: str,
        release_id: int | str,
        *,
        tag_name: str | None = None,
        target_commitish: str | None = None,
        name: str | None = None,
        body: str | None = None,
        draft: bool | None = None,
        prerelease: bool | None = None,
        installation_id: int | str | None = None,
    ) -> Release:
        """Change a release, sending only the fields given.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            release_id: The release's id.
            tag_name: A new tag for the release.
            target_commitish: The branch or sha a new tag is made at.
            name: A new title.
            body: New release notes in Markdown.
            draft: Whether the release is an unpublished draft.
            prerelease: Whether the release is marked as a pre-release.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The release as GitHub answered it.

        Raises:
            ValueError: When no field is given, or a ref is not valid.
            GitHubError: The subclass for whatever GitHub refused.
        """
        fields: dict[str, Any] = {
            "tag_name": None if tag_name is None else _ref(tag_name),
            "target_commitish": None if target_commitish is None else _ref(target_commitish),
            "name": name,
            "body": body,
            "draft": draft,
            "prerelease": prerelease,
        }
        payload = {field_name: value for field_name, value in fields.items() if value is not None}
        if not payload:
            msg = "update_release needs at least one field to change"
            raise ValueError(msg)
        suffix = f"/releases/{_identifier(release_id, 'release_id')}"
        return _release(self._repository_call(repository, installation_id, "PATCH", suffix, json=payload))

    def get_check_run(
        self, repository: str, check_run_id: int | str, *, installation_id: int | str | None = None
    ) -> CheckRun:
        """One check run by id. An Actions job's id is its check run's id.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            check_run_id: The check run's id.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The check run, with the suite it belongs to.

        Raises:
            GitHubNotFound: When there is no such check run, such as a job that has not started.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        return _check_run(
            self._read(repository, installation_id, f"/check-runs/{_identifier(check_run_id, 'check_run_id')}")
        )

    def get_check_suite(
        self, repository: str, check_suite_id: int | str, *, installation_id: int | str | None = None
    ) -> CheckSuite:
        """One check suite by id. An Actions workflow run is one check suite.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            check_suite_id: The check suite's id.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The check suite as GitHub answered it.

        Raises:
            GitHubNotFound: When there is no such check suite.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        suffix = f"/check-suites/{_identifier(check_suite_id, 'check_suite_id')}"
        return _check_suite(self._read(repository, installation_id, suffix))

    def list_deployments(
        self,
        repository: str,
        *,
        sha: str | None = None,
        ref: str | None = None,
        task: str | None = None,
        environment: str | None = None,
        first_page: int = 1,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[Deployment]:
        """The repository's deployments, newest first, narrowed by whichever filters are given.

        GitHub cannot list from a given deployment, so a caller paging back through history
        reads one page at a time with `max_pages=1` and its own `first_page`: a new deployment
        only pushes older ones to later pages, so resuming there misses nothing.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            sha: Only deployments of this commit sha.
            ref: Only deployments of this branch, tag or sha.
            task: Only deployments of this task, such as `deploy`.
            environment: Only deployments to this environment.
            first_page: The page of 100 to start on.
            max_pages: The most pages to read.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The deployments, stopping at a short page or after `max_pages`.

        Raises:
            ValueError: When a filter, `first_page` or `max_pages` is not valid.
            GitHubError: The subclass for whatever GitHub refused.
        """
        params: dict[str, Any] = {}
        if sha is not None:
            params["sha"] = _sha(sha)
        if ref is not None:
            params["ref"] = _ref(ref)
        if task is not None:
            params["task"] = task
        if environment is not None:
            params["environment"] = environment
        listed = self._read_pages(
            repository, installation_id, "/deployments", params=params, max_pages=max_pages, first_page=first_page
        )
        return [_deployment(item) for item in listed]

    def get_deployment(
        self, repository: str, deployment_id: int | str, *, installation_id: int | str | None = None
    ) -> Deployment:
        """One deployment by id.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            deployment_id: The deployment's id.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The deployment as GitHub answered it.

        Raises:
            GitHubNotFound: When there is no such deployment.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        suffix = f"/deployments/{_identifier(deployment_id, 'deployment_id')}"
        return _deployment(self._read(repository, installation_id, suffix))

    def list_deployment_statuses(
        self,
        repository: str,
        deployment_id: int | str,
        *,
        max_pages: int = DEFAULT_MAX_PAGES,
        installation_id: int | str | None = None,
    ) -> list[DeploymentStatus]:
        """The statuses of one deployment, newest first.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            deployment_id: The deployment's id.
            max_pages: The most pages of 100 to read.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The statuses, stopping at a short page or after `max_pages`.

        Raises:
            GitHubNotFound: When there is no such deployment.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        suffix = f"/deployments/{_identifier(deployment_id, 'deployment_id')}/statuses"
        listed = self._read_pages(repository, installation_id, suffix, max_pages=max_pages)
        return [_deployment_status(item) for item in listed]

    def get_repository(self, repository: str, *, installation_id: int | str | None = None) -> Repository:
        """One repository, by its numeric id or by `owner/name`.

        A person naming a repository has no id to give, so `owner/name` reads it once and the
        answer's `id` addresses it from then on; a renamed repository's `owner/name` raises
        `GitHubRedirected`.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            installation_id: The installation to call as, or None to resolve it.

        Returns:
            The repository as GitHub answered it.

        Raises:
            GitHubNotFound: When there is no such repository, or the installation cannot see it.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        return _repository_answer(self._read(repository, installation_id, ""))

    def get_user(self, user_id: int | str, *, installation_id: int | str | None = None) -> GitHubUser:
        """One GitHub account by its numeric id, which survives a login rename.

        Args:
            user_id: The account's id.
            installation_id: The installation to call as, or None for the pinned one.

        Returns:
            The account with its current login.

        Raises:
            ValueError: When no installation is named or pinned.
            GitHubNotFound: When there is no such account.
            GitHubError: The subclass for whatever else GitHub refused.
        """
        key = self._named_installation(installation_id, "get_user")
        path = f"/user/{_identifier(user_id, 'user_id')}"
        return _user(self._retrying(lambda: self._as_installation(key, None, "GET", path)))

    def download_tarball(
        self,
        repository: str,
        ref: str,
        target: Path,
        *,
        max_bytes: int,
        installation_id: int | str | None = None,
    ) -> Download:
        """Write the gzipped archive of `repository` at `ref` to `target`.

        GitHub redirects to a signed `codeload.github.com` URL, which is fetched without the
        installation token; a redirect anywhere else is refused. Raises
        `GitHubDownloadTooLarge` past `max_bytes`, leaving a partial `target` behind.
        """
        suffix = f"/tarball/{quote(_ref(ref), safe='/')}"
        return self._download(repository, installation_id, suffix, target, ACCEPT, TARBALL_HOSTS, max_bytes)

    def download_release_asset(
        self,
        repository: str,
        asset_id: int | str,
        target: Path,
        *,
        max_bytes: int,
        installation_id: int | str | None = None,
    ) -> Download:
        """Write one release asset to `target`.

        GitHub either answers the bytes or redirects to a signed asset host, which is fetched
        without the installation token; a redirect anywhere else is refused. Raises
        `GitHubDownloadTooLarge` past `max_bytes`, leaving a partial `target` behind.
        """
        suffix = f"/releases/assets/{_identifier(asset_id, 'asset_id')}"
        return self._download(
            repository, installation_id, suffix, target, "application/octet-stream", ASSET_HOSTS, max_bytes
        )

    def _retrying[T](self, attempt: Callable[[], T]) -> T:
        """Run `attempt`, trying again with backoff on an unavailable GitHub or a refused token."""
        for number in range(1, self._read_attempts):
            try:
                return attempt()
            except (GitHubUnavailable, GitHubUnauthorized):
                self._sleep(self._read_backoff * 2 ** (number - 1))
        return attempt()

    def _read(
        self,
        repository: str,
        installation_id: int | str | None,
        suffix: str,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        """One GET under the repository's path, retried."""
        _repository_path(repository)
        return self._retrying(lambda: self._repository_call(repository, installation_id, "GET", suffix, params=params))

    def _read_pages(
        self,
        repository: str,
        installation_id: int | str | None,
        suffix: str,
        *,
        max_pages: int,
        params: Mapping[str, Any] | None = None,
        key: str | None = None,
        first_page: int = 1,
    ) -> list[dict[str, Any]]:
        """Every object a paged listing answers, stopping at a short page or after `max_pages`.

        `key` names the list inside an object answer, such as `check_runs`, and `first_page`
        the page the listing starts on.
        """
        if max_pages < 1:
            msg = "max_pages must be at least 1"
            raise ValueError(msg)
        if first_page < 1:
            msg = "first_page must be at least 1"
            raise ValueError(msg)
        return list(
            self._pages(
                repository,
                installation_id,
                suffix,
                max_pages=max_pages,
                params=params,
                key=key,
                first_page=first_page,
            )
        )

    def _pages(
        self,
        repository: str,
        installation_id: int | str | None,
        suffix: str,
        *,
        max_pages: int,
        params: Mapping[str, Any] | None = None,
        key: str | None = None,
        first_page: int = 1,
    ) -> Iterator[dict[str, Any]]:
        """Yield each object a paged listing answers, reading a page only when the last is spent.

        Args:
            repository: The repository, as `owner/name` or its numeric id.
            installation_id: The installation to call as, or None to resolve it.
            suffix: The listing's path under the repository.
            max_pages: The most pages to read.
            params: Query parameters sent with every page.
            key: The list inside an object answer, such as `check_runs`.
            first_page: The page to start on.

        Yields:
            Each object of each page, in GitHub's order, stopping at a short page.
        """
        for page in range(first_page, first_page + max_pages):
            query = {**(params or {}), "per_page": _PAGE_SIZE, "page": page}
            body = self._read(repository, installation_id, suffix, params=query)
            batch = body.get(key) if key is not None and isinstance(body, dict) else body
            batch = batch if isinstance(batch, list) else []
            yield from (item for item in batch if isinstance(item, dict))
            if len(batch) < _PAGE_SIZE:
                return

    def _download(
        self,
        repository: str,
        installation_id: int | str | None,
        suffix: str,
        target: Path,
        accept: str,
        hosts: Collection[str],
        max_bytes: int,
    ) -> Download:
        """Fetch the repository's path plus `suffix` into `target`, following one redirect to `hosts`, retried."""
        if max_bytes < 1:
            msg = "max_bytes must be at least 1"
            raise ValueError(msg)
        path = f"{_repository_path(repository)}{suffix}"

        def attempt() -> Download:
            """One try: resolve the installation, then fetch with its token."""
            key, looked_up = self._installation_for(repository, installation_id)
            return self._with_installation(
                key, looked_up, lambda token: self._fetch(path, token, key, target, accept, hosts, max_bytes)
            )

        return self._retrying(attempt)

    def _fetch(
        self,
        path: str,
        token: str,
        installation: str,
        target: Path,
        accept: str,
        hosts: Collection[str],
        max_bytes: int,
    ) -> Download:
        """One download: the API call with the token, then any redirect without it.

        Args:
            path: The API path to fetch.
            token: The installation token.
            installation: The installation the call runs as, for the call hook.
            target: Where the bytes are written.
            accept: The media type asked for.
            hosts: The hosts a redirect may point to.
            max_bytes: The most bytes written before the download is abandoned.

        Returns:
            The size and SHA-256 of what was written.

        Raises:
            GitHubError: The subclass for whatever GitHub refused, or a redirect elsewhere.
        """
        headers = {"Accept": accept, "X-GitHub-Api-Version": API_VERSION, "Authorization": f"Bearer {token}"}
        call = GitHubCall(method="GET", path=path, installation_id=int(installation) if installation else None)
        if self._call_hook is not None:
            self._call_hook.before_call(call)
        try:
            with self._client.stream(
                "GET", f"{self._api_url}{path}", headers=headers, follow_redirects=False
            ) as response:
                if self._call_hook is not None:
                    self._call_hook.after_call(call, response.status_code, response.headers)
                if response.status_code == 200:
                    return _save(response, target, max_bytes, path)
                if response.status_code not in _REDIRECTS:
                    response.read()
                    raise _refused(response, "GET", path, self._clock())
                location = response.headers.get("location", "")
        except httpx.HTTPError as exc:
            msg = f"GET {path} did not answer"
            raise GitHubUnavailable(msg, method="GET", path=path) from exc
        parts = urlsplit(location)
        if parts.scheme != "https" or parts.hostname not in hosts:
            msg = f"GET {path} redirected to an unexpected host"
            raise GitHubError(msg, method="GET", path=path)
        try:
            with self._client.stream("GET", location, follow_redirects=False) as download:
                if download.status_code != 200:
                    download.read()
                    raise _refused(download, "GET", path, self._clock())
                return _save(download, target, max_bytes, path)
        except httpx.HTTPError as exc:
            msg = f"GET {path} download did not answer"
            raise GitHubUnavailable(msg, method="GET", path=path) from exc

    def _installation_for(self, name: str, installation_id: int | str | None) -> tuple[str, str | None]:
        """The installation a call on `name` runs as, and the lookup key when it was looked up.

        Args:
            name: The repository, as `owner/name` or its numeric id.
            installation_id: The installation the caller named, if any.

        Returns:
            The installation id, and the lookup cache key when it was looked up by name.

        Raises:
            ValueError: When `name` is a repository id and no installation is known, since
                the installation lookup reads a repository by `owner/name`.
        """
        if installation_id is not None:
            return _identifier(installation_id, "installation_id"), None
        if self._installation_id is not None:
            return self._installation_id, None
        if self._token_source is not None:
            return _SOURCED_INSTALLATION, None
        if _REPOSITORY_ID_PATTERN.fullmatch(name):
            msg = "a repository named by id needs an installation_id"
            raise ValueError(msg)
        return str(self.repository_installation(name)), name.lower()

    def _named_installation(self, installation_id: int | str | None, caller: str) -> str:
        """The installation a call outside any repository runs as.

        Args:
            installation_id: The installation the caller named, if any.
            caller: The method's name, for the error.

        Returns:
            The named installation, else the pinned one.

        Raises:
            ValueError: When neither is known, since there is no repository to look one up by.
        """
        if installation_id is not None:
            return _identifier(installation_id, "installation_id")
        if self._installation_id is not None:
            return self._installation_id
        if self._token_source is not None:
            return _SOURCED_INSTALLATION
        msg = f"{caller} needs an installation_id"
        raise ValueError(msg)

    def _repository_call(
        self,
        repository: str,
        installation_id: int | str | None,
        method: str,
        suffix: str,
        *,
        json: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        """One call under the repository's path, as the installation that resolves for it."""
        path = f"{_repository_path(repository)}{suffix}"
        key, looked_up = self._installation_for(repository, installation_id)
        return self._as_installation(key, looked_up, method, path, json=json, params=params)

    def _as_installation(
        self,
        key: str,
        looked_up: str | None,
        method: str,
        path: str,
        *,
        json: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        """One call as installation `key`, forgetting whatever cached state GitHub refused."""
        return self._with_installation(
            key,
            looked_up,
            lambda token: self._call(method, path, token=token, json=json, params=params, installation=key),
        )

    def _with_installation[T](self, key: str, looked_up: str | None, send: Callable[[str], T]) -> T:
        """Run `send` with installation `key`'s token, forgetting whatever cached state GitHub refused.

        A 401 drops the cached token. A 404 on the token exchange for an installation that was
        looked up for `looked_up` drops that lookup, since the App was reinstalled or removed.
        A client built on a `token_source` asks it for the token instead, every time.
        """
        if self._token_source is not None:
            return send(self._token_source().token)
        try:
            token = self.installation_token(key)
        except GitHubNotFound:
            if looked_up is not None:
                with self._lock:
                    self._installations.pop(looked_up, None)
            raise
        try:
            return send(token)
        except GitHubUnauthorized:
            with self._lock:
                cached = self._tokens.get(key)
                if cached is not None and cached.token == token:
                    del self._tokens[key]
            raise

    def _call(
        self,
        method: str,
        path: str,
        *,
        token: str,
        json: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
        installation: str | None = None,
    ) -> Any:
        """One GitHub call with `token`, answering the parsed body or raising `GitHubError`.

        Args:
            method: The HTTP method.
            path: The API path.
            token: The App JWT or an installation token.
            json: The JSON body, if any.
            params: The query parameters, if any.
            installation: The installation the token belongs to, or None for the App JWT.

        Returns:
            The parsed body, or None for an empty one.

        Raises:
            GitHubError: The subclass for whatever GitHub refused.
        """
        call = GitHubCall(method=method, path=path, installation_id=int(installation) if installation else None)
        return _send(
            self._client,
            self._api_url,
            method,
            path,
            token=token,
            json=json,
            params=params,
            now=self._clock,
            hook=self._call_hook,
            call=call,
        )


def _send(
    http: httpx.Client,
    api_url: str,
    method: str,
    path: str,
    *,
    token: str | None,
    json: Mapping[str, Any] | None = None,
    params: Mapping[str, Any] | None = None,
    now: Callable[[], float] = time.time,
    hook: GitHubCallHook | None = None,
    call: GitHubCall | None = None,
) -> Any:
    """One GitHub call, answering the parsed body or raising the mapped `GitHubError`.

    `token` is sent as a bearer when given; the manifest conversion is the one call without.
    Anything but a 2xx raises, a 3xx included, since redirects are never followed (see
    `GitHubRedirected`). A failure logs the method, the path and the status, and never a header.
    `hook` sees `call` before it is sent and its answer before it is judged.
    """
    headers = {"Accept": ACCEPT, "X-GitHub-Api-Version": API_VERSION}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if hook is not None and call is not None:
        hook.before_call(call)
    try:
        response = http.request(
            method,
            f"{api_url}{path}",
            headers=headers,
            json=dict(json) if json is not None else None,
            params=dict(params) if params is not None else None,
        )
    except httpx.HTTPError:
        _log.warning(
            "GitHub did not answer.",
            extra={"event": "integrations.github.unavailable", "method": method, "path": path},
        )
        msg = f"{method} {path} did not answer"
        raise GitHubUnavailable(msg, method=method, path=path) from None
    if hook is not None and call is not None:
        hook.after_call(call, response.status_code, response.headers)
    if not 200 <= response.status_code < 300:
        raise _refused(response, method, path, now())
    if not response.content:
        return None
    return response.json()


def _refused(response: httpx.Response, method: str, path: str, now: float) -> GitHubError:
    """Log a refused call by method, path and status, and answer the error it maps to."""
    _log.warning(
        "GitHub refused a call.",
        extra={
            "event": "integrations.github.error",
            "method": method,
            "path": path,
            "status": response.status_code,
        },
    )
    return _error_for(response, method, path, now)


def _save(response: httpx.Response, target: Path, max_bytes: int, path: str) -> Download:
    """Stream a download's body into `target`, hashing it and refusing it past `max_bytes`."""
    digest = hashlib.sha256()
    size = 0
    with target.open("wb") as handle:
        for chunk in response.iter_bytes(_DOWNLOAD_CHUNK_BYTES):
            size += len(chunk)
            if size > max_bytes:
                msg = f"GET {path} is larger than {max_bytes} bytes"
                raise GitHubDownloadTooLarge(msg, method="GET", path=path, status_code=200)
            digest.update(chunk)
            handle.write(chunk)
    return Download(size=size, sha256=digest.hexdigest())


def convert_manifest_code(
    code: str,
    *,
    api_url: str = API_ROOT,
    client: httpx.Client | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> AppManifestConversion:
    """Exchange the manifest flow's one-time `code` for the new App and its credentials.

    Unauthenticated by GitHub's design, so it needs no App configuration: this is the call
    that creates one. The code expires an hour after GitHub issues it and works once.
    """
    if not _MANIFEST_CODE_PATTERN.fullmatch(code):
        msg = "code must be the manifest flow's code"
        raise ValueError(msg)
    http = client if client is not None else httpx.Client(timeout=timeout, follow_redirects=False)
    path = f"/app-manifests/{code}/conversions"
    try:
        body = _send(http, api_url.rstrip("/"), "POST", path, token=None)
    finally:
        if client is None:
            http.close()
    mapping = body if isinstance(body, dict) else {}
    app_id = mapping.get("id")
    pem = mapping.get("pem")
    if not isinstance(app_id, int) or not isinstance(pem, str) or not pem:
        msg = "the manifest conversion answered no App"
        raise GitHubError(msg, method="POST", path="/app-manifests/.../conversions")
    owner = mapping.get("owner")
    webhook_secret = mapping.get("webhook_secret")
    return AppManifestConversion(
        id=app_id,
        slug=str(mapping.get("slug", "")),
        name=str(mapping.get("name", "")),
        html_url=str(mapping.get("html_url", "")),
        owner_login=str(owner.get("login", "")) if isinstance(owner, dict) else "",
        client_id=str(mapping.get("client_id", "")),
        client_secret=SecretStr(str(mapping.get("client_secret", ""))),
        webhook_secret=SecretStr(webhook_secret) if isinstance(webhook_secret, str) and webhook_secret else None,
        pem=SecretStr(pem),
    )


class GitHubOAuthClient(BaseModel):
    """The App's own OAuth client pair, which exchanges a user authorization `code`.

    GitHub shows both on the App's settings page and the manifest flow hands them back as
    `client_id` and `client_secret`; the `app` secret stores them as `GITHUB_CLIENT_ID` and
    `GITHUB_CLIENT_SECRET`. The secret is a `SecretStr`, so it prints masked.

    Attributes:
        client_id: The App's OAuth client id.
        client_secret: The App's OAuth client secret.
    """

    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    client_id: str = Field(min_length=1)
    client_secret: SecretStr

    @field_validator("client_secret")
    @classmethod
    def _require_secret(cls, value: SecretStr) -> SecretStr:
        """Refuse an empty client secret.

        Args:
            value: The secret.

        Returns:
            The secret.

        Raises:
            ValueError: When it is empty.
        """
        if not value.get_secret_value():
            msg = "client_secret is required"
            raise ValueError(msg)
        return value

    @classmethod
    def from_settings(cls, settings: GitHubAppSettings) -> Self:
        """The OAuth client pair the standard settings carry.

        Args:
            settings: The App's settings.

        Returns:
            The pair.

        Raises:
            GitHubNotConfigured: When `GITHUB_CLIENT_ID` or `GITHUB_CLIENT_SECRET` is unset.
        """
        if not settings.client_id or settings.client_secret is None or not settings.client_secret.get_secret_value():
            msg = "the GitHub App configuration is missing GITHUB_CLIENT_ID or GITHUB_CLIENT_SECRET"
            raise GitHubNotConfigured(msg)
        return cls(client_id=settings.client_id, client_secret=settings.client_secret)


class GitHubUserAccess:
    """Proves which of the App's installations the person behind a user authorization `code` can reach.

    With "Request user authorization (OAuth) during installation" on, GitHub sends the person
    who just installed the App back with a `code` beside the `installation_id`, which anyone
    can forge. `user_can_access` exchanges that code for a user access token with the App's
    OAuth client pair, pages `GET /user/installations` with it, and revokes the token, best
    effort, before it answers. The token is never stored, logged, returned or put in an
    exception.

    `oauth_client` is called on every check, never at construction, so building one reads no
    secret and opens no connection; a product passes a cached loader. Each check builds and
    closes its own `httpx.Client` unless one was handed in.
    """

    def __init__(
        self,
        oauth_client: Callable[[], GitHubOAuthClient],
        *,
        api_url: str = API_ROOT,
        oauth_token_url: str = OAUTH_TOKEN_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
        max_pages: int = USER_INSTALLATION_MAX_PAGES,
    ) -> None:
        """Hold where the OAuth client pair comes from and where GitHub is.

        Args:
            oauth_client: Returns the App's OAuth client pair; called once per check.
            api_url: The REST API root.
            oauth_token_url: Where a `code` is exchanged.
            timeout: The per-request timeout of a client this instance builds.
            client: An `httpx.Client` to use instead of one built per check.
            max_pages: How many pages of 100 installations are read at most.

        Raises:
            ValueError: When `max_pages` is less than 1.
        """
        if max_pages < 1:
            msg = "max_pages must be at least 1"
            raise ValueError(msg)
        self._oauth_client = oauth_client
        self._api_url = api_url.rstrip("/")
        self._oauth_token_url = oauth_token_url
        self._timeout = timeout
        self._client = client
        self._max_pages = max_pages

    @classmethod
    def from_settings(cls, settings: Callable[[], GitHubAppSettings], **kwargs: Any) -> Self:
        """Build one that reads the OAuth client pair from the standard settings on each check.

        Args:
            settings: Returns the App's settings, normally a cached `load_github_app_settings`.
            **kwargs: Any other option of the constructor.

        Returns:
            The instance.
        """
        return cls(lambda: GitHubOAuthClient.from_settings(settings()), **kwargs)

    def __repr__(self) -> str:
        """Name the API root, and nothing secret.

        Returns:
            The repr.
        """
        return f"GitHubUserAccess(api_url={self._api_url!r})"

    def user_can_access(self, code: str, installation_id: int) -> bool:
        """Whether the person behind `code` can reach this App's installation `installation_id`.

        Args:
            code: The user authorization `code` GitHub put in the redirect. It works once.
            installation_id: The installation to look for.

        Returns:
            `True` when GitHub lists the installation among the person's, `False` when it
            does not within `max_pages` pages.

        Raises:
            GitHubUnauthorized: When the code is malformed, spent or forged, or the token is
                refused.
            GitHubNotConfigured: When the OAuth client pair is not configured.
            GitHubError: When GitHub gives no answer either way, so the caller must refuse.
        """
        if not _OAUTH_CODE_PATTERN.fullmatch(code):
            msg = "the user authorization code is malformed"
            raise GitHubUnauthorized(msg, method="POST", path=_OAUTH_TOKEN_PATH)
        oauth = self._oauth_client()
        http = self._client if self._client is not None else httpx.Client(timeout=self._timeout, follow_redirects=False)
        try:
            token = self._exchange(http, oauth, code)
            try:
                return self._lists(http, token, installation_id)
            finally:
                self._revoke(http, oauth, token)
        finally:
            if self._client is None:
                http.close()

    def _exchange(self, http: httpx.Client, oauth: GitHubOAuthClient, code: str) -> str:
        """Exchange `code` for a user access token.

        GitHub refuses a spent or forged code with a 200 carrying an `error` field, so an
        answer without a token is the refusal whatever its status.

        Args:
            http: The client.
            oauth: The App's OAuth client pair.
            code: The user authorization code.

        Returns:
            The user access token.

        Raises:
            GitHubUnavailable: When GitHub does not answer or answers a 5xx.
            GitHubUnauthorized: When GitHub answers without a token.
        """
        try:
            response = http.post(
                self._oauth_token_url,
                headers={"Accept": "application/json"},
                data={
                    "client_id": oauth.client_id,
                    "client_secret": oauth.client_secret.get_secret_value(),
                    "code": code,
                },
            )
        except httpx.HTTPError:
            _log.warning(
                "GitHub did not answer a user authorization code exchange.",
                extra={"event": "integrations.github.oauth_unavailable", "path": _OAUTH_TOKEN_PATH},
            )
            msg = f"POST {_OAUTH_TOKEN_PATH} did not answer"
            raise GitHubUnavailable(msg, method="POST", path=_OAUTH_TOKEN_PATH) from None
        if response.status_code >= 500:
            msg = f"POST {_OAUTH_TOKEN_PATH} answered {response.status_code}"
            raise GitHubUnavailable(msg, method="POST", path=_OAUTH_TOKEN_PATH, status_code=response.status_code)
        body = _json_object(response)
        token = body.get("access_token")
        if response.status_code != 200 or not isinstance(token, str) or not token:
            error = body.get("error")
            error_code = error[:64] if isinstance(error, str) else ""
            _log.warning(
                "GitHub refused a user authorization code.",
                extra={
                    "event": "integrations.github.oauth_refused",
                    "status_code": response.status_code,
                    "error": error_code,
                },
            )
            msg = f"POST {_OAUTH_TOKEN_PATH} answered no token"
            raise GitHubUnauthorized(
                msg,
                method="POST",
                path=_OAUTH_TOKEN_PATH,
                status_code=response.status_code,
                github_message=error_code,
            )
        return token

    def _lists(self, http: httpx.Client, token: str, installation_id: int) -> bool:
        """Whether the user's installations of this App include `installation_id`.

        Args:
            http: The client.
            token: The user access token.
            installation_id: The installation to look for.

        Returns:
            Whether it is listed within `max_pages` pages.

        Raises:
            GitHubUnavailable: When GitHub does not answer, or answers a 2xx that is not JSON.
        """
        for page in range(1, self._max_pages + 1):
            try:
                body = _send(
                    http,
                    self._api_url,
                    "GET",
                    _USER_INSTALLATIONS_PATH,
                    token=token,
                    params={"per_page": _PAGE_SIZE, "page": page},
                )
            except ValueError:
                _log.warning(
                    "GitHub answered the user's installations with a body that is not JSON.",
                    extra={
                        "event": "integrations.github.unavailable",
                        "method": "GET",
                        "path": _USER_INSTALLATIONS_PATH,
                    },
                )
                msg = f"GET {_USER_INSTALLATIONS_PATH} answered a body that is not JSON"
                raise GitHubUnavailable(msg, method="GET", path=_USER_INSTALLATIONS_PATH) from None
            batch = body.get("installations") if isinstance(body, dict) else None
            items = batch if isinstance(batch, list) else []
            for item in items:
                found = item.get("id") if isinstance(item, dict) else None
                if isinstance(found, int) and not isinstance(found, bool) and found == installation_id:
                    return True
            if len(items) < _PAGE_SIZE:
                return False
        return False

    def _revoke(self, http: httpx.Client, oauth: GitHubOAuthClient, token: str) -> None:
        """Revoke the user access token, ignoring any failure.

        The token expires by itself within hours, so a revocation GitHub does not answer is
        not worth failing the check over.

        Args:
            http: The client.
            oauth: The App's OAuth client pair.
            token: The token to revoke.
        """
        try:
            http.request(
                "DELETE",
                f"{self._api_url}/applications/{quote(oauth.client_id, safe='')}/token",
                auth=(oauth.client_id, oauth.client_secret.get_secret_value()),
                headers={"Accept": ACCEPT, "X-GitHub-Api-Version": API_VERSION},
                json={"access_token": token},
            )
        except httpx.HTTPError:
            _log.info(
                "Revoking a user access token did not answer.",
                extra={"event": "integrations.github.oauth_revoke_failed"},
            )


def _json_object(response: httpx.Response) -> dict[str, Any]:
    """The response body when it is a JSON object, otherwise an empty one.

    Args:
        response: The response.

    Returns:
        The object.
    """
    try:
        body = response.json() if response.content else {}
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _check_run_fields(
    conclusion: CheckRunConclusion | None,
    output: CheckRunOutput | None,
    details_url: str | None,
    external_id: str | None,
) -> dict[str, Any]:
    """The optional check run fields that were given, as GitHub takes them."""
    fields: dict[str, Any] = {}
    if conclusion is not None:
        fields["conclusion"] = conclusion
    if output is not None:
        fields["output"] = output.as_json()
    if details_url is not None:
        fields["details_url"] = details_url
    if external_id is not None:
        fields["external_id"] = external_id
    return fields


def _int(value: Any) -> int:
    """An integer field, or 0 when it is absent or not a number."""
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _optional_str(value: Any) -> str | None:
    """A non-empty string field, or None."""
    return value if isinstance(value, str) and value else None


def _object(value: Any) -> dict[str, Any]:
    """A nested object field, or an empty one."""
    return value if isinstance(value, dict) else {}


def _check_run(body: Any) -> CheckRun:
    """Read a check run answer into `CheckRun`."""
    mapping = _object(body)
    conclusion = mapping.get("conclusion")
    app_id = _int(_object(mapping.get("app")).get("id"))
    return CheckRun(
        id=int(mapping.get("id", 0)),
        status=str(mapping.get("status", "")),
        conclusion=None if conclusion is None else str(conclusion),
        html_url=str(mapping.get("html_url", "")),
        name=str(mapping.get("name", "")),
        head_sha=str(mapping.get("head_sha", "")),
        external_id=_optional_str(mapping.get("external_id")),
        app_id=app_id or None,
        check_suite_id=_int(_object(mapping.get("check_suite")).get("id")) or None,
    )


def _check_suite(body: Any) -> CheckSuite:
    """Read a check suite answer into `CheckSuite`.

    Args:
        body: The parsed check suite object.

    Returns:
        The check suite, with empty fields for anything absent.
    """
    mapping = _object(body)
    return CheckSuite(
        id=_int(mapping.get("id")),
        status=str(mapping.get("status") or ""),
        conclusion=_optional_str(mapping.get("conclusion")),
        head_sha=str(mapping.get("head_sha") or ""),
        head_branch=_optional_str(mapping.get("head_branch")),
        app_id=_int(_object(mapping.get("app")).get("id")) or None,
        created_at=_timestamp(mapping.get("created_at")),
        updated_at=_timestamp(mapping.get("updated_at")),
    )


def _deployment(body: Any) -> Deployment:
    """Read a deployment answer into `Deployment`.

    Args:
        body: The parsed deployment object.

    Returns:
        The deployment, with empty fields for anything absent.
    """
    mapping = _object(body)
    return Deployment(
        id=_int(mapping.get("id")),
        sha=str(mapping.get("sha") or ""),
        ref=str(mapping.get("ref") or ""),
        environment=str(mapping.get("environment") or ""),
        task=str(mapping.get("task") or ""),
        description=_optional_str(mapping.get("description")),
        creator_login=str(_object(mapping.get("creator")).get("login") or ""),
        created_at=_timestamp(mapping.get("created_at")),
        updated_at=_timestamp(mapping.get("updated_at")),
    )


def _deployment_status(body: Any) -> DeploymentStatus:
    """Read a deployment status answer into `DeploymentStatus`.

    Args:
        body: The parsed deployment status object.

    Returns:
        The status, with empty fields for anything absent.
    """
    mapping = _object(body)
    return DeploymentStatus(
        id=_int(mapping.get("id")),
        state=str(mapping.get("state") or ""),
        environment=str(mapping.get("environment") or ""),
        description=_optional_str(mapping.get("description")),
        target_url=_optional_str(mapping.get("target_url")),
        log_url=_optional_str(mapping.get("log_url")),
        environment_url=_optional_str(mapping.get("environment_url")),
        created_at=_timestamp(mapping.get("created_at")),
        updated_at=_timestamp(mapping.get("updated_at")),
    )


def _user(body: Any) -> GitHubUser:
    """Read an account answer into `GitHubUser`.

    Args:
        body: The parsed user object.

    Returns:
        The account, with empty fields for anything absent.
    """
    mapping = _object(body)
    return GitHubUser(
        id=_int(mapping.get("id")),
        login=str(mapping.get("login") or ""),
        type=str(mapping.get("type") or ""),
        name=_optional_str(mapping.get("name")),
        html_url=str(mapping.get("html_url") or ""),
        avatar_url=str(mapping.get("avatar_url") or ""),
    )


def _repository_answer(body: Any) -> Repository:
    """Read a repository answer into `Repository`.

    Args:
        body: The parsed repository object.

    Returns:
        The repository, with empty fields for anything absent.
    """
    mapping = _object(body)
    return Repository(
        id=_int(mapping.get("id")),
        name=str(mapping.get("name") or ""),
        full_name=str(mapping.get("full_name") or ""),
        owner_login=str(_object(mapping.get("owner")).get("login") or ""),
        html_url=str(mapping.get("html_url") or ""),
        default_branch=str(mapping.get("default_branch") or ""),
        private=mapping.get("private") is True,
        archived=mapping.get("archived") is True,
    )


def _issue_comment(body: Any) -> IssueComment:
    """Read a comment answer into `IssueComment`."""
    mapping = _object(body)
    user = _object(mapping.get("user"))
    return IssueComment(
        id=int(mapping.get("id", 0)),
        html_url=str(mapping.get("html_url", "")),
        body=str(mapping.get("body") or ""),
        user_login=str(user.get("login", "")),
        user_type=str(user.get("type", "")),
    )


def _label(body: Any) -> Label:
    """Read a label answer into `Label`.

    Args:
        body: The parsed label object.

    Returns:
        The label, with empty fields for anything absent.
    """
    mapping = _object(body)
    return Label(
        name=str(mapping.get("name") or ""),
        color=str(mapping.get("color") or ""),
        description=_optional_str(mapping.get("description")),
        id=_int(mapping.get("id")),
    )


def _labels(body: Any) -> list[Label]:
    """Read a list of label answers.

    Args:
        body: The parsed list.

    Returns:
        Each label object in it, skipping anything that is not one.
    """
    return [_label(item) for item in (body if isinstance(body, list) else []) if isinstance(item, dict)]


def _issue(body: Any) -> Issue:
    """Read an issue answer into `Issue`.

    Args:
        body: The parsed issue object.

    Returns:
        The issue, with empty fields for anything absent.
    """
    mapping = _object(body)
    assignees = mapping.get("assignees")
    return Issue(
        number=_int(mapping.get("number")),
        title=str(mapping.get("title") or ""),
        state=str(mapping.get("state") or ""),
        html_url=str(mapping.get("html_url") or ""),
        id=_int(mapping.get("id")),
        body=str(mapping.get("body") or ""),
        labels=tuple(_labels(mapping.get("labels"))),
        assignees=tuple(
            str(assignee.get("login") or "")
            for assignee in (assignees if isinstance(assignees, list) else [])
            if isinstance(assignee, dict)
        ),
        user_login=str(_object(mapping.get("user")).get("login") or ""),
        state_reason=_optional_str(mapping.get("state_reason")),
        pull_request=isinstance(mapping.get("pull_request"), dict),
        created_at=_timestamp(mapping.get("created_at")),
        updated_at=_timestamp(mapping.get("updated_at")),
        closed_at=_timestamp(mapping.get("closed_at")),
    )


def _commit(body: Any) -> Commit:
    """Read a commit answer into `Commit`."""
    mapping = _object(body)
    parents = mapping.get("parents")
    return Commit(
        sha=str(mapping.get("sha", "")),
        message=str(_object(mapping.get("commit")).get("message") or ""),
        parents=tuple(
            str(parent.get("sha", ""))
            for parent in (parents if isinstance(parents, list) else [])
            if isinstance(parent, dict)
        ),
        html_url=str(mapping.get("html_url", "")),
    )


def _pull_request(body: Any) -> PullRequest:
    """Read a pull request answer into `PullRequest`."""
    mapping = _object(body)
    head = _object(mapping.get("head"))
    base = _object(mapping.get("base"))
    mergeable = mapping.get("mergeable")
    return PullRequest(
        number=_int(mapping.get("number")),
        state=str(mapping.get("state", "")),
        html_url=str(mapping.get("html_url", "")),
        head_sha=str(head.get("sha", "")),
        head_ref=str(head.get("ref", "")),
        base_ref=str(base.get("ref", "")),
        merge_commit_sha=_optional_str(mapping.get("merge_commit_sha")),
        mergeable=mergeable if isinstance(mergeable, bool) else None,
        merged_at=_timestamp(mapping.get("merged_at")),
        draft=mapping.get("draft") is True,
        stack=_pull_request_stack(mapping.get("stack")),
        mergeable_state=_optional_str(mapping.get("mergeable_state")),
        head_repo_full_name=_optional_str(_object(head.get("repo")).get("full_name")),
    )


def _pull_request_review(body: Any) -> PullRequestReview:
    """Read one listed review, refusing one that lacks a field a decision rests on.

    Args:
        body: The parsed review object.

    Returns:
        The review.

    Raises:
        GitHubError: The review is not an object, or has no state or a malformed user.
    """
    mapping = _object(body)
    user, state = mapping.get("user"), mapping.get("state")
    login = _object(user).get("login")
    if not isinstance(state, str) or (user is not None and not isinstance(login, str)):
        msg = "GitHub answered a pull request review without its state or user"
        raise GitHubError(msg)
    return PullRequestReview(
        user=PullRequestReviewUser(login=login) if isinstance(login, str) else None,
        body=_optional_str(mapping.get("body")),
        state=state,
        commit_id=_optional_str(mapping.get("commit_id")),
        submitted_at=_optional_str(mapping.get("submitted_at")),
    )


def parse_pull_request(payload: Mapping[str, object]) -> PullRequest:
    """Read a pull request REST answer, such as `GET /repos/{owner}/{repo}/pulls/{n}`, into `PullRequest`.

    It reads exactly as the client's own pull request calls do: an absent field is empty or
    None, never an error.

    Args:
        payload: The parsed pull request object.

    Returns:
        The pull request.
    """
    return _pull_request(dict(payload))


def parse_stack(payload: Mapping[str, object]) -> Stack:
    """Read a stacks-endpoint REST answer, such as `GET /repos/{owner}/{repo}/stacks/{n}`, into `Stack`.

    It reads exactly as the client's own stack calls do: an absent field is empty, and a
    member that is not an object is skipped.

    Args:
        payload: The parsed stack object.

    Returns:
        The stack.
    """
    return _stack(dict(payload))


def _pull_request_stack(value: Any) -> PullRequestStack | None:
    """Read a pull request's `stack` field, None when it is absent or not an object.

    GitHub documents the base as an object with a `ref`; a bare branch name reads the same.
    """
    if not isinstance(value, dict):
        return None
    return PullRequestStack(
        base_ref=_base_ref(value.get("base")),
        position=_int(value.get("position")),
        size=_int(value.get("size")),
    )


def _stack(body: Any) -> Stack:
    """Read a stacks-endpoint answer into `Stack`."""
    mapping = _object(body)
    pulls = mapping.get("pull_requests")
    return Stack(
        number=_int(mapping.get("number")),
        base_ref=_base_ref(mapping.get("base")),
        open=mapping.get("open") is True,
        members=tuple(
            _stack_member(item) for item in (pulls if isinstance(pulls, list) else []) if isinstance(item, dict)
        ),
    )


def _stack_member(item: dict[str, Any]) -> StackMember:
    """Read one pull request of a stacks-endpoint answer into `StackMember`."""
    head = _object(item.get("head"))
    return StackMember(
        number=_int(item.get("number")),
        open=item.get("state") == "open",
        merged=_optional_str(item.get("merged_at")) is not None,
        head_ref=str(head.get("ref") or ""),
        head_sha=str(head.get("sha") or ""),
    )


def _base_ref(value: Any) -> str:
    """A stack's base branch, given as an object with a `ref` or as a bare branch name."""
    ref = value if isinstance(value, str) else _object(value).get("ref")
    return ref if isinstance(ref, str) else ""


def parse_pull_request_event(payload: Mapping[str, object]) -> PullRequestEvent:
    """Read a `pull_request` webhook payload into its action and typed pull request.

    The pull request is read exactly as a REST answer is, so a delivery's `stack` field, which
    every action on a stacked pull request carries and the `stacked` action introduces, lands
    on `PullRequest.stack`.

    Args:
        payload: The parsed webhook body, such as `GitHubEvent.payload`.

    Returns:
        The event.

    Raises:
        ValueError: When the payload has no `action` string or no `pull_request` object.
    """
    action = payload.get("action")
    pull = payload.get("pull_request")
    if not isinstance(action, str) or not action or not isinstance(pull, dict):
        msg = "pull_request payload needs an action and a pull_request object"
        raise ValueError(msg)
    return PullRequestEvent(action=action, pull_request=_pull_request(pull))


def _release(body: Any) -> Release:
    """Read a release answer into `Release`."""
    mapping = _object(body)
    assets = mapping.get("assets")
    return Release(
        id=_int(mapping.get("id")),
        tag_name=str(mapping.get("tag_name") or ""),
        name=str(mapping.get("name") or ""),
        draft=mapping.get("draft") is True,
        prerelease=mapping.get("prerelease") is True,
        html_url=str(mapping.get("html_url", "")),
        assets=tuple(
            ReleaseAsset(
                id=_int(item.get("id")),
                name=str(item.get("name") or ""),
                size=_int(item.get("size")),
                content_type=str(item.get("content_type") or ""),
            )
            for item in (assets if isinstance(assets, list) else [])
            if isinstance(item, dict)
        ),
        body=str(mapping.get("body") or ""),
        target_commitish=str(mapping.get("target_commitish") or ""),
        created_at=_timestamp(mapping.get("created_at")),
        published_at=_timestamp(mapping.get("published_at")),
    )
