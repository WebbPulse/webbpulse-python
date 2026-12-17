"""`webbpulse-gh stack`: GitHub native stacked pull requests, driven as the WebbPulse Agent App.

`webbpulse-gh` refuses every `gh` extension, the `gh stack` extension included, because an
extension runs with the App token in its environment (PLAT-463). This module is the wrapper's own
answer to stacks instead (PLAT-630): it calls GitHub's stack and async-merge REST endpoints
in-process, with the token in an `Authorization` header only, never in an argument, a log line or
the output:

    webbpulse-gh stack create 21 22 23
    webbpulse-gh stack create --stack 24 25
    webbpulse-gh stack list
    webbpulse-gh stack merge 21
    webbpulse-gh stack merge --through 23
    webbpulse-gh stack sync
    webbpulse-gh stack verify 21 22

`create` links open pull requests, bottom first, into a new stack, or appends them to an existing
one with `--stack`. `list` prints every stack in the repository.

`merge` squash-merges through `PUT /pulls/{n}/merge-async`, because `gh pr merge` and the plain
merge endpoint refuse a stacked pull request. Merging a pull request lands every open pull
request below it in one atomic step, and in a repository whose workspaces auto-apply a merge is an
apply, so `merge` takes only the bottom open pull request unless `--through` names the top of
the run to merge on purpose. Before it asks GitHub to merge, it refuses when any pull request in
that run is a draft, is not CLEAN (BLOCKED included), or has a check run or commit status that is
pending or not green. It also refuses, before it sends any merge request, a base branch whose
effective rules require no status check, unless `--allow-unprotected` accepts it: such a merge
could never be verified afterwards. It never sets `bypass_rules`. The async merge leaves head branches in
place, so once GitHub reports `merged` it deletes each merged head branch; the pull requests
above retarget rather than close.

An async merge leaves no rule-suite entry, so `rulesets/rule-suites` cannot prove it respected the
rulesets (PLAT-643). After every merge, `merge` verifies each merged pull request instead: the
request it sent had no `bypass_rules`, the pull request was not a draft and was CLEAN before the
request, GitHub says it merged, and every required status check context of the base branch's
effective rules (`GET /rules/branches/{base}`) concluded green on the head commit no later than
`merged_at`. When a rule-suite entry for the merge commit does exist, it must say `pass`. It
prints `verified: checks <n>/<n> green at merge, bypass_rules=false` per pull request and fails,
naming the context, otherwise. A base with no required status checks proves nothing, so it fails
verification unless `--allow-unprotected` accepts it, and the verdict then says so. `verify PR...`
runs the same checks on pull requests already merged, by any route, against the stack's base when
the pull request is in a native stack and its own base otherwise, unless `--base` names one; it
cannot see the request body of a merge it did not send, so it reports `bypass_rules=not recorded`
and leans on the checks and any rule-suite entry.

`sync` brings local branches up to date after GitHub rebases a stack's remaining pull requests.
It refuses, before it changes anything, when the current worktree or any worktree holding a stack
branch has uncommitted changes, or when a local branch holds commits that are on neither its old
nor its new remote commit. It never stashes. Otherwise it fetches `origin` and moves each local
branch of the stack to the head commit GitHub reports.

Every command takes `--repo OWNER/NAME`, defaulting to the github.com repository of the `origin`
remote.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import IO, Final, NoReturn, Protocol

import httpx

from webbpulse.integrations.github import (
    ACCEPT,
    API_ROOT,
    API_VERSION,
    InstallationToken,
    PullRequest,
    Stack,
    StackMember,
    parse_pull_request_event,
)
from webbpulse.ops.gh_token import EXIT_FAILURE, EXIT_OK, TokenMintError

__all__ = [
    "EXIT_USAGE",
    "GREEN_CONCLUSIONS",
    "MERGEABLE_STATES",
    "MERGE_BODY",
    "MERGE_POLL_SECONDS",
    "MERGE_TIMEOUT_SECONDS",
    "PROG",
    "STACK_COMMAND",
    "GitResult",
    "GitRunner",
    "StackError",
    "StackRunner",
    "TokenSource",
    "run",
]

STACK_COMMAND: Final = "stack"
PROG: Final = "webbpulse-gh stack"
EXIT_USAGE: Final = 2
MERGE_METHOD: Final = "squash"
MERGE_ACTION: Final = "direct_merge"
MERGE_BODY: Final[Mapping[str, object]] = {"merge_method": MERGE_METHOD, "merge_action": MERGE_ACTION}
MERGE_POLL_SECONDS: Final = 5.0
MERGE_TIMEOUT_SECONDS: Final = 600.0
TOKEN_REFRESH_MARGIN_SECONDS: Final = 300
REQUEST_TIMEOUT_SECONDS: Final = 30.0
PAGE_SIZE: Final = 100
MAX_PAGES: Final = 10
MESSAGE_LIMIT: Final = 200
SHA_DISPLAY_LENGTH: Final = 12
MERGEABLE_STATES: Final = frozenset({"clean", "has_hooks"})
GREEN_CONCLUSIONS: Final = frozenset({"success", "neutral", "skipped"})
COMPLETED: Final = "completed"
STATUS_SUCCESS: Final = "success"
MERGED: Final = "merged"
PENDING: Final = "pending"
REMOTE: Final = "origin"
REQUIRED_STATUS_CHECKS: Final = "required_status_checks"
RULE_SUITE_PASS: Final = "pass"
UNPROTECTED_HELP: Final = (
    "accept a base branch with no required status checks instead of refusing or failing verification"
)
PULL_READ_ACTION: Final = "read"
MERGED_AT_ATTEMPTS: Final = 3
RULE_SUITE_PERIODS: Final = (("hour", 3600.0), ("day", 86400.0), ("week", 604800.0), ("month", 2678400.0))
MISSING_REF_STATUSES: Final = frozenset({404, 422})
REPOSITORY_PATTERN: Final = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
REMOTE_PATTERN: Final = re.compile(
    r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)

TokenSource = Callable[[], InstallationToken]
"""Obtains a usable App token, raising `TokenMintError` with a printable message when it cannot."""


class StackError(Exception):
    """A refusal or failure whose message is safe to print: it never holds the token."""


class _UsageError(Exception):
    """The command line did not parse."""


@dataclass(frozen=True)
class GitResult:
    """One finished `git` command."""

    returncode: int
    stdout: str
    stderr: str


class GitRunner(Protocol):
    """Run `git` with arguments in the current directory and capture its output."""

    def __call__(self, args: Sequence[str], /) -> GitResult:
        """Run `git` with `args`.

        Args:
            args: The arguments after `git`.

        Returns:
            Its exit code and captured output.
        """
        ...


class StackRunner(Protocol):
    """The shape of `run`, as `webbpulse.ops.gh.main` calls it."""

    def __call__(
        self,
        argv: Sequence[str],
        /,
        *,
        token_source: TokenSource,
        http: httpx.Client | None,
        clock: Callable[[], float],
        stderr: IO[str],
    ) -> int:
        """Run one `stack` command.

        Args:
            argv: The arguments after `stack`.
            token_source: Obtains the App token.
            http: An `httpx.Client` for GitHub, or None to build one.
            clock: The epoch-seconds clock.
            stderr: Where diagnostics go.

        Returns:
            The exit code.
        """
        ...


def _run_git(args: Sequence[str], /) -> GitResult:
    """Run `git` through `subprocess.run`, capturing its output as text.

    Args:
        args: The arguments after `git`.

    Returns:
        Its exit code and captured output.
    """
    completed = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    return GitResult(returncode=completed.returncode, stdout=completed.stdout, stderr=completed.stderr)


@dataclass(frozen=True)
class _PullDetails:
    """A pull request, with the two fields a merge decision reads that `PullRequest` does not carry.

    Attributes:
        pull: The pull request as the shared GitHub client reads it.
        mergeable_state: GitHub's `mergeable_state`, such as `clean` or `blocked`.
        head_repository: The `owner/name` the head branch lives in, or None when it is gone.
    """

    pull: PullRequest
    mergeable_state: str
    head_repository: str | None


@dataclass(frozen=True)
class RequiredCheck:
    """One status check context a branch's effective rules require."""

    context: str
    integration_id: int | None


@dataclass(frozen=True)
class CheckRun:
    """The parts of a check run the merge verification reads."""

    id: int
    name: str
    status: str
    conclusion: str
    started_at: str
    completed_at: str
    app_id: int | None


@dataclass(frozen=True)
class CommitStatus:
    """The latest commit status for one context, from the combined status."""

    context: str
    state: str
    updated_at: str


@dataclass(frozen=True)
class Verification:
    """The outcome of verifying one merged pull request against its branch's rules."""

    number: int
    merge_sha: str
    base: str
    unprotected: bool
    required: int
    green: int
    bypass_recorded: bool
    rule_suite: str | None
    failures: tuple[str, ...]

    @property
    def verified(self) -> bool:
        """Whether every check passed.

        Returns:
            True when there were no failures.
        """
        return not self.failures

    def line(self) -> str:
        """The one-line verdict for a verified merge.

        Returns:
            The verdict line.
        """
        bypass = "false" if self.bypass_recorded else "not recorded"
        suite = f"rule suite {self.rule_suite}" if self.rule_suite is not None else "no rule suite"
        sha = self.merge_sha[:SHA_DISPLAY_LENGTH] or "unknown"
        allowed = f", {self.base} has no required checks: allowed by --allow-unprotected" if self.unprotected else ""
        return (
            f"verified: checks {self.green}/{self.required} green at merge, bypass_rules={bypass}"
            f" (#{self.number} as {sha} onto {self.base}, {suite}{allowed})"
        )


@dataclass(frozen=True)
class MergeResult:
    """One answer from the async merge endpoints."""

    status: str
    uuid: str
    message: str
    sha: str


def _mapping(value: object, what: str) -> Mapping[str, object]:
    """`value` as a JSON object.

    Args:
        value: Decoded JSON.
        what: What it should be, for the error.

    Returns:
        The object.

    Raises:
        StackError: It is not a JSON object.
    """
    if not isinstance(value, dict):
        msg = f"GitHub answered an unexpected shape for {what}"
        raise StackError(msg)
    return {str(key): item for key, item in value.items()}


def _items(value: object, what: str) -> list[object]:
    """`value` as a JSON array.

    Args:
        value: Decoded JSON.
        what: What it should be, for the error.

    Returns:
        The array's items.

    Raises:
        StackError: It is not a JSON array.
    """
    if not isinstance(value, list):
        msg = f"GitHub answered an unexpected shape for {what}"
        raise StackError(msg)
    return list(value)


def _text(data: Mapping[str, object], key: str) -> str:
    """A string field, or the empty string when it is missing or not a string.

    Args:
        data: The JSON object.
        key: The field name.

    Returns:
        The field's text.
    """
    value = data.get(key)
    return value if isinstance(value, str) else ""


def _number(data: Mapping[str, object], key: str, what: str) -> int:
    """A required integer field.

    Args:
        data: The JSON object.
        key: The field name.
        what: The object it belongs to, for the error.

    Returns:
        The integer.

    Raises:
        StackError: The field is missing or not an integer.
    """
    value = data.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        msg = f"GitHub answered {what} without a {key}"
        raise StackError(msg)
    return value


def _parse_stack(value: object) -> Stack:
    """The shared `Stack` from a stacks-endpoint answer, refusing a malformed one.

    Args:
        value: The decoded JSON for one stack.

    Returns:
        The stack.
    """
    data = _mapping(value, "a stack")
    members: list[StackMember] = []
    for item in _items(data.get("pull_requests", []), "a stack's pull requests"):
        entry = _mapping(item, "a stacked pull request")
        head = _mapping(entry.get("head", {}), "a stacked pull request's head")
        members.append(
            StackMember(
                number=_number(entry, "number", "a stacked pull request"),
                open=_text(entry, "state") == "open",
                merged=bool(_text(entry, "merged_at")),
                head_ref=_text(head, "ref"),
                head_sha=_text(head, "sha"),
            )
        )
    base = _mapping(data.get("base", {}), "a stack's base")
    return Stack(
        number=_number(data, "number", "a stack"),
        base_ref=_text(base, "ref"),
        open=data.get("open") is True,
        members=tuple(members),
    )


def _parse_pull(value: object) -> _PullDetails:
    """A pull request from `GET /pulls/{n}`, read by the shared client's parser.

    Args:
        value: The decoded JSON.

    Returns:
        The shared `PullRequest` with its merge state and head repository.
    """
    data = dict(_mapping(value, "a pull request"))
    _number(data, "number", "a pull request")
    head = _mapping(data.get("head", {}), "a pull request's head")
    _mapping(data.get("base", {}), "a pull request's base")
    repository = head.get("repo")
    head_repository = _text(_mapping(repository, "a head repository"), "full_name") if repository else None
    event = parse_pull_request_event({"action": PULL_READ_ACTION, "pull_request": data})
    return _PullDetails(
        pull=event.pull_request,
        mergeable_state=_text(data, "mergeable_state") or "unknown",
        head_repository=head_repository,
    )


def _optional_number(data: Mapping[str, object], key: str) -> int | None:
    """An integer field, or None when it is missing or not an integer.

    Args:
        data: The JSON object.
        key: The field name.

    Returns:
        The integer, or None.
    """
    value = data.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _parse_check_run(value: object) -> CheckRun:
    """A `CheckRun` from the check-runs endpoint.

    Args:
        value: The decoded JSON for one check run.

    Returns:
        The check run.
    """
    data = _mapping(value, "a check run")
    app = data.get("app")
    return CheckRun(
        id=_optional_number(data, "id") or 0,
        name=_text(data, "name") or "unnamed",
        status=_text(data, "status"),
        conclusion=_text(data, "conclusion"),
        started_at=_text(data, "started_at"),
        completed_at=_text(data, "completed_at"),
        app_id=_optional_number(_mapping(app, "a check run's app"), "id") if app else None,
    )


def _timestamp(value: str) -> datetime | None:
    """An ISO 8601 timestamp from GitHub.

    Args:
        value: The timestamp text.

    Returns:
        The aware datetime, or None when it is empty or does not parse.
    """
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _parse_merge(value: object) -> MergeResult:
    """A `MergeResult` from the async merge endpoints.

    Args:
        value: The decoded JSON.

    Returns:
        The result.
    """
    data = _mapping(value, "an async merge")
    details = _mapping(data.get("details", {}), "an async merge's details")
    return MergeResult(
        status=_text(data, "status"),
        uuid=_text(details, "uuid"),
        message=_text(details, "message"),
        sha=_text(details, "sha"),
    )


def _message(response: httpx.Response) -> str:
    """GitHub's error message from a response body, shortened.

    Args:
        response: The failed response.

    Returns:
        The `message` field, or the reason phrase when the body has none.
    """
    try:
        body: object = response.json()
    except ValueError:
        body = None
    message = body.get("message") if isinstance(body, dict) else None
    text = message if isinstance(message, str) and message else response.reason_phrase
    return text[:MESSAGE_LIMIT]


@dataclass
class StackApi:
    """GitHub's stack, pull request and async merge endpoints for one repository."""

    repository: str
    http: httpx.Client
    token_source: TokenSource
    clock: Callable[[], float]
    _token: InstallationToken | None = field(default=None, init=False, repr=False)
    sent_merge_body: Mapping[str, object] | None = field(default=None, init=False)

    def _authorization(self) -> str:
        """The `Authorization` header value, minting a token first when there is none or it is stale.

        Returns:
            The header value.
        """
        token = self._token
        if token is None or (
            token.expires_at is not None and token.expires_at - TOKEN_REFRESH_MARGIN_SECONDS <= self.clock()
        ):
            token = self.token_source()
            self._token = token
        return f"Bearer {token.token}"

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: Mapping[str, object] | None = None,
        params: Mapping[str, str | int] | None = None,
        tolerated: frozenset[int] = frozenset(),
    ) -> httpx.Response:
        """Call one repository endpoint.

        Args:
            method: The HTTP method.
            path: The path under `/repos/{repository}`.
            body: A JSON body.
            params: Query parameters.
            tolerated: Error statuses to hand back instead of raising.

        Returns:
            The response, successful or with a tolerated status.

        Raises:
            StackError: GitHub could not be reached or answered another error.
        """
        url = f"{API_ROOT}/repos/{self.repository}{path}"
        headers = {"Authorization": self._authorization(), "Accept": ACCEPT, "X-GitHub-Api-Version": API_VERSION}
        try:
            response = self.http.request(
                method, url, headers=headers, json=body, params=params, timeout=REQUEST_TIMEOUT_SECONDS
            )
        except httpx.HTTPError as exc:
            msg = f"could not reach GitHub for {method} {path}: {type(exc).__name__}"
            raise StackError(msg) from None
        if response.is_success or response.status_code in tolerated:
            return response
        msg = f"GitHub answered {response.status_code} to {method} {path}: {_message(response)}"
        raise StackError(msg)

    def list_stacks(self) -> list[Stack]:
        """Every stack in the repository.

        Returns:
            The stacks, in GitHub's order.
        """
        stacks: list[Stack] = []
        for page in range(1, MAX_PAGES + 1):
            response = self._request("GET", "/stacks", params={"per_page": PAGE_SIZE, "page": page})
            batch = _items(response.json(), "the stack list")
            stacks.extend(_parse_stack(item) for item in batch)
            if len(batch) < PAGE_SIZE:
                break
        return stacks

    def stack_for(self, number: int) -> Stack | None:
        """The stack holding pull request `number`.

        Args:
            number: The pull request number.

        Returns:
            The stack, or None when the pull request is in none.
        """
        response = self._request("GET", "/stacks", params={"pull_request": number})
        stacks = _items(response.json(), "the stack lookup")
        return _parse_stack(stacks[0]) if stacks else None

    def create(self, numbers: Sequence[int]) -> Stack:
        """Link pull requests into a new stack.

        Args:
            numbers: The pull request numbers, bottom first.

        Returns:
            The new stack.
        """
        return _parse_stack(self._request("POST", "/stacks", body={"pull_requests": list(numbers)}).json())

    def add(self, stack: int, numbers: Sequence[int]) -> Stack:
        """Append pull requests to the top of a stack.

        Args:
            stack: The stack number.
            numbers: The pull request numbers, bottom first.

        Returns:
            The stack after the append.
        """
        return _parse_stack(self._request("POST", f"/stacks/{stack}/add", body={"pull_requests": list(numbers)}).json())

    def pull(self, number: int) -> _PullDetails:
        """One pull request.

        Args:
            number: The pull request number.

        Returns:
            The pull request with its merge state and head repository.
        """
        return _parse_pull(self._request("GET", f"/pulls/{number}").json())

    def pull_for_branch(self, branch: str) -> int:
        """The open pull request whose head is `branch` in this repository.

        Args:
            branch: The head branch name.

        Returns:
            The pull request number.

        Raises:
            StackError: No open pull request has that head.
        """
        owner = self.repository.split("/", 1)[0]
        response = self._request("GET", "/pulls", params={"head": f"{owner}:{branch}", "state": "open"})
        pulls = _items(response.json(), "the pull request lookup")
        if not pulls:
            msg = f"no open pull request has {branch} as its head; name one"
            raise StackError(msg)
        return _number(_mapping(pulls[0], "a pull request"), "number", "a pull request")

    def check_runs(self, sha: str) -> list[CheckRun]:
        """Every check run on `sha`.

        Args:
            sha: The commit.

        Returns:
            The check runs, in GitHub's order.
        """
        runs: list[CheckRun] = []
        for page in range(1, MAX_PAGES + 1):
            response = self._request("GET", f"/commits/{sha}/check-runs", params={"per_page": PAGE_SIZE, "page": page})
            batch = _items(_mapping(response.json(), "check runs").get("check_runs", []), "check runs")
            runs.extend(_parse_check_run(item) for item in batch)
            if len(batch) < PAGE_SIZE:
                break
        return runs

    def commit_statuses(self, sha: str) -> list[CommitStatus]:
        """The latest commit status for each context on `sha`.

        Args:
            sha: The commit.

        Returns:
            One status per context.
        """
        combined = _mapping(self._request("GET", f"/commits/{sha}/status").json(), "commit statuses")
        statuses: list[CommitStatus] = []
        for item in _items(combined.get("statuses", []), "commit statuses"):
            status = _mapping(item, "a commit status")
            statuses.append(
                CommitStatus(
                    context=_text(status, "context") or "unnamed",
                    state=_text(status, "state"),
                    updated_at=_text(status, "updated_at") or _text(status, "created_at"),
                )
            )
        return statuses

    def check_problems(self, sha: str) -> list[str]:
        """Every check run and commit status on `sha` that is pending or not green.

        Args:
            sha: The head commit.

        Returns:
            One description per problem; empty when every check and status is green.
        """
        problems: list[str] = []
        for run in self.check_runs(sha):
            if run.status != COMPLETED:
                problems.append(f"check {run.name} is pending")
            elif run.conclusion not in GREEN_CONCLUSIONS:
                problems.append(f"check {run.name} concluded {run.conclusion or 'nothing'}")
        problems.extend(
            f"status {status.context} is {status.state or 'unknown'}"
            for status in self.commit_statuses(sha)
            if status.state != STATUS_SUCCESS
        )
        return problems

    def required_checks(self, branch: str) -> list[RequiredCheck]:
        """The status check contexts the effective rules for `branch` require.

        Args:
            branch: The branch name.

        Returns:
            Each required context once, in the order the rules list them.
        """
        path = f"/rules/branches/{urllib.parse.quote(branch, safe='/')}"
        required: dict[tuple[str, int | None], RequiredCheck] = {}
        for page in range(1, MAX_PAGES + 1):
            batch = _items(self._request("GET", path, params={"per_page": PAGE_SIZE, "page": page}).json(), "rules")
            for item in batch:
                rule = _mapping(item, "a rule")
                if _text(rule, "type") != REQUIRED_STATUS_CHECKS:
                    continue
                parameters = _mapping(rule.get("parameters", {}), "a rule's parameters")
                for entry in _items(parameters.get(REQUIRED_STATUS_CHECKS, []), "required status checks"):
                    check = _mapping(entry, "a required status check")
                    context = _text(check, "context")
                    if context:
                        integration = _optional_number(check, "integration_id")
                        required.setdefault((context, integration), RequiredCheck(context, integration))
            if len(batch) < PAGE_SIZE:
                break
        return list(required.values())

    def rule_suite_result(self, ref: str, sha: str, period: str) -> str | None:
        """The result of the rule-suite entry whose after_sha is `sha`, if there is one.

        Args:
            ref: The branch the push or merge landed on.
            sha: The commit it moved the branch to.
            period: GitHub's `time_period` to search: hour, day, week or month.

        Returns:
            The entry's result, such as `pass`, or None when no entry names `sha`.
        """
        for page in range(1, MAX_PAGES + 1):
            params: dict[str, str | int] = {"ref": ref, "time_period": period, "per_page": PAGE_SIZE, "page": page}
            batch = _items(self._request("GET", "/rulesets/rule-suites", params=params).json(), "rule suites")
            for item in batch:
                suite = _mapping(item, "a rule suite")
                if _text(suite, "after_sha") == sha:
                    return _text(suite, "result") or "unknown"
            if len(batch) < PAGE_SIZE:
                break
        return None

    def merge_async(self, number: int) -> MergeResult:
        """Ask GitHub to squash-merge `number`, and every open pull request below it, in the background.

        Args:
            number: The top pull request of the run to merge.

        Returns:
            GitHub's first answer.

        Raises:
            StackError: A merge request for it already exists, or GitHub refused.
        """
        body = dict(MERGE_BODY)
        self.sent_merge_body = body
        response = self._request("PUT", f"/pulls/{number}/merge-async", body=body, tolerated=frozenset({409}))
        if response.status_code == httpx.codes.CONFLICT:
            msg = f"a merge request for #{number} already exists; wait for it before asking again"
            raise StackError(msg)
        return _parse_merge(response.json())

    def merge_result(self, number: int, uuid: str) -> MergeResult:
        """The current state of an async merge request.

        Args:
            number: The pull request the merge was requested on.
            uuid: The request's id.

        Returns:
            The current result.
        """
        return _parse_merge(self._request("GET", f"/pulls/{number}/merge-async/{uuid}").json())

    def delete_branch(self, branch: str) -> bool:
        """Delete a branch.

        Args:
            branch: The branch name.

        Returns:
            True when it was deleted; False when it was already gone.
        """
        path = f"/git/refs/heads/{urllib.parse.quote(branch, safe='/')}"
        response = self._request("DELETE", path, tolerated=MISSING_REF_STATUSES)
        return response.is_success


@dataclass
class _Context:
    """What every command needs."""

    api: StackApi
    git: GitRunner
    out: IO[str]
    clock: Callable[[], float]
    sleep: Callable[[float], None]


class _Parser(argparse.ArgumentParser):
    """An argument parser that raises on a usage error instead of exiting."""

    def error(self, message: str) -> NoReturn:
        """Raise the usage error.

        Args:
            message: What did not parse.

        Raises:
            _UsageError: Always.
        """
        raise _UsageError(message)


def _parser() -> _Parser:
    """The `stack` command line.

    Returns:
        The parser.
    """
    common = _Parser(add_help=False)
    common.add_argument("-R", "--repo", help="OWNER/NAME; defaults to the origin remote's repository")
    parser = _Parser(prog=PROG, description="GitHub native stacked pull requests, as the WebbPulse Agent App.")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", parents=[common], help="link open pull requests into a stack")
    create.add_argument("pulls", nargs="+", type=int, metavar="PR", help="pull request numbers, bottom first")
    create.add_argument("--stack", type=int, help="append to this existing stack instead")
    commands.add_parser("list", parents=[common], help="list the repository's stacks")
    merge = commands.add_parser("merge", parents=[common], help="squash-merge the bottom of a stack")
    merge.add_argument("pull", nargs="?", type=int, metavar="PR", help="the bottom open pull request")
    merge.add_argument("--through", type=int, metavar="PR", help="merge every open pull request up to this one")
    merge.add_argument("--allow-unprotected", action="store_true", help=UNPROTECTED_HELP)
    sync = commands.add_parser("sync", parents=[common], help="reset local stack branches to GitHub's rebased heads")
    sync.add_argument("pull", nargs="?", type=int, metavar="PR", help="any pull request in the stack")
    verify = commands.add_parser(
        "verify", parents=[common], help="verify merged pull requests met their branch's required checks"
    )
    verify.add_argument("pulls", nargs="+", type=int, metavar="PR", help="merged pull request numbers")
    verify.add_argument(
        "--base", help="the branch whose rules apply; defaults to the stack's base, else the pull request's base"
    )
    verify.add_argument("--allow-unprotected", action="store_true", help=UNPROTECTED_HELP)
    return parser


def _git(ctx: _Context, *args: str) -> GitResult:
    """Run `git` and fail when it does.

    Args:
        ctx: The command context.
        *args: The arguments after `git`.

    Returns:
        The successful result.

    Raises:
        StackError: `git` exited unsuccessfully.
    """
    result = ctx.git(list(args))
    if result.returncode != 0:
        detail = result.stderr.strip().splitlines()[-1:] or ["no output"]
        msg = f"git {args[0]} failed: {detail[0][:MESSAGE_LIMIT]}"
        raise StackError(msg)
    return result


def _ref(ctx: _Context, ref: str) -> str | None:
    """The commit a ref points at.

    Args:
        ctx: The command context.
        ref: The full ref name.

    Returns:
        The commit, or None when the ref does not exist.
    """
    result = ctx.git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def _repository(git: GitRunner, given: str | None) -> str:
    """The repository to act on.

    Args:
        git: The git runner.
        given: The `--repo` value, if any.

    Returns:
        OWNER/NAME.

    Raises:
        StackError: `--repo` is malformed, or origin is not a github.com repository.
    """
    if given is not None:
        if not REPOSITORY_PATTERN.fullmatch(given):
            msg = f"--repo must be OWNER/NAME, not {given!r}"
            raise StackError(msg)
        return given
    result = git(["remote", "get-url", REMOTE])
    match = REMOTE_PATTERN.fullmatch(result.stdout.strip()) if result.returncode == 0 else None
    if match is None:
        msg = f"the {REMOTE} remote is not a plain github.com repository URL; pass --repo OWNER/NAME"
        raise StackError(msg)
    return match.group(1)


def _describe(stack: Stack) -> str:
    """One line describing a stack.

    Args:
        stack: The stack.

    Returns:
        Its number, base, state and members bottom first.
    """
    members = ", ".join(
        f"#{member.number} {'merged' if member.merged else 'open' if member.open else 'closed'}"
        for member in stack.members
    )
    state = "open" if stack.open else "closed"
    return f"stack #{stack.number} onto {stack.base_ref or 'unknown'} ({state}): {members or 'no pull requests'}"


def _create(ctx: _Context, pulls: Sequence[int], stack: int | None) -> int:
    """Create a stack, or append to one.

    Args:
        ctx: The command context.
        pulls: The pull request numbers, bottom first.
        stack: An existing stack to append to, or None for a new stack.

    Returns:
        `EXIT_OK`.
    """
    created = ctx.api.create(pulls) if stack is None else ctx.api.add(stack, pulls)
    print(_describe(created), file=ctx.out)
    return EXIT_OK


def _list(ctx: _Context) -> int:
    """Print every stack in the repository.

    Args:
        ctx: The command context.

    Returns:
        `EXIT_OK`.
    """
    stacks = ctx.api.list_stacks()
    if not stacks:
        print(f"no stacks in {ctx.api.repository}", file=ctx.out)
    for stack in stacks:
        print(_describe(stack), file=ctx.out)
    return EXIT_OK


def _require_mergeable(ctx: _Context, details: _PullDetails) -> None:
    """Refuse a pull request that is a draft, not CLEAN, or not green.

    Args:
        ctx: The command context.
        details: The pull request.

    Raises:
        StackError: It must not be merged now.
    """
    pull = details.pull
    if pull.draft:
        msg = f"refusing to merge #{pull.number}: it is a draft"
        raise StackError(msg)
    if details.mergeable_state not in MERGEABLE_STATES:
        msg = (
            f"refusing to merge #{pull.number}: its merge state is {details.mergeable_state.upper()}, not CLEAN;"
            " a required review, check or rule is not satisfied, and this command never bypasses"
        )
        raise StackError(msg)
    problems = ctx.api.check_problems(pull.head_sha)
    if problems:
        msg = f"refusing to merge #{pull.number}: not every check is green: {'; '.join(problems)}"
        raise StackError(msg)


def _require_protected(ctx: _Context, base: str, target: int, *, allow_unprotected: bool) -> None:
    """Refuse to merge onto a base whose effective rules require no status check.

    Args:
        ctx: The command context.
        base: The branch the merge lands on.
        target: The pull request the merge would be requested on.
        allow_unprotected: Accept such a base instead of refusing.

    Raises:
        StackError: The base requires no status check and `allow_unprotected` is False.
    """
    if allow_unprotected or ctx.api.required_checks(base):
        return
    msg = (
        f"refusing to merge #{target}: base {base} has no required status checks, so nothing would prove"
        " the merge was green; pass --allow-unprotected to merge anyway"
    )
    raise StackError(msg)


def _await_merge(ctx: _Context, number: int, result: MergeResult) -> MergeResult:
    """Poll an async merge until it leaves `pending`.

    Args:
        ctx: The command context.
        number: The pull request the merge was requested on.
        result: GitHub's first answer.

    Returns:
        The settled result.

    Raises:
        StackError: It stayed pending past `MERGE_TIMEOUT_SECONDS`, or GitHub gave no request id.
    """
    deadline = ctx.clock() + MERGE_TIMEOUT_SECONDS
    while result.status == PENDING:
        if not result.uuid:
            msg = f"GitHub accepted the merge of #{number} without a request id; check the pull request"
            raise StackError(msg)
        if ctx.clock() >= deadline:
            msg = f"the merge of #{number} was still pending after {MERGE_TIMEOUT_SECONDS:.0f}s; check it on GitHub"
            raise StackError(msg)
        ctx.sleep(MERGE_POLL_SECONDS)
        uuid = result.uuid
        result = ctx.api.merge_result(number, uuid)
        if not result.uuid:
            result = MergeResult(status=result.status, uuid=uuid, message=result.message, sha=result.sha)
    return result


def _merge(ctx: _Context, pull: int | None, through: int | None, *, allow_unprotected: bool = False) -> int:
    """Merge the bottom of a stack, or every open pull request up to `through`.

    Args:
        ctx: The command context.
        pull: The pull request to merge, which must be the bottom.
        through: The top of the run to merge deliberately.
        allow_unprotected: Merge onto a base with no required status checks, and accept it in the
            verification, instead of refusing before the merge request.

    Returns:
        `EXIT_OK` once merged and its branches deleted.

    Raises:
        StackError: A refusal, or GitHub did not merge.
        _UsageError: Neither or both of `pull` and `through` were given.
    """
    if pull is not None and through is None:
        target = pull
    elif through is not None and pull is None:
        target = through
    else:
        msg = "name the bottom pull request, or pass --through PR, but not both"
        raise _UsageError(msg)
    stack = ctx.api.stack_for(target)
    if stack is None:
        msg = f"refusing to merge #{target}: it is in no stack; merge it with webbpulse-gh pr merge"
        raise StackError(msg)
    pending = [member.number for member in stack.pending]
    if target not in pending:
        msg = f"refusing to merge #{target}: it is not an open pull request in stack #{stack.number}"
        raise StackError(msg)
    if through is None and pending[0] != target:
        msg = (
            f"refusing to merge #{target}: #{pending[0]} is the bottom of stack #{stack.number}, and merging"
            f" #{target} would also land every open pull request below it; merge #{pending[0]} first, or pass"
            f" --through {target} to merge them together on purpose"
        )
        raise StackError(msg)
    pulls = [ctx.api.pull(number) for number in pending[: pending.index(target) + 1]]
    for candidate in pulls:
        _require_mergeable(ctx, candidate)
    base = stack.base_ref or pulls[0].pull.base_ref
    _require_protected(ctx, base, target, allow_unprotected=allow_unprotected)
    names = ", ".join(f"#{candidate.pull.number}" for candidate in pulls)
    print(f"merging {names} into {stack.base_ref or 'the stack base'} by squash", file=ctx.out)
    result = _await_merge(ctx, target, ctx.api.merge_async(target))
    if result.status != MERGED:
        msg = (
            f"GitHub did not merge #{target}: {result.status or 'no status'}"
            f"{': ' + result.message[:MESSAGE_LIMIT] if result.message else ''}; no branch was deleted"
        )
        raise StackError(msg)
    print(f"merged {names}{' as ' + result.sha[:SHA_DISPLAY_LENGTH] if result.sha else ''}", file=ctx.out)
    for merged in pulls:
        head_ref = merged.pull.head_ref
        if merged.head_repository != ctx.api.repository:
            print(f"left {head_ref} alone: it is not a branch of {ctx.api.repository}", file=ctx.out)
        elif ctx.api.delete_branch(head_ref):
            print(f"deleted branch {head_ref}", file=ctx.out)
        else:
            print(f"branch {head_ref} was already gone", file=ctx.out)
    verifications: list[Verification] = []
    for candidate in pulls:
        after = _merged_pull(ctx, candidate.pull.number)
        verifications.append(
            _verify(
                ctx,
                after,
                base=stack.base_ref or after.pull.base_ref,
                before=candidate,
                sent_body=ctx.api.sent_merge_body,
                allow_unprotected=allow_unprotected,
            )
        )
    return _report(ctx, verifications)


def _merged_pull(ctx: _Context, number: int) -> _PullDetails:
    """Read a pull request just merged, waiting briefly for GitHub to record `merged_at`.

    Args:
        ctx: The command context.
        number: The pull request number.

    Returns:
        The pull request as GitHub last described it.
    """
    pull = ctx.api.pull(number)
    for _ in range(MERGED_AT_ATTEMPTS - 1):
        if pull.pull.merged_at is not None:
            break
        ctx.sleep(MERGE_POLL_SECONDS)
        pull = ctx.api.pull(number)
    return pull


def _rule_suite_period(ctx: _Context, merged_at: datetime) -> str | None:
    """The narrowest rule-suite `time_period` that still reaches back to `merged_at`.

    Args:
        ctx: The command context.
        merged_at: When the pull request merged.

    Returns:
        The period, or None when the merge is older than the longest period GitHub searches.
    """
    age = ctx.clock() - merged_at.timestamp()
    return next((name for name, seconds in RULE_SUITE_PERIODS if age <= seconds), None)


def _required_failure(
    check: RequiredCheck, runs: Sequence[CheckRun], statuses: Sequence[CommitStatus], merged_at: datetime, sha: str
) -> str | None:
    """Why a required context was not green on the head commit at merge, if it was not.

    A check run counts when its name is the context, it comes from the rule's `integration_id`
    when the rule names one, and it started no later than the merge; the latest such run decides.
    A commit status counts only when the rule names no integration.

    Args:
        check: The required context.
        runs: The head commit's check runs.
        statuses: The head commit's latest commit statuses.
        merged_at: When the pull request merged.
        sha: The head commit, for the message.

    Returns:
        A description naming the context, or None when it was green at merge.
    """
    matching = [
        run
        for run in runs
        if run.name == check.context and (check.integration_id is None or run.app_id == check.integration_id)
    ]
    before = [run for run in matching if (started := _timestamp(run.started_at)) is None or started <= merged_at]
    if before:
        run = max(before, key=lambda candidate: candidate.id)
        completed = _timestamp(run.completed_at)
        if run.status != COMPLETED:
            return f"required check {check.context} is still pending"
        if run.conclusion not in GREEN_CONCLUSIONS:
            return f"required check {check.context} concluded {run.conclusion or 'nothing'}"
        if completed is None or completed > merged_at:
            return f"required check {check.context} completed after the merge, at {run.completed_at or 'no time'}"
        return None
    status = next((item for item in statuses if item.context == check.context), None)
    if check.integration_id is None and status is not None:
        updated = _timestamp(status.updated_at)
        if status.state != STATUS_SUCCESS:
            return f"required check {check.context} is {status.state or 'unknown'}"
        if updated is None or updated > merged_at:
            return f"required check {check.context} reported after the merge, at {status.updated_at or 'no time'}"
        return None
    if matching:
        return f"required check {check.context} only started after the merge"
    return f"required check {check.context} has no result on {sha[:SHA_DISPLAY_LENGTH]}"


def _verify(
    ctx: _Context,
    after: _PullDetails,
    *,
    base: str,
    before: _PullDetails | None,
    sent_body: Mapping[str, object] | None,
    allow_unprotected: bool,
) -> Verification:
    """Verify one merged pull request against its base branch's effective rules.

    Args:
        ctx: The command context.
        after: The pull request as GitHub describes it after the merge.
        base: The branch whose rules apply.
        before: The pull request as read just before the merge request, or None when this command
            did not send it.
        sent_body: The merge request body this command sent, or None when it did not send one.
        allow_unprotected: Accept a base with no required status checks instead of failing.

    Returns:
        The verification, with every failure found.
    """
    failures: list[str] = []
    if sent_body is not None and sent_body.get("bypass_rules", False) is not False:
        failures.append("the merge request set bypass_rules")
    if before is not None and before.pull.draft:
        failures.append("it was a draft before the merge")
    if before is not None and before.mergeable_state not in MERGEABLE_STATES:
        failures.append(f"it was {before.mergeable_state.upper()} before the merge, not CLEAN")
    merged = after.pull
    if merged.draft:
        failures.append("it is a draft")
    merged_at = merged.merged_at
    merge_sha = merged.merge_commit_sha or ""
    if merged_at is None:
        failures.append("GitHub does not say it merged")
        return Verification(
            number=merged.number,
            merge_sha=merge_sha,
            base=base,
            unprotected=False,
            required=0,
            green=0,
            bypass_recorded=sent_body is not None,
            rule_suite=None,
            failures=tuple(failures),
        )
    head_sha = before.pull.head_sha if before is not None else merged.head_sha
    required = ctx.api.required_checks(base)
    if not required and not allow_unprotected:
        failures.append(
            f"base {base} has no required status checks, so nothing proves the merge was green;"
            " pass --allow-unprotected to accept that"
        )
    runs = ctx.api.check_runs(head_sha) if required else []
    statuses = ctx.api.commit_statuses(head_sha) if any(check.integration_id is None for check in required) else []
    check_failures = [
        problem
        for check in required
        if (problem := _required_failure(check, runs, statuses, merged_at, head_sha)) is not None
    ]
    failures.extend(check_failures)
    suite: str | None = None
    period = _rule_suite_period(ctx, merged_at)
    if merge_sha and period is not None:
        suite = ctx.api.rule_suite_result(base, merge_sha, period)
        if suite is not None and suite != RULE_SUITE_PASS:
            failures.append(f"the rule suite for {merge_sha[:SHA_DISPLAY_LENGTH]} says {suite}")
    return Verification(
        number=merged.number,
        merge_sha=merge_sha,
        base=base,
        unprotected=not required,
        required=len(required),
        green=len(required) - len(check_failures),
        bypass_recorded=sent_body is not None,
        rule_suite=suite,
        failures=tuple(failures),
    )


def _report(ctx: _Context, verifications: Sequence[Verification]) -> int:
    """Print each verified merge and fail on any that did not verify.

    Args:
        ctx: The command context.
        verifications: One per merged pull request.

    Returns:
        `EXIT_OK` when every merge verified.

    Raises:
        StackError: A merge did not verify; the message names each failure.
    """
    for verification in verifications:
        if verification.verified:
            print(verification.line(), file=ctx.out)
    failed = [verification for verification in verifications if not verification.verified]
    if failed:
        details = "; ".join(f"#{item.number}: {', '.join(item.failures)}" for item in failed)
        msg = f"merge verification failed: {details}"
        raise StackError(msg)
    return EXIT_OK


def _resolve_base(ctx: _Context, pull: PullRequest) -> str:
    """The branch whose rules a merged pull request answered to, as `merge` resolves it.

    The pull request's own `stack` field names the stack's base when GitHub sends it; otherwise
    the stacks endpoint is asked for the stack holding it.

    Args:
        ctx: The command context.
        pull: The merged pull request.

    Returns:
        The stack's base when the pull request is in a native stack, otherwise its own base.
    """
    if pull.stack is not None and pull.stack.base_ref:
        return pull.stack.base_ref
    stack = ctx.api.stack_for(pull.number)
    return stack.base_ref if stack is not None and stack.base_ref else pull.base_ref


def _verify_command(ctx: _Context, pulls: Sequence[int], base: str | None, *, allow_unprotected: bool) -> int:
    """Verify pull requests that are already merged.

    Args:
        ctx: The command context.
        pulls: The pull request numbers.
        base: The branch whose rules apply, or None to resolve each pull request's base.
        allow_unprotected: Accept a base with no required status checks instead of failing.

    Returns:
        `EXIT_OK` when every pull request verified.
    """
    verifications: list[Verification] = []
    for number in pulls:
        after = ctx.api.pull(number)
        verifications.append(
            _verify(
                ctx,
                after,
                base=base or _resolve_base(ctx, after.pull),
                before=None,
                sent_body=None,
                allow_unprotected=allow_unprotected,
            )
        )
    return _report(ctx, verifications)


def _worktrees(ctx: _Context) -> dict[str, str]:
    """The worktree each checked-out branch lives in.

    Args:
        ctx: The command context.

    Returns:
        Branch name to worktree path.
    """
    holders: dict[str, str] = {}
    path = ""
    for line in _git(ctx, "worktree", "list", "--porcelain").stdout.splitlines():
        if line.startswith("worktree "):
            path = line.removeprefix("worktree ")
        elif line.startswith("branch refs/heads/") and path:
            holders[line.removeprefix("branch refs/heads/")] = path
    return holders


@dataclass(frozen=True)
class _Move:
    """One local branch to move to its remote head."""

    branch: str
    target: str
    worktree: str | None


def _sync(ctx: _Context, pull: int | None) -> int:
    """Reset each local branch of a stack to the head GitHub reports, refusing on any risk to work.

    Args:
        ctx: The command context.
        pull: Any pull request in the stack, or None for the current branch's.

    Returns:
        `EXIT_OK` once every local stack branch matches its remote head.

    Raises:
        StackError: A worktree is dirty, a branch holds unpushed commits, or git failed.
    """
    if pull is None:
        branch = _git(ctx, "symbolic-ref", "--quiet", "--short", "HEAD").stdout.strip()
        pull = ctx.api.pull_for_branch(branch)
    stack = ctx.api.stack_for(pull)
    if stack is None:
        msg = f"#{pull} is in no stack"
        raise StackError(msg)
    members = [member for member in stack.pending if member.head_ref and member.head_sha]
    local = {member.head_ref: _ref(ctx, f"refs/heads/{member.head_ref}") for member in members}
    tracked = {member.head_ref: _ref(ctx, f"refs/remotes/{REMOTE}/{member.head_ref}") for member in members}
    holders = _worktrees(ctx)
    current = _git(ctx, "rev-parse", "--show-toplevel").stdout.strip()
    checked = [current, *(holders[name] for name, sha in local.items() if sha is not None and name in holders)]
    for path in dict.fromkeys(checked):
        if _git(ctx, "-C", path, "status", "--porcelain").stdout.strip():
            msg = (
                f"refusing to sync: worktree {path} has uncommitted changes; commit them to its branch first"
                f" ({PROG} never stashes)"
            )
            raise StackError(msg)
    _git(ctx, "fetch", "--quiet", REMOTE)
    moves: list[_Move] = []
    for member in members:
        sha = local[member.head_ref]
        if sha is None or sha == member.head_sha:
            continue
        if ctx.git(["cat-file", "-e", f"{member.head_sha}^{{commit}}"]).returncode != 0:
            msg = f"origin has no commit {member.head_sha[:SHA_DISPLAY_LENGTH]} for {member.head_ref} after fetching"
            raise StackError(msg)
        ancestor = ctx.git(["merge-base", "--is-ancestor", sha, member.head_sha]).returncode == 0
        if not ancestor and sha != tracked[member.head_ref]:
            msg = (
                f"refusing to sync: {member.head_ref} has commits that are not on {REMOTE}; push them or move"
                " them to another branch first"
            )
            raise StackError(msg)
        moves.append(_Move(branch=member.head_ref, target=member.head_sha, worktree=holders.get(member.head_ref)))
    for move in moves:
        if move.worktree is not None:
            _git(ctx, "-C", move.worktree, "reset", "--quiet", "--hard", move.target)
        else:
            _git(ctx, "branch", "--force", move.branch, move.target)
        print(f"reset {move.branch} to {move.target[:SHA_DISPLAY_LENGTH]}", file=ctx.out)
    if not moves:
        print(f"every local branch of stack #{stack.number} is up to date", file=ctx.out)
    return EXIT_OK


def run(
    argv: Sequence[str],
    /,
    *,
    token_source: TokenSource,
    http: httpx.Client | None = None,
    clock: Callable[[], float] = time.time,
    stderr: IO[str] | None = None,
    stdout: IO[str] | None = None,
    git: GitRunner = _run_git,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Run one `webbpulse-gh stack` command.

    Args:
        argv: The arguments after `stack`.
        token_source: Obtains the App token; called only once a GitHub call needs it.
        http: An `httpx.Client` for GitHub, left open; one is built and closed when omitted.
        clock: The epoch-seconds clock.
        stderr: Where diagnostics go, defaulting to `sys.stderr`.
        stdout: Where results go, defaulting to `sys.stdout`.
        git: Runs `git`, for tests.
        sleep: Waits between async merge polls, for tests.

    Returns:
        `EXIT_OK` on success, `EXIT_USAGE` for a command line that did not parse, and
        `EXIT_FAILURE` for a refusal or failure.
    """
    err: IO[str] = stderr if stderr is not None else sys.stderr
    out: IO[str] = stdout if stdout is not None else sys.stdout
    parser = _parser()
    try:
        options = parser.parse_args(list(argv))
    except _UsageError as exc:
        print(f"{parser.format_usage().rstrip()}\n{PROG}: {exc}", file=err)
        return EXIT_USAGE
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_OK
    client = http if http is not None else httpx.Client()
    try:
        repository: str = _repository(git, options.repo)
        ctx = _Context(
            api=StackApi(repository=repository, http=client, token_source=token_source, clock=clock),
            git=git,
            out=out,
            clock=clock,
            sleep=sleep,
        )
        command: str = options.command
        if command == "create":
            return _create(ctx, options.pulls, options.stack)
        if command == "list":
            return _list(ctx)
        if command == "merge":
            return _merge(ctx, options.pull, options.through, allow_unprotected=options.allow_unprotected)
        if command == "verify":
            return _verify_command(ctx, options.pulls, options.base, allow_unprotected=options.allow_unprotected)
        return _sync(ctx, options.pull)
    except _UsageError as exc:
        print(f"{parser.format_usage().rstrip()}\n{PROG}: {exc}", file=err)
        return EXIT_USAGE
    except StackError as exc:
        print(f"{PROG}: {exc}", file=err)
        return EXIT_FAILURE
    except TokenMintError as exc:
        print(f"{PROG}: {exc}; not calling GitHub", file=err)
        return EXIT_FAILURE
    finally:
        if http is None:
            client.close()
