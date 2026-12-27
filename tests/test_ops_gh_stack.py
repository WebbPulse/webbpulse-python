"""Tests for `webbpulse-gh stack` in `webbpulse.ops.gh_stack` and its dispatch in `webbpulse.ops.gh`.

GitHub is an `httpx.MockTransport` over a scripted repository, `git` is a scripted fake over an
in-memory set of branches and worktrees, and sleeping is recorded; nothing reaches GitHub, no
`git` or `gh` process starts, and no real merge happens.
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import IO

import httpx
import pytest

from webbpulse.integrations.github import InstallationToken
from webbpulse.ops import gh_stack
from webbpulse.ops.gh import main
from webbpulse.ops.gh import refusal as gh_refusal
from webbpulse.ops.gh_stack import EXIT_USAGE, MERGE_POLL_SECONDS, GitResult, TokenSource, run
from webbpulse.ops.gh_token import EXIT_FAILURE, EXIT_OK, KEYRING_SERVICE, TokenMintError

pytestmark = pytest.mark.usefixtures("private_temp")

NOW = 1_800_000_000.0
TOKEN = "ghs_stackTOKEN0123456789"
REPO = "WebbPulse/demo"
SHA = {21: "a" * 40, 22: "b" * 40, 23: "c" * 40}
BRANCH = {21: "tw/demo-01-alpha", 22: "tw/demo-02-beta", 23: "tw/demo-03-gamma"}
OLD = {21: "1" * 40, 22: "2" * 40, 23: "3" * 40}
UUID = "f1e2d3c4"
MERGED_AT = "2027-01-15T07:59:00Z"
BEFORE_MERGE = "2027-01-15T07:58:00Z"
AFTER_MERGE = "2027-01-15T07:59:30Z"
MERGE_SHA = {21: "e" * 40, 22: "f" * 40, 23: "9" * 40}
CI_APP = 15368


@dataclass
class Request:
    """One request the fake GitHub received."""

    method: str
    path: str
    params: dict[str, str]
    body: object
    authorization: str


@dataclass
class FakeGitHub:
    """A scripted repository with one stack of #21, #22 and #23 onto `main`."""

    merged: set[int] = field(default_factory=set)
    in_stack: bool = True
    states: dict[int, str] = field(default_factory=dict)
    drafts: set[int] = field(default_factory=set)
    runs: dict[int, list[dict[str, object]]] = field(default_factory=lambda: {number: [_run()] for number in SHA})
    required: list[dict[str, object]] = field(default_factory=lambda: [_rule(("all-checks-passed", CI_APP))])
    protected: set[str] = field(default_factory=lambda: {"main"})
    bases: dict[int, str] = field(default_factory=dict)
    rule_suites: list[dict[str, object]] = field(default_factory=list)
    merged_at: dict[int, str] = field(default_factory=dict)
    statuses: dict[int, list[dict[str, str]]] = field(default_factory=dict)
    merge_answers: list[tuple[int, dict[str, object]]] = field(
        default_factory=lambda: [
            (202, {"status": "pending", "details": {"uuid": UUID}}),
            (200, {"status": "merged", "details": {"sha": "d" * 40}}),
        ]
    )
    existing_branches: set[str] = field(default_factory=lambda: set(BRANCH.values()))
    stacks_listed: list[dict[str, object]] | None = None
    stack_base: str | None = "main"
    pull_stacks: dict[int, dict[str, object]] = field(default_factory=dict)
    requests: list[Request] = field(default_factory=list)

    def stack_json(self) -> dict[str, object]:
        """The stack as the stacks endpoints describe it.

        Returns:
            The stack JSON.
        """
        base: dict[str, object] = {} if self.stack_base is None else {"base": {"ref": self.stack_base}}
        return {
            "id": 9001,
            "number": 24,
            **base,
            "open": True,
            "pull_requests": [
                {
                    "number": number,
                    "state": "closed" if number in self.merged else "open",
                    "merged_at": "2026-12-16T00:00:00Z" if number in self.merged else None,
                    "head": {"ref": BRANCH[number], "sha": SHA[number]},
                }
                for number in (21, 22, 23)
            ],
        }

    def pull_json(self, number: int) -> dict[str, object]:
        """One pull request.

        Args:
            number: The pull request number.

        Returns:
            The pull request JSON.
        """
        stacked = {"stack": self.pull_stacks[number]} if number in self.pull_stacks else {}
        return {
            **stacked,
            "number": number,
            "draft": number in self.drafts,
            "mergeable_state": self.states.get(number, "clean"),
            "head": {"ref": BRANCH[number], "sha": SHA[number], "repo": {"full_name": REPO}},
            "base": {"ref": self.bases.get(number, "main")},
            "merged_at": self.merged_at.get(number),
            "merge_commit_sha": MERGE_SHA[number] if number in self.merged_at else None,
        }

    def answer_merge(self, number: int) -> httpx.Response:
        """Answer the next scripted async merge response, merging the run up to `number` when it says so.

        Args:
            number: The pull request the merge was requested on.

        Returns:
            The scripted response.
        """
        status, answer = self.merge_answers.pop(0)
        if answer.get("status") == "merged":
            for merged in (21, 22, 23):
                if merged <= number and merged not in self.merged:
                    self.merged.add(merged)
                    self.merged_at.setdefault(merged, MERGED_AT)
        return httpx.Response(status, json=answer)

    def number_for(self, sha: str) -> int:
        """The pull request whose head is `sha`.

        Args:
            sha: The head commit.

        Returns:
            The pull request number.
        """
        return next(number for number, head in SHA.items() if head == sha)

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer one request.

        Args:
            request: The request.

        Returns:
            The scripted response.
        """
        prefix = f"/repos/{REPO}"
        path = request.url.path.removeprefix(prefix)
        body: object = json.loads(request.content) if request.content else None
        self.requests.append(
            Request(
                method=request.method,
                path=path,
                params=dict(request.url.params),
                body=body,
                authorization=request.headers.get("Authorization", ""),
            )
        )
        segments = path.strip("/").split("/")
        if request.method == "GET" and path == "/stacks":
            if "pull_request" in request.url.params:
                return httpx.Response(200, json=[self.stack_json()] if self.in_stack else [])
            listed = self.stacks_listed if self.stacks_listed is not None else [self.stack_json()]
            return httpx.Response(200, json=listed)
        if request.method == "POST" and path == "/stacks":
            return httpx.Response(201, json=self.stack_json())
        if request.method == "POST" and path == "/stacks/24/add":
            return httpx.Response(200, json=self.stack_json())
        if request.method == "GET" and path == "/pulls":
            head = request.url.params.get("head", "")
            found = [number for number, branch in BRANCH.items() if head == f"WebbPulse:{branch}"]
            return httpx.Response(200, json=[{"number": number} for number in found])
        if request.method == "GET" and segments[0] == "pulls" and len(segments) == 2:
            return httpx.Response(200, json=self.pull_json(int(segments[1])))
        if request.method == "PUT" and segments[-1] == "merge-async":
            return self.answer_merge(int(segments[1]))
        if request.method == "GET" and segments[-2:-1] == ["merge-async"]:
            return self.answer_merge(int(segments[1]))
        if request.method == "GET" and path.startswith("/rules/branches/"):
            protected = path.removeprefix("/rules/branches/") in self.protected
            return httpx.Response(200, json=self.required if protected else [])
        if request.method == "GET" and path == "/rulesets/rule-suites":
            return httpx.Response(200, json=self.rule_suites)
        if request.method == "GET" and segments[-1] == "check-runs":
            return httpx.Response(200, json={"check_runs": self.runs.get(self.number_for(segments[1]), [])})
        if request.method == "GET" and segments[-1] == "status":
            return httpx.Response(200, json={"statuses": self.statuses.get(self.number_for(segments[1]), [])})
        if request.method == "DELETE" and path.startswith("/git/refs/heads/"):
            branch = path.removeprefix("/git/refs/heads/")
            if branch in self.existing_branches:
                self.existing_branches.discard(branch)
                return httpx.Response(204)
            return httpx.Response(422, json={"message": "Reference does not exist"})
        return httpx.Response(404, json={"message": "Not Found"})

    def calls(self, method: str, suffix: str = "") -> list[Request]:
        """The requests made with `method` whose path ends with `suffix`.

        Args:
            method: The HTTP method.
            suffix: The path ending to match.

        Returns:
            The matching requests.
        """
        return [request for request in self.requests if request.method == method and request.path.endswith(suffix)]


@dataclass
class FakeGit:
    """An in-memory repository answering the `git` commands `stack` runs."""

    origin: str = f"git@github.com:{REPO}.git"
    branches: dict[str, str] = field(default_factory=dict)
    tracking: dict[str, str] = field(default_factory=dict)
    worktrees: dict[str, str | None] = field(default_factory=lambda: {"/repo": "main"})
    dirty: set[str] = field(default_factory=set)
    ancestors: set[tuple[str, str]] = field(default_factory=set)
    current: str = "/repo"
    fetched: bool = False
    calls: list[list[str]] = field(default_factory=list)

    def __call__(self, args: Sequence[str], /) -> GitResult:
        """Run one scripted `git` command.

        Args:
            args: The arguments after `git`.

        Returns:
            The scripted result.
        """
        argv = list(args)
        self.calls.append(argv)
        ok = GitResult(returncode=0, stdout="", stderr="")
        missing = GitResult(returncode=1, stdout="", stderr="")
        if argv[0] == "-C":
            path, rest = argv[1], argv[2:]
            if rest == ["status", "--porcelain"]:
                return GitResult(returncode=0, stdout=" M file.py\n" if path in self.dirty else "", stderr="")
            if rest[:3] == ["reset", "--quiet", "--hard"]:
                branch = self.worktrees[path]
                assert branch is not None
                self.branches[branch] = rest[3]
                return ok
        if argv[:3] == ["remote", "get-url", "origin"]:
            return GitResult(returncode=0, stdout=f"{self.origin}\n", stderr="")
        if argv[:3] == ["rev-parse", "--verify", "--quiet"]:
            ref = argv[3].removesuffix("^{commit}")
            table = self.branches if ref.startswith("refs/heads/") else self.tracking
            sha = table.get(ref.removeprefix("refs/heads/").removeprefix("refs/remotes/origin/"))
            return missing if sha is None else GitResult(returncode=0, stdout=f"{sha}\n", stderr="")
        if argv == ["worktree", "list", "--porcelain"]:
            lines = [
                line
                for path, branch in self.worktrees.items()
                for line in (f"worktree {path}", "HEAD 0000", f"branch refs/heads/{branch}" if branch else "detached")
            ]
            return GitResult(returncode=0, stdout="\n".join(lines) + "\n", stderr="")
        if argv == ["rev-parse", "--show-toplevel"]:
            return GitResult(returncode=0, stdout=f"{self.current}\n", stderr="")
        if argv == ["symbolic-ref", "--quiet", "--short", "HEAD"]:
            return GitResult(returncode=0, stdout=f"{self.worktrees[self.current]}\n", stderr="")
        if argv == ["fetch", "--quiet", "origin"]:
            self.fetched = True
            return ok
        if argv[:2] == ["cat-file", "-e"]:
            return ok if self.fetched else missing
        if argv[:2] == ["merge-base", "--is-ancestor"]:
            return ok if (argv[2], argv[3]) in self.ancestors else missing
        if argv[:2] == ["branch", "--force"]:
            self.branches[argv[2]] = argv[3]
            return ok
        return GitResult(returncode=128, stdout="", stderr=f"fatal: unscripted git {' '.join(argv)}")


@dataclass
class Tokens:
    """A token source that counts its calls and can be told to fail."""

    expires_at: float = NOW + 3600
    fail: bool = False
    calls: int = 0

    def __call__(self) -> InstallationToken:
        """Hand out the token.

        Returns:
            The token.

        Raises:
            TokenMintError: `fail` is set.
        """
        self.calls += 1
        if self.fail:
            msg = "no AWS credentials"
            raise TokenMintError(msg)
        return InstallationToken(token=TOKEN, expires_at=self.expires_at)


@dataclass
class Outcome:
    """One `stack` run's exit code and output."""

    code: int
    stdout: str
    stderr: str


@dataclass
class Harness:
    """Runs `stack` commands against the fakes."""

    github: FakeGitHub = field(default_factory=FakeGitHub)
    git: FakeGit = field(default_factory=FakeGit)
    tokens: Tokens = field(default_factory=Tokens)
    sleeps: list[float] = field(default_factory=list)
    now: float = NOW

    def clock(self) -> float:
        """The fake clock.

        Returns:
            The fake epoch second.
        """
        return self.now

    def sleep(self, seconds: float) -> None:
        """Record a sleep and move the clock on.

        Args:
            seconds: How long to sleep.
        """
        self.sleeps.append(seconds)
        self.now += seconds

    def __call__(self, *argv: str) -> Outcome:
        """Run `webbpulse-gh stack` with `argv`.

        Args:
            *argv: The arguments after `stack`.

        Returns:
            The outcome.
        """
        out, err = io.StringIO(), io.StringIO()
        code = run(
            list(argv),
            token_source=self.tokens,
            http=httpx.Client(transport=httpx.MockTransport(self.github.handler)),
            clock=self.clock,
            stderr=err,
            stdout=out,
            git=self.git,
            sleep=self.sleep,
        )
        outcome = Outcome(code=code, stdout=out.getvalue(), stderr=err.getvalue())
        assert TOKEN not in outcome.stdout
        assert TOKEN not in outcome.stderr
        assert all(TOKEN not in " ".join(call) for call in self.git.calls)
        return outcome


@pytest.fixture
def stack() -> Harness:
    """A fresh harness.

    Returns:
        The harness.
    """
    return Harness()


def test_create_links_pull_requests_bottom_first_with_the_token_in_a_header_only(stack: Harness) -> None:
    """`create` posts the numbers in order and authenticates by header."""
    outcome = stack("create", "21", "22", "23")

    assert outcome.code == EXIT_OK
    [post] = stack.github.calls("POST", "/stacks")
    assert post.body == {"pull_requests": [21, 22, 23]}
    assert post.authorization == f"Bearer {TOKEN}"
    assert "stack #24 onto main (open): #21 open, #22 open, #23 open" in outcome.stdout


def test_create_with_stack_appends_to_the_existing_stack(stack: Harness) -> None:
    """`create --stack` posts to the stack's add endpoint."""
    outcome = stack("create", "--stack", "24", "23")

    assert outcome.code == EXIT_OK
    [post] = stack.github.calls("POST", "/stacks/24/add")
    assert post.body == {"pull_requests": [23]}
    assert not stack.github.calls("POST", "/stacks")


def test_list_prints_each_stack_and_says_when_there_are_none(stack: Harness) -> None:
    """`list` prints one line per stack, and a note when the repository has none."""
    stack.github.merged = {21}
    listed = stack("list")
    stack.github.stacks_listed = []
    empty = stack("list")

    assert listed.code == EXIT_OK
    assert "stack #24 onto main (open): #21 merged, #22 open, #23 open" in listed.stdout
    assert empty.stdout.strip() == f"no stacks in {REPO}"


def test_merge_bottom_uses_the_async_endpoint_then_deletes_the_branch(stack: Harness) -> None:
    """The bottom PR merges by squash through merge-async, is polled to `merged`, then its branch goes."""
    stack.github.runs = {21: [_run(), {"name": "ci", "status": "completed", "conclusion": "success"}]}
    stack.github.statuses = {21: [{"context": "lint", "state": "success"}]}

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_OK, outcome.stderr
    [put] = stack.github.calls("PUT", "/pulls/21/merge-async")
    assert put.body == {"merge_method": "squash", "merge_action": "direct_merge"}
    assert stack.github.calls("GET", f"/pulls/21/merge-async/{UUID}")
    assert stack.sleeps == [MERGE_POLL_SECONDS]
    assert [request.path for request in stack.github.calls("DELETE")] == [f"/git/refs/heads/{BRANCH[21]}"]
    assert not stack.github.calls("PUT", "/merge")
    assert f"deleted branch {BRANCH[21]}" in outcome.stdout


def test_merge_through_merges_the_run_and_deletes_every_merged_branch(stack: Harness) -> None:
    """`--through` merges every open PR up to the named one in one request."""
    stack.github.merged = {21}

    outcome = stack("merge", "--through", "23")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert [request.path for request in stack.github.calls("PUT")] == ["/pulls/23/merge-async"]
    assert [request.path for request in stack.github.calls("DELETE")] == [
        f"/git/refs/heads/{BRANCH[22]}",
        f"/git/refs/heads/{BRANCH[23]}",
    ]


def test_merge_of_a_branch_already_gone_still_succeeds(stack: Harness) -> None:
    """A head branch that no longer exists is reported, not treated as a failure."""
    stack.github.existing_branches = set()

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_OK
    assert f"branch {BRANCH[21]} was already gone" in outcome.stdout


def test_merge_refuses_a_pull_request_above_the_bottom_without_through(stack: Harness) -> None:
    """Naming a non-bottom PR is refused, because it would land the PRs below it."""
    outcome = stack("merge", "22")

    assert outcome.code == EXIT_FAILURE
    assert "#21 is the bottom of stack #24" in outcome.stderr
    assert "--through 22" in outcome.stderr
    assert not stack.github.calls("PUT")
    assert not stack.github.calls("DELETE")


def test_merge_refuses_a_blocked_pull_request(stack: Harness) -> None:
    """A BLOCKED merge state is refused before GitHub is asked to merge."""
    stack.github.states = {21: "blocked"}

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "BLOCKED" in outcome.stderr
    assert not stack.github.calls("PUT")


def test_merge_through_refuses_when_a_lower_pull_request_is_blocked(stack: Harness) -> None:
    """Every PR in the run must be mergeable, not only the named one."""
    stack.github.states = {22: "blocked"}

    outcome = stack("merge", "--through", "23")

    assert outcome.code == EXIT_FAILURE
    assert "#22" in outcome.stderr
    assert not stack.github.calls("PUT")


@pytest.mark.parametrize(
    ("runs", "statuses", "expected"),
    [
        ([{"name": "ci", "status": "completed", "conclusion": "failure"}], [], "check ci concluded failure"),
        ([{"name": "ci", "status": "in_progress", "conclusion": None}], [], "check ci is pending"),
        ([], [{"context": "deploy", "state": "pending"}], "status deploy is pending"),
        ([], [{"context": "deploy", "state": "failure"}], "status deploy is failure"),
    ],
)
def test_merge_refuses_red_or_pending_checks(
    stack: Harness, runs: list[dict[str, object]], statuses: list[dict[str, str]], expected: str
) -> None:
    """A check run or commit status that is not green blocks the merge."""
    stack.github.runs = {21: runs}
    stack.github.statuses = {21: statuses}

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert expected in outcome.stderr
    assert not stack.github.calls("PUT")


def test_merge_accepts_neutral_and_skipped_checks(stack: Harness) -> None:
    """Neutral and skipped conclusions count as green, as the required-check rules do."""
    stack.github.runs = {
        21: [
            _run(),
            {"name": "plan", "status": "completed", "conclusion": "neutral"},
            {"name": "e2e", "status": "completed", "conclusion": "skipped"},
        ]
    }

    assert stack("merge", "21").code == EXIT_OK


def test_merge_refuses_a_draft(stack: Harness) -> None:
    """A draft is never merged."""
    stack.github.drafts = {21}

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "draft" in outcome.stderr
    assert not stack.github.calls("PUT")


def test_merge_reports_a_failed_async_merge_and_deletes_nothing(stack: Harness) -> None:
    """A `failed` async result is a failure, and no branch is deleted."""
    stack.github.merge_answers = [
        (202, {"status": "pending", "details": {"uuid": UUID}}),
        (200, {"status": "failed", "details": {"message": 'Required status check "plan" is expected'}}),
    ]

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "Required status check" in outcome.stderr
    assert not stack.github.calls("DELETE")


def test_merge_reports_an_existing_merge_request(stack: Harness) -> None:
    """A 409 from merge-async says a request already exists."""
    stack.github.merge_answers = [(409, {"message": "exists"})]

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "already exists" in outcome.stderr


def test_merge_refuses_a_pull_request_in_no_stack(stack: Harness) -> None:
    """A PR outside any stack is pointed at the ordinary merge."""
    stack.github.in_stack = False

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "in no stack" in outcome.stderr


@pytest.mark.parametrize("argv", [("merge",), ("merge", "21", "--through", "22"), ("merge", "--bypass")])
def test_merge_needs_exactly_one_target(stack: Harness, argv: tuple[str, ...]) -> None:
    """Merge takes the bottom PR or `--through`, never both or neither, and has no bypass flag."""
    outcome = stack(*argv)

    assert outcome.code == EXIT_USAGE
    assert not stack.github.requests


def test_sync_refuses_a_dirty_worktree_and_never_stashes(stack: Harness) -> None:
    """A worktree with uncommitted changes stops the sync before it fetches or resets anything."""
    stack.git.branches = {BRANCH[22]: OLD[22]}
    stack.git.worktrees = {"/repo": "main", "/wt/beta": BRANCH[22]}
    stack.git.dirty = {"/wt/beta"}

    outcome = stack("sync", "22")

    assert outcome.code == EXIT_FAILURE
    assert "worktree /wt/beta has uncommitted changes" in outcome.stderr
    assert not stack.git.fetched
    assert stack.git.branches == {BRANCH[22]: OLD[22]}
    assert not any("stash" in call for call in stack.git.calls)


def test_sync_refuses_a_dirty_current_worktree(stack: Harness) -> None:
    """The worktree the command runs in must be clean too."""
    stack.git.dirty = {"/repo"}

    outcome = stack("sync", "22")

    assert outcome.code == EXIT_FAILURE
    assert "worktree /repo has uncommitted changes" in outcome.stderr


def test_sync_resets_each_local_branch_to_the_rebased_remote_head(stack: Harness) -> None:
    """Branches in a worktree reset there; others move by `branch --force`; current ones stay put."""
    stack.github.merged = {21}
    stack.git.branches = {BRANCH[22]: OLD[22], BRANCH[23]: OLD[23], "main": "e" * 40}
    stack.git.tracking = {BRANCH[22]: OLD[22], BRANCH[23]: OLD[23]}
    stack.git.worktrees = {"/repo": "main", "/wt/beta": BRANCH[22]}

    outcome = stack("sync", "23")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert stack.git.branches[BRANCH[22]] == SHA[22]
    assert stack.git.branches[BRANCH[23]] == SHA[23]
    assert ["-C", "/wt/beta", "reset", "--quiet", "--hard", SHA[22]] in stack.git.calls
    assert ["branch", "--force", BRANCH[23], SHA[23]] in stack.git.calls
    assert not any("stash" in call for call in stack.git.calls)


def test_sync_fast_forwards_a_branch_behind_its_remote(stack: Harness) -> None:
    """A local branch that is an ancestor of the new head is safe to move."""
    stack.git.branches = {BRANCH[21]: OLD[21]}
    stack.git.ancestors = {(OLD[21], SHA[21])}

    outcome = stack("sync", "21")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert stack.git.branches[BRANCH[21]] == SHA[21]


def test_sync_refuses_a_branch_with_unpushed_commits(stack: Harness) -> None:
    """A local branch on neither its old nor its new remote commit keeps its work."""
    stack.git.branches = {BRANCH[22]: "9" * 40}
    stack.git.tracking = {BRANCH[22]: OLD[22]}

    outcome = stack("sync", "22")

    assert outcome.code == EXIT_FAILURE
    assert "not on origin" in outcome.stderr
    assert stack.git.branches[BRANCH[22]] == "9" * 40


def test_sync_finds_the_stack_from_the_current_branch(stack: Harness) -> None:
    """With no PR named, the current branch's open PR picks the stack."""
    stack.git.worktrees = {"/repo": BRANCH[22]}
    stack.git.branches = {BRANCH[22]: SHA[22]}

    outcome = stack("sync")

    assert outcome.code == EXIT_OK, outcome.stderr
    [lookup] = stack.github.calls("GET", "/pulls")
    assert lookup.params["head"] == f"WebbPulse:{BRANCH[22]}"
    assert "is up to date" in outcome.stdout


def test_repository_comes_from_an_https_origin(stack: Harness) -> None:
    """An https origin URL names the repository."""
    stack.git.origin = f"https://github.com/{REPO}"

    assert stack("list").code == EXIT_OK
    assert stack.github.requests[0].path == "/stacks"


def test_an_origin_with_credentials_is_refused_without_echoing_it(stack: Harness) -> None:
    """A non-plain origin URL is refused, and the URL, which may hold a credential, is not printed."""
    stack.git.origin = "https://x-access-token:hunter2@github.com/WebbPulse/demo.git"

    outcome = stack("list")

    assert outcome.code == EXIT_FAILURE
    assert "hunter2" not in outcome.stderr
    assert "--repo" in outcome.stderr
    assert not stack.github.requests


def test_a_malformed_repo_flag_is_refused(stack: Harness) -> None:
    """`--repo` must be OWNER/NAME."""
    outcome = stack("list", "--repo", "not-a-repo")

    assert outcome.code == EXIT_FAILURE
    assert not stack.github.requests


def test_a_token_failure_is_reported_without_calling_github(stack: Harness) -> None:
    """When no token can be had, the command fails before any request."""
    stack.tokens.fail = True

    outcome = stack("list")

    assert outcome.code == EXIT_FAILURE
    assert "no AWS credentials" in outcome.stderr
    assert not stack.github.requests


def test_the_token_is_reused_while_it_has_time_left(stack: Harness) -> None:
    """One token serves every request of a command while it is far from expiry."""
    stack.github.merged = {21}

    assert stack("merge", "--through", "23").code == EXIT_OK
    assert stack.tokens.calls == 1
    assert len(stack.github.requests) > 1


def test_a_token_near_expiry_is_replaced_before_each_request(stack: Harness) -> None:
    """A token inside the refresh margin is never sent; a fresh one is obtained instead."""
    stack.tokens.expires_at = NOW + 10

    assert stack("merge", "21").code == EXIT_OK
    assert stack.tokens.calls == len(stack.github.requests)


def _rule(*contexts: tuple[str, int | None]) -> dict[str, object]:
    """A `required_status_checks` rule as `GET /rules/branches` describes it.

    Args:
        *contexts: Each required context and its integration id.

    Returns:
        The rule JSON.
    """
    checks: list[dict[str, object]] = [
        {"context": context} if integration is None else {"context": context, "integration_id": integration}
        for context, integration in contexts
    ]
    return {
        "type": "required_status_checks",
        "ruleset_id": 1,
        "parameters": {"strict_required_status_checks_policy": False, "required_status_checks": checks},
    }


def _run(
    name: str = "all-checks-passed",
    *,
    run_id: int = 1,
    status: str = "completed",
    conclusion: str | None = "success",
    started_at: str = BEFORE_MERGE,
    completed_at: str | None = BEFORE_MERGE,
    app: int = CI_APP,
) -> dict[str, object]:
    """A check run as the check-runs endpoint describes it.

    Args:
        name: The check name.
        run_id: The check run id.
        status: The run status.
        conclusion: The run conclusion.
        started_at: When it started.
        completed_at: When it completed.
        app: The id of the App that reported it.

    Returns:
        The check run JSON.
    """
    return {
        "id": run_id,
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "started_at": started_at,
        "completed_at": completed_at,
        "app": {"id": app},
    }


def test_merge_verifies_required_checks_green_at_merge_and_prints_the_verdict(stack: Harness) -> None:
    """After merging, the required context is read from the base's rules and proven green before merged_at."""
    stack.github.required = [{"type": "deletion"}, _rule(("all-checks-passed", CI_APP))]
    stack.github.runs = {21: [_run()]}

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_OK, outcome.stderr
    [put] = stack.github.calls("PUT", "/pulls/21/merge-async")
    assert isinstance(put.body, dict)
    assert "bypass_rules" not in put.body
    assert stack.github.calls("GET", "/rules/branches/main")
    assert "verified: checks 1/1 green at merge, bypass_rules=false (#21 as eeeeeeeeeeee onto main, no rule suite)" in (
        outcome.stdout
    )


def test_merge_through_verifies_every_merged_pull_request(stack: Harness) -> None:
    """Each pull request in a `--through` run gets its own verdict."""
    stack.github.required = [_rule(("all-checks-passed", CI_APP))]
    stack.github.runs = {21: [_run()], 22: [_run()]}

    outcome = stack("merge", "--through", "22")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert outcome.stdout.count("verified: checks 1/1 green at merge, bypass_rules=false") == 2
    assert "#22 as ffffffffffff" in outcome.stdout


def test_merge_fails_when_a_required_context_has_no_result(stack: Harness) -> None:
    """A required context with no check run lets GitHub merge nothing green; the verdict fails and names it."""
    stack.github.runs = {}

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "merge verification failed: #21: required check all-checks-passed has no result" in outcome.stderr
    assert "verified:" not in outcome.stdout


def test_merge_fails_when_the_required_check_completed_after_the_merge(stack: Harness) -> None:
    """A required check that was still running at merge time fails the verdict."""
    stack.github.required = [_rule(("all-checks-passed", CI_APP))]
    stack.github.runs = {21: [_run(completed_at=AFTER_MERGE)]}

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert f"required check all-checks-passed completed after the merge, at {AFTER_MERGE}" in outcome.stderr


def test_merge_fails_when_the_request_set_bypass_rules(stack: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    """A merge body that carried bypass_rules true never verifies."""
    monkeypatch.setattr(
        gh_stack, "MERGE_BODY", {"merge_method": "squash", "merge_action": "direct_merge", "bypass_rules": True}
    )

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "the merge request set bypass_rules" in outcome.stderr


@pytest.mark.parametrize(
    ("runs", "expected"),
    [
        ([_run(conclusion="failure")], "required check all-checks-passed concluded failure"),
        ([_run(status="in_progress", conclusion=None, completed_at=None)], "all-checks-passed is still pending"),
        ([], "required check all-checks-passed has no result on aaaaaaaaaaaa"),
        ([_run(completed_at=AFTER_MERGE)], "all-checks-passed completed after the merge"),
        ([_run(started_at=AFTER_MERGE, completed_at=AFTER_MERGE)], "all-checks-passed only started after the merge"),
        ([_run(app=999)], "required check all-checks-passed has no result"),
        ([_run(conclusion="failure"), _run(run_id=2)], None),
        ([_run(run_id=2, conclusion="failure"), _run(run_id=1)], "concluded failure"),
        ([_run(conclusion="skipped")], None),
    ],
)
def test_verify_judges_the_latest_required_run_started_before_the_merge(
    stack: Harness, runs: list[dict[str, object]], expected: str | None
) -> None:
    """Red, pending, missing, late and wrong-App results fail; the latest run before merge decides."""
    stack.github.merged = {21}
    stack.github.merged_at = {21: MERGED_AT}
    stack.github.required = [_rule(("all-checks-passed", CI_APP))]
    stack.github.runs = {21: runs}

    outcome = stack("verify", "21")

    if expected is None:
        assert outcome.code == EXIT_OK, outcome.stderr
        assert "verified: checks 1/1 green at merge, bypass_rules=not recorded (#21" in outcome.stdout
    else:
        assert outcome.code == EXIT_FAILURE
        assert expected in outcome.stderr
    assert not stack.github.calls("PUT")
    assert not stack.github.calls("DELETE")


@pytest.mark.parametrize(
    ("state", "updated_at", "code"),
    [
        ("success", BEFORE_MERGE, EXIT_OK),
        ("pending", BEFORE_MERGE, EXIT_FAILURE),
        ("success", AFTER_MERGE, EXIT_FAILURE),
    ],
)
def test_verify_accepts_a_commit_status_only_for_a_context_with_no_integration(
    stack: Harness, state: str, updated_at: str, code: int
) -> None:
    """A required context with no integration id may be satisfied by a commit status reported before merge."""
    stack.github.merged_at = {21: MERGED_AT}
    stack.github.required = [_rule(("deploy", None))]
    stack.github.statuses = {21: [{"context": "deploy", "state": state, "updated_at": updated_at}]}

    assert stack("verify", "21").code == code


def test_verify_counts_each_required_context_and_names_the_failing_one(stack: Harness) -> None:
    """Every required context is checked, and the failure names the one that was not green."""
    stack.github.merged_at = {21: MERGED_AT}
    stack.github.required = [_rule(("all-checks-passed", CI_APP)), _rule(("plan", None))]
    stack.github.runs = {21: [_run(), _run("plan", run_id=2, conclusion="failure")]}

    outcome = stack("verify", "21")

    assert outcome.code == EXIT_FAILURE
    assert "#21: required check plan concluded failure" in outcome.stderr
    assert "all-checks-passed" not in outcome.stderr


@pytest.mark.parametrize(("result", "code"), [("pass", EXIT_OK), ("fail", EXIT_FAILURE), ("bypass", EXIT_FAILURE)])
def test_verify_requires_a_present_rule_suite_entry_to_pass(stack: Harness, result: str, code: int) -> None:
    """A rule-suite entry for the merge commit must say pass; other entries are ignored."""
    stack.github.merged_at = {21: MERGED_AT}
    stack.github.required = [_rule(("all-checks-passed", CI_APP))]
    stack.github.runs = {21: [_run()]}
    stack.github.rule_suites = [
        {"after_sha": "0" * 40, "result": "fail"},
        {"after_sha": MERGE_SHA[21], "result": result},
    ]

    outcome = stack("verify", "21")

    assert outcome.code == code
    [lookup] = stack.github.calls("GET", "/rulesets/rule-suites")
    assert lookup.params["ref"] == "main"
    assert lookup.params["time_period"] == "hour"
    if code == EXIT_OK:
        assert "(#21 as eeeeeeeeeeee onto main, rule suite pass)" in outcome.stdout
    else:
        assert f"the rule suite for eeeeeeeeeeee says {result}" in outcome.stderr


def test_verify_skips_the_rule_suite_lookup_for_a_merge_older_than_a_month(stack: Harness) -> None:
    """GitHub keeps rule suites for a month at most, so an older merge rests on its checks alone."""
    stack.github.merged_at = {21: "2026-11-01T00:00:00Z"}
    stack.github.runs = {21: [_run(started_at="2026-10-31T23:50:00Z", completed_at="2026-10-31T23:58:00Z")]}

    outcome = stack("verify", "21")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert not stack.github.calls("GET", "/rulesets/rule-suites")
    assert "checks 1/1" in outcome.stdout


def test_verify_refuses_a_pull_request_that_is_not_merged(stack: Harness) -> None:
    """An open pull request has no merge to verify."""
    outcome = stack("verify", "21")

    assert outcome.code == EXIT_FAILURE
    assert "#21: GitHub does not say it merged" in outcome.stderr


def test_verify_reads_the_rules_of_the_named_base(stack: Harness) -> None:
    """`--base` reads another branch's rules, for a pull request whose base was a stack branch."""
    stack.github.merged_at = {21: MERGED_AT}

    stack("verify", "21", "--base", "staging")

    assert stack.github.calls("GET", "/rules/branches/staging")
    assert not stack.github.calls("GET", "/rules/branches/main")


def test_verify_defaults_to_the_stack_base_over_the_pull_requests_own_base(stack: Harness) -> None:
    """A stacked PR whose own base was the branch below it is verified against the stack's bottom target."""
    stack.github.merged_at = {22: MERGED_AT}
    stack.github.bases = {22: BRANCH[21]}

    outcome = stack("verify", "22")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert stack.github.calls("GET", "/rules/branches/main")
    assert not stack.github.calls("GET", f"/rules/branches/{BRANCH[21]}")
    assert "(#22 as ffffffffffff onto main," in outcome.stdout


def test_verify_outside_a_stack_uses_the_pull_requests_own_base(stack: Harness) -> None:
    """A PR in no stack is verified against the branch it merged into, which must have required checks."""
    stack.github.in_stack = False
    stack.github.merged_at = {21: MERGED_AT}
    stack.github.bases = {21: "release"}

    outcome = stack("verify", "21")

    assert outcome.code == EXIT_FAILURE
    assert "#21: base release has no required status checks" in outcome.stderr


def test_a_base_with_no_required_checks_fails_verification() -> None:
    """Zero required contexts prove nothing, so verify exits non-zero naming the base."""
    stack = Harness()
    stack.github.merged_at = {21: MERGED_AT}
    stack.github.required = []

    outcome = stack("verify", "21")

    assert outcome.code == EXIT_FAILURE
    assert "#21: base main has no required status checks" in outcome.stderr
    assert "--allow-unprotected" in outcome.stderr
    assert "verified:" not in outcome.stdout


@pytest.mark.parametrize("command", [("merge", "21"), ("merge", "--through", "22")])
def test_merge_refuses_an_unprotected_base_before_any_merge_request(stack: Harness, command: tuple[str, ...]) -> None:
    """A base with no required checks is refused before the merge request, so nothing merges or is deleted."""
    stack.github.required = []

    outcome = stack(*command)

    assert outcome.code == EXIT_FAILURE
    assert "base main has no required status checks" in outcome.stderr
    assert "--allow-unprotected" in outcome.stderr
    assert stack.github.calls("GET", "/rules/branches/main")
    assert not stack.github.calls("PUT")
    assert not stack.github.calls("DELETE")
    assert not stack.github.merged
    assert "merging" not in outcome.stdout


def test_merge_reads_the_base_rules_before_the_merge_request(stack: Harness) -> None:
    """A protected base proceeds, and its rules were read before the merge request went out."""
    outcome = stack("merge", "21")

    assert outcome.code == EXIT_OK, outcome.stderr
    paths = [f"{request.method} {request.path}" for request in stack.github.requests]
    assert paths.index("GET /rules/branches/main") < paths.index("PUT /pulls/21/merge-async")
    assert "verified: checks 1/1 green at merge, bypass_rules=false (#21 as eeeeeeeeeeee onto main" in outcome.stdout


def test_merge_outside_the_stack_base_guards_the_bottom_pull_requests_base(stack: Harness) -> None:
    """When GitHub names no stack base, the guard reads the rules of the bottom pull request's own base."""
    stack.github.bases = {21: "release"}
    stack.github.stack_base = None

    outcome = stack("merge", "21")

    assert outcome.code == EXIT_FAILURE
    assert "base release has no required status checks" in outcome.stderr
    assert not stack.github.calls("PUT")


@pytest.mark.parametrize("command", [("verify", "21"), ("merge", "21")])
def test_allow_unprotected_accepts_a_base_with_no_required_checks_and_says_so(
    stack: Harness, command: tuple[str, ...]
) -> None:
    """`--allow-unprotected` lets a 0/0 verdict pass, and the verdict line says it was allowed."""
    if command[0] == "verify":
        stack.github.merged_at = {21: MERGED_AT}
    stack.github.required = []

    outcome = stack(*command, "--allow-unprotected")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert "verified: checks 0/0 green at merge" in outcome.stdout
    assert "main has no required checks: allowed by --allow-unprotected" in outcome.stdout
    if command[0] == "merge":
        assert [request.path for request in stack.github.calls("PUT")] == ["/pulls/21/merge-async"]
        assert f"deleted branch {BRANCH[21]}" in outcome.stdout


def test_verify_takes_the_stack_base_from_the_pull_requests_own_stack_field(stack: Harness) -> None:
    """A pull request whose `stack` field names the stack's base is verified against it without a stack lookup."""
    stack.github.merged_at = {22: MERGED_AT}
    stack.github.bases = {22: BRANCH[21]}
    stack.github.pull_stacks = {22: {"base": {"ref": "main"}, "position": 2, "size": 3}}

    outcome = stack("verify", "22")

    assert outcome.code == EXIT_OK, outcome.stderr
    assert not stack.github.calls("GET", "/stacks")
    assert stack.github.calls("GET", "/rules/branches/main")
    assert "(#22 as ffffffffffff onto main," in outcome.stdout


def test_verify_needs_a_pull_request(stack: Harness) -> None:
    """`verify` with no pull request is a usage error that calls nothing."""
    outcome = stack("verify")

    assert outcome.code == EXIT_USAGE
    assert not stack.github.requests


@dataclass
class Dispatch:
    """A recorded stand-in for `gh_stack.run`."""

    calls: list[tuple[list[str], TokenSource]] = field(default_factory=list)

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
        """Record the dispatch.

        Args:
            argv: The arguments after `stack`.
            token_source: The token source.
            http: The GitHub client.
            clock: The clock.
            stderr: Where diagnostics go.

        Returns:
            `EXIT_OK`.
        """
        self.calls.append((list(argv), token_source))
        return EXIT_OK


@dataclass
class Keyring:
    """An in-memory keyring already holding a cached App token."""

    entries: dict[tuple[str, str], str] = field(
        default_factory=lambda: {
            (KEYRING_SERVICE, "WebbPulse"): json.dumps({"token": TOKEN, "expires_at": NOW + 3600}),
        }
    )

    def get_password(self, service_name: str, username: str) -> str | None:
        """The stored entry, or None.

        Args:
            service_name: The keyring service.
            username: The entry name.

        Returns:
            The stored text, or None.
        """
        return self.entries.get((service_name, username))

    def set_password(self, service_name: str, username: str, password: str) -> None:
        """Store an entry.

        Args:
            service_name: The keyring service.
            username: The entry name.
            password: The text to store.
        """
        self.entries[(service_name, username)] = password

    def delete_password(self, service_name: str, username: str) -> None:
        """Remove an entry.

        Args:
            service_name: The keyring service.
            username: The entry name.
        """
        self.entries.pop((service_name, username), None)


def _never_exec(args: list[str], env: Mapping[str, str], /) -> int:
    """Fail the test if `gh` would run.

    Args:
        args: Its argv.
        env: Its environment.

    Raises:
        AssertionError: Always.
    """
    msg = f"gh must not run: {args}"
    raise AssertionError(msg)


def test_webbpulse_gh_runs_its_own_stack_command_without_gh() -> None:
    """`webbpulse-gh stack ...` is handled in-process, needs no `gh` on PATH, and never execs."""
    dispatch = Dispatch()
    err = io.StringIO()

    code = main(
        ["stack", "merge", "21"],
        environ={},
        stderr=err,
        keyring_backend=Keyring(),
        clock=lambda: NOW,
        execute=_never_exec,
        which=lambda _cmd: None,
        stack=dispatch,
    )

    assert code == EXIT_OK, err.getvalue()
    [(argv, token_source)] = dispatch.calls
    assert argv == ["merge", "21"]
    assert token_source().token == TOKEN


def test_webbpulse_gh_stack_end_to_end_sends_the_token_only_as_a_header(stack: Harness) -> None:
    """Through `main`, the real stack command authenticates by header and prints no token."""
    out_err = io.StringIO()

    code = main(
        ["stack", "list", "--repo", REPO],
        environ={},
        stderr=out_err,
        http=httpx.Client(transport=httpx.MockTransport(stack.github.handler)),
        keyring_backend=Keyring(),
        clock=lambda: NOW,
        execute=_never_exec,
        which=lambda _cmd: None,
    )

    assert code == EXIT_OK, out_err.getvalue()
    assert stack.github.requests[0].authorization == f"Bearer {TOKEN}"
    assert TOKEN not in out_err.getvalue()


@pytest.mark.parametrize(
    "argv",
    [
        ["extension", "exec", "stack", "merge", "21"],
        ["ext", "exec", "stack"],
        ["extension", "install", "github/gh-stack"],
        ["gh-stack", "merge"],
        ["--repo", "WebbPulse/demo", "stack", "merge", "21"],
    ],
)
def test_the_gh_stack_extension_is_still_refused(argv: list[str]) -> None:
    """Every route to the `gh stack` extension is refused before any token or command runs."""
    dispatch = Dispatch()
    err = io.StringIO()

    code = main(
        argv,
        environ={},
        stderr=err,
        keyring_backend=Keyring(),
        clock=lambda: NOW,
        execute=_never_exec,
        which=lambda _cmd: "/opt/bin/gh",
        stack=dispatch,
    )

    assert code == EXIT_FAILURE
    assert "refusing gh" in err.getvalue()
    assert not dispatch.calls


def test_refusal_still_refuses_stack_as_a_gh_command() -> None:
    """`stack` is never a `gh` command the wrapper would pass through."""
    assert gh_refusal(["stack", "list"]) is not None
