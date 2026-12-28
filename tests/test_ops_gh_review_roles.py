"""Tests for role approvals and `webbpulse-gh-review-verify`, in `webbpulse.ops.gh_review_roles`.

GitHub is an `httpx.MockTransport`, and the Agent App token comes from an in-memory keyring.
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from webbpulse.integrations.github import PullRequestReview, PullRequestReviewUser
from webbpulse.ops.gh_review_roles import (
    CUTOVER,
    EXIT_NOT_APPROVED,
    REVIEWER_APP_LOGIN,
    is_role_approval,
    main,
)
from webbpulse.ops.gh_token import EXIT_FAILURE, EXIT_OK, EXIT_USAGE, KEYRING_SERVICE

NOW = 1_800_000_000.0
TOKEN = "ghs_agentTOKEN0123456789"
REPO = "WebbPulse/webbpulse-python"
NUMBER = 395
HEAD = "a" * 40
OTHER = "b" * 40
BEFORE = CUTOVER - timedelta(hours=2)
AFTER = CUTOVER + timedelta(hours=2)
TRAILERS = f"Review-Role: sec\nReviewed-Head: {HEAD}"
MARKED = f"SEC review: APPROVE at {HEAD}\n\n---\nReviewed by agent `a1`.\n\n{TRAILERS}"
LEGACY = f"SEC review: APPROVE at {HEAD}\n\nNo findings.\n\n---\nReviewed by agent `a1`."


def _review(
    body: str = MARKED,
    *,
    state: str = "APPROVED",
    at: datetime = AFTER,
    commit: str = HEAD,
    login: str = REVIEWER_APP_LOGIN,
) -> PullRequestReview:
    """One review as GitHub's REST API answers it.

    Args:
        body: The review text.
        state: The review state.
        at: When it was submitted.
        commit: The commit it is on.
        login: The reviewer's login.

    Returns:
        The review.
    """
    return PullRequestReview(
        user=PullRequestReviewUser(login=login),
        body=body,
        state=state,
        commit_id=commit,
        submitted_at=at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _approved(*reviews: PullRequestReview) -> bool:
    """Whether the reviews hold a security approval at `HEAD`.

    Args:
        *reviews: The pull request's reviews.

    Returns:
        The verifier's answer.
    """
    return is_role_approval(reviews, role="sec", head_sha=HEAD)


def test_a_marked_approval_at_the_head_counts() -> None:
    """An approval with both trailers at the head is a role approval."""
    assert _approved(_review())


@pytest.mark.parametrize(
    "review",
    [
        pytest.param(_review("SEC-relevant change looks fine to PLAT."), id="another area's body starting with SEC"),
        pytest.param(_review(f"SEC review: APPROVE at {HEAD}"), id="unmarked, submitted after the cutover"),
        pytest.param(_review(LEGACY, at=CUTOVER), id="unmarked, submitted at the cutover"),
        pytest.param(_review(commit=OTHER), id="on another commit"),
        pytest.param(
            _review(f"ok\n\nReview-Role: sec\nReviewed-Head: {OTHER}"), id="rebased, trailer names the old head"
        ),
        pytest.param(_review(login="webbpulse-agent[bot]"), id="another account"),
        pytest.param(_review(f"{MARKED}\nReview-Role: sec"), id="duplicate role trailer"),
        pytest.param(_review(f"{MARKED}\nReviewed-Head: {HEAD}"), id="duplicate head trailer"),
        pytest.param(_review(f"{MARKED}\nReview-Role: plat"), id="second trailer names another role"),
        pytest.param(_review(f"ok\n\nReview-Role: plat\nReviewed-Head: {HEAD}"), id="another role"),
        pytest.param(_review("ok\n\nReview-Role: sec"), id="no head trailer"),
        pytest.param(_review(f"{LEGACY}\n\nReview-Role: plat", at=BEFORE), id="legacy line with another role"),
        pytest.param(_review(LEGACY.replace(HEAD, OTHER), at=BEFORE), id="rebased, legacy line names the old head"),
        pytest.param(_review(f"SEC review: APPROVE at {HEAD} (scope: ci.yml)", at=BEFORE), id="legacy line has more"),
        pytest.param(_review(LEGACY, at=BEFORE, commit=OTHER), id="legacy approval on another commit"),
        pytest.param(_review(state="COMMENTED"), id="a comment"),
    ],
)
def test_a_review_that_is_not_the_roles_approval_does_not_count(review: PullRequestReview) -> None:
    """Anything short of an exact, current role approval is no approval.

    Args:
        review: The only review on the pull request.
    """
    assert not _approved(review)


def test_no_reviews_are_no_approval() -> None:
    """An unreviewed pull request has no role approval."""
    assert not _approved()


def test_a_marked_approval_without_a_submission_time_does_not_count() -> None:
    """A role review that cannot be ordered is never an approval."""
    review = _review()
    review["submitted_at"] = None
    assert not _approved(review)


def test_a_legacy_approval_from_before_the_cutover_counts() -> None:
    """An approval in the old form stands, whatever other accounts say later."""
    assert _approved(_review(LEGACY, at=BEFORE), _review("Looks fine.", at=AFTER, login="someone"))


@pytest.mark.parametrize("state", ["CHANGES_REQUESTED", "DISMISSED"])
@pytest.mark.parametrize("body", [MARKED, "SEC review: REQUEST CHANGES, see below", "\n> **sec review** blocked"])
@pytest.mark.parametrize("approval", [_review(LEGACY, at=BEFORE), _review(at=BEFORE)])
@pytest.mark.parametrize("delay", [timedelta(minutes=5), timedelta(hours=5)])
def test_a_later_rejection_or_dismissal_voids_an_approval(
    state: str, body: str, approval: PullRequestReview, delay: timedelta
) -> None:
    """A later security rejection at the head wins, marked or not, on either side of the cutover.

    Args:
        state: The later review's state.
        body: The later review's text.
        approval: The earlier approval.
        delay: How long after the approval the later review came.
    """
    voiding = _review(body, state=state, at=BEFORE + delay)
    assert not _approved(approval, voiding)
    assert not _approved(voiding, approval)


@pytest.mark.parametrize("state", ["CHANGES_REQUESTED", "DISMISSED"])
@pytest.mark.parametrize(
    "body",
    [
        f"SEC review: REQUEST CHANGES at {OTHER}",
        f"SEC review: blocked\n\nReview-Role: sec\nReviewed-Head: {OTHER}",
        f"This leaks a token.\n\nReview-Role: sec\nReviewed-Head: {OTHER}",
    ],
)
def test_a_rejection_moved_to_the_head_by_a_rebase_still_voids(state: str, body: str) -> None:
    """A rejection needs only its `commit_id` at the head, even when its body names an older commit.

    Args:
        state: The rejection's state.
        body: The rejection's text.
    """
    assert not _approved(_review(at=BEFORE), _review(body, state=state, at=AFTER))


def test_a_rejection_of_another_commit_does_not_void_an_approval() -> None:
    """Requested changes at a different commit say nothing about the head."""
    rejection = _review(
        f"SEC review: REQUEST CHANGES at {OTHER}",
        state="CHANGES_REQUESTED",
        at=BEFORE + timedelta(minutes=5),
        commit=OTHER,
    )
    assert _approved(_review(LEGACY, at=BEFORE), rejection)


def test_an_approval_after_a_rejection_counts() -> None:
    """The latest role review decides, so a re-review clears requested changes."""
    assert _approved(_review(state="CHANGES_REQUESTED", at=BEFORE), _review(at=AFTER))


def test_another_areas_rejection_does_not_void_a_security_approval() -> None:
    """A rejection that does not speak for security leaves the security approval alone."""
    assert _approved(_review(at=BEFORE), _review("PLAT: rename this.", state="CHANGES_REQUESTED", at=AFTER))


@dataclass
class Keyring:
    """An in-memory keyring already holding a cached Agent App token."""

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


@dataclass
class GitHub:
    """A scripted GitHub that answers one pull request and its reviews, `per_page` at a time."""

    reviews: list[PullRequestReview] = field(default_factory=list)
    head: str = HEAD
    broken_page: int | None = None
    broken: Callable[[], httpx.Response] = lambda: httpx.Response(404, json={"message": "Not Found"})
    requests: list[httpx.Request] = field(default_factory=list)

    def handler(self, request: httpx.Request) -> httpx.Response:
        """Answer the pull request read and the review listing.

        Args:
            request: The request GitHub received.

        Returns:
            The scripted response.
        """
        self.requests.append(request)
        path = f"/repos/{REPO}/pulls/{NUMBER}"
        if request.method == "GET" and request.url.path == path:
            return httpx.Response(200, json={"number": NUMBER, "state": "open", "head": {"sha": self.head}})
        if request.method == "GET" and request.url.path == f"{path}/reviews":
            page, size = int(request.url.params["page"]), int(request.url.params["per_page"])
            if page == self.broken_page:
                return self.broken()
            return httpx.Response(200, json=self.reviews[(page - 1) * size : page * size])
        return httpx.Response(500, json={"message": "unscripted"})


def _verify(github: GitHub, *argv: str) -> tuple[int, str, str]:
    """Run `webbpulse-gh-review-verify` against the scripted GitHub.

    Args:
        github: The scripted GitHub.
        *argv: The arguments, defaulting to a check of `HEAD`.

    Returns:
        The exit code, stdout and stderr.
    """
    out, err = io.StringIO(), io.StringIO()
    code = main(
        list(argv) or [str(NUMBER), "-R", REPO, "--role", "sec", "--commit", HEAD],
        environ={},
        stdout=out,
        stderr=err,
        http=httpx.Client(transport=httpx.MockTransport(github.handler)),
        keyring_backend=Keyring(),
        clock=lambda: NOW,
        sleep=lambda _: None,
    )
    assert TOKEN not in out.getvalue() + err.getvalue()
    return code, out.getvalue(), err.getvalue()


def test_verify_succeeds_on_an_approval_at_the_head_with_the_agent_token() -> None:
    """A role approval at the head exits 0, read with the Agent App's cached token."""
    github = GitHub(reviews=[_review()])
    code, out, err = _verify(github)
    assert code == EXIT_OK, err
    assert "current sec approval" in out
    assert {request.headers["Authorization"] for request in github.requests} == {f"Bearer {TOKEN}"}


def test_a_legacy_approval_may_name_the_pull_request_it_is_stacked_on() -> None:
    """The stack note is accepted with the full head sha, and with nothing less."""
    line = f"SEC review: APPROVE at {HEAD} (stacked on #120)"
    assert _approved(_review(f"{line}\n\nNo findings.", at=BEFORE))
    assert not _approved(_review(line.replace(HEAD, OTHER), at=BEFORE))
    assert not _approved(_review(line.replace(HEAD, HEAD[:12]), at=BEFORE))
    assert not _approved(_review(f"{line} (scope: ci.yml)", at=BEFORE))


def test_verify_after_the_cutover_accepts_a_legacy_approval_submitted_before_it() -> None:
    """The submission time decides, not the time of the check."""
    assert CUTOVER.timestamp() < NOW
    code, _, err = _verify(GitHub(reviews=[_review(LEGACY, at=BEFORE)]))
    assert code == EXIT_OK, err


def test_verify_reads_every_page() -> None:
    """An approval on the third page is found, and a rejection after it is too."""
    filler = [_review("Looks fine.", login="someone")] * 230
    github = GitHub(reviews=[*filler, _review(at=BEFORE)])
    assert _verify(github)[0] == EXIT_OK
    github.reviews.append(_review(state="CHANGES_REQUESTED", at=AFTER))
    assert _verify(github)[0] == EXIT_NOT_APPROVED


def test_verify_refuses_without_an_approval() -> None:
    """No role approval exits non-zero with one line saying so."""
    code, out, err = _verify(GitHub(reviews=[_review("SEC-relevant, PLAT approves.")]))
    assert code == EXIT_NOT_APPROVED
    assert out == ""
    assert len(err.splitlines()) == 1
    assert "no current sec approval" in err


@pytest.mark.parametrize("agent", ["a1", "someone-else", ""])
def test_verify_ignores_the_agent_id(agent: str) -> None:
    """The calling agent's id neither grants nor withholds an approval.

    Args:
        agent: The id passed.
    """
    argv = [str(NUMBER), "-R", REPO, "--role", "sec", "--commit", HEAD, "--agent-id", agent]
    assert _verify(GitHub(reviews=[_review()]), *argv)[0] == EXIT_OK
    assert _verify(GitHub(), *argv)[0] == EXIT_NOT_APPROVED


def test_verify_refuses_a_commit_that_is_not_the_head() -> None:
    """An approval at a commit the pull request has moved past is not enough."""
    code, _, err = _verify(GitHub(reviews=[_review()], head=OTHER))
    assert code == EXIT_NOT_APPROVED
    assert len(err.splitlines()) == 1
    assert "is not the head" in err


@pytest.mark.parametrize(
    "broken",
    [
        pytest.param(lambda: httpx.Response(404, json={"message": "Not Found"}), id="not found"),
        pytest.param(lambda: httpx.Response(403, json={"message": "Forbidden"}), id="forbidden"),
        pytest.param(lambda: httpx.Response(502), id="unavailable"),
        pytest.param(lambda: httpx.Response(200, json={"message": "odd"}), id="not a list"),
        pytest.param(lambda: httpx.Response(200, json=["odd"]), id="not a review"),
        pytest.param(lambda: httpx.Response(200, json=[{"state": "APPROVED", "user": {}}]), id="malformed user"),
        pytest.param(lambda: httpx.Response(200, content=b"<html>"), id="not JSON"),
        pytest.param(lambda: httpx.Response(200), id="empty"),
    ],
)
@pytest.mark.parametrize("page", [1, 2])
def test_verify_fails_when_any_page_cannot_be_read(broken: Callable[[], httpx.Response], page: int) -> None:
    """A page that is refused or malformed fails the check, even after an approval was read.

    Args:
        broken: Builds the bad answer.
        page: The page it answers.
    """
    code, out, err = _verify(GitHub(reviews=[_review()] * 100, broken_page=page, broken=broken))
    assert code == EXIT_FAILURE
    assert out == ""
    assert len(err.splitlines()) == 1
    assert "could not verify" in err


def test_verify_fails_when_the_reviews_do_not_end() -> None:
    """A listing longer than the page limit fails rather than being judged in part."""
    code, _, err = _verify(GitHub(reviews=[_review()] * 1000))
    assert code == EXIT_FAILURE
    assert "do not end within" in err


@pytest.mark.parametrize(
    "argv",
    [
        [str(NUMBER), "-R", REPO, "--role", "plat", "--commit", HEAD],
        [str(NUMBER), "-R", REPO, "--role", "sec", "--commit", HEAD[:12]],
        [str(NUMBER), "-R", REPO, "--role", "sec"],
    ],
)
def test_verify_rejects_bad_arguments_without_calling_github(argv: list[str]) -> None:
    """An unknown role, a short sha or a missing commit is a usage error.

    Args:
        argv: The arguments.
    """
    github = GitHub()
    assert _verify(github, *argv)[0] == EXIT_USAGE
    assert github.requests == []
