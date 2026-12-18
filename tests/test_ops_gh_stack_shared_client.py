"""`webbpulse-gh stack` reads stacks and pull requests through the shared GitHub client (PLAT-704)."""

from __future__ import annotations

import io
from collections.abc import Sequence

import httpx
import pytest

from webbpulse.integrations.github import InstallationToken
from webbpulse.ops.gh_stack import GitResult, run
from webbpulse.ops.gh_token import EXIT_FAILURE, EXIT_OK

TOKEN = "ghs_sharedTOKEN0123456789"
REPO = "WebbPulse/demo"


def _git(args: Sequence[str], /) -> GitResult:
    """Answer the origin lookup only.

    Args:
        args: The arguments after `git`.

    Returns:
        The origin URL, or a failure for anything else.
    """
    if list(args) == ["remote", "get-url", "origin"]:
        return GitResult(returncode=0, stdout=f"git@github.com:{REPO}.git\n", stderr="")
    return GitResult(returncode=128, stdout="", stderr="unscripted")


def _token() -> InstallationToken:
    """Hand out the token.

    Returns:
        The token.
    """
    return InstallationToken(token=TOKEN, expires_at=None)


def _run(handler: httpx.MockTransport, *argv: str) -> tuple[int, str, str]:
    """Run `webbpulse-gh stack` against a mock transport.

    Args:
        handler: The transport.
        *argv: The arguments after `stack`.

    Returns:
        The exit code, stdout and stderr.
    """
    out, err = io.StringIO(), io.StringIO()
    code = run(
        list(argv),
        token_source=_token,
        http=httpx.Client(transport=handler),
        stdout=out,
        stderr=err,
        git=_git,
        sleep=lambda _: None,
    )
    assert TOKEN not in out.getvalue()
    assert TOKEN not in err.getvalue()
    return code, out.getvalue(), err.getvalue()


def test_list_reads_stacks_through_the_shared_client_paging() -> None:
    """`list` asks for stacks the way the shared client pages them, with the minted token."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Answer one empty stack listing.

        Args:
            request: The request.

        Returns:
            An empty list.
        """
        seen.append(request)
        return httpx.Response(200, json=[])

    code, out, _ = _run(httpx.MockTransport(handler), "list")

    assert code == EXIT_OK
    assert out == f"no stacks in {REPO}\n"
    [request] = seen
    assert request.url.path == f"/repos/{REPO}/stacks"
    assert request.url.params["per_page"] == "100"
    assert request.headers["Authorization"] == f"Bearer {TOKEN}"


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (403, "GitHub answered 403 to GET /stacks: Resource not accessible by integration"),
        (404, "GitHub answered 404 to GET /stacks: Resource not accessible by integration"),
    ],
)
def test_a_refused_shared_call_is_reported_in_the_commands_words(status: int, expected: str) -> None:
    """A refusal from the shared client prints the status, the path under the repository and GitHub's message.

    Args:
        status: The refusal status.
        expected: The message printed.
    """
    transport = httpx.MockTransport(
        lambda _: httpx.Response(status, json={"message": "Resource not accessible by integration"})
    )

    code, _, err = _run(transport, "list")

    assert code == EXIT_FAILURE
    assert expected in err


def test_an_unreachable_github_is_reported_without_a_traceback() -> None:
    """A transport failure on a shared call fails the command with a printable message."""

    def handler(request: httpx.Request) -> httpx.Response:
        """Fail to connect.

        Args:
            request: The request.

        Raises:
            httpx.ConnectError: Always.
        """
        msg = "refused"
        raise httpx.ConnectError(msg, request=request)

    code, _, err = _run(httpx.MockTransport(handler), "list")

    assert code == EXIT_FAILURE
    assert "could not reach GitHub for GET /stacks" in err
