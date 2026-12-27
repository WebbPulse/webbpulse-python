"""Tests for the ephemeral user helpers and the xdist grouping.

Two things carry the risk here. The fallback: a deployment that does not offer the route
must send the suite back to the durable user rather than failing the run, while a route that
exists and is erroring must fail loudly rather than quietly mutating the shared account. And
the secret: the generated password must not reach a repr, a message or an exception.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar

import pytest

from webbpulse.e2e.ephemeral import (
    BODY_EXCERPT_LIMIT,
    CREATE_PATH,
    GATEWAY_RETRY_DELAYS,
    RESERVED_EMAIL_DOMAIN,
    SWEEP_OLDER_THAN_SECONDS,
    SWEEP_PATH,
    Credentials,
    EphemeralUser,
    attempt_ephemeral_user,
    create_ephemeral_user,
    created_passwords,
    delete_ephemeral_user,
    describe_delete_failure,
    describe_error_body,
    email_validation_hint,
    ephemeral_email,
    generate_password,
    is_application_refusal,
    is_route_refusal,
    issue_verification_token,
    item_path,
    sweep_ephemeral_users,
    verification_link_path,
)
from webbpulse.e2e.xdist import (
    SHARED_STATE_GROUP,
    apply_groups,
    group_for,
    worker_id,
)

pytest_plugins = ["pytester"]

RUN_ID = "run-1234"
ADMIN_TOKEN = "minted-admin-token"


VALIDATION_ENVELOPE: Any = {
    "success": False,
    "status": 422,
    "error_code": "VALIDATION_ERROR",
    "message": "Request validation failed.",
    "request_id": "req-abc123",
    "details": [{"field": "request", "message": "Field required", "type": "missing"}],
}


class FakeResponse:
    """One scripted HTTP answer."""

    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        """Hold the status, the body this answer carries and its raw text."""
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        """The body, raising the way httpx does when it is not JSON."""
        if isinstance(self._payload, ValueError):
            raise self._payload
        return self._payload


class FakeClient:
    """An `E2EClient` stand-in recording what it was asked and answering a script."""

    def __init__(self, responses: list[Any] | None = None, raises: Exception | None = None) -> None:
        """Hold the answers to give in order and the calls made."""
        self._responses = list(responses or [])
        self._raises = raises
        self.calls: list[dict[str, Any]] = []
        self.tokens: list[str | None] = []

    def with_token(self, token: str | None) -> FakeClient:
        """Record the token and keep answering from the same script."""
        self.tokens.append(token)
        return self

    def post(self, path: str, *, json: Any = None) -> Any:
        """Record a POST and answer the next scripted response."""
        return self.request("POST", path, json=json)

    def request(self, method: str, path: str, *, json: Any = None) -> Any:
        """Record one call and answer the next scripted response."""
        self.calls.append({"method": method, "path": path, "json": json})
        if self._raises is not None:
            raise self._raises
        return self._responses.pop(0)


class TestCreatedPasswords:
    """Every password sent to the create route is known to the trace scrub, however the user was made."""

    def test_a_direct_call_records_its_password(self) -> None:
        """A user a case creates itself has its given password recorded."""
        given = "synthetic-Direct-Password-7!"
        client = FakeClient([FakeResponse(201, {"user_id": "user-1"})])
        user = create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, password=given)
        assert user is not None
        assert given in created_passwords()

    def test_a_generated_password_is_recorded_even_when_creation_fails(self) -> None:
        """The password left the process with the request, so it is recorded whatever the answer."""
        client = FakeClient([FakeResponse(500, {"detail": "boom"})])
        with pytest.raises(RuntimeError):
            attempt_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        sent = client.calls[0]["json"]["password"]
        assert sent in created_passwords()


class TestGeneratePassword:
    """The generated password, which every product's policy has to accept."""

    def test_it_is_the_requested_length(self) -> None:
        """A caller asking for a length gets it."""
        assert len(generate_password(24)) == 24

    def test_it_carries_every_character_class(self) -> None:
        """A policy demanding each class must not reject a run at random."""
        for _ in range(50):
            password = generate_password()
            assert any(char.isupper() for char in password)
            assert any(char.islower() for char in password)
            assert any(char.isdigit() for char in password)
            assert any(not char.isalnum() for char in password)

    def test_two_passwords_differ(self) -> None:
        """Generated from `secrets`, so two runs never share one."""
        assert generate_password() != generate_password()

    def test_it_refuses_a_length_no_policy_would_accept(self) -> None:
        """A password too short to hold the forced classes is a caller error."""
        with pytest.raises(ValueError):
            generate_password(4)


class TestEphemeralEmail:
    """The address, which must be undeliverable and traceable."""

    def test_it_carries_the_run_id(self) -> None:
        """A leaked account can be traced back to the run that made it."""
        assert RUN_ID in ephemeral_email(RUN_ID)

    def test_it_uses_a_reserved_undeliverable_domain(self) -> None:
        """RFC 2606 reserves `.invalid`, so no mail can ever reach a real inbox."""
        assert ephemeral_email(RUN_ID).endswith("@e2e.invalid")

    def test_it_strips_characters_an_address_cannot_hold(self) -> None:
        """A run id from a branch name must not produce an invalid address."""
        assert ephemeral_email("Feature/Thing_42") == "e2e-featurething42@e2e.invalid"

    def test_it_refuses_an_empty_run_id(self) -> None:
        """An address with no run id would collide with every other run."""
        with pytest.raises(ValueError):
            ephemeral_email("   ")


EMAIL_VALIDATION_ENVELOPE: Any = {
    "success": False,
    "status": 500,
    "error_code": "INTERNAL_ERROR",
    "message": "value is not a valid email address: The part after the @-sign is a special-use or reserved name.",
    "request_id": "req-email-1",
}


class TestEmailValidationHint:
    """The hint that names the reserved domain as the reason a product answered 500."""

    def test_a_500_on_the_reserved_domain_earns_the_hint_with_an_opaque_body(self) -> None:
        """A production envelope hides the cause, and the domain is the only reason a record model rejects it."""
        hint = email_validation_hint(500, "body=Internal Server Error", f"e2e-run@{RESERVED_EMAIL_DOMAIN}")
        assert "EmailStr" in hint
        assert RESERVED_EMAIL_DOMAIN in hint

    def test_a_gateway_failure_on_the_reserved_domain_gets_no_hint(self) -> None:
        """Every ephemeral address is on the reserved domain, so the status must carry the decision."""
        for status in (429, 502, 503, 504):
            assert email_validation_hint(status, "body=Bad Gateway", f"e2e-run@{RESERVED_EMAIL_DOMAIN}") == ""

    def test_a_500_mentioning_email_validation_earns_the_hint(self) -> None:
        """A product may report the validation error without echoing the address."""
        hint = email_validation_hint(500, "message=value is not a valid email address", "someone@example.com")
        assert "EmailStr" in hint

    def test_an_unrelated_failure_gets_no_hint(self) -> None:
        """A misleading explanation on an unrelated failure would send a reader the wrong way."""
        assert email_validation_hint(502, "body=Bad Gateway", "someone@example.com") == ""

    def test_a_non_500_email_mention_off_the_reserved_domain_gets_no_hint(self) -> None:
        """A 422 naming the email field is the product validating input, not the domain trap."""
        assert email_validation_hint(422, "details=[email: Field required]", "someone@example.com") == ""


class TestCreateEphemeralUserEmailHint:
    """What the raised message carries when the reserved domain is the likely cause."""

    def test_the_message_carries_the_status_body_and_hint(self) -> None:
        """A reader needs the status, what the route said and why the address is the suspect."""
        client = FakeClient([FakeResponse(500, EMAIL_VALIDATION_ENVELOPE)])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        message = str(caught.value)
        assert "500" in message
        assert "req-email-1" in message
        assert "EmailStr" in message
        assert RESERVED_EMAIL_DOMAIN in message

    def test_the_body_stays_bounded(self) -> None:
        """A hint appended to an unbounded body would flood the CI log."""
        client = FakeClient([FakeResponse(500, ValueError("not json"), text="x" * 5000)])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        message = str(caught.value)
        assert "x" * BODY_EXCERPT_LIMIT in message
        assert "x" * (BODY_EXCERPT_LIMIT + 1) not in message

    def test_no_secret_reaches_a_message_carrying_the_hint(self) -> None:
        """The hint must not change what the message is allowed to hold."""
        client = FakeClient([FakeResponse(500, EMAIL_VALIDATION_ENVELOPE)])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, password="the-generated-password")
        assert "the-generated-password" not in str(caught.value)
        assert ADMIN_TOKEN not in str(caught.value)

    def test_a_successful_creation_is_untouched(self) -> None:
        """The hint is a failure path concern and must not alter a 201."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1", "email": f"e2e-run@{RESERVED_EMAIL_DOMAIN}"})])
        user = create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        assert user is not None
        assert user.user_id == "user-1"


class TestCredentials:
    """The credentials object the fixtures hand around."""

    def test_the_password_is_kept_out_of_the_repr(self) -> None:
        """A fixture dump or an assertion rewrite must never render the secret."""
        credentials = Credentials(email="e2e@e2e.invalid", password="super-secret-value")
        assert "super-secret-value" not in repr(credentials)

    def test_the_email_stays_visible(self) -> None:
        """The address is not a secret and naming it makes a failure readable."""
        assert "e2e@e2e.invalid" in repr(Credentials(email="e2e@e2e.invalid", password="x"))


class TestCreateEphemeralUser:
    """Creating this run's user, and deciding when not having one is acceptable."""

    def test_it_returns_the_created_user(self) -> None:
        """A 201 yields credentials the suite can sign in with."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1", "email": "e2e-run-1234@e2e.invalid"})])
        user = create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        assert user is not None
        assert user.user_id == "user-1"
        assert user.credentials.ephemeral is True
        assert user.credentials.password

    def test_it_sends_the_admin_token(self) -> None:
        """The route is admin gated, so the minted admin token has to be presented."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1"})])
        create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        assert client.tokens == [ADMIN_TOKEN]

    def test_it_posts_to_the_create_path(self) -> None:
        """The suite and the router have to agree on where the route lives."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1"})])
        create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        assert client.calls[0]["path"] == CREATE_PATH

    @pytest.mark.parametrize("status", [404, 405])
    def test_a_deployment_without_the_route_falls_back(self, status: int) -> None:
        """None sends the caller to the durable user, which is the supported fallback.

        This is the answer for a product that has not adopted the flag and for production,
        which refuses to mount the route at all.
        """
        client = FakeClient([FakeResponse(status)])
        assert create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN) is None

    @pytest.mark.parametrize("status", [400, 409, 422, 500, 502])
    def test_a_route_that_exists_and_errors_is_a_failure(self, status: int) -> None:
        """A mounted route erroring is a finding, not a reason to mutate the shared account."""
        client = FakeClient([FakeResponse(status)])
        with pytest.raises(RuntimeError):
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)

    def test_a_created_user_with_no_id_is_a_failure(self) -> None:
        """Without an id the user could never be deleted, so the run would leak an account."""
        client = FakeClient([FakeResponse(201, {"email": "e2e@e2e.invalid"})])
        with pytest.raises(RuntimeError):
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)

    def test_a_non_json_success_body_is_a_failure(self) -> None:
        """A 201 that is not JSON cannot name a user id."""
        client = FakeClient([FakeResponse(201, ValueError("not json"))])
        with pytest.raises(RuntimeError):
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)

    def test_no_secret_reaches_the_raised_message(self) -> None:
        """The failure message is read by a person and lands in CI logs."""
        client = FakeClient([FakeResponse(500)])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, password="the-generated-password")
        assert "the-generated-password" not in str(caught.value)
        assert ADMIN_TOKEN not in str(caught.value)

    def test_no_secret_reaches_a_message_carrying_an_envelope(self) -> None:
        """The password is in the request body, and the response rendering must not echo it."""
        client = FakeClient([FakeResponse(422, VALIDATION_ENVELOPE)])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, password="the-generated-password")
        message = str(caught.value)
        assert "the-generated-password" not in message
        assert ADMIN_TOKEN not in message

    def test_no_secret_reaches_a_message_carrying_a_non_json_body(self) -> None:
        """The excerpt path reads the response alone, so the posted password cannot reach it."""
        client = FakeClient([FakeResponse(400, ValueError("not json"), text="Bad Request")])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, password="the-generated-password")
        message = str(caught.value)
        assert "the-generated-password" not in message
        assert ADMIN_TOKEN not in message
        assert "body=Bad Request" in message

    def test_the_envelope_reaches_the_raised_message(self) -> None:
        """Today's staging 422 said nothing about why until the envelope was rendered."""
        client = FakeClient([FakeResponse(422, VALIDATION_ENVELOPE)])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        message = str(caught.value)
        assert "VALIDATION_ERROR" in message
        assert "Request validation failed." in message
        assert "req-abc123" in message
        assert "request: Field required (missing)" in message


def route_refusal(code: str) -> FakeResponse:
    """The 403 the create route itself answers, in the shared error envelope."""
    return FakeResponse(
        403,
        {"success": False, "status": 403, "error_code": code, "message": "refused", "request_id": "req-r"},
    )


GATEWAY_FORBIDDEN: Any = {"message": "Forbidden"}


class TestGatewayRefusals:
    """A 403 from the authorizer in front of the route is retried, never read as "not offered".

    A Standupless staging worker's create met a cold-start authorizer 403 and silently ran
    its whole session as the shared durable user; the next create seconds later answered 201.
    """

    @pytest.mark.parametrize("code", ["ADMIN_REQUIRED", "EPHEMERAL_USERS_DISABLED"])
    def test_the_routes_own_refusal_falls_back_without_retrying(self, code: str) -> None:
        """The route speaking for itself still means "not offered here"."""
        client = FakeClient([route_refusal(code)])
        sleeps: list[float] = []
        result = attempt_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        assert isinstance(result, str)
        assert code in result
        assert len(client.calls) == 1
        assert sleeps == []

    def test_a_refusal_rendered_through_detail_is_recognised(self) -> None:
        """A product raising a bare `HTTPException` nests the code under `detail`."""
        response = FakeResponse(403, {"detail": {"error_code": "EPHEMERAL_USERS_DISABLED", "message": "off"}})
        assert is_route_refusal(response) is True

    @pytest.mark.parametrize(
        "payload",
        [GATEWAY_FORBIDDEN, None, ValueError("not json"), {"error_code": "FORBIDDEN"}, ["Forbidden"]],
    )
    def test_anything_else_is_not_the_routes_refusal(self, payload: Any) -> None:
        """The authorizer's body, an empty one and another code are all the gateway or a bug."""
        assert is_route_refusal(FakeResponse(403, payload)) is False

    def test_a_gateway_403_is_retried_until_it_creates(self) -> None:
        """The cold start passes, and the run gets its own user after one short wait."""
        client = FakeClient([FakeResponse(403, GATEWAY_FORBIDDEN), FakeResponse(201, {"user_id": "user-1"})])
        sleeps: list[float] = []
        user = create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        assert user is not None
        assert user.user_id == "user-1"
        assert sleeps == [GATEWAY_RETRY_DELAYS[0]]
        assert len(client.calls) == 2

    def test_every_retry_resends_the_same_user(self) -> None:
        """A retry must ask for the same address and password, or the user would not match."""
        client = FakeClient([FakeResponse(403, GATEWAY_FORBIDDEN), FakeResponse(201, {"user_id": "user-1"})])
        create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, sleep=lambda _: None)
        assert client.calls[0]["json"] == client.calls[1]["json"]
        assert client.tokens == [ADMIN_TOKEN, ADMIN_TOKEN]

    def test_a_gateway_403_that_persists_raises_rather_than_falling_back(self) -> None:
        """Every attempt refused by the gateway is a failure, never a durable user run."""
        attempts = len(GATEWAY_RETRY_DELAYS) + 1
        client = FakeClient([FakeResponse(403, GATEWAY_FORBIDDEN) for _ in range(attempts)])
        sleeps: list[float] = []
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(
                client,
                run_id=RUN_ID,
                admin_token=ADMIN_TOKEN,
                password="the-generated-password",
                sleep=sleeps.append,
            )
        message = str(caught.value)
        assert len(client.calls) == attempts
        assert sleeps == list(GATEWAY_RETRY_DELAYS)
        assert "authorizer" in message
        assert "Forbidden" in message
        assert "the-generated-password" not in message
        assert ADMIN_TOKEN not in message

    def test_a_gateway_403_followed_by_the_routes_refusal_falls_back(self) -> None:
        """Once the route answers for itself, its answer decides."""
        client = FakeClient([FakeResponse(403, GATEWAY_FORBIDDEN), route_refusal("EPHEMERAL_USERS_DISABLED")])
        result = attempt_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, sleep=lambda _: None)
        assert isinstance(result, str)
        assert "EPHEMERAL_USERS_DISABLED" in result

    def test_a_gateway_403_followed_by_another_failure_raises_that_failure(self) -> None:
        """A retry that reaches a mounted, erroring route reports what the route said."""
        client = FakeClient([FakeResponse(403, GATEWAY_FORBIDDEN), FakeResponse(422, VALIDATION_ENVELOPE)])
        with pytest.raises(RuntimeError) as caught:
            create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, sleep=lambda _: None)
        assert "VALIDATION_ERROR" in str(caught.value)

    @pytest.mark.parametrize("status", [404, 405])
    def test_an_unmounted_route_names_its_status(self, status: int) -> None:
        """The reason a caller warns with says which answer meant "not here"."""
        client = FakeClient([FakeResponse(status)])
        result = attempt_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        assert isinstance(result, str)
        assert str(status) in result


class TestDescribeErrorBody:
    """What a failing response is rendered as, which is the whole point of the change."""

    def test_it_renders_the_shared_envelope_with_details(self) -> None:
        """The shape CarModPicker's 422 carries, whose cause was invisible before."""
        rendered = describe_error_body(FakeResponse(422, VALIDATION_ENVELOPE))
        assert "error_code=VALIDATION_ERROR" in rendered
        assert "message=Request validation failed." in rendered
        assert "request_id=req-abc123" in rendered
        assert "details=[request: Field required (missing)]" in rendered

    def test_it_renders_an_envelope_without_details(self) -> None:
        """Only a 422 carries details, so every other status renders the three scalar fields."""
        rendered = describe_error_body(
            FakeResponse(500, {"error_code": "INTERNAL_ERROR", "message": "Boom.", "request_id": "req-xyz"})
        )
        assert rendered == "error_code=INTERNAL_ERROR message=Boom. request_id=req-xyz"
        assert "details" not in rendered

    def test_it_renders_every_detail_entry(self) -> None:
        """A validation failure naming several fields must name all of them."""
        rendered = describe_error_body(
            FakeResponse(
                422,
                {
                    "error_code": "VALIDATION_ERROR",
                    "details": [
                        {"field": "email", "message": "Field required", "type": "missing"},
                        {"field": "password", "message": "Too short", "type": "string_too_short"},
                    ],
                },
            )
        )
        assert "email: Field required (missing)" in rendered
        assert "password: Too short (string_too_short)" in rendered

    def test_it_reads_a_pydantic_shaped_detail(self) -> None:
        """A product answering raw FastAPI errors names the field under `loc` and `msg`."""
        rendered = describe_error_body(
            FakeResponse(
                422,
                {
                    "error_code": "VALIDATION_ERROR",
                    "details": [{"loc": ["body", "email"], "msg": "Field required", "type": "missing"}],
                },
            )
        )
        assert "body.email: Field required (missing)" in rendered

    def test_a_non_json_body_is_excerpted(self) -> None:
        """A gateway or proxy answers HTML, and a whole page in a message is unreadable."""
        html = "<html>" + "x" * 1000 + "</html>"
        rendered = describe_error_body(FakeResponse(502, ValueError("not json"), text=html))
        assert rendered.startswith("body=<html>")
        assert rendered.endswith("...")
        assert len(rendered) <= BODY_EXCERPT_LIMIT + len("body=") + len("...")

    def test_a_short_non_json_body_is_rendered_whole(self) -> None:
        """Nothing is lost when the body already fits."""
        rendered = describe_error_body(FakeResponse(502, ValueError("not json"), text="Bad Gateway"))
        assert rendered == "body=Bad Gateway"

    def test_an_empty_body_says_so(self) -> None:
        """A bare status with no body is itself the finding, and must not render as nothing."""
        assert describe_error_body(FakeResponse(500, ValueError("not json"), text="")) == "the body was empty"

    def test_a_json_body_that_is_not_an_object_is_excerpted(self) -> None:
        """A bare list or string is not the envelope, so it falls through to the excerpt."""
        assert describe_error_body(FakeResponse(500, ["nope"], text='["nope"]')) == 'body=["nope"]'


class TestUnverifiedEphemeralUser:
    """Asking for an unverified user and fetching the token its mailed link would carry."""

    @staticmethod
    def user() -> EphemeralUser:
        """One created user to verify."""
        return EphemeralUser(
            credentials=Credentials(email="e2e@e2e.invalid", password="x", user_id="user-1", ephemeral=True),
            user_id="user-1",
        )

    def test_the_default_body_carries_no_verified_key(self) -> None:
        """An older backend sees the same body it always did."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1"})])
        create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN)
        assert "verified" not in client.calls[0]["json"]

    def test_an_unverified_user_is_asked_for_explicitly(self) -> None:
        """`verified=False` reaches the route as `verified: false`."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1"})])
        create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, verified=False)
        assert client.calls[0]["json"]["verified"] is False

    def test_the_link_path_hangs_off_the_item_path(self) -> None:
        """The suite and the router agree on where the route lives."""
        assert verification_link_path("user-1") == f"{CREATE_PATH}/user-1/verification-link"

    def test_it_returns_the_token(self) -> None:
        """A 201 yields the token, fetched with the admin token."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1", "token": "link-token"})])
        assert issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN) == "link-token"
        assert client.calls[0]["method"] == "POST"
        assert client.calls[0]["path"] == verification_link_path("user-1")
        assert client.tokens == [ADMIN_TOKEN]

    @pytest.mark.parametrize("status", [403, 404, 405, 409, 503])
    def test_any_other_answer_raises(self, status: int) -> None:
        """A suite asking for the token has no fallback, so a refusal is a failure."""
        client = FakeClient([FakeResponse(status, {"error_code": "NOT_EPHEMERAL_USER"})])
        with pytest.raises(RuntimeError) as caught:
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN)
        assert f"answered {status}" in str(caught.value)
        assert ADMIN_TOKEN not in str(caught.value)

    @pytest.mark.parametrize("status", [200, 202, 302])
    def test_an_unexpected_success_keeps_its_body_out_of_the_message(self, status: int) -> None:
        """A body that carries the token is not echoed by the failure that reports it."""
        body = '{"user_id": "user-1", "token": "link-token"}'
        client = FakeClient([FakeResponse(status, {"user_id": "user-1", "token": "link-token"}, text=body)])
        with pytest.raises(RuntimeError) as caught:
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN)
        assert f"answered {status}" in str(caught.value)
        assert "link-token" not in str(caught.value)

    def test_a_201_without_a_token_raises(self) -> None:
        """An empty token could only fail later, further from the cause."""
        client = FakeClient([FakeResponse(201, {"user_id": "user-1"})])
        with pytest.raises(RuntimeError):
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN)

    def test_a_gateway_403_is_retried_until_it_issues(self) -> None:
        """The cold start passes, and the token arrives after one short wait."""
        client = FakeClient(
            [FakeResponse(403, GATEWAY_FORBIDDEN), FakeResponse(201, {"user_id": "user-1", "token": "link-token"})]
        )
        sleeps: list[float] = []
        token = issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        assert token == "link-token"
        assert sleeps == [GATEWAY_RETRY_DELAYS[0]]
        assert client.tokens == [ADMIN_TOKEN, ADMIN_TOKEN]

    def test_a_gateway_403_that_persists_raises_after_every_delay(self) -> None:
        """The refusal is reported as the gateway's, with the admin token left out."""
        attempts = len(GATEWAY_RETRY_DELAYS) + 1
        client = FakeClient([FakeResponse(403, GATEWAY_FORBIDDEN) for _ in range(attempts)])
        sleeps: list[float] = []
        with pytest.raises(RuntimeError) as caught:
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        message = str(caught.value)
        assert len(client.calls) == attempts
        assert sleeps == list(GATEWAY_RETRY_DELAYS)
        assert "answered 403" in message
        assert "authorizer" in message
        assert "Forbidden" in message
        assert ADMIN_TOKEN not in message

    @pytest.mark.parametrize(
        "payload",
        [
            {"error_code": "NOT_EPHEMERAL_USER"},
            {"error_code": "ADMIN_REQUIRED"},
            {"error_code": "EPHEMERAL_USERS_DISABLED"},
            {"error_code": "SOME_PRODUCT_REFUSAL"},
            {"detail": {"error_code": "NOT_EPHEMERAL_USER"}},
        ],
    )
    def test_an_application_403_raises_without_retrying(self, payload: Any) -> None:
        """A refusal that carries a code will not change on a retry, so it fails at once."""
        client = FakeClient([FakeResponse(403, payload)])
        sleeps: list[float] = []
        with pytest.raises(RuntimeError) as caught:
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        assert "answered 403" in str(caught.value)
        assert "authorizer" not in str(caught.value)
        assert len(client.calls) == 1
        assert sleeps == []

    @pytest.mark.parametrize("status", [400, 401, 404, 405, 409, 429, 500, 503])
    def test_any_other_failure_raises_without_retrying(self, status: int) -> None:
        """Only a 403 can be the gateway's cold start."""
        client = FakeClient([FakeResponse(status, GATEWAY_FORBIDDEN)])
        sleeps: list[float] = []
        with pytest.raises(RuntimeError) as caught:
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        assert f"answered {status}" in str(caught.value)
        assert len(client.calls) == 1
        assert sleeps == []

    def test_a_gateway_403_followed_by_an_application_403_raises_that_refusal(self) -> None:
        """Once the application answers, its answer decides and the retries stop."""
        client = FakeClient([FakeResponse(403, GATEWAY_FORBIDDEN), route_refusal("NOT_EPHEMERAL_USER")])
        sleeps: list[float] = []
        with pytest.raises(RuntimeError) as caught:
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        assert "NOT_EPHEMERAL_USER" in str(caught.value)
        assert sleeps == [GATEWAY_RETRY_DELAYS[0]]

    def test_a_retry_that_lands_on_an_unexpected_success_keeps_the_token_out(self) -> None:
        """The body rule still holds for an answer reached through a retry."""
        body = '{"user_id": "user-1", "token": "link-token"}'
        client = FakeClient(
            [
                FakeResponse(403, GATEWAY_FORBIDDEN),
                FakeResponse(200, {"user_id": "user-1", "token": "link-token"}, text=body),
            ]
        )
        with pytest.raises(RuntimeError) as caught:
            issue_verification_token(client, self.user(), admin_token=ADMIN_TOKEN, sleep=lambda _: None)
        assert "link-token" not in str(caught.value)
        assert ADMIN_TOKEN not in str(caught.value)

    def test_the_create_retry_still_keys_on_its_own_narrower_codes(self) -> None:
        """Sharing the loop did not widen `attempt_ephemeral_user`: another code is still retried."""
        client = FakeClient(
            [FakeResponse(403, {"error_code": "NOT_EPHEMERAL_USER"}), FakeResponse(201, {"user_id": "user-1"})]
        )
        sleeps: list[float] = []
        user = create_ephemeral_user(client, run_id=RUN_ID, admin_token=ADMIN_TOKEN, sleep=sleeps.append)
        assert user is not None
        assert sleeps == [GATEWAY_RETRY_DELAYS[0]]

    @pytest.mark.parametrize(
        ("payload", "expected"),
        [
            ({"error_code": "NOT_EPHEMERAL_USER"}, True),
            ({"detail": {"error_code": "NOT_EPHEMERAL_USER"}}, True),
            (GATEWAY_FORBIDDEN, False),
            ({"error_code": ""}, False),
            ({"error_code": None}, False),
            ({"detail": "Forbidden"}, False),
            (None, False),
            (ValueError("not json"), False),
            (["Forbidden"], False),
        ],
    )
    def test_is_application_refusal_reads_only_the_code(self, payload: Any, expected: bool) -> None:
        """The gateway's body, an empty one and a blank code are not the application speaking."""
        assert is_application_refusal(FakeResponse(403, payload)) is expected


class TestDeleteEphemeralUser:
    """Teardown, which must never replace a finished run's results with an error."""

    @staticmethod
    def user() -> EphemeralUser:
        """One created user to delete."""
        return EphemeralUser(
            credentials=Credentials(email="e2e@e2e.invalid", password="x", user_id="user-1", ephemeral=True),
            user_id="user-1",
        )

    def test_it_deletes_at_the_item_path(self) -> None:
        """The delete path is the create path plus the id."""
        client = FakeClient([FakeResponse(200)])
        delete_ephemeral_user(client, self.user(), admin_token=ADMIN_TOKEN)
        assert client.calls[0] == {"method": "DELETE", "path": item_path("user-1"), "json": None}

    def test_a_200_reports_success(self) -> None:
        """The ordinary teardown."""
        client = FakeClient([FakeResponse(200)])
        assert delete_ephemeral_user(client, self.user(), admin_token=ADMIN_TOKEN) is True

    def test_a_failure_status_reports_failure_without_raising(self) -> None:
        """The caller turns this into a warning rather than a teardown error."""
        client = FakeClient([FakeResponse(500)])
        assert delete_ephemeral_user(client, self.user(), admin_token=ADMIN_TOKEN) is False

    def test_a_transport_failure_never_raises(self) -> None:
        """A raise at session teardown would replace a completed run's results."""
        client = FakeClient(raises=RuntimeError("connection reset"))
        assert delete_ephemeral_user(client, self.user(), admin_token=ADMIN_TOKEN) is False

    def test_a_success_describes_no_failure(self) -> None:
        """The empty string is what the caller reads as "nothing to warn about"."""
        client = FakeClient([FakeResponse(200)])
        assert describe_delete_failure(client, self.user(), admin_token=ADMIN_TOKEN) == ""

    def test_a_failure_status_carries_the_envelope(self) -> None:
        """The teardown warning is the only place a cleanup failure is ever seen."""
        client = FakeClient([FakeResponse(422, VALIDATION_ENVELOPE)])
        failure = describe_delete_failure(client, self.user(), admin_token=ADMIN_TOKEN)
        assert "answered 422" in failure
        assert "VALIDATION_ERROR" in failure
        assert "request: Field required (missing)" in failure

    def test_a_transport_failure_names_the_exception(self) -> None:
        """A reset connection and a refused delete must not read alike."""
        client = FakeClient(raises=RuntimeError("connection reset"))
        failure = describe_delete_failure(client, self.user(), admin_token=ADMIN_TOKEN)
        assert "RuntimeError" in failure
        assert "connection reset" in failure

    def test_no_admin_token_reaches_a_described_failure(self) -> None:
        """The delete call is admin gated, and its message lands in CI logs."""
        client = FakeClient([FakeResponse(500, ValueError("not json"), text="nope")])
        assert ADMIN_TOKEN not in describe_delete_failure(client, self.user(), admin_token=ADMIN_TOKEN)


class FakeItem:
    """A pytest item stand-in carrying a node id and markers."""

    def __init__(self, nodeid: str, markers: tuple[str, ...] = ()) -> None:
        """Hold the node id, the markers present and the ones added."""
        self.nodeid = nodeid
        self._markers = markers
        self.added: list[Any] = []

    def get_closest_marker(self, name: str) -> Any:
        """Return a truthy stand-in when this item carries the marker."""
        return object() if name in self._markers else None

    def add_marker(self, marker: Any) -> None:
        """Record a marker the grouping applied."""
        self.added.append(marker)


class TestGrouping:
    """Which cases have to share a worker under `--dist loadgroup`."""

    @pytest.mark.parametrize("cls", ["TestIdentity", "TestBrowser", "TestHygiene"])
    def test_shared_state_classes_are_grouped(self, cls: str) -> None:
        """Everything that signs in as the session user or drives the one page stays together."""
        assert group_for(FakeItem(f"tests/test_e2e.py::{cls}::test_thing")) == SHARED_STATE_GROUP

    @pytest.mark.parametrize("cls", ["TestRouteCut", "TestReachability", "TestCoverage", "TestFrontend"])
    def test_independent_probes_are_left_schedulable(self, cls: str) -> None:
        """The hundreds of read-only probes are what parallelising is for."""
        assert group_for(FakeItem(f"tests/test_e2e.py::{cls}::test_thing")) == ""

    def test_a_product_case_that_writes_is_grouped(self) -> None:
        """A product marks a mutating case and gets it held with the rest, naming no group."""
        item = FakeItem("tests/test_product.py::TestOwnThing::test_it", markers=("e2e_writes",))
        assert group_for(item) == SHARED_STATE_GROUP

    def test_the_marked_reachability_probe_stays_schedulable(self) -> None:
        """The authenticated probe carries `e2e_writes` for the read-only skip, not for grouping."""
        item = FakeItem(
            "tests/test_e2e.py::TestReachability::test_authenticated_call_is_answered_by_the_api[GET /x]",
            markers=("e2e_writes",),
        )
        assert group_for(item) == ""

    def test_a_module_level_function_is_not_grouped(self) -> None:
        """A node id with no class is read without falling over."""
        assert group_for(FakeItem("tests/test_e2e.py::test_loose")) == ""

    def test_apply_groups_marks_only_the_shared_ones(self) -> None:
        """The grouping pass counts and marks exactly the shared state cases."""
        items = [
            FakeItem("tests/test_e2e.py::TestIdentity::test_a"),
            FakeItem("tests/test_e2e.py::TestRouteCut::test_b"),
            FakeItem("tests/test_e2e.py::TestBrowser::test_c"),
        ]
        assert apply_groups(items) == 2
        assert [len(item.added) for item in items] == [1, 0, 1]


LOADGROUP_CONFTEST = """
import os

for name in [name for name in os.environ if name.startswith("E2E_")]:
    del os.environ[name]

pytest_plugins = ["webbpulse.e2e"]
"""

LOADGROUP_CASES = """
import pytest


class TestIdentity:
    def test_identity_one(self):
        pass

    def test_identity_two(self):
        pass


class TestOwnThing:
    @pytest.mark.e2e_writes
    def test_product_write(self):
        pass


def test_free_one():
    pass


def test_free_two():
    pass


def test_free_three():
    pass
"""


class TestLoadgroupScheduling:
    """The grouping must reach xdist's own scheduler, not only the item's markers."""

    def run(self, pytester: pytest.Pytester) -> pytest.RunResult:
        """Run the cases under `--dist loadgroup` on two workers."""
        pytester.makeconftest(LOADGROUP_CONFTEST)
        pytester.makepyfile(test_grouping=LOADGROUP_CASES)
        return pytester.runpytest_subprocess("-p", "no:cacheprovider", "-n", "2", "--dist", "loadgroup", "-v")

    def test_shared_state_cases_share_one_worker(self, pytester: pytest.Pytester) -> None:
        """TestIdentity and a product's `e2e_writes` case are scheduled as one unit on one worker.

        Run with no `E2E_*` set, so every case skips for want of an environment; the report
        still names the worker each was scheduled on, which is what is under test. xdist 3.9
        hands the group to its scheduler beside the node id rather than as an `@group` suffix
        on it, so the grouping shows only in placement. That placement is deterministic: left
        ungrouped, the first two cases are each their own unit and the initial round sends
        one to each worker, so the two identity cases sharing a worker proves the group.
        """
        result = self.run(pytester)
        result.assert_outcomes(skipped=6)
        workers = {
            match.group(2): match.group(1)
            for line in result.outlines
            if (match := re.search(r"\[(gw\d+)\].*SKIPPED test_grouping\.py::(\S+)", line))
        }
        grouped = [
            "TestIdentity::test_identity_one",
            "TestIdentity::test_identity_two",
            "TestOwnThing::test_product_write",
        ]
        assert set(workers) == {*grouped, "test_free_one", "test_free_two", "test_free_three"}
        assert len({workers[name] for name in grouped}) == 1


class TestWorkerId:
    """The id that keeps one worker's created user from colliding with another's."""

    def test_a_serial_run_is_master(self) -> None:
        """The same string xdist uses, so serial and one-worker runs name resources alike."""

        class Config:
            """A config with no xdist worker input."""

        assert worker_id(Config()) == "master"

    def test_a_distributed_run_carries_its_worker_id(self) -> None:
        """Each worker derives its own user from this."""

        class Config:
            """A config as xdist sets it up on a worker."""

            workerinput: ClassVar[dict[str, str]] = {"workerid": "gw3"}

        assert worker_id(Config()) == "gw3"


class TestSweepEphemeralUsers:
    """The session start sweep, which must never break a run against any backend."""

    def test_it_posts_the_age_with_the_admin_token(self) -> None:
        """One call, to the sweep route, carrying the admin token and the default age."""
        client = FakeClient([FakeResponse(200, {"deleted": [], "deleted_count": 0})])
        assert sweep_ephemeral_users(client, admin_token=ADMIN_TOKEN) == ""
        assert client.tokens == [ADMIN_TOKEN]
        assert client.calls == [
            {"method": "POST", "path": SWEEP_PATH, "json": {"older_than_seconds": SWEEP_OLDER_THAN_SECONDS}}
        ]

    @pytest.mark.parametrize("status", [403, 404, 405, 501])
    def test_a_backend_without_the_route_is_not_a_failure(self, status: int) -> None:
        """An older deployment answers 404 or 405, a disabled one 403, an unenumerable one 501."""
        client = FakeClient([FakeResponse(status, {"detail": "Not Found"})])
        assert sweep_ephemeral_users(client, admin_token=ADMIN_TOKEN) == ""

    def test_any_other_status_is_described(self) -> None:
        """A 500 comes back as a message for a warning, not an exception."""
        client = FakeClient([FakeResponse(500, {"error_code": "INTERNAL", "message": "boom"})])
        message = sweep_ephemeral_users(client, admin_token=ADMIN_TOKEN)
        assert "500" in message
        assert ADMIN_TOKEN not in message

    def test_a_raising_client_is_described_not_raised(self) -> None:
        """A transport failure is a message too."""
        client = FakeClient(raises=ConnectionError("unreachable"))
        message = sweep_ephemeral_users(client, admin_token=ADMIN_TOKEN)
        assert "ConnectionError" in message
        assert ADMIN_TOKEN not in message
