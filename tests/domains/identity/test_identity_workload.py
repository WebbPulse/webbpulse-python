"""Tests for `webbpulse.identity.workload`: AWS role and OIDC workload proofs."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
import pytest
from botocore.credentials import ReadOnlyCredentials
from cryptography.hazmat.primitives.asymmetric import ec

from webbpulse.identity.workload import (
    AUDIENCE_HEADER,
    AwsWorkload,
    AwsWorkloadVerifier,
    ClaimValue,
    OidcTrust,
    OidcWorkloadVerifier,
    WorkloadIdentityRejected,
    WorkloadIdentityUnavailable,
    sign_aws_identity,
)

AUDIENCE = "https://api.audit.example.com"
REGION = "us-west-2"
STS_HOST = "sts.us-west-2.amazonaws.com"
ROLE_SESSION = "arn:aws:sts::111122223333:assumed-role/billing-api/billing-api-live"
CREDENTIALS = ReadOnlyCredentials("ASIAEXAMPLEEXAMPLE12", "test-signing-value", "test-session-value")

ISSUER = "https://issuer.example.com/tenant"
JWKS_URI = "https://keys.example.net/jwks"
SUBJECT = "repo:acme/api:ref:refs/heads/main"
TRUST = OidcTrust(issuer=ISSUER, audience=AUDIENCE, subject=SUBJECT)


class FakeSts:
    """An STS that records what it was sent and gives one prepared answer."""

    def __init__(self, *, arn: str = ROLE_SESSION, status: int = 200, body: bytes | None = None) -> None:
        """Hold the caller ARN, status and optional raw body to answer with."""
        self.requests: list[httpx.Request] = []
        self._status = status
        result = {"GetCallerIdentityResponse": {"GetCallerIdentityResult": {"Arn": arn}}}
        self._body = json.dumps(result).encode() if body is None else body

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Record the request and answer it."""
        self.requests.append(request)
        return httpx.Response(self._status, content=self._body)


def aws_verifier(sts: Callable[[httpx.Request], httpx.Response], **overrides: Any) -> AwsWorkloadVerifier:
    """A verifier for this service whose HTTP calls reach only the fake STS."""
    options: dict[str, Any] = {"audience": AUDIENCE, "regions": [REGION], **overrides}
    return AwsWorkloadVerifier(client=httpx.Client(transport=httpx.MockTransport(sts)), **options)


def proof(*, audience: str = AUDIENCE, region: str = REGION) -> dict[str, str]:
    """A signed identity request as a caller builds it."""
    return sign_aws_identity(audience=audience, region=region, credentials=CREDENTIALS)


def refused_reason(verifier: AwsWorkloadVerifier, headers: dict[str, str]) -> str:
    """The reason a proof was refused, checking no part of it reaches the message."""
    with pytest.raises(WorkloadIdentityRejected) as caught:
        verifier.verify(headers)
    assert not any(value and value in str(caught.value) for value in headers.values())
    return caught.value.reason


def test_signed_role_request_names_the_role() -> None:
    """A request signed for this service returns the role session STS names."""
    sts = FakeSts()
    workload = aws_verifier(sts).verify(proof())
    assert workload == AwsWorkload(
        arn=ROLE_SESSION,
        partition="aws",
        account_id="111122223333",
        role_name="billing-api",
        session_name="billing-api-live",
    )


def test_replay_is_a_fixed_request_carrying_only_the_signed_headers() -> None:
    """STS gets the fixed method, URL and body, and the signature and audience unchanged."""
    sts = FakeSts()
    signed = proof()
    aws_verifier(sts).verify(signed)
    (request,) = sts.requests
    assert (request.method, str(request.url)) == ("POST", f"https://{STS_HOST}/")
    assert request.content == b"Action=GetCallerIdentity&Version=2011-06-15"
    assert request.headers["host"] == STS_HOST
    for name in ("authorization", "x-amz-date", "x-amz-security-token", "content-type", AUDIENCE_HEADER):
        assert request.headers[name] == signed[name]


def test_header_names_are_case_insensitive() -> None:
    """A caller may send the header names in any case."""
    workload = aws_verifier(FakeSts()).verify({name.title(): value for name, value in proof().items()})
    assert workload.role_name == "billing-api"


def test_wrong_audience_is_refused_without_calling_sts() -> None:
    """A request signed for another service is refused here, so it cannot be passed on."""
    sts = FakeSts()
    other = "https://api.flags.example.com"
    assert refused_reason(aws_verifier(sts), proof(audience=other)) == "audience"
    assert aws_verifier(sts, audience=other).verify(proof(audience=other)).role_name == "billing-api"
    assert len(sts.requests) == 1


def test_missing_audience_is_refused() -> None:
    """A plain `GetCallerIdentity` request, signed for no service, is refused."""
    headers = proof()
    del headers[AUDIENCE_HEADER]
    headers["authorization"] = headers["authorization"].replace(f";{AUDIENCE_HEADER}", "")
    assert refused_reason(aws_verifier(FakeSts()), headers) == "audience"


def test_unsigned_audience_is_refused() -> None:
    """An audience added after signing is refused rather than trusted."""
    sts = FakeSts()
    headers = proof()
    headers["authorization"] = headers["authorization"].replace(f";{AUDIENCE_HEADER}", "")
    assert refused_reason(aws_verifier(sts), headers) == "headers"
    assert sts.requests == []


@pytest.mark.parametrize(
    "host", ["sts.amazonaws.com", "sts.us-east-1.amazonaws.com", "sts.us-west-2.amazonaws.com.evil.example"]
)
def test_wrong_sts_host_is_refused(host: str) -> None:
    """Only the regional host of the signed region is accepted, and no other is called."""
    sts = FakeSts()
    assert refused_reason(aws_verifier(sts), {**proof(), "host": host}) == "sts_host"
    assert sts.requests == []


def test_missing_host_is_refused() -> None:
    """The caller must say which host it signed for."""
    headers = proof()
    del headers["host"]
    assert refused_reason(aws_verifier(FakeSts()), headers) == "sts_host"


def test_wrong_region_is_refused() -> None:
    """A request signed for a region this service does not accept is refused."""
    sts = FakeSts()
    assert refused_reason(aws_verifier(sts), proof(region="eu-west-1")) == "region"
    assert sts.requests == []


def test_request_signed_for_another_aws_service_is_refused() -> None:
    """The credential scope must be STS."""
    headers = proof()
    headers["authorization"] = headers["authorization"].replace("/sts/", "/s3/")
    assert refused_reason(aws_verifier(FakeSts()), headers) == "region"


@pytest.mark.parametrize("name", ["x-amz-target", "x-forwarded-host", "accept", "content-length"])
def test_header_outside_the_allowlist_is_refused(name: str) -> None:
    """An extra header refuses the proof, signed or not, instead of being dropped."""
    sts = FakeSts()
    unsigned = {**proof(), name: "anything"}
    assert refused_reason(aws_verifier(sts), unsigned) == "headers"
    signed = {**unsigned, "authorization": unsigned["authorization"].replace("host;", f"host;{name};")}
    assert refused_reason(aws_verifier(sts), signed) == "headers"
    assert sts.requests == []


def test_signed_but_unsent_header_is_refused() -> None:
    """A signature over a header that was not sent is refused before STS."""
    headers = proof()
    headers["authorization"] = headers["authorization"].replace("host;", "host;x-amz-target;")
    assert refused_reason(aws_verifier(FakeSts()), headers) == "headers"


def test_repeated_header_is_refused() -> None:
    """The same header in two cases is ambiguous and refused."""
    headers = {**proof(), "Host": STS_HOST}
    assert refused_reason(aws_verifier(FakeSts()), headers) == "headers"


@pytest.mark.parametrize("value", ["a\r\nx-injected: 1", "caf\u00e9", "a" * 20_000])
def test_unusable_header_value_is_refused(value: str) -> None:
    """A value that could split or break a header is refused."""
    headers = {**proof(), "x-amz-security-token": value}
    assert refused_reason(aws_verifier(FakeSts()), headers) == "malformed"


@pytest.mark.parametrize("value", ["", "Bearer abc", "AWS4-HMAC-SHA256 Credential=x"])
def test_unreadable_authorization_is_refused(value: str) -> None:
    """Anything but a Signature Version 4 header is refused."""
    assert refused_reason(aws_verifier(FakeSts()), {**proof(), "authorization": value}) == "malformed"


@pytest.mark.parametrize(("offset", "accepted"), [(290.0, True), (320.0, False), (-30.0, True), (-120.0, False)])
def test_only_a_recent_signature_is_accepted(offset: float, accepted: bool) -> None:
    """A signature older than five minutes, or from the future, is refused."""
    verifier = aws_verifier(FakeSts(), clock=lambda: time.time() + offset)
    if accepted:
        assert verifier.verify(proof()).role_name == "billing-api"
    else:
        assert refused_reason(verifier, proof()) == "expired"


@pytest.mark.parametrize("value", ["yesterday", "20010101T000000Z"])
def test_signing_date_must_be_readable_and_match_the_scope(value: str) -> None:
    """The date must parse and fall on the day in the credential scope."""
    assert refused_reason(aws_verifier(FakeSts()), {**proof(), "x-amz-date": value}) == "malformed"


@pytest.mark.parametrize("status", [400, 403])
def test_signature_refused_by_sts_is_rejected(status: int) -> None:
    """An STS refusal is a bad proof."""
    sts = FakeSts(status=status, body=b'{"Error":{"Code":"SignatureDoesNotMatch"}}')
    assert refused_reason(aws_verifier(sts), proof()) == "signature"


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (400, b'{"Error":{"Code":"Throttling"}}'),
        (500, b""),
        (302, b""),
        (200, b"<html>"),
        (200, b"[]"),
        (200, b"{}"),
    ],
)
def test_sts_failure_is_unavailable_not_rejected(status: int, body: bytes) -> None:
    """An STS outage, throttle or unreadable answer does not count against the caller."""
    with pytest.raises(WorkloadIdentityUnavailable):
        aws_verifier(FakeSts(status=status, body=body)).verify(proof())


def test_unreachable_sts_is_unavailable_and_hides_the_request() -> None:
    """A network failure drops the original error, which holds the signed request."""

    def unreachable(request: httpx.Request) -> httpx.Response:
        """Fail as an unreachable host does."""
        msg = "refused"
        raise httpx.ConnectError(msg, request=request)

    with pytest.raises(WorkloadIdentityUnavailable) as caught:
        aws_verifier(unreachable).verify(proof())
    assert caught.value.__suppress_context__


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:iam::111122223333:root",
        "arn:aws:iam::111122223333:user/deploy",
        "arn:aws:sts::111122223333:federated-user/someone",
    ],
)
def test_only_an_assumed_role_is_a_workload(arn: str) -> None:
    """Users, the account root and federated users are refused."""
    assert refused_reason(aws_verifier(FakeSts(arn=arn)), proof()) == "caller"


@pytest.mark.parametrize(
    ("role_arn", "expected"),
    [
        ("arn:aws:iam::111122223333:role/billing-api", True),
        ("arn:aws:iam::111122223333:role/service/prod/billing-api", True),
        ("arn:aws:iam::111122223333:role/billing-api-admin", False),
        ("arn:aws:iam::999922223333:role/billing-api", False),
        ("arn:aws-us-gov:iam::111122223333:role/billing-api", False),
        ("arn:aws:iam::111122223333:user/billing-api", False),
        ("billing-api", False),
        ("", False),
    ],
)
def test_has_role_compares_partition_account_and_name(role_arn: str, expected: bool) -> None:
    """A registered role matches on everything but its path."""
    assert aws_verifier(FakeSts()).verify(proof()).has_role(role_arn) is expected


@pytest.mark.parametrize(
    "overrides",
    [{"audience": " "}, {"regions": []}, {"regions": ["evil.example/"]}, {"regions": ["cn-north-1"]}],
)
def test_aws_verifier_refuses_unusable_settings(overrides: dict[str, Any]) -> None:
    """A blank audience or a region that is not one fails at construction."""
    with pytest.raises(ValueError, match=r"required|regions"):
        aws_verifier(FakeSts(), **overrides)


class FakeIssuer:
    """An OIDC issuer whose keys and documents a test can change, counting key fetches."""

    def __init__(self) -> None:
        """Publish one ES256 key."""
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.kid = "key-1"
        self.discovery: dict[str, Any] = {"issuer": ISSUER, "jwks_uri": JWKS_URI}
        self.status = 200
        self.key_fetches = 0
        self.hosts: set[str] = set()
        self.now = 1000.0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Serve the discovery document and the key set."""
        self.hosts.add(request.url.host)
        if str(request.url) == JWKS_URI:
            self.key_fetches += 1
            jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key()))
            entry = {**jwk, "kid": self.kid, "use": "sig", "alg": "ES256"}
            return httpx.Response(self.status, json={"keys": [entry]})
        assert str(request.url) == f"{ISSUER}/.well-known/openid-configuration"
        return httpx.Response(self.status, json=self.discovery)

    def token(self, *, key: ec.EllipticCurvePrivateKey | None = None, **claims: Any) -> str:
        """Sign a token, by default one the trust accepts; a claim set to `None` is left out."""
        now = int(time.time())
        body = {"iss": ISSUER, "aud": AUDIENCE, "sub": SUBJECT, "iat": now, "exp": now + 300, **claims}
        present = {name: value for name, value in body.items() if value is not None}
        return jwt.encode(present, key or self.key, algorithm="ES256", headers={"kid": self.kid})

    def verifier(self, **overrides: Any) -> OidcWorkloadVerifier:
        """A verifier whose HTTP calls reach only this issuer, on this issuer's clock."""
        client = httpx.Client(transport=httpx.MockTransport(self))
        return OidcWorkloadVerifier(client=client, clock=lambda: self.now, **overrides)


def test_trusted_token_names_the_workload() -> None:
    """A token for this service from the trusted issuer is accepted."""
    issuer = FakeIssuer()
    workload = issuer.verifier().verify(issuer.token(environment="prod"), TRUST)
    assert (workload.issuer, workload.subject) == (ISSUER, SUBJECT)
    assert workload.claims["environment"] == "prod"


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"iss": "https://evil.example.com"}, "issuer"),
        ({"iss": f"{ISSUER}/"}, "issuer"),
        ({"aud": "https://api.flags.example.com"}, "audience"),
        ({"aud": [AUDIENCE, "https://api.flags.example.com"]}, "audience"),
        ({"sub": "repo:acme/api:ref:refs/heads/feature"}, "subject"),
        ({"exp": 1}, "expired"),
        ({"nbf": 4_000_000_000}, "expired"),
        ({"exp": None}, "malformed"),
        ({"sub": None}, "malformed"),
        ({"iat": None}, "malformed"),
    ],
)
def test_token_with_a_wrong_claim_is_refused(claims: dict[str, Any], reason: str) -> None:
    """Issuer, audience, subject and lifetime must each match."""
    issuer = FakeIssuer()
    with pytest.raises(WorkloadIdentityRejected) as caught:
        issuer.verifier().verify(issuer.token(**claims), TRUST)
    assert caught.value.reason == reason


def test_tokens_own_issuer_is_never_fetched() -> None:
    """Only the trusted issuer and the key set it names are contacted."""
    issuer = FakeIssuer()
    with pytest.raises(WorkloadIdentityRejected):
        issuer.verifier().verify(issuer.token(iss="https://evil.example.com"), TRUST)
    assert issuer.hosts == {urlsplit(ISSUER).hostname, urlsplit(JWKS_URI).hostname}


def test_token_signed_by_another_key_is_refused() -> None:
    """A forged signature under a published `kid` is refused."""
    issuer = FakeIssuer()
    forged = issuer.token(key=ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(WorkloadIdentityRejected) as caught:
        issuer.verifier().verify(forged, TRUST)
    assert caught.value.reason == "signature"


@pytest.mark.parametrize(
    "token",
    [
        "",
        "not-a-token",
        "a" * 20_000,
        jwt.encode({"sub": SUBJECT}, "", algorithm="none", headers={"kid": "key-1"}),
        jwt.encode({"sub": SUBJECT}, "k" * 32, algorithm="HS256", headers={"kid": "key-1"}),
    ],
)
def test_unusable_token_is_refused_before_any_fetch(token: str) -> None:
    """Unsigned, symmetric and unreadable tokens cost no network call."""
    issuer = FakeIssuer()
    with pytest.raises(WorkloadIdentityRejected) as caught:
        issuer.verifier().verify(token, TRUST)
    assert caught.value.reason == "malformed"
    assert issuer.hosts == set()


def test_token_without_a_key_id_is_refused() -> None:
    """A token must name its key."""
    issuer = FakeIssuer()
    with pytest.raises(WorkloadIdentityRejected):
        issuer.verifier().verify(jwt.encode({"sub": SUBJECT}, issuer.key, algorithm="ES256"), TRUST)


def test_keys_are_cached_and_a_rotation_is_picked_up_after_the_cooldown() -> None:
    """An unknown `kid` refetches at most once per cooldown."""
    issuer = FakeIssuer()
    verifier = issuer.verifier()
    verifier.verify(issuer.token(), TRUST)
    verifier.verify(issuer.token(), TRUST)
    assert issuer.key_fetches == 1

    issuer.kid = "key-2"
    with pytest.raises(WorkloadIdentityRejected):
        verifier.verify(issuer.token(), TRUST)
    assert issuer.key_fetches == 1

    issuer.now += 31
    assert verifier.verify(issuer.token(), TRUST).subject == SUBJECT
    assert issuer.key_fetches == 2


def test_removed_key_stops_working_when_the_cache_expires() -> None:
    """A key the issuer withdrew is not trusted past the cache lifetime."""
    issuer = FakeIssuer()
    verifier = issuer.verifier()
    old = issuer.token()
    verifier.verify(old, TRUST)
    issuer.kid = "key-2"
    issuer.now += 601
    with pytest.raises(WorkloadIdentityRejected) as caught:
        verifier.verify(old, TRUST)
    assert caught.value.reason == "signature"


def test_issuer_outage_is_unavailable_and_retried_after_the_cooldown() -> None:
    """A failing issuer is not hammered, and recovers by itself."""
    issuer = FakeIssuer()
    verifier = issuer.verifier()
    issuer.status = 503
    for _ in range(2):
        with pytest.raises(WorkloadIdentityUnavailable):
            verifier.verify(issuer.token(), TRUST)
    assert issuer.key_fetches == 0
    issuer.status = 200
    issuer.now += 31
    assert verifier.verify(issuer.token(), TRUST).subject == SUBJECT


def test_explicit_grace_extends_cached_keys_through_an_outage() -> None:
    """With a grace set, a failed refresh keeps the last good keys through it, and not past it."""
    issuer = FakeIssuer()
    verifier = issuer.verifier(key_ttl_seconds=600, outage_grace_seconds=300)
    verifier.verify(issuer.token(), TRUST)
    issuer.status = 503
    issuer.now += 899
    assert verifier.verify(issuer.token(), TRUST).subject == SUBJECT
    issuer.now += 1
    with pytest.raises(WorkloadIdentityUnavailable):
        verifier.verify(issuer.token(), TRUST)


def test_outage_does_not_extend_cached_keys_by_default() -> None:
    """Without a grace, keys verify through an outage up to their lifetime and no longer."""
    issuer = FakeIssuer()
    verifier = issuer.verifier()
    verifier.verify(issuer.token(), TRUST)
    issuer.status = 503
    issuer.now += 599
    assert verifier.verify(issuer.token(), TRUST).subject == SUBJECT
    issuer.now += 1
    with pytest.raises(WorkloadIdentityUnavailable):
        verifier.verify(issuer.token(), TRUST)


def test_unknown_key_during_an_outage_does_not_discard_the_cached_ones() -> None:
    """A token naming an unknown `kid` cannot break tokens that verify."""
    issuer = FakeIssuer()
    verifier = issuer.verifier()
    good = issuer.token()
    verifier.verify(good, TRUST)
    issuer.status = 503
    issuer.kid = "key-2"
    issuer.now += 31
    with pytest.raises(WorkloadIdentityUnavailable):
        verifier.verify(issuer.token(), TRUST)
    assert verifier.verify(good, TRUST).subject == SUBJECT


def test_outage_is_asked_about_once_per_cooldown_while_old_keys_serve() -> None:
    """Falling back to old keys does not turn every request into a fetch."""
    issuer = FakeIssuer()
    asked: list[float] = []

    def counted(request: httpx.Request) -> httpx.Response:
        """Note when the issuer was asked, then let it answer."""
        asked.append(issuer.now)
        return issuer(request)

    client = httpx.Client(transport=httpx.MockTransport(counted))
    verifier = OidcWorkloadVerifier(client=client, clock=lambda: issuer.now, outage_grace_seconds=3000)
    verifier.verify(issuer.token(), TRUST)
    asked.clear()
    issuer.status = 503
    issuer.now += 601
    for _ in range(3):
        verifier.verify(issuer.token(), TRUST)
    assert len(asked) == 1
    issuer.now += 31
    verifier.verify(issuer.token(), TRUST)
    assert len(asked) == 2


def test_key_withdrawn_during_an_outage_stops_working_once_the_issuer_answers() -> None:
    """The grace ends with the first good fetch, which replaces every key."""
    issuer = FakeIssuer()
    verifier = issuer.verifier(outage_grace_seconds=3000)
    old = issuer.token()
    verifier.verify(old, TRUST)
    issuer.status = 503
    issuer.now += 601
    verifier.verify(old, TRUST)
    issuer.status = 200
    issuer.kid = "key-2"
    issuer.now += 31
    with pytest.raises(WorkloadIdentityRejected) as caught:
        verifier.verify(old, TRUST)
    assert caught.value.reason == "signature"


SLOW_ISSUER = "https://slow.example.com"
SLOW_TRUST = OidcTrust(issuer=SLOW_ISSUER, audience=AUDIENCE, subject=SUBJECT)


class SlowIssuer:
    """An issuer that answers nothing, or a trickle, until released, beside a healthy one."""

    def __init__(self, healthy: FakeIssuer, *, trickle: bool) -> None:
        """Hold the healthy issuer, and whether the slow one sends its body a byte at a time."""
        self.healthy = healthy
        self.trickle = trickle
        self.asked = 0
        self.release = threading.Event()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Stall or trickle for the slow issuer, and pass everything else on."""
        if request.url.host != urlsplit(SLOW_ISSUER).hostname:
            return self.healthy(request)
        self.asked += 1
        if self.trickle:
            return httpx.Response(200, content=self.drip())
        self.release.wait(10)
        return httpx.Response(503)

    def drip(self) -> Iterator[bytes]:
        """Send a space every few milliseconds, which is still valid leading JSON."""
        for _ in range(1000):
            if self.release.wait(0.01):
                return
            yield b" "


@pytest.mark.parametrize("trickle", [False, True])
def test_slow_issuer_costs_a_bounded_wait_and_only_to_its_own_callers(trickle: bool) -> None:
    """The deadline cuts off a silent or trickling issuer while a healthy one is served."""
    healthy = FakeIssuer()
    slow = SlowIssuer(healthy, trickle=trickle)
    client = httpx.Client(transport=httpx.MockTransport(slow))
    verifier = OidcWorkloadVerifier(client=client, fetch_deadline_seconds=1.0)
    outcomes: list[float] = []

    def exchange() -> None:
        """Present a token to the slow issuer's trust and note how long the refusal took."""
        began = time.monotonic()
        with pytest.raises(WorkloadIdentityUnavailable):
            verifier.verify(healthy.token(iss=SLOW_ISSUER), SLOW_TRUST)
        outcomes.append(time.monotonic() - began)

    waiting = threading.Thread(target=exchange)
    waiting.start()
    try:
        while slow.asked == 0:
            time.sleep(0.001)
        assert verifier.verify(healthy.token(), TRUST).subject == SUBJECT
        assert waiting.is_alive()
        waiting.join(5)
        exchange()
    finally:
        slow.release.set()
        waiting.join(5)
    first, second = outcomes
    assert first < 3
    assert second < 0.5
    assert slow.asked == 1


def test_answer_after_the_deadline_is_kept_for_the_next_caller() -> None:
    """A slow but working issuer fails one request, not every request."""
    issuer = FakeIssuer()
    release = threading.Event()
    answered = threading.Event()

    def late(request: httpx.Request) -> httpx.Response:
        """Hold every answer until released, and note when the keys are served."""
        release.wait(10)
        response = issuer(request)
        if str(request.url) == JWKS_URI:
            answered.set()
        return response

    client = httpx.Client(transport=httpx.MockTransport(late))
    verifier = OidcWorkloadVerifier(client=client, fetch_deadline_seconds=1.0)
    try:
        with pytest.raises(WorkloadIdentityUnavailable):
            verifier.verify(issuer.token(), TRUST)
    finally:
        release.set()
    assert answered.wait(5)
    for thread in threading.enumerate():
        if thread.name == "workload-jwks":
            thread.join(5)
    assert verifier.verify(issuer.token(), TRUST).subject == SUBJECT
    assert issuer.key_fetches == 1


class ManyIssuers:
    """Any number of issuers sharing one key, noting which were asked for it."""

    def __init__(self) -> None:
        """Share the key of one fake issuer."""
        self.source = FakeIssuer()
        self.asked: list[str] = []
        self.stalled: set[str] = set()
        self.release = threading.Event()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Serve discovery and keys under whichever host was asked, unless it is stalled."""
        host = request.url.host
        if request.url.path == "/jwks":
            return self.source(httpx.Request("GET", JWKS_URI))
        self.asked.append(host)
        if host in self.stalled:
            self.release.wait(10)
            return httpx.Response(503)
        return httpx.Response(200, json={"issuer": f"https://{host}", "jwks_uri": f"https://{host}/jwks"})

    def exchange(self, verifier: OidcWorkloadVerifier, host: str) -> None:
        """Verify a good token from one of the issuers."""
        issuer = f"https://{host}"
        trust = OidcTrust(issuer=issuer, audience=AUDIENCE, subject=SUBJECT)
        assert verifier.verify(self.source.token(iss=issuer), trust).issuer == issuer

    def verifier(self, **overrides: Any) -> OidcWorkloadVerifier:
        """A verifier whose HTTP calls reach only these issuers."""
        return OidcWorkloadVerifier(client=httpx.Client(transport=httpx.MockTransport(self)), **overrides)


def test_least_recently_used_issuer_is_dropped_and_fetched_again() -> None:
    """The cache keeps to its limit, and dropping an issuer costs one more fetch."""
    issuers = ManyIssuers()
    verifier = issuers.verifier(max_issuers=2)
    for host in ("a.example.com", "b.example.com", "a.example.com", "c.example.com", "a.example.com"):
        issuers.exchange(verifier, host)
        assert len(verifier._issuers) <= 2
    assert issuers.asked == ["a.example.com", "b.example.com", "c.example.com"]
    issuers.exchange(verifier, "b.example.com")
    assert issuers.asked[3:] == ["b.example.com"]


def test_issuer_being_fetched_is_not_dropped() -> None:
    """With every place taken by a running fetch, a new issuer is refused instead of asked."""
    issuers = ManyIssuers()
    issuers.stalled = {"a.example.com"}
    verifier = issuers.verifier(max_issuers=1, fetch_deadline_seconds=0.1)
    try:
        for host in ("a.example.com", "b.example.com", "a.example.com"):
            with pytest.raises(WorkloadIdentityUnavailable):
                issuers.exchange(verifier, host)
        assert issuers.asked == ["a.example.com"]
    finally:
        issuers.release.set()
    for thread in threading.enumerate():
        if thread.name == "workload-jwks":
            thread.join(5)
    issuers.exchange(verifier, "b.example.com")


@pytest.mark.parametrize(
    ("required", "claims", "accepted"),
    [
        ({"repository_id": "42"}, {"repository_id": "42"}, True),
        ({"repository_id": "42"}, {"repository_id": "43"}, False),
        ({"repository_id": "42"}, {}, False),
        ({"repository_id": "42"}, {"repository_id": 42}, False),
        ({"repository_id": "42"}, {"repository_id": ["42"]}, False),
        ({"repository_id": "42", "repository_owner_id": "7"}, {"repository_id": "42"}, False),
        ({"run_attempt": 1}, {"run_attempt": 1}, True),
        ({"run_attempt": 1}, {"run_attempt": True}, False),
        ({"protected": True}, {"protected": 1}, False),
        ({"protected": False}, {}, False),
    ],
)
def test_required_claims_must_match_exactly(
    required: dict[str, ClaimValue], claims: dict[str, Any], accepted: bool
) -> None:
    """A missing claim, another value or another type refuses the token without quoting it."""
    issuer = FakeIssuer()
    trust = OidcTrust(issuer=ISSUER, audience=AUDIENCE, subject=SUBJECT, required_claims=required)
    if accepted:
        assert issuer.verifier().verify(issuer.token(**claims), trust).subject == SUBJECT
        return
    with pytest.raises(WorkloadIdentityRejected) as caught:
        issuer.verifier().verify(issuer.token(**claims), trust)
    assert caught.value.reason == "claims"
    assert "42" not in str(caught.value)


def test_required_claims_cannot_be_changed_through_the_callers_map() -> None:
    """The trust keeps its own copy, and stays hashable."""
    required: dict[str, ClaimValue] = {"repository_id": "42"}
    trust = OidcTrust(issuer=ISSUER, audience=AUDIENCE, subject=SUBJECT, required_claims=required)
    required.clear()
    assert not trust.accepts_claims({})
    assert trust in {trust}


@pytest.mark.parametrize(("lifetime", "accepted"), [(600, True), (601, False)])
def test_token_may_not_outlive_the_trusts_limit(lifetime: int, accepted: bool) -> None:
    """The lifetime runs from `iat` to `exp`, whatever is left of it."""
    issuer = FakeIssuer()
    issued = int(time.time()) - 500
    token = issuer.token(iat=issued, exp=issued + lifetime)
    trust = OidcTrust(issuer=ISSUER, audience=AUDIENCE, subject=SUBJECT, max_lifetime_seconds=600)
    if accepted:
        assert issuer.verifier().verify(token, trust).subject == SUBJECT
        return
    with pytest.raises(WorkloadIdentityRejected) as caught:
        issuer.verifier().verify(token, trust)
    assert caught.value.reason == "lifetime"


def test_token_that_never_expires_is_malformed() -> None:
    """An infinite `exp` is refused rather than crashing."""
    issuer = FakeIssuer()
    with pytest.raises(WorkloadIdentityRejected) as caught:
        issuer.verifier().verify(issuer.token(exp=float("inf")), TRUST)
    assert caught.value.reason == "malformed"


def test_deeply_nested_answer_is_unavailable() -> None:
    """A document built to exhaust the parser is a failed fetch, not a crash."""
    nested = httpx.MockTransport(lambda _: httpx.Response(200, content=b"[" * 200_000))
    verifier = OidcWorkloadVerifier(client=httpx.Client(transport=nested))
    with pytest.raises(WorkloadIdentityUnavailable):
        verifier.verify(FakeIssuer().token(), TRUST)


@pytest.mark.parametrize("overrides", [{"outage_grace_seconds": -1}, {"fetch_deadline_seconds": 0}, {"max_issuers": 0}])
def test_oidc_verifier_refuses_unusable_settings(overrides: dict[str, float]) -> None:
    """A negative grace, an impossible deadline or an empty cache fails at construction."""
    with pytest.raises(ValueError, match="must"):
        FakeIssuer().verifier(**overrides)


@pytest.mark.parametrize(
    "discovery",
    [
        {"issuer": "https://evil.example.com", "jwks_uri": JWKS_URI},
        {"issuer": ISSUER, "jwks_uri": "http://keys.example.net/jwks"},
        {"issuer": ISSUER},
    ],
)
def test_unusable_discovery_document_is_unavailable(discovery: dict[str, Any]) -> None:
    """A document for another issuer, or naming no `https` key set, is not used."""
    issuer = FakeIssuer()
    issuer.discovery = discovery
    with pytest.raises(WorkloadIdentityUnavailable):
        issuer.verifier().verify(issuer.token(), TRUST)
    assert issuer.key_fetches == 0


@pytest.mark.parametrize(
    ("pattern", "subject", "expected"),
    [
        ("repo:acme/api:*", "repo:acme/api:ref:refs/heads/main", True),
        ("repo:acme/api:*", "repo:acme/api-fork:ref:refs/heads/main", False),
        ("repo:acme/*:ref:refs/heads/main", "repo:acme/web:ref:refs/heads/main", True),
        ("repo:acme/*:ref:refs/heads/main", "repo:acme/web:ref:refs/heads/main-2", False),
        ("a*bc*c", "abc", False),
        ("a*bc*c", "abcc", True),
        ("repo:acme/api", "repo:acme/api:ref", False),
        ("repo:acme/api", "REPO:acme/api", False),
        ("repo.acme", "repo-acme", False),
        ("repo:acme/*:ref:refs/heads/main", "repo:acme/api:environment:x:ref:refs/heads/main", True),
    ],
)
def test_subject_pattern(pattern: str, subject: str, expected: bool) -> None:
    """Only `*` is special, it crosses separators, and the whole subject must match."""
    trust = OidcTrust(issuer=ISSUER, audience=AUDIENCE, subject=pattern)
    assert trust.accepts_subject(subject) is expected


@pytest.mark.parametrize(
    "overrides",
    [
        {"issuer": "http://issuer.example.com"},
        {"issuer": "https://user@issuer.example.com"},
        {"issuer": "https://issuer.example.com?x=1"},
        {"audience": ""},
        {"subject": ""},
        {"subject": "*"},
        {"subject": "*:ref:refs/heads/main"},
        {"required_claims": {"": "42"}},
        {"required_claims": {"repository_id": " "}},
        {"required_claims": {"repository_id": None}},
        {"required_claims": {"repository_id": ["42"]}},
        {"max_lifetime_seconds": 0},
        {"max_lifetime_seconds": float("nan")},
    ],
)
def test_overbroad_trust_is_refused(overrides: dict[str, Any]) -> None:
    """A trust that would accept anyone, or an unsafe issuer, cannot be built."""
    with pytest.raises(ValueError, match=r"issuer|audience|subject|claims|lifetime"):
        OidcTrust(**{"issuer": ISSUER, "audience": AUDIENCE, "subject": SUBJECT, **overrides})
