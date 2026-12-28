"""Prove which workload is calling, from an AWS role or an OIDC token, with no stored key.

A service that accepts machine callers asks for one of two proofs and mints its own
short-lived credential once the proof holds. This module checks the proof only: who may
do what, and what is minted, stay with the service.

`AwsWorkloadVerifier` takes the headers of an STS `GetCallerIdentity` request the caller
signed with its role and replays them to STS, whose answer names the role. The caller
signs the receiving service's audience into the request, so a proof captured by one
service is refused by every other. The endpoint, method and body are chosen here and never
by the caller, and a header outside the allowlist refuses the proof.

`OidcWorkloadVerifier` checks a JWT against an issuer the service already trusts: its
signature, exact issuer, single audience, lifetime and subject. Discovery and key fetches
go through `webbpulse.http.safe_client`, because a tenant may have supplied the issuer. They
run on a background thread per issuer, so a slow issuer costs its own callers a bounded wait
and nobody else anything.

A signed AWS request can be replayed to the same service until it is `max_age_seconds`
old, so mint only what the caller could have asked for again. Neither verifier logs or
raises the proof itself. Both need the `identity` and `safe-http` extras, and
`sign_aws_identity` needs `botocore`.
"""

from __future__ import annotations

import contextvars
import hmac
import json
import math
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http import HTTPStatus
from typing import TYPE_CHECKING, Any, Final, Literal

if TYPE_CHECKING:  # pragma: no cover
    import httpx
    from botocore.credentials import Credentials, ReadOnlyCredentials

__all__ = [
    "AUDIENCE_HEADER",
    "AWS_PROOF_HEADERS",
    "WORKLOAD_TOKEN_ALGORITHMS",
    "AwsWorkload",
    "AwsWorkloadVerifier",
    "ClaimValue",
    "OidcTrust",
    "OidcWorkload",
    "OidcWorkloadVerifier",
    "WorkloadIdentityRejected",
    "WorkloadIdentityUnavailable",
    "sign_aws_identity",
]

type RejectionReason = Literal[
    "audience",
    "caller",
    "claims",
    "expired",
    "headers",
    "issuer",
    "lifetime",
    "malformed",
    "region",
    "signature",
    "sts_host",
    "subject",
]
"""Why a proof was refused, safe to log and to alert on."""

type ClaimValue = str | int | bool
"""A claim value a trust can require."""

AUDIENCE_HEADER: Final = "x-webbpulse-audience"

AWS_PROOF_HEADERS: Final[frozenset[str]] = frozenset(
    {"authorization", "content-type", "host", "x-amz-date", "x-amz-security-token", AUDIENCE_HEADER}
)

WORKLOAD_TOKEN_ALGORITHMS: Final[tuple[str, ...]] = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "EdDSA",
)

DEFAULT_MAX_AGE_SECONDS: Final = 300.0

DEFAULT_KEY_TTL_SECONDS: Final = 600.0

DEFAULT_COOLDOWN_SECONDS: Final = 30.0

DEFAULT_OUTAGE_GRACE_SECONDS: Final = 0.0

DEFAULT_FETCH_DEADLINE_SECONDS: Final = 5.0

DEFAULT_MAX_ISSUERS: Final = 256

_CLOCK_SKEW_SECONDS: Final = 60.0

_MAX_PROOF_CHARACTERS: Final = 16_384

_STS_BODY: Final = "Action=GetCallerIdentity&Version=2011-06-15"

_STS_CONTENT_TYPE: Final = "application/x-www-form-urlencoded; charset=utf-8"

_AMZ_DATE_FORMAT: Final = "%Y%m%dT%H%M%SZ"

_REGION = re.compile(r"(?!cn-)[a-z]{2}(?:-[a-z]+)+-[0-9]")

_AUTHORIZATION = re.compile(
    r"AWS4-HMAC-SHA256 Credential=[A-Z0-9]{16,128}/(?P<day>[0-9]{8})/(?P<region>[a-z0-9-]+)/(?P<service>[a-z0-9-]+)"
    r"/aws4_request, ?SignedHeaders=(?P<signed>[a-z0-9;-]+), ?Signature=[0-9a-f]{64}"
)

_ASSUMED_ROLE = re.compile(
    r"arn:(?P<partition>aws[a-z-]*):sts::(?P<account>[0-9]{12}):assumed-role/(?P<role>[\w+=,.@-]+)/(?P<session>[\w+=,.@-]+)",
    re.ASCII,
)

_ROLE = re.compile(
    r"arn:(?P<partition>aws[a-z-]*):iam::(?P<account>[0-9]{12}):role/(?:[\x21-\x7e]+/)?(?P<role>[\w+=,.@-]+)",
    re.ASCII,
)


class WorkloadIdentityRejected(Exception):
    """The proof does not show the identity it claims. Answer it with a 401."""

    def __init__(self, message: str, *, reason: RejectionReason) -> None:
        """Record why the proof was refused.

        Args:
            message: What was wrong, never carrying any part of the proof.
            reason: The category to log.
        """
        super().__init__(message)
        self.reason: RejectionReason = reason


class WorkloadIdentityUnavailable(Exception):
    """STS or the issuer could not be asked, so the proof is neither good nor bad. Answer it with a 503."""


@dataclass(frozen=True, slots=True)
class AwsWorkload:
    """The assumed role session STS named for a signed request.

    Attributes:
        arn: The session ARN exactly as STS returned it.
        partition: The AWS partition, such as `aws`.
        account_id: The twelve digit account that owns the role.
        role_name: The role's name, without the path an assumed role ARN leaves out.
        session_name: The session name, which the caller chose for most roles.
    """

    arn: str
    partition: str
    account_id: str
    role_name: str
    session_name: str

    def has_role(self, role_arn: str) -> bool:
        """Whether this session belongs to an IAM role.

        A role name is unique in its account whatever its path, so the path is ignored.

        Args:
            role_arn: The registered `arn:aws:iam::<account>:role/<path/><name>`.

        Returns:
            True when partition, account and role name all match, and False for anything
            that is not a role ARN.
        """
        match = _ROLE.fullmatch(role_arn)
        return match is not None and match.group("partition", "account", "role") == (
            self.partition,
            self.account_id,
            self.role_name,
        )


class AwsWorkloadVerifier:
    """Verifies a caller's signed STS `GetCallerIdentity` request by replaying it to STS."""

    def __init__(
        self,
        *,
        audience: str,
        regions: Iterable[str],
        max_age_seconds: float = DEFAULT_MAX_AGE_SECONDS,
        client: httpx.Client | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Fix the audience and the STS regions this service accepts.

        Args:
            audience: The value callers must sign into `AUDIENCE_HEADER`. Use one no other
                service or environment uses, such as the service's own URL.
            regions: The regions whose STS endpoint a caller may sign for.
            max_age_seconds: The oldest signature accepted. STS itself allows fifteen minutes.
            client: The HTTP client; defaults to a `safe_client`. Tests pass a mock.
            clock: The wall clock, in epoch seconds.

        Raises:
            ValueError: The audience is blank, or no region or an unusable region was given.
        """
        self._regions = frozenset(regions)
        if not audience.strip():
            msg = "audience is required"
            raise ValueError(msg)
        if not self._regions or any(_REGION.fullmatch(region) is None for region in self._regions):
            msg = "regions must name at least one AWS region, and only regions under amazonaws.com"
            raise ValueError(msg)
        self._audience = audience
        self._max_age = max_age_seconds
        self._client = client or _default_client()
        self._clock = clock

    def verify(self, headers: Mapping[str, str]) -> AwsWorkload:
        """Check a signed request and return the role session STS says signed it.

        Args:
            headers: Every header of the signed request, `Authorization` and `Host` included
                and nothing else, as `sign_aws_identity` returns them.

        Returns:
            The caller's assumed role session.

        Raises:
            WorkloadIdentityRejected: The request is not a fresh one signed for this service,
                STS refused it, or the caller is not an assumed role.
            WorkloadIdentityUnavailable: STS could not be reached or failed.
        """
        proof = _proof_headers(headers)
        host = self._checked_host(proof)
        forwarded = {name: value for name, value in proof.items() if name != "host"}
        return _assumed_role(self._ask_sts(host, forwarded))

    def _checked_host(self, proof: Mapping[str, str]) -> str:
        """The STS host to replay to, after every check that needs no network.

        Args:
            proof: The allowlisted headers, by lower-case name.

        Returns:
            The regional STS host the request was signed for.

        Raises:
            WorkloadIdentityRejected: A check failed.
        """
        match = _AUTHORIZATION.fullmatch(proof.get("authorization", ""))
        if match is None:
            msg = "the authorization header is not a Signature Version 4 header"
            raise WorkloadIdentityRejected(msg, reason="malformed")
        if match["service"] != "sts" or match["region"] not in self._regions:
            msg = "the request is not signed for STS in an accepted region"
            raise WorkloadIdentityRejected(msg, reason="region")
        host = _sts_host(match["region"])
        if proof.get("host") != host:
            msg = "the request is not signed for the regional STS host"
            raise WorkloadIdentityRejected(msg, reason="sts_host")
        if set(match["signed"].split(";")) != set(proof) - {"authorization"}:
            msg = "the signed headers are not exactly the headers sent"
            raise WorkloadIdentityRejected(msg, reason="headers")
        if not hmac.compare_digest(proof.get(AUDIENCE_HEADER, "").encode(), self._audience.encode()):
            msg = "the request is signed for another audience"
            raise WorkloadIdentityRejected(msg, reason="audience")
        self._check_age(proof.get("x-amz-date", ""), match["day"])
        return host

    def _check_age(self, amz_date: str, day: str) -> None:
        """Refuse a request signed too long ago or in the future.

        Args:
            amz_date: The `x-amz-date` header.
            day: The day in the credential scope.

        Raises:
            WorkloadIdentityRejected: The date is unreadable, disagrees with the scope or is
                outside the accepted window.
        """
        try:
            signed_at = datetime.strptime(amz_date, _AMZ_DATE_FORMAT).replace(tzinfo=UTC).timestamp()
        except ValueError:
            msg = "the signing date is unreadable"
            raise WorkloadIdentityRejected(msg, reason="malformed") from None
        if not amz_date.startswith(day):
            msg = "the signing date disagrees with the credential scope"
            raise WorkloadIdentityRejected(msg, reason="malformed")
        age = self._clock() - signed_at
        if not -_CLOCK_SKEW_SECONDS <= age <= self._max_age:
            msg = "the request was not signed recently"
            raise WorkloadIdentityRejected(msg, reason="expired")

    def _ask_sts(self, host: str, headers: Mapping[str, str]) -> str:
        """Replay the request and return the caller ARN STS answers with.

        Args:
            host: The STS host.
            headers: The signed headers, without `host`.

        Returns:
            The caller's ARN.

        Raises:
            WorkloadIdentityRejected: STS refused the signature.
            WorkloadIdentityUnavailable: STS could not be reached, failed or answered nonsense.
        """
        import httpx  # noqa: PLC0415

        try:
            response = self._client.post(
                f"https://{host}/",
                content=_STS_BODY.encode(),
                headers={**headers, "accept": "application/json"},
                follow_redirects=False,
            )
        except httpx.HTTPError:
            msg = "STS could not be reached"
            raise WorkloadIdentityUnavailable(msg) from None
        refused = response.status_code in {HTTPStatus.BAD_REQUEST, HTTPStatus.FORBIDDEN}
        if refused and b"Throttling" not in response.content:
            msg = "STS refused the signed request"
            raise WorkloadIdentityRejected(msg, reason="signature")
        if response.status_code != HTTPStatus.OK:
            msg = f"STS answered {response.status_code}"
            raise WorkloadIdentityUnavailable(msg)
        try:
            arn = response.json()["GetCallerIdentityResponse"]["GetCallerIdentityResult"]["Arn"]
        except (ValueError, KeyError, TypeError):
            arn = None
        if not isinstance(arn, str):
            msg = "STS named no caller"
            raise WorkloadIdentityUnavailable(msg)
        return arn


def sign_aws_identity(
    *, audience: str, region: str, credentials: Credentials | ReadOnlyCredentials | None = None
) -> dict[str, str]:
    """Sign a `GetCallerIdentity` request for one service, without sending it.

    Args:
        audience: The receiving service's audience.
        region: The region whose STS endpoint to sign for, which the service must accept.
        credentials: The role credentials; defaults to the ones botocore finds.

    Returns:
        The headers to hand to the service. They prove the role until they expire, so treat
        them as a secret.

    Raises:
        RuntimeError: No AWS credentials were found.
    """
    from botocore.auth import SigV4Auth  # noqa: PLC0415
    from botocore.awsrequest import AWSRequest  # noqa: PLC0415
    from botocore.session import get_session  # noqa: PLC0415

    resolved = credentials or get_session().get_credentials()
    if resolved is None:
        msg = "no AWS credentials were found to sign with"
        raise RuntimeError(msg)
    host = _sts_host(region)
    request = AWSRequest(
        method="POST",
        url=f"https://{host}/",
        data=_STS_BODY,
        headers={"Content-Type": _STS_CONTENT_TYPE, "Host": host, AUDIENCE_HEADER: audience},
    )
    SigV4Auth(resolved, "sts", region).add_auth(request)
    return {name.lower(): str(value) for name, value in request.headers.items()}


@dataclass(frozen=True, slots=True)
class OidcTrust:
    """One issuer a service trusts, and which of its tokens it accepts.

    Attributes:
        issuer: The `https` issuer, exactly as its tokens carry it in `iss`.
        audience: The only audience the token may name.
        subject: The accepted `sub`. A `*` matches any run of characters, `/` and `:` included,
            so it is not held to one segment: `repo:acme/*:ref:refs/heads/main` also accepts
            `repo:acme/api:environment:x:ref:refs/heads/main`. Write out every part that
            matters. The text before the first `*` must not be empty.
        required_claims: Claims the token must also carry, each with exactly this value and
            type. Pin an identifier the issuer never reuses, such as GitHub's `repository_id`
            or `repository_owner_id`, because a renamed or deleted name in `sub` can be claimed
            by someone else.
        max_lifetime_seconds: The longest `exp` minus `iat` accepted, or `None` for no limit.
    """

    issuer: str
    audience: str
    subject: str
    required_claims: Mapping[str, ClaimValue] = field(default_factory=dict, hash=False)
    max_lifetime_seconds: float | None = None

    def __post_init__(self) -> None:
        """Refuse a trust that would accept more than it appears to.

        Raises:
            ValueError: The issuer is not a bare `https` URL, the audience is blank, the subject
                starts with a wildcard or is blank, a required claim has no name or no usable
                value, or the maximum lifetime is not positive.
        """
        if not self.issuer.startswith("https://") or any(mark in self.issuer for mark in "?#@"):
            msg = "issuer must be an https URL with no credentials, query or fragment"
            raise ValueError(msg)
        if not self.audience.strip():
            msg = "audience is required"
            raise ValueError(msg)
        if not self.subject.split("*", 1)[0].strip():
            msg = "subject must start with literal text"
            raise ValueError(msg)
        if not all(name.strip() and _is_claim_value(value) for name, value in self.required_claims.items()):
            msg = "required_claims must map claim names to non-blank strings, integers or booleans"
            raise ValueError(msg)
        if self.max_lifetime_seconds is not None and not self.max_lifetime_seconds > 0:
            msg = "max_lifetime_seconds must be positive"
            raise ValueError(msg)
        object.__setattr__(self, "required_claims", dict(self.required_claims))

    def accepts_subject(self, subject: str) -> bool:
        """Whether a token's subject matches this trust.

        Args:
            subject: The verified `sub`.

        Returns:
            True when the whole subject matches the pattern, case included.
        """
        first, *rest = self.subject.split("*")
        if not rest:
            return subject == first
        *middle, last = rest
        if not subject.startswith(first):
            return False
        position = len(first)
        for part in middle:
            found = subject.find(part, position)
            if found < 0:
                return False
            position = found + len(part)
        return len(subject) - len(last) >= position and subject.endswith(last)

    def accepts_claims(self, claims: Mapping[str, Any]) -> bool:
        """Whether a token carries every claim this trust requires.

        Args:
            claims: The verified claims.

        Returns:
            True when each required claim is present with the same value and the same type, so
            that `1`, `"1"` and `true` are three different values.
        """
        return all(
            name in claims and type(claims[name]) is type(value) and claims[name] == value
            for name, value in self.required_claims.items()
        )


@dataclass(frozen=True, slots=True)
class OidcWorkload:
    """The workload a verified token names.

    Attributes:
        issuer: The token's issuer.
        subject: The token's subject.
        claims: Every verified claim.
    """

    issuer: str
    subject: str
    claims: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class _Fetch:
    """A key fetch that is still running.

    Attributes:
        started_at: When it began, on the monotonic clock.
        done: Set once its outcome is recorded.
    """

    started_at: float
    done: threading.Event


@dataclass(slots=True)
class _IssuerKeys:
    """What is known of one issuer's signing keys.

    Attributes:
        keys: The JWKs by `kid` from the last fetch that succeeded.
        fetched_at: When that fetch began, on the monotonic clock.
        attempted_at: When the last fetch ended, whether or not it succeeded.
        failed: Whether the last fetch failed.
        running: The fetch in progress, if any.
    """

    keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    fetched_at: float = -math.inf
    attempted_at: float = -math.inf
    failed: bool = False
    running: _Fetch | None = None


class OidcWorkloadVerifier:
    """Verifies workload JWTs, caching each trusted issuer's keys.

    Build one per execution environment and reuse it, since the key cache is on the instance.
    An unknown `kid` or a failing issuer is asked about at most once per cooldown.

    A failed fetch never discards keys that are still within `key_ttl_seconds`. Past that age
    they are refused, even while the issuer cannot be asked, unless the service opts in to an
    `outage_grace_seconds`. A fetch that succeeds replaces them all, so a key the issuer
    withdrew stops working as soon as the issuer says so.

    At most `max_issuers` issuers are cached. The least recently used one is dropped to make
    room and fetched again when it is next needed.
    """

    def __init__(
        self,
        *,
        client: httpx.Client | None = None,
        leeway_seconds: float = 30.0,
        key_ttl_seconds: float = DEFAULT_KEY_TTL_SECONDS,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
        outage_grace_seconds: float = DEFAULT_OUTAGE_GRACE_SECONDS,
        fetch_deadline_seconds: float = DEFAULT_FETCH_DEADLINE_SECONDS,
        max_issuers: int = DEFAULT_MAX_ISSUERS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Build the verifier with an empty key cache.

        Args:
            client: The HTTP client; defaults to a `safe_client`. Tests pass a mock.
            leeway_seconds: The clock difference allowed on `exp`, `nbf` and `iat`.
            key_ttl_seconds: How long fetched keys are used before they are fetched again.
            cooldown_seconds: The least time between two fetches for one issuer.
            outage_grace_seconds: Opt-in, zero by default. How long past `key_ttl_seconds` the
                last fetched keys still verify while the issuer cannot be asked. A key withdrawn
                during an outage keeps working for that much longer, so a product that sets it
                needs SEC's review and Tyler's yes, asked for through the hub.
            fetch_deadline_seconds: The longest a caller waits for an issuer, discovery and
                keys together. Keep it well under the request timeout.
            max_issuers: The most issuers cached, and so the most fetches running, at once.
            clock: The monotonic clock the cache is measured on.

        Raises:
            ValueError: The grace is negative, the deadline is not positive or no issuer fits.
        """
        if not outage_grace_seconds >= 0:
            msg = "outage_grace_seconds must not be negative"
            raise ValueError(msg)
        if not fetch_deadline_seconds > 0:
            msg = "fetch_deadline_seconds must be positive"
            raise ValueError(msg)
        if max_issuers < 1:
            msg = "max_issuers must be at least one"
            raise ValueError(msg)
        self._client = client or _default_client()
        self._leeway = leeway_seconds
        self._ttl = key_ttl_seconds
        self._cooldown = cooldown_seconds
        self._expiry = key_ttl_seconds + outage_grace_seconds
        self._fetch_deadline = fetch_deadline_seconds
        self._clock = clock
        self._max_issuers = max_issuers
        self._issuers: OrderedDict[str, _IssuerKeys] = OrderedDict()
        self._lock = threading.Lock()

    def verify(self, token: str, trust: OidcTrust) -> OidcWorkload:
        """Check a token against one trust.

        The token's own `iss` never chooses what is fetched: only `trust.issuer` is asked.

        Args:
            token: The compact JWT.
            trust: The issuer, audience, subject and other rules the caller is registered with.

        Returns:
            The verified workload.

        Raises:
            WorkloadIdentityRejected: The token is malformed, expired, signed by another key,
                names another issuer, audience or subject, lives longer than the trust allows
                or lacks a claim it requires.
            WorkloadIdentityUnavailable: The issuer's keys could not be fetched in time, and no
                unexpired key by the token's `kid` is cached.
        """
        import jwt  # noqa: PLC0415

        algorithm, kid = _token_header(token)
        entry = self._key(trust.issuer, kid)
        if entry is None or entry.get("alg", algorithm) != algorithm:
            msg = "the issuer publishes no matching signing key"
            raise WorkloadIdentityRejected(msg, reason="signature")
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                jwt.PyJWK.from_dict(entry, algorithm=algorithm).key,
                algorithms=[algorithm],
                audience=trust.audience,
                issuer=trust.issuer,
                leeway=self._leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.InvalidIssuerError:
            msg = "the token is from another issuer"
            raise WorkloadIdentityRejected(msg, reason="issuer") from None
        except jwt.InvalidAudienceError:
            msg = "the token is for another audience"
            raise WorkloadIdentityRejected(msg, reason="audience") from None
        except (jwt.ExpiredSignatureError, jwt.ImmatureSignatureError):
            msg = "the token is outside its lifetime"
            raise WorkloadIdentityRejected(msg, reason="expired") from None
        except jwt.InvalidSignatureError:
            msg = "the token's signature does not verify"
            raise WorkloadIdentityRejected(msg, reason="signature") from None
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
            msg = "the token is malformed"
            raise WorkloadIdentityRejected(msg, reason="malformed") from None
        if claims["aud"] not in (trust.audience, [trust.audience]):
            msg = "the token names more than one audience"
            raise WorkloadIdentityRejected(msg, reason="audience")
        subject = str(claims["sub"])
        if not trust.accepts_subject(subject):
            msg = "the token is for another subject"
            raise WorkloadIdentityRejected(msg, reason="subject")
        limit = trust.max_lifetime_seconds
        if limit is not None and int(claims["exp"]) - int(claims["iat"]) > limit:
            msg = "the token is valid for longer than this trust allows"
            raise WorkloadIdentityRejected(msg, reason="lifetime")
        if not trust.accepts_claims(claims):
            msg = "the token lacks a claim this trust requires"
            raise WorkloadIdentityRejected(msg, reason="claims")
        return OidcWorkload(issuer=trust.issuer, subject=subject, claims=claims)

    def _key(self, issuer: str, kid: str) -> dict[str, Any] | None:
        """The issuer's key for a `kid`, fetching when the cache is stale or lacks it.

        Args:
            issuer: The trusted issuer.
            kid: The token's key id.

        Returns:
            The JWK, or `None` when the issuer publishes none by that id.

        Raises:
            WorkloadIdentityUnavailable: The keys could not be fetched, now or within the
                cooldown, and no unexpired cached key answers.
        """
        with self._lock:
            entry = self._entry(issuer)
            fetch = self._refresh(issuer, entry) if self._is_due(entry, kid) else None
        if fetch is not None:
            fetch.done.wait(max(0.0, fetch.started_at + self._fetch_deadline - self._clock()))
        with self._lock:
            unanswered = entry.failed or entry.running is not None
            expired = self._clock() - entry.fetched_at >= self._expiry
            if unanswered and (expired or kid not in entry.keys):
                msg = "the issuer's signing keys could not be fetched"
                raise WorkloadIdentityUnavailable(msg)
            return entry.keys.get(kid)

    def _entry(self, issuer: str) -> _IssuerKeys:
        """The issuer's cache entry, marked as just used, making room for it when it is new.

        An issuer whose fetch is still running is never dropped, so the limit also holds for
        the fetches running at once.

        Args:
            issuer: The trusted issuer. The lock must be held.

        Returns:
            The entry.

        Raises:
            WorkloadIdentityUnavailable: Every cached issuer has a fetch running.
        """
        entry = self._issuers.get(issuer)
        if entry is None:
            if len(self._issuers) >= self._max_issuers:
                idle = next((name for name, cached in self._issuers.items() if cached.running is None), None)
                if idle is None:
                    msg = "too many issuers are being asked for their signing keys"
                    raise WorkloadIdentityUnavailable(msg)
                del self._issuers[idle]
            entry = self._issuers[issuer] = _IssuerKeys()
        self._issuers.move_to_end(issuer)
        return entry

    def _is_due(self, entry: _IssuerKeys, kid: str) -> bool:
        """Whether the issuer should be asked before answering for a `kid`.

        Args:
            entry: What is known of the issuer. The lock must be held.
            kid: The token's key id.

        Returns:
            True when the keys are stale or lack the `kid`, unless the cooldown holds it off.
        """
        now = self._clock()
        stale = now - entry.fetched_at >= self._ttl
        if stale and not entry.failed:
            return True
        return (stale or kid not in entry.keys) and now - entry.attempted_at >= self._cooldown

    def _refresh(self, issuer: str, entry: _IssuerKeys) -> _Fetch:
        """Join the issuer's running fetch, or start one on a thread of its own.

        An issuer has at most one fetch running, however long it takes.

        Args:
            issuer: The trusted issuer.
            entry: What is known of the issuer. The lock must be held.

        Returns:
            The fetch to wait for.
        """
        if entry.running is None:
            fetch = _Fetch(started_at=self._clock(), done=threading.Event())
            context = contextvars.copy_context()
            threading.Thread(
                target=context.run, args=(self._record, issuer, entry, fetch), name="workload-jwks", daemon=True
            ).start()
            entry.running = fetch
        return entry.running

    def _record(self, issuer: str, entry: _IssuerKeys, fetch: _Fetch) -> None:
        """Fetch an issuer's keys and record the outcome, keeping the old keys on a failure.

        Args:
            issuer: The trusted issuer.
            entry: What is known of the issuer.
            fetch: The fetch this call carries out.
        """
        keys: dict[str, dict[str, Any]] | None = None
        try:
            keys = self._fetch(issuer)
        finally:
            with self._lock:
                entry.failed = keys is None
                entry.attempted_at = self._clock()
                entry.running = None
                if keys is not None:
                    entry.keys = keys
                    entry.fetched_at = fetch.started_at
            fetch.done.set()

    def _fetch(self, issuer: str) -> dict[str, dict[str, Any]] | None:
        """Read the issuer's discovery document and the key set it names.

        Args:
            issuer: The trusted issuer.

        Returns:
            The signing keys by `kid`, or `None` when they could not be read.
        """
        document = self._json(f"{issuer.rstrip('/')}/.well-known/openid-configuration")
        jwks_uri = document.get("jwks_uri")
        entries: object = None
        if document.get("issuer") == issuer and isinstance(jwks_uri, str) and jwks_uri.startswith("https://"):
            entries = self._json(jwks_uri).get("keys")
        if not isinstance(entries, list):
            return None
        return {
            entry["kid"]: entry
            for entry in entries
            if isinstance(entry, dict) and isinstance(entry.get("kid"), str) and entry.get("use", "sig") == "sig"
        }

    def _json(self, url: str) -> dict[str, Any]:
        """Fetch a JSON object.

        Args:
            url: The `https` URL.

        Returns:
            The object, or an empty one when the fetch failed or answered anything else.
        """
        import httpx  # noqa: PLC0415

        try:
            response = self._client.get(url, headers={"accept": "application/json"}, follow_redirects=False)
            body = json.loads(response.content) if response.status_code == HTTPStatus.OK else None
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, RecursionError):
            return {}
        return body if isinstance(body, dict) else {}


def _default_client() -> httpx.Client:
    """The client that cannot be steered to a private address or a redirect."""
    from webbpulse.http.safe_client import safe_client  # noqa: PLC0415

    return safe_client()


def _is_claim_value(value: object) -> bool:
    """Whether a trust may require a claim to equal this value.

    Args:
        value: The registered value.

    Returns:
        True for an integer, a boolean or a string that is not blank.
    """
    return bool(value.strip()) if isinstance(value, str) else isinstance(value, int)


def _sts_host(region: str) -> str:
    """The regional STS host.

    Args:
        region: An AWS region under `amazonaws.com`.

    Returns:
        The host name.
    """
    return f"sts.{region}.amazonaws.com"


def _proof_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """The proof's headers by lower-case name.

    Args:
        headers: The headers as the caller sent them.

    Returns:
        The headers, every one of them on the allowlist.

    Raises:
        WorkloadIdentityRejected: A header is off the allowlist, repeated, too long or holds a
            character that does not belong in a header.
    """
    proof: dict[str, str] = {}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered not in AWS_PROOF_HEADERS or lowered in proof:
            msg = "the proof carries a header that is not allowed"
            raise WorkloadIdentityRejected(msg, reason="headers")
        if len(value) > _MAX_PROOF_CHARACTERS or not value.isascii() or not value.isprintable():
            msg = "the proof carries an unusable header value"
            raise WorkloadIdentityRejected(msg, reason="malformed")
        proof[lowered] = value
    return proof


def _assumed_role(arn: str) -> AwsWorkload:
    """Read an assumed role session ARN.

    Args:
        arn: The ARN STS returned.

    Returns:
        The session.

    Raises:
        WorkloadIdentityRejected: The caller is a user, the account root or a federated user,
            none of which is a workload role.
    """
    match = _ASSUMED_ROLE.fullmatch(arn)
    if match is None:
        msg = "the caller is not an assumed role"
        raise WorkloadIdentityRejected(msg, reason="caller")
    return AwsWorkload(
        arn=arn,
        partition=match["partition"],
        account_id=match["account"],
        role_name=match["role"],
        session_name=match["session"],
    )


def _token_header(token: str) -> tuple[str, str]:
    """The algorithm and key id a token names, before anything is fetched.

    Args:
        token: The compact JWT.

    Returns:
        The algorithm and the `kid`.

    Raises:
        WorkloadIdentityRejected: The token is unreadable, its algorithm is not an accepted
            asymmetric one, or it names no key.
    """
    import jwt  # noqa: PLC0415

    try:
        header = jwt.get_unverified_header(token) if len(token) <= _MAX_PROOF_CHARACTERS else {}
    except jwt.PyJWTError:
        header = {}
    algorithm, kid = header.get("alg"), header.get("kid")
    if algorithm not in WORKLOAD_TOKEN_ALGORITHMS or not isinstance(kid, str) or not kid:
        msg = "the token header is unusable"
        raise WorkloadIdentityRejected(msg, reason="malformed")
    return str(algorithm), kid
