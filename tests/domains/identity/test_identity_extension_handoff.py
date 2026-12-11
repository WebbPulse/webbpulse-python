"""Tests for the handoff redirect policies: the Chrome extension policy and the desktop default."""

from __future__ import annotations

from typing import Any

import pytest

from webbpulse.identity import IdentitySettings, InMemoryIdentityTokenStore
from webbpulse.identity.desktop_handoff import (
    HANDOFF_PURPOSE,
    ChromeExtensionRedirectPolicy,
    DesktopHandoffService,
    DesktopRedirectPolicy,
    HandoffRejected,
    RedirectPolicy,
    normalise_extension_id,
)
from webbpulse.identity.oauth import new_pkce_verifier, pkce_challenge
from webbpulse.identity.storage import hash_token

KEY_A = "arn:aws:kms:us-west-2:111122223333:key/aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
SCHEME = "exampleapp"
EXT = "abcdefghijklmnopabcdefghijklmnop"
OTHER_EXT = "ponmlkjihgfedcbaponmlkjihgfedcba"
UNKNOWN_EXT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CHROMIUMAPP_URI = f"https://{EXT}.chromiumapp.org/"
EXTENSION_URI = f"chrome-extension://{EXT}/"
USER = "user-abc"


def build_settings(**overrides: Any) -> IdentitySettings:
    """An `IdentitySettings` with one desktop scheme allow-listed."""
    values: dict[str, Any] = {
        "environment": "test",
        "issuer": "https://api.staging.example.com/api/auth",
        "audience": "webbpulse-staging",
        "signing_key_arns": [KEY_A],
        "desktop_handoff_schemes": [SCHEME],
    }
    values.update(overrides)
    return IdentitySettings(**values)


def extension_service(
    store: InMemoryIdentityTokenStore | None = None, ids: str | list[str] | None = None
) -> DesktopHandoffService:
    """A handoff service under the extension policy for `EXT` and `OTHER_EXT`."""
    return DesktopHandoffService(
        build_settings(),
        store or InMemoryIdentityTokenStore(),
        redirect_policy=ChromeExtensionRedirectPolicy([EXT, OTHER_EXT] if ids is None else ids),
    )


def mint(service: DesktopHandoffService, verifier: str, **target: str) -> str:
    """Mint a code bound to `verifier`'s challenge and the given target field."""
    return service.mint(
        USER,
        code_challenge=pkce_challenge(verifier),
        code_challenge_method="S256",
        amr=["pwd", "otp"],
        auth_time=1_700_000_000,
        family_id="family-1",
        **target,
    ).code


class TestChromeExtensionPolicy:
    """Which redirect URIs the extension policy accepts, and how it canonicalises them."""

    def test_it_satisfies_the_protocol(self) -> None:
        """Both shipped policies are `RedirectPolicy`s."""
        policies: list[RedirectPolicy] = [ChromeExtensionRedirectPolicy([EXT]), DesktopRedirectPolicy([SCHEME])]
        assert [policy.target_field for policy in policies] == ["redirect_uri", "scheme"]

    @pytest.mark.parametrize(
        ("uri", "canonical"),
        [
            (CHROMIUMAPP_URI, CHROMIUMAPP_URI),
            (EXTENSION_URI, EXTENSION_URI),
            (f"https://{EXT}.chromiumapp.org", CHROMIUMAPP_URI),
            (f"HTTPS://{EXT.upper()}.ChromiumApp.org/", CHROMIUMAPP_URI),
            (f"https://{EXT}.chromiumapp.org/callback", f"https://{EXT}.chromiumapp.org/callback"),
            (f"chrome-extension://{EXT}/handoff.html", f"chrome-extension://{EXT}/handoff.html"),
            (f"https://{OTHER_EXT}.chromiumapp.org/", f"https://{OTHER_EXT}.chromiumapp.org/"),
        ],
    )
    def test_an_allow_listed_id_is_accepted(self, uri: str, canonical: str) -> None:
        """Both redirect URI forms are accepted for an allow-listed id, canonicalised."""
        policy = ChromeExtensionRedirectPolicy([EXT, OTHER_EXT])
        assert policy.canonical_target(uri) == canonical
        assert policy.extension_id_for(uri) in {EXT, OTHER_EXT}

    @pytest.mark.parametrize(
        "uri",
        [
            f"https://{UNKNOWN_EXT}.chromiumapp.org/",
            f"chrome-extension://{UNKNOWN_EXT}/",
            f"https://{EXT}.chromiumapp.org.evil.com/",
            f"https://evil{EXT}.chromiumapp.org/",
            f"https://evil.{EXT}.chromiumapp.org/",
            f"https://{EXT}xchromiumapp.org/",
            f"https://{EXT}.chromiumapp.com/",
            f"https://{EXT}.evil.com/",
            f"https://{EXT}/",
            f"chrome-extension://{EXT}.chromiumapp.org/",
            f"chrome-extension://{EXT[:-1]}/",
            f"chrome-extension://{EXT[:-1]}z/",
            f"http://{EXT}.chromiumapp.org/",
            f"ftp://{EXT}.chromiumapp.org/",
            f"javascript://{EXT}.chromiumapp.org/",
            f"{EXT}.chromiumapp.org/",
            f"//{EXT}.chromiumapp.org/",
            f"https://{EXT}.chromiumapp.org/?next=https://evil.com",
            f"https://{EXT}.chromiumapp.org/#code=x",
            f"https://{EXT}.chromiumapp.org@evil.com/",
            f"https://user:pass@{EXT}.chromiumapp.org/",
            f"https://evil.com/{EXT}.chromiumapp.org/",
            f"https://evil.com\\@{EXT}.chromiumapp.org/",
            f"https://{EXT}.chromiumapp.org:443/",
            f"https://{EXT}.chromiumapp.org:8443/",
            f"https://{EXT}.chromiumapp.org//evil.com/",
            f"https://{EXT}.chromiumapp.org/../evil",
            f"https://{EXT}.chromiumapp.org/./x",
            f"https://{EXT}.chromiumapp.org/%2e%2e/evil",
            f"https://{EXT}.chromiumapp.org/ x",
            f" https://{EXT}.chromiumapp.org/",
            f"https://{EXT}.chromiumapp.org/\n",
            f"https://{EXT}.chromiumapp.org/" + "a" * 2048,
            "",
        ],
    )
    def test_unknown_lookalike_and_tricked_uris_are_refused(self, uri: str) -> None:
        """Unknown ids, lookalike hosts, other schemes, and path, query or credential tricks are refused."""
        policy = ChromeExtensionRedirectPolicy([EXT])
        assert policy.canonical_target(uri) is None
        assert policy.extension_id_for(uri) is None

    def test_an_empty_path_is_canonicalised_to_a_slash(self) -> None:
        """`chrome-extension://<id>` and `chrome-extension://<id>/` bind the same target."""
        policy = ChromeExtensionRedirectPolicy([EXT])
        assert policy.canonical_target(f"chrome-extension://{EXT}") == EXTENSION_URI

    def test_the_allowlist_is_normalised(self) -> None:
        """Prefixes, slashes, case, whitespace, blanks and duplicates are cleaned."""
        policy = ChromeExtensionRedirectPolicy([f" chrome-extension://{EXT.upper()}/ ", "", EXT])
        assert policy.allowed_ids == frozenset({EXT})

    def test_a_comma_separated_string_is_split(self) -> None:
        """A `CHROME_EXTENSION_IDS` style value is taken as is."""
        policy = ChromeExtensionRedirectPolicy(f"{EXT}, chrome-extension://{OTHER_EXT},")
        assert policy.allowed_ids == frozenset({EXT, OTHER_EXT})

    def test_an_empty_allowlist_allows_nothing(self) -> None:
        """No id is allowed unless one is configured."""
        policy = ChromeExtensionRedirectPolicy("")
        assert policy.allowed_ids == frozenset()
        assert policy.canonical_target(CHROMIUMAPP_URI) is None

    @pytest.mark.parametrize("entry", ["not-an-id", EXT[:-1], f"{EXT}q", "https://example.com"])
    def test_a_malformed_id_fails_at_construction(self, entry: str) -> None:
        """A misconfigured allowlist raises rather than silently allowing nothing."""
        with pytest.raises(ValueError, match="32 character Chrome extension id"):
            ChromeExtensionRedirectPolicy([entry])

    def test_normalise_extension_id(self) -> None:
        """The prefix, trailing slash, case and whitespace are dropped."""
        assert normalise_extension_id(f"  chrome-extension://{EXT.upper()}/ ") == EXT


class TestDesktopPolicy:
    """The default policy keeps the scheme behaviour."""

    def test_the_default_policy_reads_the_settings_schemes(self) -> None:
        """With no policy given, the service uses the desktop policy over the settings allowlist."""
        service = DesktopHandoffService(build_settings(), InMemoryIdentityTokenStore())
        assert isinstance(service.redirect_policy, DesktopRedirectPolicy)
        assert service.allows(" ExampleApp:// ")
        assert not service.allows("other")
        assert not service.allows(CHROMIUMAPP_URI)

    def test_an_empty_scheme_allowlist_allows_nothing(self) -> None:
        """No scheme is allowed by an empty allowlist."""
        assert DesktopRedirectPolicy([]).canonical_target(SCHEME) is None

    def test_the_desktop_round_trip_is_unchanged(self) -> None:
        """A scheme-bound code redeems with the scheme and stores it under `scheme`."""
        store = InMemoryIdentityTokenStore()
        service = DesktopHandoffService(build_settings(), store)
        verifier = new_pkce_verifier()
        code = mint(service, verifier, scheme="ExampleApp://")
        stored = store.get(hash_token(code))
        assert stored is not None
        assert stored.purpose == HANDOFF_PURPOSE
        assert stored.attributes["scheme"] == SCHEME
        assert "redirect_uri" not in stored.attributes
        redeemed = service.redeem(code, code_verifier=verifier, scheme=SCHEME)
        assert (redeemed.scheme, redeemed.redirect_uri) == (SCHEME, "")

    def test_a_desktop_service_refuses_a_redirect_uri(self) -> None:
        """A redirect URI is not a scheme, alone or alongside one."""
        service = DesktopHandoffService(build_settings(), InMemoryIdentityTokenStore())
        for target in ({"redirect_uri": CHROMIUMAPP_URI}, {"scheme": SCHEME, "redirect_uri": CHROMIUMAPP_URI}):
            with pytest.raises(HandoffRejected) as refused:
                mint(service, new_pkce_verifier(), **target)
            assert refused.value.error_code == "HANDOFF_SCHEME_NOT_ALLOWED"


class TestExtensionService:
    """Minting and redeeming under the extension policy."""

    def test_the_round_trip_binds_the_canonical_redirect_uri(self) -> None:
        """An allow-listed redirect URI gets a code, which redeems with the verifier."""
        store = InMemoryIdentityTokenStore()
        service = extension_service(store)
        verifier = new_pkce_verifier()
        code = mint(service, verifier, redirect_uri=f"https://{EXT}.chromiumapp.org")
        stored = store.get(hash_token(code))
        assert stored is not None
        assert stored.attributes["redirect_uri"] == CHROMIUMAPP_URI
        assert "scheme" not in stored.attributes
        redeemed = service.redeem(code, code_verifier=verifier, redirect_uri=CHROMIUMAPP_URI)
        assert redeemed.user_id == USER
        assert redeemed.amr == ("pwd", "otp")
        assert redeemed.auth_time == 1_700_000_000
        assert redeemed.source_family_id == "family-1"
        assert (redeemed.scheme, redeemed.redirect_uri) == ("", CHROMIUMAPP_URI)

    def test_the_policy_reads_a_csv_of_ids(self) -> None:
        """The constructor takes CarModPicker's `CHROME_EXTENSION_IDS` value directly."""
        service = extension_service(ids=f"{UNKNOWN_EXT},{EXT}")
        verifier = new_pkce_verifier()
        code = mint(service, verifier, redirect_uri=EXTENSION_URI)
        assert service.redeem(code, code_verifier=verifier, redirect_uri=EXTENSION_URI).redirect_uri == EXTENSION_URI

    @pytest.mark.parametrize(
        "target",
        [
            {"redirect_uri": f"https://{UNKNOWN_EXT}.chromiumapp.org/"},
            {"redirect_uri": f"https://{EXT}.chromiumapp.org.evil.com/"},
            {"redirect_uri": f"https://evil{EXT}.chromiumapp.org/"},
            {"redirect_uri": f"http://{EXT}.chromiumapp.org/"},
            {"redirect_uri": f"https://{EXT}.chromiumapp.org/?x=1"},
            {"scheme": SCHEME},
            {"scheme": SCHEME, "redirect_uri": CHROMIUMAPP_URI},
            {},
        ],
    )
    def test_a_refused_target_writes_nothing(self, target: dict[str, str]) -> None:
        """Unknown ids, lookalikes, http, queries and a scheme are refused before any write."""
        store = InMemoryIdentityTokenStore()
        with pytest.raises(HandoffRejected) as refused:
            mint(extension_service(store), new_pkce_verifier(), **target)
        assert refused.value.error_code == "HANDOFF_SCHEME_NOT_ALLOWED"
        assert refused.value.status_code == 400

    def test_a_wrong_verifier_is_refused_and_burns_the_code(self) -> None:
        """The S256 check runs at exchange, and a failed one spends the code."""
        service = extension_service()
        verifier = new_pkce_verifier()
        code = mint(service, verifier, redirect_uri=CHROMIUMAPP_URI)
        with pytest.raises(HandoffRejected) as refused:
            service.redeem(code, code_verifier=new_pkce_verifier(), redirect_uri=CHROMIUMAPP_URI)
        assert refused.value.error_code == "HANDOFF_INVALID"
        with pytest.raises(HandoffRejected):
            service.redeem(code, code_verifier=verifier, redirect_uri=CHROMIUMAPP_URI)

    def test_a_plain_challenge_method_is_refused(self) -> None:
        """Only S256 binds an extension code."""
        with pytest.raises(HandoffRejected) as refused:
            extension_service().mint(
                USER,
                code_challenge=pkce_challenge(new_pkce_verifier()),
                code_challenge_method="plain",
                amr=["pwd"],
                auth_time=1,
                family_id="family-1",
                redirect_uri=CHROMIUMAPP_URI,
            )
        assert refused.value.error_code == "HANDOFF_INVALID_REQUEST"

    @pytest.mark.parametrize(
        ("scheme", "redirect_uri"),
        [
            ("", EXTENSION_URI),
            ("", f"https://{OTHER_EXT}.chromiumapp.org/"),
            ("", f"https://{EXT}.chromiumapp.org/other"),
            ("", f"https://{EXT}.chromiumapp.org.evil.com/"),
            (SCHEME, ""),
            (SCHEME, CHROMIUMAPP_URI),
        ],
    )
    def test_another_target_at_exchange_is_refused(self, scheme: str, redirect_uri: str) -> None:
        """The code redeems only for the exact redirect URI it was bound to."""
        service = extension_service()
        verifier = new_pkce_verifier()
        code = mint(service, verifier, redirect_uri=CHROMIUMAPP_URI)
        with pytest.raises(HandoffRejected) as refused:
            service.redeem(code, code_verifier=verifier, scheme=scheme, redirect_uri=redirect_uri)
        assert refused.value.error_code == "HANDOFF_INVALID"

    def test_an_id_removed_from_the_allowlist_stops_redeeming(self) -> None:
        """A code bound to an id that is no longer allowed cannot be spent."""
        store = InMemoryIdentityTokenStore()
        verifier = new_pkce_verifier()
        code = mint(extension_service(store), verifier, redirect_uri=CHROMIUMAPP_URI)
        with pytest.raises(HandoffRejected):
            extension_service(store, ids=[OTHER_EXT]).redeem(code, code_verifier=verifier, redirect_uri=CHROMIUMAPP_URI)

    def test_codes_do_not_cross_between_policies(self) -> None:
        """Over one store, a desktop code cannot be redeemed as an extension code, nor the reverse."""
        store = InMemoryIdentityTokenStore()
        desktop = DesktopHandoffService(build_settings(), store)
        extension = extension_service(store)
        verifier = new_pkce_verifier()
        desktop_code = mint(desktop, verifier, scheme=SCHEME)
        with pytest.raises(HandoffRejected):
            extension.redeem(desktop_code, code_verifier=verifier, redirect_uri=CHROMIUMAPP_URI)
        extension_code = mint(extension, verifier, redirect_uri=CHROMIUMAPP_URI)
        with pytest.raises(HandoffRejected):
            desktop.redeem(extension_code, code_verifier=verifier, scheme=SCHEME)

    def test_nobody_signed_in_cannot_mint(self) -> None:
        """An empty user id is refused as unauthenticated."""
        with pytest.raises(HandoffRejected) as refused:
            extension_service().mint(
                "",
                code_challenge=pkce_challenge(new_pkce_verifier()),
                code_challenge_method="S256",
                amr=["pwd"],
                auth_time=1,
                family_id="family-1",
                redirect_uri=CHROMIUMAPP_URI,
            )
        assert (refused.value.error_code, refused.value.status_code) == ("NOT_AUTHENTICATED", 401)

    @pytest.mark.parametrize("code", ["", "x" * 129])
    def test_an_empty_or_oversized_code_is_refused(self, code: str) -> None:
        """A code that cannot be one is refused before the store is read."""
        with pytest.raises(HandoffRejected):
            extension_service().redeem(code, code_verifier=new_pkce_verifier(), redirect_uri=CHROMIUMAPP_URI)
