# Changelog

Notable changes to the `webbpulse` package. The version here is the one in
`src/webbpulse/_version.py`, and a release is that edit plus the matching `v<version>` tag.

This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.268.0

### Security

- `POST /password` ends every session but the one that asked, and `POST /reset/confirm` ends every session, always from what the store finds for the account (PLAT-1158). Both ignore `family_ids` in the request body, which older clients may still send.

### Changed

- The password changed email says the other sessions ended only when the store could find them.
- `IdentityFlows.change_password` and `confirm_password_reset` no longer take `family_ids`.

## 0.267.0

### Security

- `POST /logout` and `POST /logout-all` act only on the account the tab was signed in to (PLAT-1152). When the bearer token and the refresh cookie belong to different accounts, the cookie and its session are left alone and the answer carries no `Set-Cookie`.
- `POST /logout` ends the session the bearer token names as well as the cookie's, when that session is the token's own account's. An expired token still counts here, and nowhere else.

### Changed

- `POST /logout` answers 503 with the code `SIGN_OUT_INCOMPLETE`, and keeps the cookie, when a session it should end could not be ended. It was a 500. Both sessions are attempted either way, and repeating the request is safe. It answers the same, and ends nothing, when a signing key did not load and the bearer token cannot be checked.
- `IdentityFlows.logout` returns a `SignOutResult` instead of a count, and `SignedOutEverywhere` gains `clear_cookie`. Both say whether the refresh cookie is the caller's to clear.
- Since 0.266.0, `POST /logout-all` also ends the sessions of connected OAuth clients, such as MCP clients, because they belong to the same user.

## 0.266.0

### Security

- `POST /logout-all` ends every session the caller has. Before, it ended only the sessions the request itself named. The session that asked is still revoked directly as well.

### Changed

- `POST /logout-all` answers `partial` beside `signed_out`. It is `true` only when the refresh store has no user index and so cannot list the caller's sessions; only the session that asked has ended then.
- `IdentityFlows.logout_all` returns `SignedOutEverywhere(revoked, complete)` instead of a count, and its `family_ids` add to the sessions the store finds rather than replacing them.

## 0.265.0

### Security

- `POST /refresh` answers an unknown, revoked or expired cookie with the 401 that clears it, however many its address has sent (PLAT-1150). In 0.264.0 the 121st in 15 minutes got a 429 that kept the cookie, so a client that waits on a 429 could hold someone off the sign-in page. The limits of 120 per session and 3,000 per address are unchanged.
- `TokenService.mint_access_token` raises `ValueError` for a subject that is empty or only whitespace, and signs nothing (PLAT-1154). The shared sign-in flow already refused an empty account id; this covers code that calls it directly.

### Removed

- `webbpulse.identity.router.REFRESH_INVALID_IP_LIMIT`, added in 0.264.0. `SessionService.rotate` now calls `admit` only for a token it can still rotate or replay.

## 0.264.1

### Fixed

- The end-to-end suite waits when API Gateway throttles its route and authorizer reads, instead of failing before any test runs (PLAT-1151). A Terraform plan on the same account spends the same quota. Each page is retried up to six times over at most 51 seconds, and only for a throttling error: any other error still fails on the first call.

## 0.264.0

### Security

- `POST /refresh` counts by session, so people sharing one office address no longer use up each other's refreshes (PLAT-1149). The limits per 15 minutes are 120 for a session, counted by its stored `family_id`; 120 per address for cookies that are unknown, revoked or expired; and 3,000 per address for every refresh, checked before the token is read. IPv6 addresses are grouped by /64.
- A 429 from any of them carries `Retry-After`, keeps the cookie and leaves the session as it was. A request with no cookie meets only the 3,000 limit. A counter that cannot be reached still refuses with a 429 and a wait of at most 5 seconds.
- A product with its own limiter on this path must raise or exempt it, or that lower limit still applies.

### Changed

- `webbpulse.identity.router.REFRESH_IP_LIMIT` is now the 3,000 limit. `REFRESH_SESSION_LIMIT` and `REFRESH_INVALID_IP_LIMIT` are new.

### Added

- `webbpulse.ratelimit.rate_limit_refusal` builds the 429 `rate_limit` raises, for a route that counts inside its handler.
- `SessionService.rotate` and `IdentityFlows.refresh` take `admit`, called after the token is read and before anything is written.

## 0.263.0

### Added

- `webbpulse.events.RetryLater` lets a queue consumer wait for an API that is rate limited or down without using up the queue's receive count (PLAT-367). `handle_records` sends the SQS record back to its own queue with the delay the handler names, or a backoff from one minute to fifteen, and reports the received copy as handled. A record still being deferred a day after it was first queued counts as failed, so it reaches the dead letter queue. The consumer's role needs `sqs:SendMessage` on its queue, and its handler must be safe to run twice. FIFO queues and streams keep their own retry.
- `webbpulse.events.requeue_record` does the same for a consumer that runs its own loop.
- `webbpulse.events.original_message_id` is the same for every copy of a deferred record, so a handler can spot a repeat.

## 0.262.1

### Security

- `mint_gate_cookies` masks the signed `CloudFront-Policy` and `CloudFront-Signature` values in the GitHub Actions log as it mints them (PLAT-1111). A failed Playwright request quotes its `cookie` header, which put a usable staging session in a public log until it expired an hour later. `CloudFront-Key-Pair-Id` is a public id and is not masked.

## 0.262.0

### Added

- `webbpulse.e2e.visual`, a pytest plugin that captures a product's listed pages at phone, tablet and desktop size in light and dark, for an agent to review on a pull request (PLAT-1131). It writes the images and a `captures.json` that also records sideways scrolling and console errors. The `visual-review.yml` workflow in WebbPulse/.github compares them with the base branch's.
- It refuses any stage but `local`, and any web or API address that is not loopback, because a public repository's images are public.

## 0.261.1

### Fixed

- `MonthlyAllowance.take` keeps a refusal when the month's total cannot be read afterwards, and answers `used=None` (PLAT-1134). With `on_error="open"` it used to allow that call past a spent limit.

## 0.261.0

### Added

- `webbpulse.allowance.MonthlyAllowance` takes an amount, such as the bytes of a file, from a tenant's limit for the UTC calendar month in one conditional write on the `rate-limits` table (PLAT-1126). `AllowanceDecision.crossed(percent)` is true for the one call that passes a share of the limit, so a product can warn once. With `overshoot=True` the call that passes the limit is allowed and later ones are refused. `month_resets_at(now)` is when the month ends.
- `webbpulse.storage.presigned_get` takes `response_cache_control`, signed in like the other response headers.

## 0.260.0

### Added

- `build_ses_client` builds an SES v2 client that gives up after about 14 seconds, so a stalled send raises inside a 29 second function instead of being stopped with it (PLAT-1123). It waits 2 seconds to connect and 8 for an answer, and makes at most 3 tries in the first 4 seconds. Products that call `boto3.client("sesv2")` for mail should use it instead.
- `is_safe_to_resend` says whether a failed send can be repeated without delivering it twice: yes for throttling and a connection that was never made, no for anything else. It reads an `EmailSendFailed` or the client's own error.

### Changed

- `build_email_sender` uses `build_ses_client` when it is given no client. A lost answer or a server error is no longer retried, because SES may already have taken the message. It now fails the send, where boto3 used to try again.

## 0.259.0

### Added

- `webbpulse.ratelimit.Quota` gains `per_month`, a cap over the UTC calendar month that costs no extra write (PLAT-1119). A quota sets `per_day` or `per_month`, not both. Raising the quota lifts a monthly refusal on the next request.
- `RateLimitSubject` gains `multiplier`, 1 by default, which scales the tenant's `per_month` only, for a pool priced per seat. `Quota.scaled(multiplier)` does the same for a direct `check_key` call.
- `RateLimitDecision.window` is `"minute"`, `"day"` or `"month"` for a tiered quota, so a product can answer a spent month differently from a burst. The `Rate limit exceeded.` log carries it as `rate_limit_window`.
- `webbpulse.messages.monthly_limit_reached` is the 429 sentence `default_renderer` uses for a spent month. `Retry-After` is then the time left in the month, so a client must cap how long it sleeps.

## 0.258.0

### Added

- The browser helpers in `webbpulse.e2e` recognise API calls a web app makes on its own host, under `<web base URL>/api`, as well as on the API host (PLAT-1121). This covers `FailedRequests`, `ConsoleErrors`, `ReadOnlyRouteGuard` and `page_budget_request_filter`, and the shared fixtures pass the web base URL already. Nothing else on the web host counts as an API call.
- `ReadOnlyRouteGuard.for_api` and `api_host_filter` take an optional `web_base_url`. `ReadOnlyRouteGuard.base_urls` lists every base to intercept. Code that builds a guard itself must pass `web_base_url` before its web app calls a same-origin API, or writes there are not blocked.

### Changed

- `webbpulse.e2e.page_budget.EnvironmentLike` also requires `web_base_url`.

## 0.257.0

### Added

- `SesV2EmailSender`, `SesV2EmailSender.from_settings` and `build_email_sender` take a `from_name`, sent beside the from address as `Product <no-reply@...>` (PLAT-1024). It is quoted and encoded as needed, a line break or control character is refused, and an `email_from` that already has a name is left alone.

### Changed

- `from_settings` and `build_email_sender` show the settings' `product_name` by default, so every consumer that builds its sender from `IdentitySettings` sends named mail with no change. Pass `from_name=""` to keep the bare address. Settings with no `product_name`, and direct `SesV2EmailSender(...)` calls, still send the bare address until they pass a name.

## 0.256.0

### Added

- `webbpulse-gh-review --role sec` marks a security review with `Review-Role: sec` and `Reviewed-Head: <sha>` lines (PLAT-1049). It is refused unless `~/.config/webbpulse/review-roles.json` lists the `--agent-id`, so the hub must write that file before this release is installed. Reviews without a role never read it.
- `webbpulse-gh-review-verify PR -R OWNER/NAME --role sec --commit SHA` exits 0 only when that commit is the head and the latest security review there is an approval. `webbpulse.ops.gh_review_roles.is_role_approval` is the same check in Python. This stops mistakes, not deliberate misuse: the lines are plain text.
- `GitHubAppClient.list_pull_request_reviews` lists every review of a pull request, and raises rather than answer a partial list.

### Changed

- `webbpulse-gh-review` refuses a body that starts with "SEC review" without `--role sec`, and any body that writes a `Review-Role` or `Reviewed-Head` line itself. A `SEC review: APPROVE at <sha>` approval without those lines still counts if it was submitted before `CUTOVER`.

## 0.255.0

### Added

- `OidcTrust` gains optional `required_claims` and `max_lifetime_seconds`. A token that lacks a required claim value, or whose lifetime is longer than the limit, is rejected with reason `claims` or `lifetime` (PLAT-1050).

### Changed

- Breaking: in `webbpulse.e2e.iam_probes`, `probe_wrong_org(foreign_org_id, ...)` is now `probe_org_isolation(own_org_id, foreign_org_id, ...)` and `assert_access_denied` is now `assert_isolated` (PLAT-1054). Every cross-org denial is paired with the same call for the caller's own org, which must succeed, so a role that can do nothing no longer passes as isolated. The probes answer `IsolationProbe` and `PROBE_PURPOSE` is gone.
- `OidcWorkloadVerifier` waits at most `fetch_deadline_seconds`, 5 by default, for a slow issuer's keys, then raises `WorkloadIdentityUnavailable` (PLAT-974).
- `OidcWorkloadVerifier` keeps an issuer's last good keys through an outage. By default they verify only until `key_ttl_seconds` old. `outage_grace_seconds`, 0 by default, lets them keep verifying past that, and a key withdrawn during the outage keeps working as long. It is opt-in: a product that sets it needs SEC's review and then Tyler's yes, asked for through the hub (PLAT-974).
- `OidcWorkloadVerifier` caches at most `max_issuers` issuers, 256 by default, and drops the least recently used one (PLAT-1050).

## 0.254.0

### Added

- `ApiKeyView` gains an optional `created_by`, so the shared API key list, create and rotate answers name who created each key (PLAT-1067). A rotated key names whoever asked for the rotation. Only callers who may already list a tenant's keys see it.

### Security

- `DynamoOrgDirectory.get_membership` now always reads consistently, so a removed member or a changed role takes effect on the next request (PLAT-1064). The call uses twice the read capacity. `orgs_for_user` stays eventually consistent and must not be used to authorize.

## 0.253.0

### Changed

- In an agent session (`CLAUDE_CODE_SESSION_ID` set), `webbpulse-gh pr create` and the `webbpulse-gh-pre-push` hook now refuse to run when `WEBBPULSE_AGENT_ID` is unset, and record nothing (PLAT-1048). A script that pushes or opens pull requests must export it. Outside an agent session nothing changes.
- An hourly usage counter item in `DynamoUsageCounter` now holds at most 256 batch ids; further batches go to overflow items next to it, so a busy counter no longer hits DynamoDB's item size limit (PLAT-955). Rolling back below 0.253.0 after an hour overflows can undercount or double-count that hour, or make `hourly_totals` raise.
- `window_total` and reads of the open hour now use a consistent `Query`, so a role that calls `window_total` needs `dynamodb:Query` on the usage table (PLAT-955).

### Fixed

- `Repository.put`, `update` and `delete` could send a wrong value in a write condition when several threads shared one DynamoDB client, so a condition that should have refused a write could let it through (PLAT-1060). A retried usage batch could be counted twice. Each condition is now built on its own.

### Security

- `user_code` and `device_code` are now redacted in URLs, spans and logs, and masked as log field names (PLAT-1051). Until now the device sign-in page's URL carried the user code into traces.

## 0.252.0

Includes the breaking change in 0.251.0. A product coming from 0.250.0 or earlier needs the rate-limit table, prefix and role grant described there before it takes this version.

### Changed

- Every password check (login, step-up and password change) and every second-factor check writes a `pending` row to the login attempts before it verifies anything, one extra `PutItem` per attempt (PLAT-1040). Login history shows these rows on the email and MFA keys.
- Log extras with a credential name are now masked whatever their value (PLAT-1045). That includes the exact names `state`, `code`, `key`, `session` and `auth`, and any name containing `token`, so rename an extra that is safe and must stay readable. The identity purge log's `provider_tokens_revoked` count now logs as `[redacted]`.
- Starting an OAuth link, or unlinking a provider, for an account that no longer exists answers 401 `OAUTH_ACCOUNT_MISSING` (PLAT-1046).

### Security

- Password change now shares the sign-in lockout, and `POST {prefix}/password` is limited to 10 requests per 15 minutes per address (PLAT-1040). Wrong guesses there can lock the owner's login, as wrong guesses on the login form already could.
- A failed password or second-factor check whose result cannot be written still counts towards the lockout. If the `pending` row cannot be written, the attempt is refused with a five-second 429 before the credential is checked, and `LockoutFailedClosed` is emitted. A custom attempt store that raises from `recent` now locks for five seconds instead of counting no failures (PLAT-1040).
- `JsonFormatter` masks values under credential-named keys at any depth, through the new `redact_secrets_in_data`. URL attributes are redacted on every span, including botocore, httpx and requests client spans, so a presigned URL's signature no longer reaches a trace (PLAT-1045).
- A disabled account can no longer link or unlink an OAuth provider (PLAT-1046). The JSON routes answer 401 with the product hook's code, such as `ACCOUNT_DISABLED`, and a link already under way ends at the callback with `oauth_error` and stores nothing.
- The e2e trace scrub matches each known secret in its percent-encoded and HTML-escaped spellings too, through the new `secret_spellings` (PLAT-1006).
- The e2e trace scrub finds credentials in HTML form fields, meta tags, relative links and inline scripts. HTML cut short inside a tag has its unparsed tail replaced by the marker (PLAT-1039).

## 0.251.0

### Breaking

- The rate limiter, lockout and email send cap now refuse when their table is unreachable. Every function that limits requests needs the `<DYNAMODB_TABLE_PREFIX>-rate-limits` table and a read/write grant on its role, in staging and production. On Lambda a missing prefix, table or grant now fails at startup. (PLAT-1037)

### Changed

- `RateLimiter`, `TieredRateLimiter` and the `rate_limit` dependency answer 429 with a `Retry-After` of at most five seconds when they cannot count, set `failed_closed` on the decision and emit `RateLimitFailedClosed`. An alarm on `RateLimitFailedOpen` should also cover it. `on_error="open"` keeps the old behaviour for one limit.
- The sign-in lockout locks for five seconds when the attempt history is unreadable, and emits `LockoutFailedClosed`.
- `EmailSendCap` refuses a send it cannot count, including notification mail, and emits `EmailCapFailedClosed`. `on_error="open"` opts out.
- `rate_limit_middleware` still allows requests by default, and `LimitClass(on_error="closed")` closes one class. `SignupVelocityDetector` treats a failed-closed decision as an outage, so it does not suspend organizations.
- The startup check runs when a limiter or cap is built, so one built on first use raises `RateLimitTableUnavailableError` in that request instead. The check only reads: a role with `GetItem` but not `UpdateItem` starts, then answers 429.

## 0.250.0

### Changed

- `IdentityFlows` methods for passkey, OAuth and SSO now raise `LoginRejected` instead of `AuthenticationRefused` for a barred account (PLAT-1042). Consumers that catch `AuthenticationRefused` from those flows must catch `LoginRejected`. The passkey routes answer the same 401, message and code as password login where they answered 500, and the OAuth and SSO callbacks send the browser back to the frontend with `oauth_error` or `sso_error` set to the refusal code, such as `ACCOUNT_DISABLED`.
- TOTP enrol and activate now answer 401 for a barred account and 404 for a deleted one (PLAT-1043). They go through the new `IdentityFlows.begin_totp_enrolment` and `IdentityFlows.activate_totp`, which ask the product's `may_authenticate` hook first. An unverified account can still enrol.

### Fixed

- The identity mailer no longer sends to the `e2e-<run>@e2e.invalid` addresses the e2e suites register (PLAT-972). `SesV2EmailSender.send` returns an empty message id without calling SES and logs `email.ephemeral_skipped` with the purpose, never the address. An empty message id now counts as not sent throughout the identity flows and `CappedEmailSender.send_checked`, so `email.verification_sent` and `password.reset_requested` are no longer logged for a send dropped by the cap or by `RecipientGate`.

### Security

- URL redaction in logs and spans closes five gaps (PLAT-968). `redact_urls_in_text` covers absolute URLs of any scheme, relative URLs with a query or fragment, and a bare path straight after the word `url`. `JsonFormatter` redacts strings nested in dict, list and tuple extras, objects rendered with `str`, and `stackInfo`, through the new public `redact_urls_in_data`. The credential parameter names add `pwd`, `passcode`, `pin`, `nonce`, `SAMLRequest` and `credentials`, and are matched through repeated percent-encoding and behind a client-side route. A mixed-case token with no digit is now recognised, at the cost of also redacting some acronym-heavy identifiers in path segments and query values. Exception events and status descriptions are redacted on every span, including child spans.

## 0.249.0

### Security

- The trace scrub now also applies its URL rules to `text/html` and `text/plain` bodies, whether inline, base64 or saved as a resource (PLAT-1035). A relative path may open a quoted attribute or a tag's text, so a token in `href="/invites/<token>"` is replaced. HTML character references are read as the characters they stand for, the rest of the markup is kept byte for byte, and a page that is not UTF-8 is read as Latin-1 instead of the trace being dropped. The URL scheme pattern starts only at the beginning of a run, so long encoded strings no longer make it quadratic.
- Keeping a scrubbed trace no longer fails at teardown when the temporary directory is on another filesystem (PLAT-1029). The move copies when a rename cannot cross filesystems, and a failed move drops the trace with the usual note and leaves no partial file.
- `IdentityFlows` asks the product's `may_authenticate` hook in the later account steps too, not only at login, refresh and passkey login (PLAT-1020, PLAT-1021). `complete_mfa` and `step_up` refuse a barred account with 401 before spending the code. `request_password_reset` gives the same neutral 200 as an unknown address and sends nothing. `confirm_password_reset` and `confirm_email_change` answer the same `INVALID_LINK` 400 as a dead link, spend the link and write nothing. `change_password` refuses after the current password is proven, and `disable_totp`, `regenerate_recovery_codes`, `request_email_change`, `finish_passkey_registration` and `delete_passkey` refuse a signed-in caller with 401. Steps other than `complete_mfa` and `step_up` judge the account with `email_verified` set to true, so unverified accounts can still reset. Refusals log `account.refused` with the user id and error code.

## 0.248.0

### Security

- The trace scrub no longer misses a token that a URL carries bare, with no `name=` in front of it (PLAT-1030). A fragment or query piece without `=`, such as the token in `/invites#<token>` or `/join?<token>`, is replaced by the encoded marker and the `#` or `?` is kept. Name-shaped pieces stay, such as an in-page anchor like `#comment-3` or a flag like `?debug`. A path segment that follows a token route, such as `invite`, `invites`, `join`, `reset-password`, `verify-email`, `confirm`, `activate`, `magic-link`, `share`, `shared`, `unsubscribe` or `token`, is replaced too unless it is shaped like a name, so `/invites/accept/<token>` keeps `accept`. Hash routes such as `#/magic-link/<token>` are read the same way. Relative paths inside free text, such as a console message, are now scrubbed alongside absolute URLs. As with every value the scrub finds, the token is then replaced wherever else it appears in the trace and is returned among the found values.
- The trace scrub replaces a second-factor login ticket such as `mfa_ticket` by its field name, and a JSON `key` field whose value looks like a minted API key: at least 16 characters with no whitespace and both letters and digits, so an issue key such as `PLAT-1028` stays (PLAT-1028). The `context` fixture now also knows the password of every ephemeral user the process created, including one a case made by calling `create_ephemeral_user` or `attempt_ephemeral_user` itself, through the new `webbpulse.e2e.ephemeral.created_passwords()`.

## 0.247.0

### Changed

- `webbpulse-gh` shows the fix when it refuses a flag before the command, or between `auth` and its subcommand (PLAT-1008): `put flags after the subcommand, e.g. webbpulse-gh pr list -R O/R`.

## 0.246.0

### Security

- A failed browser case's Playwright trace is scrubbed by where credentials sit, not only by the values the suite knew (PLAT-991). The new `webbpulse.e2e.trace_scrub.scrub_trace` replaces the `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` headers, gate-style headers such as `X-Origin-Verify`, every cookie value, local and session storage values, the value of a password input in a snapshot, and any token, secret or password field in a JSON or form body at any depth, whatever its case. Credential keys include the device grant's `device_code` and `user_code`, `jwt`, `credential`, `session_id`, `private_key`, `signature` and `otp`. Every URL in the trace loses the values of its credential query and fragment parameters, such as `token`, `access_token`, `code` and the `state` beside it, `password`, `signature`, `sig`, `key`, `X-Amz-Signature` and `X-Amz-Credential`: page and request URLs, `Referer`, a network entry's `queryString`, and `Location` and `Content-Location` headers even when relative. That covers magic-link, share, invite, reset and OAuth callback links and signed URLs, and the rest of each URL is kept exactly. A body inlined as base64 that is neither JSON nor a form, such as HTML, is decoded so the known and found values are replaced inside it too. A value found that way is then replaced everywhere else it appears, alongside the typed passwords and gate cookies as before and the context's own cookie values, read at teardown.
- The scrub fails closed. A trace entry that does not parse as its name promises, or a secret still present after the scrub, raises `TraceScrubError`, and the `context` fixture then keeps no trace at all: it writes a `<case>-trace-dropped.txt` note naming the entry, never its content, and prints the same line in the failed case's report. A scrubbed trace still opens in Playwright's trace viewer.
- Under `GITHUB_ACTIONS=true` the suite registers each credential it creates with the runner through `::add-mask::` at the moment it exists (PLAT-1011): the minted admin token, the ephemeral user's password, and each session's access token, refresh token and refresh cookies, also after a refresh and a step-up. The command is written past pytest's capture, so it reaches the runner from a passing case and from every xdist worker.

### Added

- `webbpulse.e2e.register_trace_secret(page, secret)` scrubs a value a case types itself, such as a new password, from its trace. It raises `TypeError` for a page the plugin's `context` fixture did not make.
- `webbpulse.e2e.masking.mask_in_runner_log(*values)` masks other values a product suite creates.

## 0.245.1

### Fixed

- `webbpulse-gh` no longer leaves `gh` running when it is told to stop just as it starts `gh`, or while a watch refreshes its token (PLAT-1017). A signal that arrives while `gh` is being started is now acted on once `gh` can be stopped. This holds for one-off calls, captured calls and watches alike, and for a second signal that comes while the wrapper gives `gh` time to act on a Ctrl-C.

## 0.245.0

### Security

- `webbpulse-gh` no longer puts the App token in `gh`'s environment, where `ps -E` shows it to any process of the same user (PLAT-992). `gh` reads it from a `hosts.yml` of mode `0600` in a private `GH_CONFIG_DIR` made for that one call. After the call, also when a signal stops the wrapper, that file holds a dummy token, so a `git` that outlives `gh` is refused instead of falling back to the operator's own login; the directory is deleted a day later. The caller's `config.yml` still applies.
- `webbpulse-gh` refuses `config`.
- The shared state directory is used only when it is a real directory that belongs to this user and that nobody else can write, and its files are never opened through a link.

### Fixed

- `webbpulse-gh` can no longer run itself (PLAT-992). A `gh` on `PATH` that is `webbpulse-gh`, or a script that runs it, is refused before a token is obtained, and a wrapper started from inside `gh` stops at once, except when git asks for a credential. Such a loop had held every call slot on a machine.
- A one-off call no longer queues behind watches: watch polls may use only half of the slots and stand back while a one-off call waits.
- `run watch <id>` ends without `gh run view` when the run passed. That command asks for every job's annotations one job at a time and held a slot throughout. It prints one line with the run's URL instead.
- A captured `gh` call that hangs is stopped after five minutes with exit `124`, so it cannot keep a slot.

### Changed

- A call that finds every slot busy for two minutes exits `71`, names the PIDs that hold them and does not run `gh`. It used to go ahead without a slot after ten minutes. A watch says so and looks again at its next interval.
- `webbpulse-gh` stays `gh`'s parent instead of being replaced by it. The slot is no longer passed on, so a process `gh` leaves running cannot keep it.
- `webbpulse.ops.gh.main` takes an `execute` of the shape `(args, env) -> int`, and `child_environment` is gone; `webbpulse.ops.gh_child.credentials` replaces it.

## 0.244.0

### Security

- A failed browser case's trace no longer holds the signed gate cookies (SEC-88). Playwright records the cookies with every request, so an uploaded trace could be used to pass the web gate until they expired. The `context` fixture now scrubs their policy, signature and key pair id along with the passwords.

## 0.243.0

### Security

- `webbpulse-gh` refuses any flag before the command, and any flag between `auth` and its subcommand (PLAT-997). `gh` skips such a flag together with its value, so the wrapper could check one command while `gh` ran another, `auth token` included. Put the command first: `webbpulse-gh pr list -R owner/repo`. `--help`, `-h` and `--version` may still stand alone.
- `webbpulse-gh auth` runs only `status`, `git-credential` and `setup-git`. `login`, `logout`, `refresh` and `switch`, which act on the operator's own sign-in, are now refused, as is any subcommand a later `gh` adds.
- `auth status` is refused with `-t` or `--show-token` anywhere in its arguments, including after `--`.

## 0.242.0

### Security

- A failing deployed e2e run no longer prints live credentials into the CI log or `e2e-results.xml` (PLAT-994).
  - Unless `E2E_ENVIRONMENT` is `local`, the `webbpulse.e2e` plugin reports failures with `--tb=short` and turns off `--showlocals` and `--full-trace`, so no argument or local value is printed. An explicit `--tb=long` becomes `short` too; `line`, `native` and `no` are kept. A product that set `tbstyle` and `showlocals` in its own `pytest_configure` for this can drop that.
  - The repr of `E2EClient` leaves out `gate_headers`, which held the `x-origin-verify` value, and `token_source`. Also left out: `Fill.value`, `Tenant.requester`, `SeededResource.markers`, `IsolationSeeding.bodies`, `ProbeResult.leaked`, `ApiCall.url` and `PageBudgetHarness.environ`.

## 0.240.0

### Security

- A failed browser case's trace no longer holds the ephemeral e2e user's password (PLAT-985). Only the durable user's password was scrubbed, and with none configured the trace was written unscrubbed. The `context` fixture now scrubs the durable password, the ephemeral user's and any other password `sign_in` was given, as typed and as JSON escapes it.

### Changed

- `webbpulse.e2e` no longer requires `E2E_USER_EMAIL` and `E2E_USER_PASSWORD` when minting is enabled (PLAT-311), so a run that only uses its ephemeral user needs no durable-user secret or placeholder. With minting off, which includes every local run, a run that signs in still refuses at collection without them.
- A minting run that ends up without an ephemeral user still falls back to the durable user when one is configured. When it is not, `credentials` and every fixture built on it raise `MissingEnvironment` naming the unset variable, before any login is attempted. `sign_in` in `webbpulse.e2e.browser` does the same when called without `credentials`.

### Added

- `redact_zip` takes several secrets as well as one.
- `E2EEnvironment.durable_credentials()` returns the durable user's `Credentials`, or raises `MissingEnvironment` naming what is unset.

## 0.239.0

### Security

- Resend verification and password reset answer the same status and body for every address, even while the provider refuses mail (PLAT-973). They used to answer 503 `EMAIL_UNAVAILABLE` only for an address with an account, unverified in the resend case, which told an anonymous caller which addresses have accounts. A failed send is now logged as `email.send_failed` and counted as `IdentityEmailSendFailed` in the `WebbPulse/Email` namespace, with a `Purpose` dimension, so an outage still alerts.
- Both requests take at least `IdentitySettings.email_request_min_seconds`, 1 second by default, on every branch. Only a real account's branch sends mail, so otherwise the provider's latency would identify the account. Set it to 0 to turn it off.

### Added

- `EMAIL_SEND_FAILED_METRIC`, the name of the identity send-failure count. Every failed identity send emits it, best effort or not.

## 0.238.0

### Fixed

- `IdentityFlows.register` no longer tells a user to check their email when the verification mail failed (PLAT-965). Where registration requires a confirmed address and issues no session, a failed send now answers 503 `EMAIL_UNAVAILABLE`, the refusal resend verification, password reset and email change already give. The account is still created, so the user can confirm it through resend verification once mail works. A repeat sign-up for a taken address reports a failed notice with the identical 503, so the answer still never shows whether the address has an account. Where registering issues a session, the send stays best effort.
- `email.verification_sent` and `password.reset_requested` are logged only after the provider accepts the mail, so neither records a send that failed. The email change flow no longer logs `email.change_requested` twice.

### Added

- `LinkService.log_mailed` logs a link's sent event, for a caller that issued it with `mailed=False` and has since sent it.

## 0.237.0

### Security

- Secrets in request URLs no longer reach spans or logs (PLAT-956, part 2). The FastAPI instrumentation only redacted four signature parameters, so a `token`, `code`, `state` or `key` in a query string was exported on every sampled server span.
  - `instrument_fastapi` installs `redact_server_span` as the server request hook. The span is named `<method> <route template>`, or the bare method when no route matched, and `http.route` holds the template. `url.path`, `http.target`, `url.query`, `url.full` and `http.url` keep the raw path and query with token-like path segments and query values replaced. URLs quoted in the span's `exception` events and error status description are redacted too. A FastAPI app mounted under an instrumented one no longer starts a second server span through FastAPI's own tracing, which carried the raw URL, and `mount_all` turns that tracing off on the parent.
  - The request log's `http_path` and the `path` on every error-handler log line are the route template, or the raw path with token-like segments replaced when no route matched. `JsonFormatter` and `OtlpLoggingHandler` redact every absolute URL in a message, an exception and a string `extra` value.
  - The marker is `[redacted]` everywhere, the same `REDACTED` `webbpulse.logging` already used.

### Added

- `webbpulse.url_redaction`: `redact_url`, `redact_query`, `redact_path`, `redact_route` and `redact_urls_in_text`. A query value is redacted when its name is on the deny-list (`token`, `access_token`, `id_token`, `code`, `state`, `signature`, `sig`, `key`, `secret`, `password`, `session`, `ticket`, `sentry_key` and others, any name starting `X-Amz-` or `X-Goog-`, and any containing `token`, `secret`, `password` or `signature`) or when it holds a run that looks like a token: 16 or more token characters with a letter and a digit and high entropy. Pairs may be separated by `&` or `;`. A value that is itself a URL, such as a `return_to` or `redirect_uri`, is decoded, redacted recursively and re-encoded.

## 0.236.0

### Fixed

- `DynamoCredentialStore.get` reads consistently (PLAT-945), so a login straight after a registration or a password change cannot miss the credential just written or check the old one.
- `LoginFailed` in `webbpulse.e2e` names the user it signed in as: the durable e2e user, or the ephemeral one by its address. It used to say "durable e2e user" for both and point at the wrong secret. A refused login is still never retried.

### Added

- `login` in `webbpulse.e2e.identity` takes `ephemeral`, false by default, which says the run has just created the user so a failure can name it.

## 0.235.0

### Added

- `webbpulse.identity.workload` proves which workload is calling, so a service can accept machine callers without giving them a stored key (AUDIT-17). It checks the proof only; the service decides what to mint.
  - `AwsWorkloadVerifier` replays a caller's signed STS `GetCallerIdentity` request and returns the assumed role STS names. The caller signs the receiving service's audience into the request, so one service cannot pass a proof on to another. The STS host, method and body are fixed here, a header outside the allowlist is refused, and a signature older than five minutes is refused. `AwsWorkload.has_role` compares the caller with a registered role ARN.
  - `OidcWorkloadVerifier` checks a JWT against an `OidcTrust`: exact issuer, one audience and a subject that may hold `*` wildcards. Keys are fetched through `safe_client`, cached, and fetched at most once per cooldown.
  - `sign_aws_identity` builds the headers on the caller's side.
  - A bad proof raises `WorkloadIdentityRejected` with a `reason` that is safe to log. An STS or issuer outage raises `WorkloadIdentityUnavailable`.

## 0.234.0

### Fixed

- `wp-tf plan` now works on a workspace bound to a repository, which every product workspace is (TF-368). It uploads its configuration version as `speculative`, so the plane lets only a plan use it, instead of an applyable upload the plane refuses with `422 CONFIG_VERSION_VCS_WORKSPACE`. This needs a control plane that reads `speculative` on `POST /api/v1/workspaces/{id}/config-versions` (WebbPulse-Terraform, TF-368); an older plane ignores the field and refuses as before. `ControlPlane.upload_config` takes `speculative`, false by default.

### Changed

- `wp-tf apply` on a workspace bound to a repository is refused before the configuration is bundled or uploaded, naming the repository and pointing at `wp-tf plan`, because the plane applies only what that repository's tracked branch holds.

## 0.233.0

### Changed

- `webbpulse-gh` shares GitHub's rate limits across every process on a machine (PLAT-916): a file-lock cap of `WEBBPULSE_GH_MAX_CONCURRENCY` (default 4) concurrent `gh` calls; read-only commands wait out a secondary limit or exhausted quota and retry, naming which limit it was; `pr checks --watch` and `run watch <id>` are polled by the wrapper and wait out rate limits (exit `74` only after two hours of nothing else), and one process watches each pull request or run while others follow its result.

## 0.232.0

### Changed

- `webbpulse-gh-review --approve` approves a pull request that has already merged into `staging`, so the security reviewer can approve a merged workflow change at its exact head for the release gate (PLAT-747). The approval is posted with `commit_id` equal to the pull request's `head.sha`, and the new `--commit SHA` refuses it unless that is the head. A pull request closed without merging, or merged into any base but `staging`, is still refused, and each refusal names the condition that failed. `--agent-id` and the self-approval gate apply as before, and open pull requests are unchanged.

## 0.231.0

### Added

- `wp-tf status` prints one line to stderr for a `pending` run saying what it is waiting on, so a run queued behind a long apply no longer looks the same as a lost dispatch (TF-347). The line names the run it is queued behind and that run's status, a speculative plan slot, a start the plane never made, or an execution that has not picked the run up yet. It uses the plane's `waiting_on.reason` when the plane sends one, and otherwise works the reason out from `queued_behind` and `execution_arn`. Stdout is still exactly the run's JSON. The logic is in `webbpulse.tf.pending`.

## 0.230.0

### Added

- `wp-tf runs` and `wp-tf wait`, so an agent can find a run and wait for it using only `wp-tf` and its own login (TF-327).
  - `wp-tf runs <workspace>` lists a workspace's runs, newest first, one tab-separated line each: id, status, source (`PR #N`, the branch, or what started it), short commit, created time and change counts. It filters by `--pr N`, `--sha PREFIX` and `--status S` (repeatable or comma-separated), caps the list with `--limit` (default 20), and prints the same fields as a JSON list with `--json`.
  - `wp-tf wait <run> [--until planned|applied|finished] [--timeout SECONDS] [--interval SECONDS]` polls without printing the log, then prints one line. It exits 0 when the run reached the target, 1 when the run errored, was cancelled or was discarded, 2 when it stopped at a plan with changes (under `planned`, or `applied` for a plan that will never apply), and 3 on timeout.
  - `webbpulse.tf.runs` holds the filters, summaries and wait logic. `cli.main` takes a `clock` for `wait --timeout`.

## 0.229.0

### Changed

- `wp-tf` reads a known host's access gate with that host's AWS profile when the caller chose none (TF-322). With no `AWS_PROFILE`, `AWS_DEFAULT_PROFILE` or `AWS_ACCESS_KEY_ID` set and `WebbPulse-Terraform-Production/AgentToolkit` (for `terraform.webbpulse.com`) or `WebbPulse-Terraform-Staging/AgentToolkit` (for `staging.terraform.webbpulse.com`) configured, the SSM read uses it, so an agent shell whose default profile reaches another account no longer fails with `ParameterNotFound` and then a 403. A profile or keys the caller set are used as before. A gate read that fails now names the profile that can read it, or how to sign in to it when it was the one used. `webbpulse.tf.gate` adds `HOST_GATE_PROFILES` and `gate_profile`.

## 0.228.0

### Added

- `webbpulse.billing.metering` can count per scope, enforce hourly, daily and monthly quotas, refuse with a 429 that names the scope and the reset, and report in larger units with the remainder carried forward (PLAT-884). This lets Spanwake move its ingest metering onto the shared meter.
  - `UsageBatch.scope` and `UsageAggregator.add(..., scope=...)` count a finer counter under the org, such as a project, at `COUNT#<meter>@<scope>#<hour>`. Scoped counters are never billed and never fold into the org's totals; to count both, add both. Org counters keep their `COUNT#<meter>#<hour>` keys byte for byte.
  - `DynamoUsageCounter.period_total(org_id, meter, period=..., at=..., scope=...)` reads the UTC hour, day or month with one query on the month's partition, cached like `total`. `hourly_totals(org_id, meter, start, end, scope=...)` returns each non-empty hour in a range. Both are on the `UsageCounter` protocol, so an implementation outside this package needs them before it is passed to the new paths. The default paths call only the methods they called before.
  - `quota_status` and `require_quota` take `period` (default `month`), `scope` (default None) and `allowance`, an explicit hard cap such as a project's daily quota. `require_quota(..., refusal="rate_limited")` raises the new `QuotaWindowExceeded` (429, in `METERING_EXCEPTION_MAP`). It carries `scope`, `period`, `resets_at`, `retry_after_seconds` and `headers` (`Retry-After`). The default is still the 402 `QuotaExceeded` with an unchanged payload. `quota_period_bounds(period, moment)` gives a period's start and its reset.
  - `Meter.report_divisor` (default 1, `sum` meters only). Above 1, `report_usage_handler` sends each hour's `floor(month_to_date_through_end / divisor) - floor(month_to_date_through_start / divisor)`, so a sub-unit remainder carries into the next hour. `reconcile_usage_handler` compares the day in the same units. The remainder left at the month's end is not billed.

## 0.227.0

### Fixed

- The run-wide access log sweep now reads the whole run rather than its last two minutes (PLAT-874). Under xdist the controller built a fresh `AccessLogLookup` that never opened a window, so its scan covered only the default 120 s lookback. Every older request id then got its own paced filtered read: about 1,900 reads and 18 minutes in a Standupless staging run. The 5xx, route-key and integration-error checks also judged only the last two minutes of traffic. `RequestRecord` now carries `sent_at_ms`, the wall-clock send time, and worker files carry it to the controller as `RecordedRequest.sent_at_ms`. `AccessLogLookup.correlate` takes `since_ms`, and both the `access_log_health` fixture and the controller pass `runwide.earliest_sent_at_ms(...)`, so one window scan covers the run. Ids the scan still misses are read in OR'd filter batches of up to 1,024 pattern characters, at most `MAX_FALLBACK_READS` (8) of them, instead of one paced read per id. A worker file written without `sent_at_ms` reads as 0, which keeps the old window.

## 0.226.0

### Added

- `webbpulse.dynamodb.table_name`, and so `Repository` and `TableResolver`, emits the new `webbpulse.dynamodb.PrefixedTableNameWarning` (a `UserWarning`) when a logical name already starts with `<prefix>-` (PLAT-873). It is emitted once per process for each prefix and name, and a test suite that runs with `filterwarnings = error` fails on it. The resolved name is unchanged: it is still `<prefix>-<logical>`, because a logical name may legitimately begin with the prefix. The warning names the usual mistake, a physical table name passed while `DYNAMODB_TABLE_PREFIX` is set, which otherwise shows up only as a DynamoDB AccessDenied on a doubled name such as `flagvane-staging-flagvane-staging-directory`. Pass the logical name, or pass the physical name with `prefix=""`. This is not a breaking change.

## 0.225.0

### Added

- `webbpulse.http.deployed_commit()` is public (PLAT-858). It returns the deployed git commit sha that `GET /health` from `health_router` reports: a valid `DEPLOY_COMMIT_SHA` environment variable, otherwise a valid `$LAMBDA_TASK_ROOT/DEPLOY_COMMIT_SHA` file, otherwise `None`. Services that keep their own `/health`, such as one with a DynamoDB check, can report the same `commit` field without copying the reader. `health_router` uses it unchanged.

## 0.224.0

### Changed

- The zizmor `template-injection` audit in the workflow-lint gate now fails CI on a finding (PLAT-786). 0.219.0 ran it report-only to calibrate, and it found nothing in this repository's workflows, so enforcing it changes no current result. A `${{ ... }}` expression expanded straight into a `run:` shell now blocks the PR instead of warning. The published package is unchanged.

## 0.223.0

### Changed

- The development lock takes cryptography 51.0.1 (was 50.0.2). Only `uv.lock` changes; the published package still requires `cryptography>=43` where it requires it, so consumers resolve it as before.

## 0.222.0

### Changed

- The development lock takes the minor-patch dependency group: boto3 and botocore 1.44.23, fastapi 0.168.0, uvicorn 0.57.0, playwright 1.66.0, hypothesis 6.173.3 and ruff 0.17.7. Only `uv.lock` changes; the published package's dependency ranges are unchanged.

## 0.221.0

### Changed

- The `[tool.uv]` dependency cooldown now matches the org `.github` template exactly (PLAT-721). The dated `pytest-xdist = "2026-12-12T00:00:00Z"` cutoff in `exclude-newer-package`, which PLAT-697 added so pytest-xdist 3.9.0 could be locked inside the 7-day window, is gone now that 3.9.0 is older than the window. `uv.lock` drops the matching override and no package version changes. The published package is unchanged.

## 0.220.0

### Added

- The cross-tenant isolation harness's `org_params` (on `check_app_isolation`, `probe`, `run_isolation` and the `isolation_org_params` fixture) also takes a mapping of path parameter name to `"id"` or `"slug"` (PLAT-810). A slug-valued tenant parameter under a name other than `org_slug`, such as `{"workspace_slug": "slug"}`, is now filled with the owner's slug and, in the intruder-org probe, the intruder's own slug, where before it was filled with the org id and could pass a check it should fail. A plain set of names keeps its behavior: `org_slug` gets the slug and every other name the org id. A mapping that gives any other kind is refused with `IsolationTableError`. `webbpulse.e2e.isolation` exports the `OrgParamKind` and `OrgParams` types.

## 0.219.0

### Changed

- CI now runs the zizmor `template-injection` audit through the shared workflow-lint gate, report-only while it is calibrated (PLAT-786). The audit flags a `${{ ... }}` expression expanded straight into a `run:` shell, which on a public repository can let an attacker-controlled value run as code. It found nothing in this repository's workflows, which already pass every such value through `env:`. A later release makes a finding fail the gate.

## 0.218.0

### Added

- `webbpulse.e2e.page_budget` times a fixed script in the unthrottled browser before every throttled navigation and writes it to each result line as `cpu_benchmark_ms`, with the throttling rate applied as `cpu_rate` (STUP-1184). On Standupless staging, page timings on one commit swung by up to 2x between CI jobs, and 86 to 95 percent of that followed one per-job factor shared by every page: the runner's CPU speed, not the backend. A fixed 4x on hosts of different speeds emulates different devices.
- `page-budget.json` takes an optional `cpu_benchmark_target_ms`. When set, each navigation is throttled at the target over the benchmark it just measured, clamped to 1x through 16x, so every runner emulates the same device, as Lighthouse calibrates its CPU multiplier by benchmark. Without it the fixed 4x applies as before. `cpu_throttle_rate` and `measure_cpu_benchmark` are public, and the `page_budget_cpu_benchmark_target_ms` fixture reads the key.

## 0.217.0

### Fixed

- The `SessionPayloadHooks.session_payload` docstring now says when the hook runs since PLAT-784: before the session is stored for a login, sign-up, MFA completion or desktop handoff, and after rotation on a refresh, where a failure revokes the session. It no longer claims the hook runs after the tokens are minted.

## 0.216.0

### Fixed

- The identity flows now call a product's `session_payload` hook and check its result before the session family is stored (PLAT-784). Sign-up, login, the MFA second leg and the desktop handoff exchange run the hook, and the `user`/`boot` key check that `merge_session_payload` applies, before `start_family`, so a hook that raises or returns a refused key fails the request without leaving a family behind that nobody holds the token for. A refresh has already rotated the family by the time it knows the user, so when the hook fails there the family is revoked and the error re-raised, as a `may_authenticate` refusal already does. The router still merges the checked payload into the body unchanged.

## 0.215.0

### Fixed

- Every identity response that carries a token now sends `Cache-Control: no-store` and `Pragma: no-cache`, as RFC 6749 section 5.1 requires (PLAT-785). That covers sign-up, password login and its MFA challenge, the TOTP and passkey second legs, passkey login, refresh, step-up, the desktop handoff mint and exchange, the OAuth and single sign-on callbacks that set the refresh cookie, the MCP OAuth and device grant token endpoints, and the e2e verification-link route. The headers are on every response those routes send, refusals included, among them the 422 FastAPI renders for an unreadable body and a rate limit's 429; any `Cache-Control` or `Pragma` a route set itself is replaced rather than doubled. Before, the session routes sent neither header and the two OAuth token endpoints sent `Pragma` on success only.

### Added

- `webbpulse.identity.no_store.no_store_route`, a `router.post`-style decorator that registers a route as a `NoStoreRoute`, the `APIRoute` subclass that adds both headers as each response starts.

## 0.214.0

### Changed

- `webbpulse.e2e` enters its web-only mode only when a product opts in with `E2E_WEB_ONLY=true` (PLAT-771). An empty `E2E_API_BASE_URL` no longer infers a web-only run: without the opt-in it is a missing variable, so `E2EEnvironment.from_environ` raises `MissingEnvironment` naming it alongside the rest of the API run's variables, and the message points a frontend-only product at `E2E_WEB_ONLY`. A misconfigured staging run now fails instead of skipping every API case and going green. The opt-in is refused on a local stack, which always has an API, and alongside a set `E2E_API_BASE_URL`, `E2E_API_ID` or `E2E_ACCESS_LOG_GROUP`. `webbpulse.e2e.WEB_ONLY` names the variable, and `WEB_ONLY_REASON` now names it instead of `E2E_API_BASE_URL`. Product setup: a frontend-only product that loads the plugin must set `E2E_WEB_ONLY=true` in its e2e environment before taking this release. No product loads the plugin in web-only mode today (WebbPulse-Site imports only `webbpulse.e2e.gate`, and the reusable `e2e.yml` still requires `E2E_API_BASE_URL`), so no product needs a change to adopt it.

## 0.213.0

### Changed

- `webbpulse.tenancy.export` caps tenant export download links at one hour (PLAT-772). The new `MAX_DOWNLOAD_EXPIRES_IN` is 3600 seconds, down from `storage.MAX_EXPIRES_IN` (7 days), so a leaked link no longer exposes a whole tenant's data for up to a week. `TenantExporter` raises `ValueError` when `download_expires_in` is above 3600, and `S3ExportStore.presign_bundle` refuses an `expires_in` above 3600 before minting anything. Values are rejected rather than clamped, so a misconfigured product fails at startup instead of silently minting a shorter link than it asked for. The default stays at 900 seconds. A product that sets `download_expires_in` above 3600 must lower it.

## 0.212.0

### Added

- `webbpulse-gh-hooks install|uninstall [--worktree PATH]`, which installs the `webbpulse-gh-pre-push` authorship hook for one git worktree (PLAT-816). It writes hook scripts to `$HOME/.local/share/webbpulse/git-hooks`, outside every repository and never group- or world-writable, enables `extensions.worktreeConfig` in the repository's shared config and sets the worktree's own `core.hooksPath` there; it never writes a global or system setting. The `pre-push` script runs `webbpulse-gh-pre-push` with git's standard input kept and, only when it exits 0, the repository's own `pre-push` from `$(git rev-parse --git-common-dir)/hooks`; every other client-side hook passes through to the repository's hook of the same name there. A tracked hooks directory (`.githooks`, `.husky`) is never run. Inside an agent session a missing `webbpulse-gh-pre-push` aborts the push; outside one the push is unchanged. The installer refuses a repository whose shared config sets `core.bare=true` or `core.worktree`, and refuses when another scope already sets `core.hooksPath`. Running it twice changes nothing, and `uninstall` unsets only the worktree key. `webbpulse.ops.gh_hooks.install` and `uninstall` are its library form.

## 0.211.0

### Added

- `webbpulse-gh --webbpulse-version` prints the installed `webbpulse` version, such as `webbpulse 0.211.0`, and exits 0 without obtaining a token or starting `gh` (PLAT-822). A plain `--version` still passes through to `gh` unchanged, so scripts that parse `gh version ...` keep working.
- A `WEBBPULSE_GH_MIN_VERSION` floor. When it is set, `webbpulse-gh` (every command, `stack` and the `auth git-credential` helper included), `webbpulse-gh-token` and `webbpulse-gh-review` refuse with exit 1 before any token is minted when the installed release is older than the floor, or when the floor is not a dotted run of numbers such as `0.211.0`. Unset or blank means no check. A stale install, such as one below the authorship ledger release, now fails loudly instead of silently skipping what a newer release does. `webbpulse.ops.gh_token.parse_version` and `version_refusal` are its library form, and `webbpulse.ops.gh_token.main` takes an `environ` keyword for it.

## 0.210.0

### Changed

- `webbpulse-gh-review` keys its self-approval gate on the agent, not the session (PLAT-814). Every subagent of one Claude Code session shares `CLAUDE_CODE_SESSION_ID`, so under 0.207.0 no agent could approve another agent's pull request. An approval is now refused (exit 3) when the approver's `--agent-id` is recorded against the pull request's head branch. A ledger line that names no agent (every 0.207.0 line, and any line from an author without `WEBBPULSE_AGENT_ID`) still refuses every agent in its session. A missing or blank `--agent-id` on `--approve` is refused with exit 3 before any token is minted, as is an `--agent-id` that differs from a `WEBBPULSE_AGENT_ID` set in the caller's environment. `--request-changes` and `--comment` still need an `--agent-id` (exit 2 without one). The gate prevents mistakes and is not a security boundary (PLAT-802).
- Every authorship ledger line now carries `agent` alongside `repo`, `branch`, `session`, `via` and `at`; there is one line format. `AuthorshipLedger.sessions` is replaced by `AuthorshipLedger.authors`, which returns `Author(session, agent)` values, with `agent` None for a 0.207.0 line.
- The agent id comes from `WEBBPULSE_AGENT_ID`, set by the agent on the command that opens or pushes; the harness exposes no per-subagent id. Without it, `pr create` and the `pre-push` hook still record a line with the session and no agent, and the reviewer then refuses every approver in that session, so an unnamed author fails closed for approval without being blocked. Inside an agent session a `WEBBPULSE_AGENT_ID` that is set but blank or malformed makes `webbpulse-gh pr create` refuse (exit 1) before a token is obtained. The credential helper records only when `WEBBPULSE_AGENT_ID` is set, because it cannot tell a push from a fetch, and a session-only line from a reviewer's fetch would block every approver in its session.

### Added

- `webbpulse-gh-pre-push`, a git `pre-push` hook that records the agent against every branch a push creates or updates, read from the hook's standard input (PLAT-803). `git push origin HEAD:tw/other` records `tw/other`, and pushes over SSH or with a keychain-cached credential, which never reach the credential helper, are recorded. Inside an agent session it aborts the push when `WEBBPULSE_AGENT_ID` is set but blank or malformed, or when the ledger cannot be written; an unset id records the session alone. Deletions, tags, remotes outside GitHub and pushes outside an agent session pass unrecorded. `webbpulse.ops.gh_authorship.parse_pre_push` and `pre_push_main` are its library form.

## 0.209.0

### Added

- `webbpulse.isolation_markers` holds `isolation_public`, `isolation_exempt`, `ISOLATION_MARKER` and `JsonValue`, and imports nothing outside the standard library, so route modules in a production image without pytest can mark routes with `openapi_extra=isolation_public()` or `isolation_exempt(reason)` (PLAT-811). `webbpulse.e2e.isolation` re-exports the same objects, so existing imports keep working. Products that copied the `x-webbpulse-isolation` literal into their app, or set markers on routes from test code, can import from the new module instead.
- `IsolationCase.query`, a builder from the seeded resource to query parameters, for routes with a required query parameter such as `GET /workspaces/{workspace_id}/cycles/{cycle_id}?team_id=` (PLAT-813). The query is sent on every intruder variant and on the owner control, and its values count as echoed input, so a refusal that repeats them is not a leak. Without it such a route answers 422 before its handler runs, which proves nothing about isolation. Products that accepted 422 for these routes and covered them with a direct test can drop both workarounds and add a case with a `query`.

### Changed

- `Requester.request` takes a keyword-only `params: Mapping[str, str] | None`. `TestClient`, `httpx.Client` and `E2EClient` already accept it; a product's own typed requester fake needs the keyword to keep satisfying the protocol. The harness passes `params` only for a case with a `query`, so at runtime a requester without it still serves every other case (PLAT-813).

## 0.208.0

### Added

- `webbpulse.e2e.isolation` lets a product name its own tenant path parameter, so the intruder-org probe (the intruder's own tenant in the path with the owner's resource ids) fires for routes such as `/workspaces/{workspace_id}/issues/{issue_id}`. `check_app_isolation`, `probe` and `run_isolation` take a keyword-only `org_params`, defaulting to the new `DEFAULT_ORG_PARAMS` (`org_id`, `org_slug`), and the `isolation_org_params` fixture feeds it to `isolation_report`. Each named parameter is filled with the org's id (`org_slug` with its slug); an empty set raises `IsolationTableError`. The default behaviour is unchanged (PLAT-806).

## 0.207.0

### Added

- `webbpulse-gh-review`, a review-only command for the WebbPulse Reviewer App (PLAT-795, SEC conditions 1b, 1c and 2d on PLAT-793). `webbpulse-gh-review --repo OWNER/NAME --agent-id ID --approve|--request-changes|--comment --body TEXT NUMBER` takes exactly those arguments and refuses anything else before it obtains a token. It mints a Reviewer installation token in-process for every call from the Secrets Manager secret `webbpulse-platform/reviewer-github-app` (the same SSO path as the Agent App's, never 1Password), refuses a secret whose `GITHUB_APP_ID` is not the Reviewer App's, scopes the token to the one named repository with only `pull_requests: write` and `contents: write`, refuses a `--repo` outside the organization before minting, and never caches, prints or exports the token. With that token it sends only `GET /repos/{o}/{r}/pulls/{n}` and `POST /repos/{o}/{r}/pulls/{n}/reviews` for the named pull request; `AllowlistTransport` refuses every other request. The review is pinned to the head commit it read, and every review body ends with the reviewing agent's id and session.
- Approval is refused (exit 3) when the calling session (`CLAUDE_CODE_SESSION_ID`) is unknown, when the pull request is not open, when the session is recorded against the pull request's head branch, or when the Agent App authored the pull request and no authoring session is recorded. Request changes and comment are not gated.
- `webbpulse.ops.gh_authorship`, the ledger that gate reads. `webbpulse-gh` appends the calling session, repository and branch to `$WEBBPULSE_GH_LEDGER` or `~/.local/state/webbpulse/gh-authorship.jsonl` (mode 0600) before it execs `pr create` or `auth git-credential get`, the credential request git makes to push. Nothing is recorded outside an agent session, and a record that cannot be written is reported on stderr without stopping the command.

## 0.206.0

### Added

- `E2E_READ_ONLY_SIGNED_IN=true` lets a read-only e2e run (`E2E_READ_ONLY=true`) sign in as the durable production e2e user, so the page-load budget can measure signed-in pages in production (PLAT-752). It is honoured only on a read-only run, and there it requires `E2E_USER_EMAIL` and `E2E_USER_PASSWORD`: the opt-in without them raises `MissingEnvironment` naming the missing variables. Outside a read-only run it is ignored, and without it a read-only run stays anonymous exactly as before. Exported as `webbpulse.e2e.READ_ONLY_SIGNED_IN`, with `E2EEnvironment.read_only_signed_in` and `E2EEnvironment.signs_in_read_only`.
- The `e2e_signed_in_read_only` marker (`webbpulse.e2e.READ_ONLY_SIGNED_IN_MARKER`) declares a case that signs in but never writes. On an opted-in read-only run only these cases sign in, even if they also carry `e2e_writes`; every other case that carries `e2e_writes` or requests `user_session` or `credentials` (`webbpulse.e2e.SIGNED_IN_FIXTURES`) is skipped with the existing `READ_ONLY_REASON`. Outside a read-only run the marker is a no-op.
- `login(..., read_only=True)` returns a session whose `client` refuses every method but GET, HEAD and OPTIONS with `webbpulse.e2e.ReadOnlyViolation` before sending, through every clone. The refresh POST goes through the session's private `IdentitySession.auth_client`, so the login and refresh token exchange are the only writes it sends. `E2EClient.read_only`, `E2EClient.as_read_only()` and `webbpulse.e2e.client.SAFE_METHODS` back it.
- `webbpulse.e2e.browser.ReadOnlyRouteGuard`: a marked case's browser `context` on an opted-in run routes every request to the API origin through it, so only safe methods and the identity login and refresh POSTs pass and everything else is aborted. That context records no trace and saves no screenshot, and routing disables its HTTP cache, so its page loads are cold. Writes made outside the API client and the browser, such as through a boto3 client, are not intercepted.

## 0.205.0

### Added

- `BaseServiceSettings.origin_verify_header` (environment `ORIGIN_VERIFY_HEADER`) and the secret `webbpulse.http.ORIGIN_VERIFY_SECRET` (`ORIGIN_VERIFY_SECRET`, resolved through `resolve_secret`, so from the environment or the app secret). A CloudFront `/api/*` behavior adds that header as a custom origin header carrying the secret (PLAT-768). Products that serve the API same-origin through CloudFront must set both before they do, or every caller's rate limit and audit IP is a CloudFront edge address.
- `webbpulse.http.reset_origin_verify_cache()`, which forgets the setting and secret `client_ip` resolves once per process.

### Changed

- `webbpulse.http.client_ip` returns the real viewer IP for a request that carries the origin-verify header with the right value, compared in constant time with `hmac.compare_digest`: the IP in `CloudFront-Viewer-Address` (`ip:port`, `[ipv6]:port` or bare IPv6 with a trailing `:port`), else the viewer's `X-Forwarded-For` entry, the last one once a trailing entry equal to API Gateway's `sourceIp` is dropped (PLAT-768). Without the header, with the wrong value, or with either setting unset, it returns API Gateway's `sourceIp` as before, and a client's own `X-Forwarded-For` is never read. The signature and `local_fallback` are unchanged.

## 0.204.0

### Added

- `webbpulse.identity` token responses can carry a product's `user` and `boot` data, so a web app restores its session, user and boot data in one round trip. The optional `session_payload(user) -> SessionPayload | None` hook (`SessionPayloadHooks`, defaulting to `None` on `BaseIdentityHooks`) runs once per accepted refresh, login, MFA completion, sign-up or desktop handoff, and its keys are added after the token fields. Only `user` and `boot` are accepted: any other key, or one the body already holds, raises `SessionPayloadRejected`. Without the hook the body is unchanged. `merge_session_payload` and `SESSION_PAYLOAD_KEYS` are exported (PLAT-780).

## 0.203.0

### Added

- Plain OTLP/HTTP export for a collector other than X-Ray, such as the Spanwake ingest (PLAT-296). The plain span exporter now compresses with gzip and, when `WEBBPULSE_OTLP_API_KEY` resolves, sends it as `Authorization: Bearer <key>`, but only over `https` or to a loopback host (`localhost`, `127.0.0.1`, `::1`); a remote plain-`http` endpoint gets a warning naming its host and the export goes on without auth, so the key never crosses a network in cleartext. `configure_tracing` takes `api_key` and `secret_resolver`; with neither it reads the environment variable. `webbpulse.composition.configure_tracing` passes the settings' `resolve_secret`, so the key comes from the environment or the app secret. A resolver that raises is logged by error type only and the export goes on without a key; the key itself is never logged. X-Ray endpoints stay SigV4 signed and never look the key up.
- `webbpulse.otel.configure_log_export`: opt-in OTLP log export behind `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` (`LOGS_ENDPOINT_ENV`). It installs a `LoggerProvider` with a `BatchLogRecordProcessor` and adds `OtlpLoggingHandler` to the root logger, which exports each record with its severity, code location, scalar `extra` fields and the active span's trace context, and drops `opentelemetry.*` records so exporter failures cannot feed back. The exporter is gzip compressed and carries the same bearer key. With the variable unset nothing changes. Needs `opentelemetry-sdk` and `opentelemetry-exporter-otlp-proto-http` 1.46 or later; on older versions it warns and exports nothing. `webbpulse.composition.configure_tracing` calls it through `webbpulse.composition.configure_log_export` (`OTLP_LOGS_ENDPOINT_ENV`), independently of the traces gate.
- `flush_logs` and `shutdown_log_export`. `TelemetryFlushMiddleware`, and so `install_telemetry_flush`, `instrument_fastapi` and the `webbpulse.lambda_entry.run_uvicorn` per-invocation flush, flushes logs after spans and metrics within the same budget; the lifespan shutdown and the `atexit` net shut log export down after tracing.

## 0.202.0

### Added

- `webbpulse.tenancy.export`, the queued whole-tenant data export hoisted from Standupless (PLAT-216). `TenantExporter.start_export(job)` refuses a second export while one of the tenant's is queued or running (`ExportInProgress`, until `stale_after`, an hour), writes the `ExportJob` and enqueues only its tenant and export ids as a `tenant.export` event; with no `queue_url` it builds inline for local development. The worker (`handle_batch` for a plain Lambda, `register_consumer` for a FastAPI consumer route) walks every registered `ExportSource`, each yielding `(file, row)` pairs into the declared NDJSON files, and uploads a zip of `manifest.json` plus one file per declared entity. A redelivered message builds nothing twice, and a source error marks the job failed instead of retrying. `read_export(tenant_id, export_id)` holds the read to its tenant and mints a fresh presigned link with a 900-second TTL on every read of a ready job, and none once the seven-day retention has passed. `S3ExportStore` keeps `job.json` beside `bundle.zip` under `exports/<tenant_id>/<export_id>/`, the layout Standupless already uses, and `ExportJob.tenant_id` also reads a stored `workspace_id`, so existing Standupless jobs and queued messages stay readable. Products subclass `ExportJob` for their own fields and keep their own routes and authorization.

## 0.201.0

### Added

- `webbpulse.e2e.build_openapi_document(app_factory, **overrides)` builds a product's OpenAPI document offline, with the `webbpulse.identity` routes mounted and no AWS call, inside `webbpulse.e2e.identity_document_environment(**overrides)`, a context manager that sets the `IDENTITY_*` variables for the block and restores every one of them after (PLAT-198). The defaults come from `webbpulse.e2e.document.identity_document_settings`: the issuer and MCP resource URL derive from `E2E_API_BASE_URL` (`E2E_ISSUER` and `E2E_AUDIENCE` win where set), the signer is `local`, a deployed environment's `IDENTITY_ENVIRONMENT` carries the `-openapi-build` suffix so the local signer is accepted, and production turns the ephemeral user routes off. Product flags such as passkeys or an OAuth client id come in as overrides. It replaces the copies in the Standupless, CarModPicker and WebbPulse Terraform e2e conftests.
- A web-only mode for `webbpulse.e2e`, so a frontend-only product can use the shared `e2e_env`, `gate_cookies` and `http` fixtures (PLAT-198). When `E2E_API_BASE_URL` is empty outside a local stack, `E2EEnvironment.is_web_only` is true and `E2E_API_ID`, `E2E_ACCESS_LOG_GROUP`, `E2E_RUN_ID`, the durable user and the mint variables are no longer required. The run signs in as nobody, every fixture that needs the API (`gate_headers`, `anon` and everything built on it, `gateway_routes`, `gateway_authorizers`, `gate_identity_route_keys`, `access_log`, the default `openapi_document`) and the `live_route` and `operation` cases skip with `WEB_ONLY_REASON`, and `gate_cookies` still mints. An empty base URL alongside `E2E_API_ID` or `E2E_ACCESS_LOG_GROUP` is refused as a wiring mistake, and the `E2E_GATE_*` all-or-none rule is unchanged.

## 0.200.0

### Added

- `webbpulse.http.health_router`, and so `create_app`'s `/health`, reports `commit`, the deployed git commit (PLAT-737). The deploy and e2e workflows compare it with the commit they target, so a frontend never goes live ahead of its backend unnoticed. It is resolved once when the router is built: the `DEPLOY_COMMIT_SHA` environment variable if valid (container images), otherwise the `$LAMBDA_TASK_ROOT/DEPLOY_COMMIT_SHA` file with surrounding whitespace stripped (Lambda zips carry it at the package root). Both must be exactly 40 lowercase hex characters; uppercase, wrong-length and non-hex values are rejected, and a missing or unreadable file counts as absent. With no valid source `commit` is `null`; the field is always present, so a client asserting the exact `/health` body sees one new key. `version` is unchanged and remains the app version.

## 0.199.0

### Added

- `GitHubAppClient` takes `token_source`, an `InstallationTokenSource` that hands it an installation token minted elsewhere, in place of `app_id` and `private_key`. Every installation call asks the source for the token, so the caller keeps it fresh; such a client has no App JWT, and its App-level calls raise `GitHubNotConfigured` (PLAT-704).
- `GitHubAppClient.create_stack` links open pull requests, bottom first, into a new native stack, and `add_to_stack` appends them to one. Neither is retried (PLAT-704).
- `GitHubAppClient.list_pull_requests` takes `head` as `owner:branch`, and `base` becomes optional (PLAT-704).
- `PullRequest` gains `mergeable_state` and `head_repo_full_name`, both None when GitHub's answer has none (PLAT-704).
- `parse_pull_request` and `parse_stack` read REST answers a caller fetched itself into `PullRequest` and `Stack`, exactly as the client does (PLAT-704).

### Changed

- `webbpulse-gh stack` reads and links stacks and reads pull requests through the shared `GitHubAppClient`, built on the token the wrapper already minted, and drops its own stack and pull request parsing (PLAT-704). Output, refusals (the unprotected-base refusal included) and the `verified:` line are unchanged, and it still never sets `bypass_rules`. Those reads now retry a transport failure, a 5xx or a refused token with backoff, as the shared client does. The async merge, check, rule and branch-deletion calls still go through the command's own requests, on the same token.

## 0.198.0

### Added

- `ApiKeyStore.list_page_for_tenant(tenant_id, *, cursor=None, limit=TENANT_PAGE_SIZE, owner_id=None)` and `ShareTokenStore.list_page_for_tenant(tenant_id, *, cursor=None, limit=TENANT_PAGE_SIZE)` answer one page of a tenant's records, oldest first, as a `webbpulse.pagination.PageResult` with an opaque string cursor, so a settings page draws the first page without the rest of the tenant being read (PLAT-725). `DynamoApiKeyStore` and `DynamoShareTokenStore` read one bounded page of the tenant index; an API key owner filter reads on from the cursor until the page is full, up to `MAX_TENANT_PAGE_READS` queries, so a page can stop short and still carry a cursor. The cursor is bound to the table, tenant and owner filter it was minted for, and any other cursor raises `webbpulse.dynamodb.InvalidStartKey`. `limit` runs from 1 to `MAX_TENANT_PAGE_SIZE` (100) and defaults to `TENANT_PAGE_SIZE` (50); both are exported from `webbpulse.identity.api_keys` and `webbpulse.identity.share_tokens`. The base-class methods are concrete: a store that implements only `list_for_tenant` pages that full listing in memory, and one with no tenant listing answers an empty page.
- `webbpulse.identity.api_key_routes.ApiKeyPage`, a `CursorPage[ApiKeyView]`, the body of `GET /api-keys`.

### Changed

- `GET /api-keys` from `webbpulse.identity.api_key_routes.router` answers one page as `{"items": [...], "next_cursor": ...}` instead of a bare JSON array of every key, and takes optional `limit` and `cursor` query parameters (PLAT-725). A malformed cursor, or one minted for another tenant or owner, is a 422 with `VALIDATION_ERROR`. No product in the estate mounts this router today, so no deployed client reads the old array. `router(...)`'s signature is unchanged.
- `list_for_tenant` on both stores is unchanged and still walks every page with `iter_all(..., reason="operator-listing")`, because `count_for_tenant`, `get_by_id`, `revoke_all_for_tenant` and `delete_all_for_tenant` rely on the full list.

## 0.197.0

### Added

- `webbpulse.jose`, the JWK, JWKS and OIDC discovery builders with no dependency outside the standard library: `jwk(der, *, kid=None)`, `build_jwks`, `build_discovery_document(issuer, **extra)`, `kid_for_der`, `rsa_public_numbers`, `b64url`, `JWS_ALGORITHM`, `JWKS_PATH` and `DISCOVERY_PATH` (PLAT-199). Importing it loads neither `webbpulse.identity`, boto3, FastAPI, pydantic nor `cryptography`, and the file runs vendored on its own, so a stdlib-only OIDC issuer Lambda such as WebbPulse Terraform's can use the shared builders instead of its own copies. `build_discovery_document` takes its issuer positionally and extra metadata members, such as `claims_supported`; a member sharing a default's name replaces it, and `issuer` or `jwks_uri` as an extra raises `ValueError`.
- `KmsSigner(client, key_id, *, kid=None)` and `public_jwk_from_kms(client, key_id, *, kid=None)` take an explicit `kid`, for an issuer whose relying parties already trust another value, such as the KMS key id. An explicit `kid` costs no `kms:GetPublicKey` call in the signer. An explicit `kid` must be unique per key material: use the KMS key id, never an alias, or verifiers' cached JWKS reject new tokens after a rotation. An empty `kid` raises `ValueError` in `jwk`, `KmsSigner` and `public_jwk_from_kms`. Left out, both still use `kid_for_der`, so existing tokens and JWKS are unchanged (PLAT-199).

### Changed

- `webbpulse.identity.tokens` imports `build_jwks`, `build_discovery_document`, `kid_for_der`, `JWS_ALGORITHM`, `JWKS_PATH` and `DISCOVERY_PATH` from `webbpulse.jose` and re-exports them with `jwk`, `rsa_public_numbers` and `b64url`, so every existing import path keeps working. `public_jwk_from_kms` reads `n` and `e` with a strict standard-library DER parse instead of `cryptography`; the JWK it builds is byte-identical, and a non-RSA key still raises `ValueError` (PLAT-199).

## 0.196.0

### Added

- `webbpulse.listing`: real list totals, exact or a lower bound, never by a Scan (PLAT-743). `PagedResponse[T]` renders exactly `{items, next_cursor, total, total_is_lower_bound}`: an exact total is `(N, false)`, a partial count `(N, true)`, and an unknown one `(null, false)`. The total is computed on the first page only; `PagedResponse.from_result` builds a page from a `webbpulse.pagination.PageResult`, calls the total only when the request sent no cursor and `?include_total` (`include_total_query`, default true) allows it, and answers `total=None` on every later page. Products subclass `PagedResponse` to add fields. `ListTotal` carries the count and whether it is a lower bound, with `ListTotal.from_loaded` for what a caller has loaded.
- `CounterTable` keeps maintained counts in counter rows whose table, key and number attributes the caller chooses, so one row can hold a total and per-status counts. `apply` writes the item and `ADD`s each `CounterChange` in one `TransactWriteItems`, bumping `version` and setting `changed_at`; a change is conditioned on its row existing, so a collection that was never backfilled stays unknown instead of counting from zero, and the item is still written. An optional `DedupClaim` makes the transaction apply at most once per stream event. `read_total` is one `GetItem`, `read_many` one `BatchGetItem`, and both treat a missing row as unknown. `backfill` rewrites rows in the order given from a `recount` over `iter_all`, under a version check retried up to `BACKFILL_ATTEMPTS`.
- `Repository.count_pages` is a `PageSource` of `Select=COUNT` query pages on a list's own key condition, and `count_within_budget` walks it under a page budget, answering a lower bound when the budget runs out: the bounded fallback for a collection with no counter row.

## 0.195.0

### Changed

- The `gate_cookies` e2e fixture signs staging gate cookies with RSA-SHA256 and sends `CloudFront-Hash-Algorithm=SHA256` (`FIXTURE_HASH_ALGORITHM`), instead of RSA-SHA1 (PLAT-556). A product must pin `staging-access-gate` 2.89.0 or later, whose API authorizer verifies both algorithms, before it takes this release; an older authorizer refuses the fixture's cookies with a 401.

## 0.194.0

### Changed

- `webbpulse-admin` and the seed CLI name the AWS profile they need in their help and errors: `<Account>/AgentToolkit` for `list` and `--dry-run`, `<Account>/AdministratorAccess` only for a grant or revoke that writes (SEC-59).

### Documentation

- The README's GitHub token CLI section documents one command that installs and upgrades the agent tool to the newest CodeArtifact release: `uv tool install --force --refresh` with the `aws@` index URL, the subprocess keyring provider and a `>=` version floor (PLAT-695). A bare `uv tool upgrade webbpulse` stayed on the old version because uv drops the `aws@` username from the tool receipt, and an exact `==` pin in the receipt froze upgrades.

## 0.193.0

### Fixed

- `webbpulse-gh pr checks --watch` waits for a just-opened pull request's checks to register instead of stopping at once with "no checks reported", which a caller could read as a finished watch (PLAT-562). Before it starts the watch it lists the pull request's checks with `gh pr checks --json name`, and while none are reported it looks again every `--interval` seconds (`CHECKS_POLL_SECONDS`, 120, when none is given) for up to `CHECKS_GRACE_SECONDS` (300). When none register it exits `EXIT_NO_CHECKS` (69) without watching. A listing that fails for any other reason starts the watch at once, which reports the error itself.

## 0.192.0

### Added

- `webbpulse.pagination.aiter_all(source, *, reason, max_items=None, start=None)`, the async twin of `iter_all`, and `AsyncPageSource`, a callable that takes the cursor to resume from and answers an awaitable `PageResult` (PLAT-723). An async full fetch now names its `FullFetchReason` the same way a sync one does: an unknown reason or a negative `max_items` raises on the first iteration before any page is read, pages are awaited lazily one at a time, and an empty page that still carries a cursor does not end the walk. The package has no async DynamoDB layer, so there is no async `query_pages` or `scan_pages`; a product wraps its own async reader as an `AsyncPageSource`.

## 0.191.0

### Added

- `webbpulse.http.create_app` gzips response bodies of at least 1000 bytes when the request's `Accept-Encoding` allows gzip, and sets `Vary: Accept-Encoding` (STUP-1119). API Gateway HTTP APIs and Lambda Function URLs never compress, so a JSON list page left the Lambda at full size. Server-sent events (`text/event-stream`), HTML pages (`text/html`, which a cookie-authenticated page reflecting request input would expose to BREACH) and already compressed media types pass through unbuffered and uncompressed; `COMPRESS_EXCLUDED_CONTENT_TYPES` lists them. `compress=False` opts out and `compress_minimum_size` moves the threshold. `DEFAULT_COMPRESS_MINIMUM_SIZE` and `DEFAULT_COMPRESS_LEVEL` (6) are exported.

### Changed

- The `fastapi` extra requires `starlette>=1.6`, the first release whose `GZipMiddleware` leaves `text/event-stream` alone.

## 0.190.0

### Changed

- The package's own full fetches move off the deprecated `Repository.iter_query` and `iter_scan` onto `query_pages` or `scan_pages` walked with `webbpulse.pagination.iter_all` and a named `FullFetchReason`, in `webbpulse.identity` (API keys, OAuth links, share tokens, credentials, refresh tokens, recovery codes, passkeys, OAuth consents, device codes and grants, the ephemeral-user sweep), `webbpulse.status_page`, `webbpulse.tenancy`, `webbpulse.billing.metering` and `webbpulse.ops.admin` (PLAT-698). Results, order and stopping are unchanged, and no public signature changes.
- The ephemeral-user sweep finds the users table to scan by its `scan_pages` method instead of `iter_scan`. A product whose users repository is, or wraps, a package `Repository` is unaffected; a hand-written stand-in that offered only `iter_scan` now needs `scan_pages` or the `list_ephemeral_users` hook (PLAT-698).

## 0.189.0

### Changed

- `uv lock` in this repository resolves third-party dependencies under a 7-day release-age window: `[tool.uv]` gains `exclude-newer = "7 days"` and `exclude-newer-package`, merged from the `.github` `templates/pyproject.toml` baseline (v3.111.0). `webbpulse` itself is exempt. `pytest-xdist` carries a dated cutoff of `2026-12-12T00:00:00Z` so the lock keeps 3.9.0, the floor the `e2e` extra requires since 0.174.0, until that release ages past the window on 2026-12-18. The relock stepped no version back. Installed packages and the published metadata are unchanged (PLAT-697).

## 0.188.0

### Changed

- `webbpulse-gh stack merge` refuses a base branch with no required status checks before it sends the merge request, instead of noticing only in the verification after the merge had already landed (PLAT-693). It reads the effective rules of the stack's base (`GET /rules/branches/{base}`), or of the bottom pull request's own base when GitHub names no stack base, and exits 1 naming the base without merging or deleting any branch. `--allow-unprotected` still merges onto such a base, and the verdict line still says it was allowed. `stack verify` and the per-PR `verified:` line are unchanged.
- `webbpulse.ops.gh_stack` uses the shared `Stack`, `StackMember` and `PullRequest` models from `webbpulse.integrations.github` in place of its own copies, and reads pull requests through `parse_pull_request_event`. `stack verify` takes the stack's base from a pull request's own `stack` field when GitHub sends it, and asks the stacks endpoint only when it does not (PLAT-693).

## 0.187.0

### Added

- `webbpulse.security.app_secrets` takes `ttl_seconds`, `cache_misses` and `clock` (PLAT-203). `ttl_seconds` is the oldest cached read a call accepts, measured on the monotonic clock, so a warm function sees a secret the application wrote at runtime within that time; each call applies its own TTL to the age of the cached read. `cache_misses=True` reads a secret that does not exist, or has no current value (`ResourceNotFoundException`), as `{}` and caches that like any other read instead of raising; other errors and malformed secrets still raise. With none of them given the behaviour is unchanged: one read per ARN for the life of the process.
- `webbpulse.security.invalidate_secret(arn | None)` drops the cached read of one secret, or of all of them, for the function that just wrote it. A read already in flight when it runs is not cached, so it cannot put the old value back.
- `webbpulse.config.fetch_json_secret(arn, region_name)` reads one JSON secret through the shared client without the per-ARN cache.

### Changed

- `app_secrets` now reads through `fetch_json_secret` and keeps its own per-ARN cache as the only one, instead of layering it over `load_json_secret`'s, so an expiry or an `invalidate_secret` reaches Secrets Manager rather than an older parsed copy. `load_json_secret` itself is unchanged.

## 0.186.0

### Added

- `webbpulse.seed` and `python -m webbpulse.seed --profile module:obj [--dry-run] [--report PATH]`, an idempotent DynamoDB seeder for staging-scale load profiles, hoisted from Standupless's prod-scale e2e seeding (PLAT-713). A `Profile` declares entity types, counts and size distributions (`Fixed`, `Uniform`, `LongTail`, `Weighted`); `generate` expands it into entities with deterministic ULIDs, so growing a profile only appends; a `SeedJob` maps each entity to `SeedItem`s through per-type writers. `run` reads one manifest item and stops there when the profile's version and content hash are current, so a rerun costs one GetItem; otherwise it batch-reads the planned keys and writes only the missing items, so a version bump or an interrupted run writes the delta. Every item carries `seed_profile`, `seed_version` and `seed_id` tags, and `purge` deletes everything a profile tagged. A guard fails closed: it refuses unless `ENVIRONMENT` is exactly `local`, `test` or `staging`, and refuses any account listed in `SeedJob.production_account_ids`. The CLI exits 0 on success, no-op or dry run, 2 when the guard refuses and 1 on any other error, prints a one-line summary to stderr, and writes a Markdown report only when `--report` is given. Needs the `dynamodb` extra.

## 0.185.0

### Added

- `webbpulse.identity.ClaimsDependency`, the type of the `async def` dependency every identity factory returns (`Callable[..., Awaitable[AuthorizerClaims]]`), and `webbpulse.identity.ClaimsSource`, the type a `claims_dependency` parameter accepts (`Callable[..., AuthorizerClaims | Awaitable[AuthorizerClaims]]`) (PLAT-525).

### Changed

- `claims_or_api_key`, `require_scopes`, `require_tenant`, `require_recent_auth` and `share_tokens.claims_or_credential` return `ClaimsDependency` instead of `Any`, and their `claims_dependency` parameter is `ClaimsSource | None` instead of `Any | None`. `claims_or_api_key(device_grants=...)` is typed `DeviceGrantStore | DeviceGrantLiveness | None`. A consumer wrapping these factories annotates its own return as `ClaimsDependency` and drops its `# noqa: ANN401`. Runtime behaviour is unchanged; a caller that passed a `claims_dependency` returning something other than claims now gets a type error (PLAT-525).

## 0.184.0

### Changed (breaking for callers)

- List reads fetch the first page first, and fetching every page is an explicit opt-in that names why (PLAT-698). The new `webbpulse.pagination` module holds `PageResult` (a page's `items` and its `next_cursor`, `None` at the end), `PageSource` (reads the page after a cursor, the first page from `None`) and `iter_all(source, *, reason, max_items=None, start=None)`, the one walk across every page. `reason` has no default and must be a `FullFetchReason`: `"export"`, `"bulk-edit"`, `"client-side-aggregate"`, `"lookup-without-index"`, `"completeness-check"`, `"operator-listing"` or `"cleanup-sweep"`. Leaving it out fails the type check and raises `TypeError`; an unknown string fails the type check and raises `ValueError` before any page is read. Every full fetch is found by searching for `iter_all(`.
- Breaking: `webbpulse.dynamodb.iter_all_pages` and `read_all_pages` are removed, so an import of either fails. Build the source with `page_source(call, **kwargs)` and walk it: `list(iter_all(page_source(table.scan, Limit=100), reason="export"))`. Called once, `page_source(...)(None)` reads only the first page.
- Breaking: `Repository.query_many` now requires `reason`, since it reads every page of each partition. Existing calls fail the type check and raise `TypeError` until they name one.
- `Repository.query` and `scan` stay the default list reads and answer one `Page`. The new `Repository.query_pages` and `scan_pages` return a `PageSource` over the same reads, and `Repository.iter_all` is `webbpulse.pagination.iter_all` reachable from a repository.
- `Repository.iter_query` and `iter_scan` are marked `@deprecated` for type checkers and editors. They keep working with no runtime warning until their remaining callers in `webbpulse.identity`, `webbpulse.tenancy`, `webbpulse.status_page`, `webbpulse.billing` and `webbpulse.ops` move to `query_pages` or `scan_pages` with `iter_all`.
- The e2e helpers that must see every page (`fetch_routes`, `fetch_authorizers`, and the access log window scan and per-id read) and `wp-tf`'s workspace listing now walk through `iter_all` with a named reason. Their results are unchanged; a list API that answers the token it was sent now ends the walk instead of looping.
- `webbpulse.http`'s `CursorPage`, `cursor_page`, `encode_cursor` and `decode_cursor` already answer one page and a `next_cursor`, and are unchanged.

## 0.183.0

### Added

- `webbpulse.integrations.stripe_sync`, the Stripe subscription sync layer that Standupless and CarModPicker each built on top of the gateway (PLAT-200). It works for any kind of billing owner, such as a user or a workspace. The product supplies two things through protocols: a `BillingOwnerStore` that reads and writes its owners, and a `PriceCatalogue` that maps a Stripe price to a plan. `LookupKeyCatalogue` is a ready-made catalogue that maps price lookup keys.
  - `SubscriptionSync.ensure_customer` creates the owner's one customer at most once and stores the id only when it changed. `SubscriptionSync.start_checkout` looks up a price by lookup key, raising `PriceNotFound` when none carries it, and opens a Checkout Session. The session names the owner in its reference and its metadata.
  - `SubscriptionSync.apply_event` handles the events in `HANDLED_EVENTS`. It re-fetches the subscription from Stripe, validates it into a `StripeSubscription` (`StripeSubscriptionInvalid` when it cannot be read), and finds the owner by subscription metadata, then the Checkout reference, then the stored customer id. It skips an unpaid subscription other than the one the owner holds, so a late event for an old subscription never downgrades an owner that has since resubscribed.
  - `SubscriptionSync.process_webhook_event` claims the event id, applies the event, and releases the claim if applying fails, so Stripe's retry does the work. It answers a `WebhookResult(handled, duplicate)` named tuple.
  - `subscription_state` maps a subscription to a `SubscriptionState`. A state is paid only when its status is in `PAID_STATUSES` (`active`, `trialing`) and the catalogue knows its price, so an unknown price never grants a plan. The plan, price, quantity and item come from the first item whose price the catalogue knows. The period end is the latest item period end, falling back to the subscription-level field.

## 0.182.0

### Added

- `webbpulse-tables` (also `python -m webbpulse.ops.tables`), one CLI for the local DynamoDB chores each product kept its own script for, in the new `webbpulse.ops.tables` module (PLAT-192). Every command reads the product's `webbpulse.dynamodb.TableSpec` list from `--specs module:ATTR` (repeatable; `ATTR` may be a spec, an iterable of specs, or a zero-argument callable returning them).
  - `create-local` creates missing tables and converges every declared TTL against DynamoDB Local, then does the same for the identity package's tables (`storage.TABLES`, `users`, the authorization server's and the device grant's), unless `--no-identity`. A product table with an identity table's logical name, such as a product's own `users`, replaces it; `--identity-prefix` names the identity tables apart from `--prefix`. It refuses to run without `--endpoint-url` or `DYNAMODB_ENDPOINT_URL`, and refuses an endpoint that names an AWS host.
  - `export-json --out PATH` writes the table definitions Terraform reads, keyed by logical name, sorted and two-space indented, in the shape the Standupless and CarModPicker exporters write. `--check` writes nothing and exits 4 when the file is out of date; `--no-stream-view-type` leaves `stream_view_type` out for a module that predates streams. `export_table_definitions` and `render_table_definitions` are importable for a product's up-to-date test.
  - `seed-user` creates or updates a verified user with a bcrypt password credential through `DynamoUsersRepository` and `DynamoCredentialStore`. The password is read from the variable `--password-env` names (`E2E_USER_PASSWORD` by default), never from argv; the address defaults to `E2E_USER_EMAIL` and is printed masked. `--admin` makes the user an admin and `--set KEY=VALUE` adds a string attribute a product's own model requires. It carries the same endpoint guard as `create-local`.

## 0.181.0

### Changed

- `webbpulse.e2e.gate` signs staging gate cookies with RSA-SHA256 by default. `sign_gate_policy` and `mint_gate_cookies` take a keyword `hash_algorithm` (`GateHashAlgorithm`, `"SHA256"` or `"SHA1"`, default `DEFAULT_HASH_ALGORITHM = "SHA256"`), and `GateCookies` records it in a new `hash_algorithm` field. A SHA256 session adds a fourth cookie, `CloudFront-Hash-Algorithm=SHA256` (`HASH_ALGORITHM_COOKIE`), to `values`, `as_httpx_cookies()` and `as_playwright_cookies()`; a SHA1 session keeps the original three cookies exactly. CloudFront accepts either per cookie set with no distribution or key group change. The policy bytes are unchanged (PLAT-556).
- The `gate_cookies` fixture signs with `FIXTURE_HASH_ALGORITHM`, which stays `"SHA1"` for now, because its cookies also reach the `staging-access-gate` API authorizer, which verifies only RSA-SHA1 until that module ships dual-algorithm verification. A caller that builds `GateCookies` by hand around a SHA1 signature must now pass `hash_algorithm="SHA1"`.

## 0.180.0

### Added

- `GitHubAppClient.list_pull_requests(repo, *, base, state="open")` lists the pull requests whose base branch is `base`, following every page up to `max_pages`. Listing by a pull request's head branch finds the pull requests stacked directly on it (PLAT-633).
- Read-only calls for GitHub native stacks: `GitHubAppClient.list_stacks(repo, *, pull_request=None)` (`GET /repos/{o}/{r}/stacks`, optionally only the stack holding one pull request) and `get_stack(repo, number)` (`GET /repos/{o}/{r}/stacks/{n}`). Both answer the new `Stack` model (`number`, `base_ref`, `open`, `members`, and `pending` for the open unmerged members) of `StackMember`s, bottom first (PLAT-633).
- `PullRequest.stack: PullRequestStack | None`, read from the `stack` field of a REST answer or webhook payload. `PullRequestStack` carries `base_ref` (the stack's trunk, not the pull request's own base), `position` (1 at the bottom) and `size`. It is None for a pull request in no stack. The field defaults to None, so code that builds a `PullRequest` itself is unaffected (PLAT-633).
- `parse_pull_request_event(payload)` reads a `pull_request` webhook payload, such as `GitHubEvent.payload`, into a `PullRequestEvent` (`action`, `pull_request`), so the `stacked` action and the stack on every stacked delivery come through typed. `PullRequestStateFilter` names the `state` values (PLAT-633).

## 0.179.0

### Changed

- `claims_or_api_key(device_grants=...)` no longer loads `webbpulse.identity.device_grant`, and with it `webbpulse.identity.oauth_server`, when a product builds its router. The device grant liveness check (`DeviceGrantLiveness`, `device_grant_is_live`, `DEVICE_GRANT_CLAIM` and `DEVICE_LIVENESS_MAX_CACHE_SECONDS`) moved to the new light module `webbpulse.identity.device_liveness`, which `webbpulse.identity.scopes` imports directly. The OAuth server cost about 26 ms of Lambda init on this path. `webbpulse.identity` and `webbpulse.identity.device_grant` still export every name as the same object, so no import changes. Importing `webbpulse.identity.scopes` or `webbpulse.identity.claims` loads no part of the OAuth server (PLAT-609).

## 0.178.0

### Added

- `webbpulse-gh stack merge` verifies every merge it makes, because an async merge leaves no `rulesets/rule-suites` entry for the post-merge check to read (PLAT-643). For each merged pull request it confirms the request body it sent had no `bypass_rules`, the pull request was not a draft and was CLEAN before the request, GitHub reports it merged, and every required status check context of the stack base's effective rules (`GET /rules/branches/{base}`) concluded green on the head commit no later than `merged_at`: the latest run started before the merge decides, from the rule's `integration_id` when it names one, and a commit status counts only for a context with no integration. A rule-suite entry for the merge commit, when GitHub has one, must say `pass`. It prints `verified: checks <n>/<n> green at merge, bypass_rules=false` per pull request and exits 1 naming the failing context otherwise; the merge and the branch deletions have already happened by then.
- `webbpulse-gh stack verify PR... [--base BRANCH]` runs the same verification on pull requests already merged by any route, reporting `bypass_rules=not recorded` since it did not send the request (PLAT-643). Without `--base` it reads the rules of the stack's base when the pull request is in a native stack, as `merge` does, and otherwise of the branch the pull request merged into.
- A base with no required status checks proves nothing, so `stack merge` and `stack verify` fail verification for it, naming the base, unless `--allow-unprotected` is given; the verdict line then says the base has no required checks and was allowed by that flag (PLAT-643).

## 0.177.0

### Changed

- `webbpulse.billing` now re-exports `webbpulse.billing.metering` lazily: the metering module is imported on first access to one of its names, instead of whenever the package is imported. A process that only imports `webbpulse.billing` and builds `billing_router` no longer loads it, which takes it off the cold start of every billing API Lambda (about 72 ms on a Flagvane staging clone, arm64, 1024 MB; about 17 ms locally). Every name `webbpulse.billing` exports is unchanged and resolves to the same object (PLAT-609).

## 0.176.0

### Added

- `wp-tf logs RUN --tail [N]` prints only the last N lines of the phase's log so far (default 100, from 1 to 10000); with `-f` it starts from that tail and then follows the run as before. `ControlPlane.logs(..., tail=N)` sends `tail=N` on `GET /runs/{id}/logs` for the first page only, and continues with `after` (TF-343).

### Fixed

- `wp-tf logs RUN` without `-f` no longer stops at the first empty page, which cut long logs off at about 500 lines because CloudWatch can return empty pages mid-stream. It now pages until the continuation token stops changing, reading through at most 20 empty pages in a row (TF-343).

## 0.175.0

### Added

- `webbpulse-gh stack`, the wrapper's own command for GitHub native stacked pull requests, in the new `webbpulse.ops.gh_stack` module (PLAT-630). It calls GitHub's stack and async-merge REST endpoints in-process with the App token in a request header only, never in argv or output, and never hands `stack` to `gh`: the `gh stack` extension and every other extension stay refused.
  - `stack create PR...` links open pull requests into a stack, bottom first; `--stack N` appends to an existing one. `stack list` prints the repository's stacks.
  - `stack merge PR` squash-merges through `PUT /pulls/{n}/merge-async` (`merge_action` `direct_merge`, never `bypass_rules`), polls the request until GitHub says `merged`, then deletes each merged head branch. It merges only the bottom open pull request unless `--through PR` names the top of a run to merge together on purpose, and it refuses a draft, a merge state other than CLEAN (BLOCKED included), and any pending or non-green check run or commit status on any pull request in the run.
  - `stack sync [PR]` fetches `origin` and moves each local stack branch to the head GitHub rebased it to, resetting in the worktree that holds it. It refuses, before changing anything, a dirty worktree (`git status --porcelain`) or a branch with commits that are not on `origin`, and never stashes.

## 0.174.0

### Changed

- The `e2e` extra requires `pytest-xdist>=3.9`. Under pytest 9.2, xdist 3.8 silently drops every `xdist_group`, so `--dist loadgroup` scatters the shared-state e2e cases across workers with no error. 0.163.0 raised the floor only in this package's dev group; the extra did not require xdist at all, so a product could resolve pytest 9.2 beside an older xdist (PLAT-613).
- Consumers: a product that installs `webbpulse[e2e]` now resolves pytest-xdist 3.9 or later; re-lock in the same bump. Under xdist 3.9, test reports no longer carry the `@group` suffix on node ids, so anything that parses that suffix must read the group from the `xdist_group` marker instead (PLAT-613).

## 0.173.0

### Security

- The `github_install_router` setup callback binds an installation only when the signed-in session completing it is the admin who started the install. It resolves the browser's session with `claims_dependency` (default `claims_or_api_key()`) and, when there is no session, the dependency refuses, or the session's `sub` is not the `state`'s `user_id`, it spends the `state`, binds nothing and redirects to `fallback_url` with `forbidden`. Before this, a forwarded install link let whoever followed it install the App on their own GitHub account and bind it to the sender's org (PLAT-615).
- `GitHubUserAccess.user_can_access` raises `GitHubUnavailable` when GitHub answers the user's installation list with a 2xx whose body is not JSON, so the setup callback refuses with `unavailable` instead of answering a 500 (PLAT-615).
- A `GitHubUnavailable` for a call GitHub did not answer is raised `from None`, as the code exchange already was, so the transport error, which holds the request and its bearer token, is not chained as its cause (PLAT-615).
- Consumers: a product mounting `github_install_router` must make the setup callback, a top-level browser redirect from GitHub with no `Authorization` header, carry the user's session, normally by passing a `claims_dependency` that reads the session cookie. A product that only reads bearer claims refuses every install with `forbidden`. No product mounts the router yet (PLAT-615).

## 0.172.0

### Added

- `subject_dependency(bearer_fallback=True)` verifies the request's `Authorization: Bearer` token in process when the authorizer supplied no subject, for an optional auth route the gateway publishes no claims on and for a local or test run with no gateway. The token is checked against the issuer, audience and keys the `IDENTITY_` environment names: the token service where `IDENTITY_SIGNING_KEY_ARNS` is set (the identity function), otherwise the issuer's published key set at `IDENTITY_JWKS_URL` or its default, so the fallback never accepts a token the authorizer would refuse. `verifier=` supplies a product's own verifier source instead, and `detail=` its own 401 body. The default `bearer_fallback=False` reads the authorizer alone, so every existing dependency answers exactly as before (PLAT-201).
- `webbpulse.identity.claims` exports the pieces: `verify_bearer_subject(request, *, verifier=)` and `caller_subject(request, *, verifier=)`, which answer `""` rather than raise; `subject_verifier()`, the process-wide verifier built on first use with its failure remembered; `reset_subject_verifier()` for tests; the `VerifyToken` and `VerifierSource` types; the `ISSUER_ENV`, `AUDIENCE_ENV`, `JWKS_URL_ENV` and `SIGNING_KEY_ARNS_ENV` names; and `UNAUTHENTICATED_DETAIL` (PLAT-201).

## 0.171.0

### Added

- `BillingService(..., usage=)` and `billing_router(..., usage=)` take a `UsageReader`, `async (org_id, plan) -> tuple[UsageView, ...]`, and `BillingService.billing_summary` (so `GET /orgs/{org_id}/billing`) fills `BillingSummary.usage` from it, called with the plan in force; the router's reader, when given, takes the place of the service's. Without one the summary is unchanged. `CounterUsageReader(counter, meters=None, clock=None)` is the ready-made reader: it reads each meter's month total from a `UsageCounter` such as `DynamoUsageCounter` for the current `usage_period`, takes `included` from the plan's limit on the meter (`queue` ceilings are left out; with `meters=None` it reports every meter the plan limits per period), and reports `period_end` as the end of the calendar month in UTC, the period the counters are keyed by, via the new `period_end(moment)`. It reads only DynamoDB, so it works with Stripe unconfigured, and imports `webbpulse.billing.metering` only when it first runs (PLAT-578).

## 0.170.0

### Fixed

- `webbpulse-gh` watches (`pr checks --watch`, `run watch`) no longer die on a 401 when a token refresh fails or the machine sleeps through the refresh point. A failed refresh is now retried every `REFRESH_RETRY_SECONDS` (60) instead of being abandoned for the rest of the watch, and a watch child that exits unsuccessfully once its token has reached the refresh point is started once more on a fresh token (PLAT-625).
- When no fresh token can be had, the wrapper says the App token expired, says it is not a check failure, and exits `EXIT_TOKEN_EXPIRED` (75), a code no `gh` command answers, instead of passing on `gh`'s exit code 1 (PLAT-625).
- Consumers: the 401s reported against PLAT-625 came from operator installs still on 0.138.2, which predates the PLAT-512 refresh (0.145.1) and execs every watch on one token. Reinstall the tool: `uv tool install --reinstall 'webbpulse[gh-token,tf]>=0.171.0'` (PLAT-625).

## 0.169.0

### Changed

- **Breaking:** `webbpulse.e2e.page_budget` no longer fails a run on any budget. Per Tyler's 2026-12-16 decision, performance budgets fail only on outcome timings, and the shared e2e workflow gate (PLAT-606, PLAT-623) owns that failure by taking per-page medians over several runs. The module now measures and records: `PageBudgetHarness.check` returns the run's overages instead of raising, and a gated page with no ceiling no longer fails. The one failure left is a page that recorded no API call, which now raises `PageMeasurementError`; `PageBudgetExceededError` and the harness's `gate` attribute are removed (PLAT-624).
- **Breaking:** every measurement runs under one fixed profile, `slow4g`, Lighthouse's Slow 4G: 150 ms RTT, 1.6 Mbps down (1638.4 kbps), 750 kbps up, applied through `Network.emulateNetworkConditions`, plus a 4x CPU slowdown through `Emulation.setCPUThrottlingRate`. It is the `E2E_PERF_NETWORK` default; `none` stays as the local override, and `fast4g` is gone (PLAT-624).
- **Breaking:** `PageLoadReport.time_to_usable_ms` is renamed `ready_ms`, and `PageBudget` is keyword-only with every ceiling optional: `max_ready_ms`, `max_lcp_ms`, `max_inp_ms`, `max_requests`, `max_depth`. Counts are report-only (PLAT-624).

### Added

- `measure_navigation` reads Largest Contentful Paint through a buffered `largest-contentful-paint` PerformanceObserver once the page settles, and `PageLoadReport` carries `ready_ms`, `lcp_ms`, `inp_ms` (null until interactions are driven) and `run`. `PageBudgetHarness.record(context, path, ready, name=..., runs=N)` measures a page N times and writes one result line per run; N defaults to `PERF_RUNS`, which the shared `e2e.yml` exports from its `runs` input from 3.103.0, then `runs` in `page-budget.json`, then 5 (`DEFAULT_RUNS`); `perf_runs()` reads it. `load_budget_file` returns the file's ceilings and run count as a `PageBudgetFile`, and the new `page_budget_file` and `page_budget_runs` fixtures expose them. The job summary row now leads with run, ready and LCP and names each overage (PLAT-624).

### Consumer notes

- Each `$PERF_RESULTS_PATH` line now carries `page`, `run`, `ready_ms`, `lcp_ms`, `inp_ms`, `request_count`, `waterfall_depth` and `network`, with null for a timing that was not measured. `page-budget.json` takes `max_ready_ms`, `max_lcp_ms` and optional `max_inp_ms` per page and an optional top-level `runs`; a 0.165.0 file with only `max_requests` and `max_depth` still loads. PLAT-606 / PLAT-623: the gate reads these names and judges medians. STUP-1009: call `page_budget.record(...)` instead of `measure` plus `check`, set timing ceilings from the staging medians under `slow4g`, and catch `PageMeasurementError` instead of `PageBudgetExceededError` if you caught it at all.

## 0.168.0

### Added

- `is_suspension_refusal(exc) -> bool`, exported from `webbpulse.tenancy.fastapi`, is true for both refusals of a write to a suspended org: 403 `org_suspended` and 402 `billing_lapsed`, including the 402 from `webbpulse.billing.fastapi.require_writable`. It is false for every other exception, including other codes, a code raised with the other status, and a detail that is not a mapping (PLAT-588).
- Consumers: server code that catches `org_suspended` to lift a refusal must also handle `billing_lapsed`, which 0.155.0 began raising for a billing suspension. Better, mark the route `require_org_permission(..., allow_when_suspended=True)`, which lifts both refusals, or test the caught exception with `is_suspension_refusal`. Flagvane's `deletion_context_dependency` (FLAG-83) is the known case (PLAT-588).

## 0.167.0

### Fixed

- `build_device_grant_router`, mounted by `build_identity_router` when `device_grant_enabled` is on, no longer resolves the device grant master key while the router is built. With `IDENTITY_TOTP_MASTER_KEY` unset, as on every deployed product, that meant a Secrets Manager client and a `GetSecretValue` call in every Lambda cold start (about 70 ms of init on Flagvane). The key is now resolved on the first device code, token, verify or approve request and cached on the service (PLAT-585).
- Behaviour change: a missing or malformed master key no longer raises `DeviceGrantKeyMissing` from `build_identity_router`. The router builds, and each device request that needs the key answers 500 `{"error": "server_error"}` and logs the reason at ERROR on `webbpulse.identity.device_grant`. `/device/revoke` and `/device/grants` need no key and keep working. A product that relied on the build-time failure as a fail-fast check should exercise device login in its deploy smoke instead (PLAT-585).

## 0.166.0

### Fixed

- `import webbpulse.e2e.isolation` works with only the `testing` extra installed. The `webbpulse.e2e` package and its `client`, `gateway` and `frontend` modules now import `httpx` only when they build a client or send a request, so a product's unit tests can load the isolation kit without `httpx`, which the `testing` extra does not ship (it ships `httpx2` for Starlette's `TestClient`). The `e2e` extra still installs `httpx` for the post-deploy suite (PLAT-583).

## 0.165.0

### Added

- `webbpulse.e2e.page_budget` gates a staging e2e case on a page load's API request count and critical-path waterfall depth, hoisted from Standupless's STUP-1009 harness. `PageBudget(max_requests, max_depth)` is the gate; duplicates and per-entity fan-outs are reported alongside; timings go to `GITHUB_STEP_SUMMARY` as trend data and never fail a run. List `webbpulse.e2e.page_budget` after `webbpulse.e2e` in `pytest_plugins` for the `page_budget` fixture, whose `measure(context, path, ready, name=...)` opens a page cold and whose `check(report, budget)` records and gates it. URL classification is the product's: override `page_budget_templater` with `PathTemplater().with_patterns(...)` for its id shapes and `page_budget_request_filter` for which requests count. Ceilings load from the nearest `page-budget.json` (`{"pages": {"<page>": {"max_requests", "max_depth"}}}`) through the `page_budget_ceilings` fixture, and `check` falls back on them; a gated page with no ceiling fails. When `PERF_RESULTS_PATH` is set, `check` appends one JSON line per page with at least `page`, `request_count` and `waterfall_depth`, the contract the shared e2e workflow gate reads. `E2E_PERF_NETWORK=fast4g` throttles measurements. Gating is off on a local stack (PLAT-595).

## 0.164.0

### Security

- `github_install_router`'s setup callback no longer binds an `installation_id` taken on trust from the redirect. Anyone could mint a state for their own org and name a victim's fresh installation, and the victim's webhooks and installation token would then route to the attacker's org. The callback now exchanges the user authorization `code` GitHub sends beside the `installation_id` for a user access token, pages `GET /user/installations` with it, and binds only when that installation is listed. A missing, malformed or refused `code`, or an installation not listed, redirects with `forbidden`; no answer from GitHub, or no OAuth client pair, redirects with `unavailable`. Nothing is bound in any of those cases. The token is revoked best effort after the read and is never stored, logged or returned. The state, App-JWT read and freshness checks stay as defence in depth (PLAT-610).

### Added

- `webbpulse.integrations.github.GitHubUserAccess(oauth_client, *, api_url, oauth_token_url, timeout, client, max_pages)`, with `user_can_access(code, installation_id) -> bool`, and `GitHubUserAccess.from_settings(settings)`, which reads the pair from `GitHubAppSettings` on each check. The pair is read per check, never at construction, and each check builds and closes its own `httpx.Client` unless one is handed in. A refused code raises `GitHubUnauthorized`; no answer raises `GitHubUnavailable` (PLAT-610).
- `webbpulse.integrations.github.GitHubOAuthClient(client_id, client_secret)`, the App's OAuth client pair, with `from_settings(settings)` raising `GitHubNotConfigured` when `GITHUB_CLIENT_ID` or `GITHUB_CLIENT_SECRET` is unset (PLAT-610).
- `webbpulse.integrations.github_install.UserInstallationAccess`, the protocol the setup callback's proof satisfies (PLAT-610).

### Changed

- **Breaking:** `github_install_router` takes a required `user_access: UserInstallationAccess`. No product mounts the router yet. A product that adopts it must (PLAT-610):
  - turn on "Request user authorization (OAuth) during installation" on its GitHub App and set the App's Callback URL to the setup route, `/integrations/github/setup`;
  - store the App's OAuth client id and secret in its `app` secret as `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`;
  - pass `user_access=GitHubUserAccess.from_settings(<cached load_github_app_settings>)`.

## 0.163.0

### Changed

- Adopts OpenTelemetry 1.46.1 (API, SDK and OTLP HTTP exporter) and the 0.67b1 FastAPI and botocore instrumentations. The botocore instrumentation still imports `opentelemetry._logs`, which OpenTelemetry 1.46 deprecates with a `DeprecationWarning` on import, so `configure_tracing` now imports it with that one warning silenced. A service whose tests turn warnings into errors can configure tracing again; nothing else is filtered (PLAT-603).
- The dev group requires `pytest-xdist>=3.9`. pytest 9.2 derives `Item.nodeid` from a structured id and ignores writes to `_nodeid`, so xdist 3.8 under pytest 9.2 silently drops every `xdist_group` and `--dist loadgroup` scatters the shared-state e2e cases. xdist 3.9 passes the group to its scheduler beside the node id instead, so reports no longer carry the `@group` suffix. Consumers that run the e2e plugin under `--dist loadgroup` and move to pytest 9.2 must take xdist 3.9 in the same bump (PLAT-603).

## 0.162.0

### Added

- The `webbpulse.e2e` browser fixture reads `E2E_BROWSER_CHANNEL` and passes it to Playwright's `launch(channel=...)`, so a run can launch `chromium` (Chrome for Testing) or an installed `chrome` instead of the headless shell. Unset, the launch is unchanged. `E2EEnvironment.browser_channel` carries the value, lowercased, and the parse refuses a channel alongside an `E2E_BROWSER` other than `chromium` (PLAT-575).
- `browser_is_available(..., channel=)` checks the full Chromium build for the `chromium` channel, headless or not, and skips the cache check for a channel installed outside Playwright, such as `chrome`. The default `""` changes nothing (PLAT-575).

## 0.161.0

### Added

- `webbpulse.testing.count_dynamodb_reads()` is a context manager that records every DynamoDB read request made inside it, and `dynamodb_reads` is its fixture. It records `GetItem`, `BatchGetItem`, `Query`, `Scan` and `TransactGetItems`, one entry per request, so a paginated `Query` or `Scan` counts once per page and a retried `BatchGetItem` once per attempt. Each entry is a `DynamoDBRead` carrying its operation, tables, index and key count. It hooks botocore's `before-parameter-build` event the way `enforce_primary_keys` does, so it sees calls from a `Repository`, a boto3 `Table` or a bare client, on any thread, with or without moto (PLAT-594).
- `DynamoDBReads.assert_at_most(budget, *, operation=None, table=None)` fails when a block made more reads than its budget, overall, of one operation or naming one table, and `assert_operations({"BatchGetItem": 1, "GetItem": 0})` pins exact per-operation counts. Each failure lists every read in call order and then each read repeated with the same operation, tables and index, the shape of an N+1. `count`, `keys`, `by_operation()`, `of(operation)` and `describe()` expose the same record, and `total`, `operations` (a `Counter`) and `snapshot()` keep the names of Standupless's own STUP-1009 counter, so it swaps to this one with `from webbpulse.testing import DynamoDBReads as DynamoCalls, count_dynamodb_reads as count_dynamo_calls` (PLAT-594).
- `assert_reads_constant(run, *, sizes=(2, 8))` catches an N+1 without a hand-tuned budget. `run(size)` seeds that many items and makes the request, and each larger run must make no more of any operation than the run before it; `DynamoDBReads.assert_no_growth_over(baseline)` is the same comparison for two runs a test counted itself. It returns each run's reads, and fewer than two sizes or sizes that do not increase raise `ValueError` (PLAT-594).
- Consumers: bump the pin and wrap one `TestClient` request in `count_dynamodb_reads()` to hold a page-load endpoint to a read budget in CI. Nothing changes for a suite that does not use it (PLAT-594).

## 0.160.0

### Changed

- `webbpulse.e2e.isolation` discovers routes itself. `check_app_isolation(app, tenants, seed, overrides=())` walks every route and method the app registers, included routers, mounts and routes left out of the OpenAPI document too, so a route added later is covered with no change. The product supplies one seeding hook per org that answers `{path_param_name: id}`; each route is filled with org A's ids and sent as org B, and, where the path names an org and a resource, again under org B's own org with org A's ids. A probe passes only on 403 or 404 with none of org A's identifiers in the body: its org id, slug and name, and every seeded id the request did not itself send. A route with no path parameter cannot name another org, so only its body is judged. A path parameter with no seeded value fails and names the parameter. Two orgs seeded with the same id, or an override for a route that is not served, raise `IsolationTableError`. Reads run first and deletes last (PLAT-357).
- Exemptions are declared on the route: `openapi_extra=isolation_public()` or `openapi_extra=isolation_exempt("<reason>")`, which refuses a blank reason. The pytest terminal summary lists every exemption with its reason, under xdist too (PLAT-357).
- The plugin adds the `isolation_app`, `isolation_seed`, `isolation_overrides` and `isolation_report` fixtures. A product overrides `isolation_app`, `isolation_seed`, `isolation_directory` and `isolation_requester`, then asserts `assert_isolated(isolation_report)` (PLAT-357).
- A POST, PUT or PATCH probe carries a body generated from the route's Pydantic request model, so it reaches the handler instead of stopping at request validation: a field named like a path parameter or seeded id gets the owner's value, and every other required field the smallest value its schema accepts (an enum's first member, string length, pattern and format, numeric bounds, nested models and lists). `generate_body(schema, ids)` exposes the generator (PLAT-357).
- The seeding hook may answer an `IsolationSeeding(params, bodies)` instead of a plain mapping; `bodies` supplies the request body by `(METHOD, path template)` for a route whose generated body cannot validate. A body keyed to a route the app does not serve raises `IsolationTableError` (PLAT-357).
- A probe answered with 422 fails like any other unexpected status and says to supply a body or exempt the route; only `isolation_exempt(reason)` passes it (PLAT-357).
- `IsolationCase` is now an optional per-route override: its `seed` adds to the hook's ids, its `body` replaces the hook's and the generated body, and `denied` and `owner_statuses` work as before (PLAT-357).

### Removed

- `isolation_coverage`, `assert_routes_covered` and `IsolationCoverage`, the meta-test for a hand-written case table. Auto-discovery leaves nothing uncovered to check. No product consumed them (PLAT-357).

## 0.159.0

### Added

- `ApiKeyStore.delete_all_for_tenant(tenant_id) -> int` deletes every key of one tenant, revoked ones included, and returns how many went: the org deletion purge, beside the account deletion purge `delete_all_for_user`, which cannot stand in for it because a key's creator is not a tenant boundary. `DynamoApiKeyStore` pages through `API_KEY_TENANT_INDEX` projecting only `key_hash` and deletes through `Repository.delete_many`; `InMemoryApiKeyStore` (`FakeApiKeyStore`) deletes under its lock. An empty `tenant_id` deletes nothing (PLAT-570).
- `webbpulse.testing.assert_api_key_store_contract` now asserts the tenant purge: it deletes revoked and live keys of the tenant, leaves `<tenant_id>-other` untouched, and a second purge reports zero. The store must start empty of both tenants (PLAT-570).
- `webbpulse.tenancy.boto3_kms_client(*, region_name=None)` builds a boto3 KMS client typed as the new `TenantKmsClient` protocol, which is both the core `KmsClient` that `PooledKeyProvider` takes and `DataKeyKmsClient` that `SharedKmsKeyProvider` takes. A product without the `mypy_boto3_kms` stubs passes it with no adapter and it type-checks under mypy and pyright `standard`; a bare `boto3.client("kms")` does not. boto3 is imported only when it is called (PLAT-570).
- Consumers: bump the pin. A custom `ApiKeyStore` subclass keeps working: the base method is concrete, answers zero for a tenant `list_for_tenant` shows no keys for, and raises `NotImplementedError` when it would otherwise keep rows. A delegating store, such as Standupless's `RequestKeyStore`, should forward the new method, and a product running the contract against its own store must implement it. Flagvane can replace its direct index query in `OrgEraser.erase_sdk_keys` with `delete_all_for_tenant`, and its `Boto3Kms` adapter with `boto3_kms_client()` (PLAT-570).

### Fixed

- The `PooledKeyProvider`, `KmsClient` and `DataKeyKmsClient` docstrings no longer claim an unstubbed boto3 client satisfies the protocol; they point at `boto3_kms_client` (PLAT-570).

## 0.158.0

### Added

- `Repository.get_many_by_keys(keys, *, key_attributes, ...)` is `get_many` for composite-key tables. `keys` are tuples of key values in `key_attributes` order, and the result maps each found item to the tuple that asked for it, in first-seen order. Tuples are de-duplicated, a tuple with an empty string or bytes value is dropped, a missing key is absent, and chunking and unprocessed-key retries are `batch_get`'s. A tuple whose length differs from `key_attributes`, or an empty `key_attributes`, raises `ValueError`. A `projection` must name the key attributes, or the item cannot be matched and is left out (PLAT-574).

### Changed

- `Repository.batch_get` sends each distinct key once, before chunking, so a key named more than once no longer makes `BatchGetItem` fail with a ValidationException, and its item comes back once. Keys are compared by attribute name and value, whatever order a mapping lists them in. Callers that de-duplicate by hand can stop (PLAT-574).

## 0.157.0

### Added

- `webbpulse.dynamodb.gather_reads(calls, *, max_concurrency=8)` runs independent read callables on a bounded thread pool and returns their results in input order. `max_concurrency` is capped at `MAX_READ_CONCURRENCY` (32), and a value below one raises `ValueError`. Each read runs in a copy of the caller's context, so log context and the active span follow it. Every read runs to completion, and the first failure in input order is raised. A single call runs inline and no calls returns `[]` (PLAT-573).
- `Repository.query_many(partition_values, *, partition_key, ...)` reads every page of each partition, one query per value through `gather_reads`, and returns `{value: items}` in the order the values were first given. Values are de-duplicated, blank strings and bytes are dropped, and an empty partition maps to `[]`. It takes `iter_query`'s options (`index_name`, `filter_expression`, `max_items` per partition, `page_size`, `ascending`, `consistent`, `projection`) plus `max_concurrency` (PLAT-573).
- `DEFAULT_READ_CONCURRENCY` (8) and `MAX_READ_CONCURRENCY` (32) are exported (PLAT-573).

### Fixed

- `Repository.query`, `count` and `scan` render `Key` and `Attr` conditions to expression strings with a builder of each request's own before calling boto3. boto3's resource layer shares one condition builder per client and resets it at the start of each request, so concurrent queries on one process could be handed the same placeholder twice in one request. The request DynamoDB receives is otherwise unchanged (PLAT-573).

## 0.156.0

### Security

- `MfaService` stores and looks up an MFA ticket's single-use row under HMAC-SHA256 of its `jti`, keyed by an HKDF derivation of the MFA master key (label `webbpulse.identity.mfa-ticket-jti.v1`), not under unkeyed SHA-256. The `jti` is 192 random bits, so this closes CodeQL alert #15 by changing the flagged flow rather than dismissing it. `hash_token` itself is unchanged and still hashes the other 256-bit tokens. There is no fallback: with no master key (`totp_master_key`, `IDENTITY_TOTP_MASTER_KEY` or `mfa_master_key` in the app secret), `issue_challenge` raises `ValueError` and writes no row, so a product that challenges for MFA must have the key, as Standupless, CarModPicker and WebbPulse Terraform already do (PLAT-567).
- `TokenService.verify_second_factor_ticket` verifies an MFA ticket exactly as `verify_mfa_ticket` does, which stays and now delegates to it. `MfaService` calls the new name because CodeQL classifies the result of any call named with `mfa` as a password, and flags any fast hash of it, HMAC-SHA256 included, as `py/weak-sensitive-data-hashing` (PLAT-567).
- Consumers: bump the pin; no code or configuration change is needed. An MFA ticket issued before the deploy and not yet redeemed stops redeeming once the new version serves the second leg of the login, and that person signs in again. Tickets live `mfa_ticket_ttl` (5 minutes by default), so nothing needs migrating (PLAT-567).

## 0.155.0

### Added

- `webbpulse.billing.fastapi.require_writable(source, *, context_dependency)` makes a lapsed org read-only. It refuses a write (any method outside `SAFE_METHODS`) with 402 `billing_lapsed` when the org's entitlement state is `lapsed`, and lets `entitled`, `grace` and `none` (never subscribed, on the free plan) write. Reads never read billing state, and neither do writes that `allows_suspended_write` admits (read-only `POST` routes, `billing:manage` routes and routes marked `allow_when_suspended`), so a lapsed org can still query, pay and revoke credentials. It covers a `past_due` subscription running past grace, which fires no webhook and leaves the org `active` (PLAT-568).
- `BILLING_LAPSED_ERROR_CODE` (`billing_lapsed`) and `BILLING_LAPSED_RESPONSES`, the OpenAPI `responses` entry for guarded routes, from `webbpulse.billing.fastapi`; the code and its message are also exported from `webbpulse.tenancy.fastapi` (PLAT-568).

### Changed

- `org_context_dependency` refuses a write to an org suspended with cause `billing` with 402 `billing_lapsed`, not 403 `org_suspended`, so a product answers one code for a lapsed subscription whether or not the webhook has suspended the org yet. `abuse` and `operator` suspensions, and suspensions recorded without a cause, keep 403 `org_suspended`. Reads and the suspended-org exemptions are unchanged (PLAT-568).
- Consumers: bump the pin. A client that keyed on 403 `org_suspended` for a billing suspension should handle 402 `billing_lapsed`. A product with its own lapsed-write guard can replace it with `require_writable`; Flagvane's `backend/app/write_guard.py` (FLAG-62) is the first (PLAT-568).
- Server code that catches `org_suspended` to lift a refusal misses billing suspensions, which now raise `billing_lapsed`; see the consumer note under 0.168.0 (PLAT-588).

## 0.154.0

### Changed

- `webbpulse.tenancy.fastapi.org_context_dependency` lets a write reach a suspended org when every permission the route declares through `require_org_permission` is one the caller's role keeps while suspended (`SUSPENDED_ORG_PERMISSIONS`). Read-only `POST` routes, whose declared permissions are all reads such as `data:read`, now answer in a suspended org instead of 403 `org_suspended`, so a query or evaluate route keeps working; `billing:manage` routes pass as before. A route declaring nothing, or any permission a suspended org drops, is still refused (PLAT-569).

### Added

- `require_org_permission(..., allow_when_suspended=True)` marks a write that a suspension must never block, such as revoking a leaked credential. The route passes the suspended-org check whatever it declares, from the route or its `APIRouter`; the caller's role must still grant every declared permission, or the route answers 403 `FORBIDDEN`. The default `False` changes nothing (PLAT-569).
- `allows_suspended_write(route, role)`, exported from `webbpulse.tenancy.fastapi`, is the predicate `org_context_dependency` applies, for guards that need the same exemption (PLAT-569).
- Consumers: bump the pin. A product whose `POST` route declares only read permissions but writes must declare the write permission it needs. Mark credential revoke routes with `allow_when_suspended=True`; Flagvane's SDK key revoke route is the first (FLAG-62) (PLAT-569).

## 0.153.0

### Added

- `build_domain_app(readiness=, include_root=)` and `create_app(readiness=, include_root=)` serve `GET /ready` and `GET /` beside `/health`, through `health_router(readiness=, include_root=)`. `/ready` runs the probe, such as a `TableResolver.check_ready` bound to the product's tables, and answers 200 `{"status": "ready", "database": "up"}`, or 503 with the `SERVICE_UNAVAILABLE` envelope and `Retry-After: 2` when the probe returns `False` or raises. `/` names the service and version. Neither is in the OpenAPI document, and the `/health` body is unchanged. The new `Readiness` type names the probe (PLAT-197).
- `build_domain_app(startup_check=, startup=)` installs a lifespan: `startup_check=True` runs `check_secrets` over the served domains against `settings`, a callable runs in its place, and each `startup` hook then runs in order, each given the served domains. Passing either with `lifespan` raises `ValueError` (PLAT-197).
- `build_domain_app(telemetry_flush=True)` adds `install_telemetry_flush` after `instrument=True` instruments the finished application (PLAT-197).
- `create_app(cors_extra_allow_headers=, cors_extra_expose_headers=)` append to the allowed and the exposed CORS headers instead of replacing them, and the default exposed set is published as `DEFAULT_CORS_EXPOSE_HEADERS` (PLAT-197).
- `composition.bundle_for(domains, registry)` builds the bundle `scope_for(domains)` describes from a `RepositoryRegistry` or any `BundleRegistry` (PLAT-197).
- `webbpulse.ratelimit.DEFAULT_EXEMPT_PATHS` and `DEFAULT_EXEMPT_PREFIXES` name the root, the probes, the OpenAPI document and the docs, for `rate_limit_middleware(exempt_paths=, exempt_prefixes=)`. The parameters' own defaults are unchanged (PLAT-197).

Every new parameter defaults to the old behaviour, so an existing caller builds the same application.

## 0.152.0

### Security

- The device grant stores a user code as HMAC-SHA256 under a key HKDF-derived from the device grant master key (label `webbpulse.device-grant.device-user-code.v1`), not as unsalted SHA-256. A user code carries about 35 bits, so anyone who could read the `device-codes` table could brute-force the old hash offline; without the master key they now cannot. The lookup is still deterministic, so `user_code_hash-index` and the stores are unchanged. Device codes and refresh secrets are 256-bit random values and keep plain SHA-256. With no master key, `DeviceGrantService.start` and `pending` raise `DeviceGrantKeyMissing` rather than fall back to SHA-256, as `build_identity_router` already did at startup (PLAT-560).
- Consumers: bump the pin; no code or configuration change is needed, because the key comes from the master key the device grant already requires (`totp_master_key`, `IDENTITY_TOTP_MASTER_KEY` or `mfa_master_key` in the app secret). A user code issued before the deploy and not yet approved stops resolving once the new version serves the approval page; that person runs the CLI login again. Codes expire within `device_code_ttl` (10 minutes by default, 30 at most), so nothing needs migrating. WebbPulse Terraform is the only consumer (PLAT-560).

## 0.151.0

### Changed

- Both Dependabot ecosystems wait seven days (`cooldown.default-days: 7`, was 5) before proposing a newly published release. This changes only how the repository takes updates, not the published package (PLAT-550).
- `sign_gate_policy`'s docstring no longer claims RSA-SHA1 is the only scheme CloudFront signed cookies accept. SHA1 stays because the `staging-access-gate` login Lambda and API authorizer issue and verify only RSA-SHA1; the signature is unchanged (PLAT-550).

## 0.150.0

### Changed

- The `aws-otel` extra no longer installs `aws-opentelemetry-distro`, which hard-required the OTLP/gRPC exporter and put about 40 MB of `grpcio` into every Lambda zip built with the extra. It now installs `opentelemetry-exporter-otlp-proto-http` and `botocore`, and `webbpulse[aws-otel]` resolves no `grpcio`. The X-Ray span exporter is the plain OTLP/HTTP `OTLPSpanExporter`, sending through a new SigV4-signing `requests` session (`webbpulse._otel_sigv4.SigV4Session`) in place of the distro's `OTLPAwsSpanExporter` and `AwsAuthSession`. Credentials still re-resolve per signature, one frozen snapshot signs each request, and a `Signature expired` rejection is still re-signed once. Without botocore an X-Ray endpoint still warns and falls back to the unsigned exporter (PLAT-535).
- Consumers: bump the pin and rebuild; no code change is needed when the endpoint is the X-Ray one (`https://xray.<region>.amazonaws.com/v1/traces`, the default) or an OTLP/HTTP collector. A collector endpoint must be its OTLP/HTTP receiver on port 4318 with the `/v1/traces` path, not the gRPC receiver on port 4317, since `webbpulse.otel` only ever exported over HTTP. A consumer that imported `amazon.opentelemetry.*`, or relied on the distro's transitive instrumentation packages (`opentelemetry-instrumentation-*` beyond FastAPI and botocore, the B3 and Jaeger propagators, `opentelemetry-sdk-extension-aws`), must now depend on them directly (PLAT-535).

## 0.149.0

### Added

- `dynamo_stores`, `dynamo_login_attempts`, `dynamo_device_grant_stores` and `build_dynamo_router` take `events: IdentityEventSink | None = None` and hand it to the Dynamo stores that report identity events: the refresh token store, the login attempt store and the device grant store. `build_dynamo_router` passes it to the refresh token and login attempt stores it builds, and ignores it for a `stores` or `attempts` the caller supplies. A product that builds its stores through the glue, such as WebbPulse Terraform with `dynamo_device_grant_stores`, can now audit with `webbpulse.audit.IdentityAuditSink` without constructing the stores by hand. The default `None` changes nothing. `DynamoConsentStore` has no glue factory, so it is unchanged (PLAT-513).

## 0.148.0

### Added

- `Plan(max_quantity=)` caps the units one Checkout may buy, such as `1` for a plan priced per org. `BillingService.checkout_session` raises the new `QuantityNotAllowed` (exported from `webbpulse.billing`) for a larger `quantity`, before any Stripe call, and `billing_router`'s `POST {org_prefix}/orgs/{org_id}/billing/checkout-session` answers it with a 422 `invalid_plan`. The default `None` sets no cap, so every existing catalogue behaves as before (PLAT-544).

## 0.147.1

### Fixed

- `instrument_fastapi`, and so `build_domain_app(instrument=True)` and `create_app(instrument=True)`, now imports and installs `FastAPIInstrumentor` only when a tracer provider is installed: by `configure_tracing`, or by anything else that set a global SDK provider, such as the ADOT Lambda layer. A function with no `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, where `composition.configure_tracing` installs nothing, used to pay the instrumentation import and middleware on every cold start for spans nothing exported. `is_tracing_enabled` is unchanged (PLAT-530).

## 0.147.0

### Added

- `billing_router(..., org_prefix=)` mounts the three org routes under a path prefix, such as `/v1` for `GET /v1/orgs/{org_id}/billing` and its `checkout-session` and `portal-session` routes, while `POST /billing/stripe/webhook` stays where Stripe posts to. The default `""` keeps every route where it was. A prefix that does not start with `/`, or ends with one, raises `ValueError` when the router is built (PLAT-533).

## 0.146.0

### Added

- `GitHubAppClient` covers the deployment, check, release, account and repository calls Standupless still made through its own `_request`, each addressing a repository as `owner/name` or by its numeric id and answering a frozen dataclass: `list_deployments(repository, sha=, ref=, task=, environment=, first_page=, max_pages=)` and `get_deployment` answer `Deployment`, `list_deployment_statuses` answers `DeploymentStatus` newest first, `get_check_run` answers `CheckRun` (which now carries `check_suite_id`), `get_check_suite` answers `CheckSuite`, `create_release` and `update_release` answer `Release`, `get_user(user_id)` answers `GitHubUser` with the account's current login, and `get_repository` answers `Repository`. `get_user` runs as the named or pinned installation and raises `ValueError` without one. `Release` also carries `body`, `target_commitish`, `created_at` and `published_at` (PLAT-522).
- `GitHubAppClient(call_hook=...)` takes a `GitHubCallHook`, whose `before_call(GitHubCall)` runs before every API call, every retry included, and can refuse it by raising, and whose `after_call(call, status_code, headers)` sees every answer, a refusal included. `GitHubCall` names the method, the path and the installation the call runs as, None for an App JWT call, so a consumer can meter one installation's hourly budget the way Standupless's `github_budget` does (PLAT-522).

### Changed

- A 403 whose body says "secondary rate limit" now raises `GitHubRateLimited` even with no `Retry-After` or `X-RateLimit-Remaining: 0` header; it used to raise `GitHubForbidden`. `GitHubRateLimited.retry_after` is now always set by the client: a readable, non-negative `Retry-After`; else, with `X-RateLimit-Remaining` at 0, the time until `X-RateLimit-Reset` and at least one second; else the new `SECONDARY_RATE_LIMIT_SECONDS` (60). It used to be None when no header named a delay, 0 for a past reset, and read `X-RateLimit-Reset` even when the budget was not spent (PLAT-522).

## 0.145.3

### Fixed

- The `identity` extra now installs `bcrypt`. Register and login hash passwords with it, so `webbpulse[identity]` alone used to fail with `ModuleNotFoundError: No module named 'bcrypt'` until the `security` extra was added too (PLAT-502).

## 0.145.2

### Fixed

- The ruff preset now gives `e2e/` directories the same per-file ignores as `tests/` (`ANN`, `D`, `INP001`, `PLR2004`, `S101`, `SLF001`). A product's pytest e2e suite can extend the preset without a local `e2e/**` ignore that the Standards `floor` rule reports (PLAT-509).

## 0.145.1

### Fixed

- `webbpulse-gh pr checks --watch` and `webbpulse-gh run watch` no longer die with HTTP 401 when the App installation token expires mid-watch. An installation token lives one hour, the keyring cache can hand one out with ten minutes left, and `gh` reads `GH_TOKEN` once with no way to ask for another, so the wrapper now runs these two read-only watch commands as a child instead of exec'ing them. Five minutes (`REFRESH_MARGIN_SECONDS`) before the token expires it obtains a fresh one, stops the child and starts the same watch on the new token; a watch longer than any number of token lifetimes finishes with `gh`'s own exit code. Every other command, mutations included, is still exec'd once and never re-run. A failed refresh is reported on stderr and leaves the watch on its current token, never on another credential, and the token stays in the child's environment only, out of argv and output (PLAT-512).

## 0.145.0

### Added

- `DesktopHandoffService` takes a `redirect_policy=`, a `RedirectPolicy` that decides which targets a handoff code may be bound to. `DesktopRedirectPolicy`, the default, keeps the custom URL scheme behaviour over `desktop_handoff_schemes` unchanged (PLAT-202).
- `ChromeExtensionRedirectPolicy(allowed_ids)` binds codes to a Chrome extension's `redirect_uri`: `chrome-extension://<id>/...` or `https://<id>.chromiumapp.org/...`, only for allow-listed ids, and only without credentials, a port, a query, a fragment, percent escapes or dot segments. It takes an iterable of ids or one comma separated string such as CarModPicker's `CHROME_EXTENSION_IDS`, and raises `ValueError` on a malformed id. `mint` and `redeem` take `redirect_uri=` beside `scheme=`, matching the `@webbpulse/auth` extension handoff (PLAT-189) request fields, and the PKCE S256 verifier is checked at redeem as for a desktop code. `RedeemedHandoff.redirect_uri` reports the bound URI, and a code minted under one policy cannot be redeemed under the other (PLAT-202).

## 0.144.0

### Added

- `webbpulse.identity.IdentityEventSink`, a Protocol with one typed method per identity store event: `on_refresh_token_issued`, `on_refresh_token_revoked`, `on_login_attempt_failed`, `on_consent_granted` (with `first_grant`), `on_consent_revoked` and `on_device_grant_opened`. `IgnoreIdentityEvents` is a do-nothing base for a sink that wants only some of them (PLAT-211).
- `DynamoRefreshTokenStore`, `DynamoLoginAttemptStore`, `DynamoConsentStore` and `DynamoDeviceGrantStore` take an optional keyword `events`. Each calls the sink only after its write succeeds, and a sink that raises is logged as `identity_event_sink_failed` and never fails the write. A revocation reports each family that was live before this call ended it, and a consent delete reports only a grant that was there. With `events` unset, every store behaves exactly as before. This replaces the product subclasses that audited after `super()` and broke silently when a store's internals moved (PLAT-211).
- `webbpulse.audit.IdentityAuditSink` adapts the sink to an `AuditRecorder`: a sign-in (generation 1 only), each revoked session, each failed password or second-factor attempt against a known account, a first consent grant, each revoked consent and each opened device grant. User events land in every tenant the `tenants` lookup names; consent events land in the consent's own tenant. `IdentityAuditActions` renames or switches off each action. It does not throttle failed sign-ins; a product that wants a throttle keeps it in its own sink (PLAT-211).

## 0.143.1

### Fixed

- `IdentityFlows.register` no longer tells an anonymous caller whether an address has an account when `email_verification_required` is on and `unverified_sessions` is off. A taken address used to answer 200 `{"registered": true}` while a new one answered 403 `EMAIL_VERIFICATION_REQUIRED`; a taken address now raises the identical `LoginRejected` (same message, error code and status), after hashing the submitted password with the same bcrypt hasher and discarding the result, so the timing matches too. The account owner gets the existing `registration_notice` email, as before, which points to password reset; no verification email is sent. With verification off, both paths answer as before (SEC-52).
## 0.143.0

### Added

- `webbpulse.dynamodb.bundle` hoists the lazily built, name-scoped repository bundle that Standupless and CarModPicker each kept a diverging copy of. A product declares a `RepositoryRegistry` mapping each name to a `RepositorySpec` (its `table` and a `build(read_only=...)`; `RepositoryFactory` makes one from a callable). `RepositoryBundle` builds each carried repository once on first attribute access, raises `RepositoryNotInBundle` (an `AttributeError`) for a name it does not carry, builds names marked `read_only` with `read_only=True` and raises `RepositoryNotReadOnly` when a spec ignores that, and `scoped(names, name=..., read_only=...)` returns a narrower view that reuses the parent's writable instances. `RepositoryRegistry.default_bundle()` memoises the process default and `reset_default_bundle()` is the test reset hook (PLAT-212).
- `bind_repositories(app, bundle, dependency=...)` puts a bundle on a FastAPI application, narrowed to any `RepositoryScope` recorded with `declare_repository_scope`, and can override a product's existing dependency to resolve to it. `repositories_for(request)` is the FastAPI dependency and `bound_repositories(app, default)` the plain lookup. Importing the module loads neither FastAPI nor Starlette; `repositories_for` is loaded on first use (PLAT-212).

### Changed

- `webbpulse.dynamodb` is now a package (`webbpulse/dynamodb/__init__.py`) so the bundle can live at `webbpulse.dynamodb.bundle`. Every existing import path is unchanged (PLAT-212).

## 0.142.0

### Changed

- `webbpulse.identity` re-exports its names lazily: each submodule is imported on first access instead of with the package. Importing one submodule, such as `webbpulse.identity.claims`, `webbpulse.identity.verifier` or `webbpulse.identity.scopes`, no longer loads the identity router, flows, settings, OAuth server, SSO, MFA and passkey services, which a Lambda paid for on every cold start. Every name stays importable from `webbpulse.identity`, and type checkers still see them through `TYPE_CHECKING` imports (PLAT-475).
- `webbpulse.tenancy` imports only `webbpulse.tenancy.core` with the package; the `sealed`, `crypto`, `kms` and `lifecycle` names load their submodule on first access. Every name stays importable from `webbpulse.tenancy` (PLAT-475).

### Added

- `webbpulse.identity.amr` holds the `amr` values for password, TOTP, MFA, recovery code, hardware key, passkey and PIN, so `webbpulse.identity.recent_auth` and `webbpulse.identity.scopes` name the second factors without loading the MFA and passkey services. `webbpulse.identity.mfa` and `webbpulse.identity.passkeys` still export them under the same names (PLAT-475).

## 0.141.0

### Added

- `GitHubAppClient` covers the issue surface: `create_issue`, `update_issue` (sends only the fields given), `get_issue` and `list_issues`, a lazy iterator that reads a page of 100 only when the last is spent and filters by `state`, `labels` and a timezone-aware `since`. Issues read as the new frozen `Issue` dataclass, with `pull_request` set for the pull requests the issues API also answers (PLAT-209).
- Label calls: `list_labels`, `create_label`, `update_label`, `delete_label`, and `add_labels` and `remove_label` on an issue, which answer the labels it carries afterwards. Labels read as the new `Label` dataclass. A color is taken with or without its `#` and sent as six lowercase hex digits; a label name is quoted into one path segment. A taken name raises `GitHubUnprocessable` and a missing label `GitHubNotFound`, so a caller decides what is idempotent (PLAT-209).
- Every repository call takes a repository by its numeric id as well as `owner/name`, addressing `/repositories/{id}`, which survives a rename. An id needs an `installation_id`, named or pinned, since the installation lookup reads a repository by name (PLAT-209).

## 0.140.0

### Fixed

- `webbpulse.testing` now makes moto serve the version labelled AWSCURRENT to a Secrets Manager read that names no version or stage, through an autouse fixture built on the new `serve_current_secret_version`. moto 5.2.x moves the label on `UpdateSecretVersionStage` but keeps serving the old version, so a `SecretStore` write read back stale in consumer suites. The wrap only follows the label, so it changes nothing once moto is fixed, and it does nothing when moto is absent (PLAT-179).

## 0.139.0

### Added

- `webbpulse.presets` ships the org Python lint and type presets as package data: `ruff.toml` (`select = ["ALL"]`, Google docstrings, ignoring only the formatter conflicts `COM812` and `ISC001` and the license header rule `CPY001`, with test and script per-file ignores) and `pyrightconfig.json` (`standard`, Python 3.13, `reportUnnecessaryTypeIgnoreComment` as an error). The files are published at `src/webbpulse/presets/`, where the Standards `floor` rule fetches them for a `[presets] python` version (PLAT-353).
- `webbpulse-presets sync` vendors both presets byte-for-byte into `.webbpulse/`, refusing to overwrite a modified copy unless `--force`; `webbpulse-presets check` fails when a copy is missing or differs. Consumers set `[tool.ruff] extend = ".webbpulse/ruff.toml"` and pyright `"extends": ".webbpulse/pyrightconfig.json"`, and record the version under `[presets] python` in `.github/standards.toml` (PLAT-353).

## 0.138.5

### Changed

- `IdentitySettings` refuses `email_verification_ttl`, `password_reset_ttl` and `email_change_ttl` unless each is positive and at most one day (`MAX_EMAIL_TOKEN_TTL`). These links are written to `identity_tokens`, which user purge leaves to its TTL, so the cap bounds how long a purged user's emailed links outlive them. The defaults are unchanged (PLAT-469).

## 0.138.4

### Fixed

- A Lambda Web Adapter pass-through app built with `instrument=False`, such as a stream or queue worker, now exports each batch's trace before its response returns. On Lambda, `run_uvicorn` serves an application object inside `TelemetryFlushMiddleware`, so the flush runs after FastAPI's own server span ends; previously every batch's trace was evicted by age (`eviction_reason=age`, `open_spans=0`). A nested middleware, such as the one `instrument_fastapi` installs, passes the request through, so each request is still flushed once. Import strings and off-Lambda runs are unchanged (PLAT-281).

## 0.138.3

### Changed

- At user purge, `identity_tokens` and `webauthn_challenges` are left to their DynamoDB TTL and logged at INFO as `identity.purge_covered_by_ttl` instead of a WARNING. Both tables are keyed by a hash with no user index, and their rows expire within a day; refresh tokens, which have a user index, are still deleted. Their stores raise the new `PurgeCoveredByTtl` (a `NotImplementedError` subclass) from `delete_all_for_user`; `PurgeResult.ttl_covered` and the `identity.user_purged` summary's `ttl_covered_tables` list them, and any other unsupported store still warns (PLAT-282).

### Documentation

- The README gives one command that installs or upgrades the `webbpulse` uv tool from CodeArtifact (PLAT-468).

## 0.138.2

### Security

- `webbpulse-gh` refuses, before it obtains a token and without starting `gh`, every command that could print the App token: `auth token`; `auth status` with `-t`, `--show-token` or `--show-token=<value>`, wherever the flag sits; `alias`, `extension`, `ext` and `copilot`; and any first command word not in `BUILTIN_COMMANDS`, which would otherwise run a user alias or extension with `GH_TOKEN` in its environment. `gh` now runs with `GH_PAGER=cat`, `GH_EDITOR=false` and `GH_BROWSER=echo` (`PINNED_PROGRAMS`), so a pager, editor or browser setting cannot run a program that prints the environment. `auth git-credential` passes through because git runs it as its credential helper; words after `--` are operands. `webbpulse.ops.gh.refusal` is the public check (PLAT-463).

## 0.138.1

### Fixed

- The `webbpulse-gh` and `webbpulse-gh-token` token cache is pinned to the operating system keychain (`keyring.backends.macOS.Keyring`, `Windows.WinVaultKeyring`, or `SecretService.Keyring`) instead of following the `keyring` package's configured default. A `keyringrc.cfg` or `PYTHON_KEYRING_BACKEND` naming another backend, such as the uv CodeArtifact helper `keyrings.codeartifact.CodeArtifactBackend`, can no longer crash the tools or receive the token. When the keychain backend is unavailable the cache is skipped and each call mints a fresh token; a failed mint still exits without starting `gh`. `safe_keyring` now takes the platform and `SECURE_KEYRINGS` names the pinned backends (PLAT-465).
- Device login refuses a configured keyring backend that cannot be loaded with `DeviceLoginError` instead of crashing, and refuses `keyrings.codeartifact.CodeArtifactBackend`, which cannot hold tokens (PLAT-465).

## 0.138.0

### Added

- `webbpulse-gh` (`webbpulse.ops.gh`, extra `gh-token`) runs `gh` as the WebbPulse Agent GitHub App and fails closed. `GH_TOKEN="$(webbpulse-gh-token)" gh ...` hands `gh` an empty `GH_TOKEN` when the helper fails, and `gh` then falls back to the operator's own login; the wrapper instead obtains the token in-process and only then replaces itself with `gh`, passing every argument through. A missing `gh`, an AWS or Secrets Manager failure, a GitHub refusal, or an empty, expired or unsafe token exits non-zero without starting `gh`. `gh` gets `GH_TOKEN` in its environment, never in argv, after every token variable `gh` reads (`GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`) is removed; settings come from `WEBBPULSE_GH_ORGANIZATION`, `WEBBPULSE_GH_PROFILE`, `WEBBPULSE_GH_REGION` and `WEBBPULSE_GH_SECRET_ID` (PLAT-458).
- `webbpulse.ops.gh_token.obtain_token` is the shared keyring-or-mint path both CLIs call; `TOKEN_PATTERN` and `safe_keyring` are now public. `webbpulse-gh-token` behaves as before (PLAT-458).

## 0.137.1

### Fixed

- `webbpulse-gh-token` accepts GitHub's current installation token format, which carries `.` and `-` and runs to several hundred characters; 0.137.0 refused every real token with "unexpected characters". Both characters are inert in a shell, so the `export` line stays safe (SEC-13).

## 0.137.0

### Added

- `webbpulse-gh-token` (`webbpulse.ops.gh_token`, extra `gh-token`) mints a short-lived GitHub App installation token for an agent session, so agents stop sharing one user token and its 5,000-request hourly bucket. It reads the App's `GITHUB_APP_ID` and `GITHUB_PRIVATE_KEY` from the `webbpulse-platform/agent-github-app` secret through the `WebbPulse-Management/AgentToolkit` SSO profile, exchanges an App JWT for an org installation token, and writes the token only to stdout (`--shell` for `export` lines). The token is kept in the OS keyring until ten minutes before expiry; the private key is never written anywhere (SEC-13).
- `GitHubAppClient.installation_access_token` returns an `InstallationToken` carrying the token and its expiry; `installation_token` is unchanged and delegates to it (SEC-13).
- `GitHubAppClient.organization_installation` reads the App's installation id on an organization with the App JWT (SEC-13).

## 0.136.2

This release supersedes 0.132.0 to 0.136.1 for billing adopters. Consumers must take 0.136.2 or later before turning billing on: under those versions the next paid invoice or plan sync silently lifts an abuse suspension.

### Fixed

- `BillingService` no longer lifts an abuse or operator suspension. Its reconcile reactivated any pending or suspended org once `entitlements(...).can_work` held, so the next paid-invoice or subscription webhook reversed a suspension `webbpulse.abuse.SuspensionService` had made. It now lifts only a suspension it made itself (cause `billing`) or one with no cause recorded, and both its writes are guarded on the status and cause it read, so an abuse suspension landing concurrently is never overwritten (PLAT-449).
- `SuspensionService.suspend` on an org billing already suspended, or one suspended before causes were recorded, re-stamps its cause instead of returning unchanged, so billing can no longer lift it. Orgs suspended for abuse under 0.134.0 to 0.136.1 carry no cause and stay liftable by billing until suspended again; re-run the suspension for each (PLAT-449).

### Changed

- `Org.suspension_cause` (`SuspensionCause`: `abuse`, `operator` or `billing`, listed in `SUSPENSION_CAUSES`) records why a suspended org was suspended. It is optional and defaults to `None`, so existing directory items stay readable (PLAT-449).
- `DynamoOrgDirectory.set_status` takes `cause`, recorded in the same write as a move to `suspended`, and `releasable_causes`, which refuses the write unless the org has no cause or one of those. Any move out of `suspended` clears the cause in the same write. `BillingDirectory` declares this signature (PLAT-449).
- `SuspensionService` records `abuse` for a detector's suspension and `operator` for an operator's, clears the cause on `unsuspend`, and adds the cause to the audit event's payload and the org's `suspension_cause` to its before and after (PLAT-449).

## 0.136.1

### Fixed

- `decode_cursor` refused about 6% of valid cursors from `encode_cursor`: it split at the last `.`, which a signature byte can be. It now splits at the fixed signature length. The wire format is unchanged, so every cursor already issued stays valid (PLAT-452).

## 0.136.0

### Added

- `webbpulse.e2e.isolation` is a shared cross-tenant isolation harness and pytest plugin (`pytest_plugins = ["webbpulse.e2e.isolation"]`). A table of cases, one per route, is sent as every other org, and a probe fails on any status other than 403/404 or on owner data in the body; routes taking resource ids are also sent under the intruder's own org with the owner's ids. `fastapi_routes` lists every hidden, included and mounted route so the coverage meta-test fails when a route has no case. Override `isolation_directory`, `isolation_requester` and, against a deployed stage, `isolation_orgs` (PLAT-357).
- `webbpulse.e2e.iam_probes` assumes a role tagged with one org and asserts that another org's DynamoDB `LeadingKeys`, S3 prefix and KMS encryption context are refused with AccessDenied. Probes only read or generate a throwaway data key (PLAT-357).

## 0.135.0

### Added

- `webbpulse.integrations.github_install` binds GitHub App installations to orgs. A signed, single-redeem, audience-pinned install `state` carries the org id; `InstallationStore` keeps one record per installation in the org-scoped table and reuses the org directory's `github_installation` link as the global lookup, so a second org binding the same installation fails with `ExternalIdConflict`. `github_install_router` serves install start (`org:manage`), the setup callback, which refuses installations held by another org or created before the `state`, and webhook ingress verified with `verify_hmac_signature`, which hands `(org_id, event)` to `GitHubInstallHooks` and drops unknown, uninstalled or suspended installations with a logged reason (PLAT-358).
- `AppInstallation.created_at`, read from GitHub's response (PLAT-358).

## 0.134.0

### Added

- `webbpulse.abuse` adds shared abuse detection. A `Detector` protocol returns an allow, flag or suspend verdict with a reason; `SignupVelocityDetector` (per IP or card fingerprint, on `ratelimit.RateLimiter`, failing open) and `WebhookFloodDetector` are built in. `SuspensionService` moves an org between active and suspended in `DynamoOrgDirectory`, writes an audit event and emits `WebbPulse/Abuse` `OrgSuspended`, `OrgUnsuspended` and `OrgFlagged` EMF counts; `abuse_admin_router` exposes audited operator suspend and unsuspend. Consumers must merge `ABUSE_AUDIT_ACTIONS` into their `AuditCatalogue` (PLAT-359).

### Changed

- `DynamoOrgDirectory.set_status` takes an optional `expected` status and refuses the write when the org's current status differs (PLAT-359).

## 0.133.0

### Added

- `webbpulse.billing.metering` adds usage metering. `UsageAggregator` batches usage in process and flushes one `UsageBatch` per org and meter, which `DynamoUsageCounter.add` writes as one non-transactional `UpdateItem ADD` on the org's hourly counter, idempotent on the batch id. Only `ledgered` `Meter`s, the TF and OMNI meters that cost money, also keep one ledger line per `UsageEvent` through `record`. Counters, gauges and ledger lines all carry a 400-day TTL (PLAT-247).
- `DynamoUsageCounter.record` writes a ledgered event's ledger line and its counter increment in one transaction, conditioned on the line not existing, so the hourly counter's `batch_ids` set never grows per event. A retry returns False and counts nothing, and a `TransactionConflict` is re-raised for the caller to retry. This is metering's only transactional write (PLAT-440).
- `report_usage_handler` sends each org's closed hours of billed `sum` meters to Stripe Billing Meters through `StripeMeterEventGateway`, re-covering the last three hours so a missed run is caught up. `report_gauges_handler` sends `last` gauges daily, and `reconcile_usage_handler` compares the counters with Stripe's meter event summaries and reports `Drift`. Each walks only the `METERED` directory list, skips zero deltas and records progress per org, so free and comp orgs are never read and a rerun sends only what is missing (PLAT-247).
- `quota_status`, `require_quota` and `reserve_quota` enforce plan limits: a `hard` limit raises `QuotaExceeded` (402), a `queue` limit raises `ConcurrencyLimited` (429), and `overage` never refuses. `METERING_EXCEPTION_MAP` maps both for `webbpulse.http`. `DynamoUsageCounter.reserve` and `settle` give a hard per-org cap that overshoots by at most one call. Every `QuotaStatus` carries `is_free`. `webbpulse.billing` re-exports the metering names without needing any extra (PLAT-247).

## 0.132.0

### Added

- `webbpulse.billing.core` is the vendorable billing core, on the standard library and pydantic only: `Plan`, `Limit` and `PlanCatalogue`, the Stripe subscription status mapping to `EntitlementState` with `entitlement_state`, `grace_ends_at` and `deletion_due_at`, `Entitlements`, the meter identifiers `meter_event_identifier`, `gauge_event_identifier` and `window_start`, and the frontend payload `billing_summary` with `BillingSummary`, `PlanView`, `LimitView` and `UsageView`. `BillingSummary` and `PlanView` carry `is_free`, so a free-tier org serialises `is_free: true` (PLAT-246).
- `webbpulse.billing.stripe.BillingService` runs Checkout with a trial and payment-method collection, the customer portal, comp grants and `billing_summary`, and `handle_webhook` syncs plan state from Stripe events: it verifies and claims each event, ignores stale events and other products' events, re-fetches the subscription, maintains the `METERED` org list and reconciles org status. A free org never gets a Stripe customer. `load_billing_stripe_settings` reads the API key and webhook secret from SSM SecureStrings. `webbpulse.billing` re-exports the core and the service without needing the `stripe` extra (PLAT-246).
- `webbpulse.billing.fastapi` adds `billing_router` with the Checkout, portal, summary and webhook routes, and `require_entitled`, a dependency that answers 402 `entitlement_required` when the org's plan does not cover a feature. Install it with the `fastapi` extra (PLAT-246).
- `BillingGateway.create_checkout_session` and `StripeGateway.create_checkout_session` take `trial_period_days` and `payment_method_collection`, and `FakeStripeGateway` records them (PLAT-246).
- `WebhookEventStore.release` and `DynamoWebhookEventStore.release` delete a webhook claim. `BillingService.handle_webhook` releases the claim and re-raises when processing a claimed event fails, so Stripe's retry of that event is processed instead of answered as a duplicate (PLAT-246).

## 0.131.0

### Added

- `retry_transaction` runs a transaction and retries it with doubling backoff while it is cancelled only by contention or throttling (`TransactionCanceled.retryable`), up to `TRANSACTION_RETRY_ATTEMPTS`. A failed condition or a real fault is raised at once, as is contention that outlasts the retries (PLAT-428).
- Staging e2e now checks route auth against the gate's identity route keys (from `E2E_IDENTITY_ROUTE_KEYS` or the deployed gate package) instead of skipping (PLAT-432).

### Changed

- `install_dynamodb_error_handlers` renders a `TransactionCanceled` that is `retryable` as a 503 with `Retry-After` and the `unprocessed` message, the way `UnprocessedItems` renders, and logs it at warning. It was a 500 logged at error. `install_dynamodb_handlers` does the same for a raw `TransactionCanceledException` whose reasons are contention or throttling only (PLAT-428).
- `StatusPageStore` reads `TransactionCanceled.transaction_conflict` instead of matching reason codes itself, and the unused `LOST_CLAIM_CODES` and `TRANSACTION_CONFLICT` constants in `webbpulse.status_page.store` are gone. Behaviour is unchanged (PLAT-402).

### Fixed

- `EmailSendCap`, `DynamoDeviceCodeStore.put`, and the `DynamoOrgDirectory` and `DynamoKekStore` transactions retry a cancellation caused by a concurrent writer instead of failing it at once. The email cap no longer fails open on ordinary contention, and the device code and tenancy writes no longer surface it as a 500 (PLAT-428).
- `DynamoOrgDirectory` membership changes raise `MembershipConflict` ("changed concurrently; retry") for a `TransactionConflict` that outlasts the retries, as they already did for a lost version race (PLAT-428).

## 0.130.0

### Added

- `TransactionCanceled.transaction_conflict` is true when any cancellation reason is `TransactionConflict`, and `TransactionCanceled.retryable` is true when the cancellation is contention or throttling with no failed condition, so a caller can retry it instead of treating it as a fault (PLAT-402).

### Fixed

- The `TransactionCanceled` docstring no longer calls every cause other than a failed condition a real fault (PLAT-402).

## 0.129.0

### Added

- `webbpulse.status_page` is the generator Lambda for the `status-page` module in terraform-aws-platform-modules, with its handler at `webbpulse.status_page.handler.handler`. One handler regenerates the page on a CloudWatch alarm state change or the scheduled `{"status_page": "refresh"}` input, and serves incident listing, opening and updates over an AWS_IAM Function URL. Install it with the `status-page` extra (PLAT-360).
- Every `vX.Y.Z` release now carries `status_page_generator.zip`, a reproducible arm64 python3.13 Lambda zip of that handler, and `status_page_generator.zip.sha256` in `sha256sum` format. The release notes give the base64 `source_code_hash` for Terraform. Fetch it from `https://github.com/WebbPulse/webbpulse-python/releases/download/vX.Y.Z/status_page_generator.zip` (PLAT-422).

## 0.128.1

### Security

- `client_ip` reads `sourceIp` first from the `requestContext` of the Lambda event Mangum puts in the scope, whatever host it names, so a Lambda Function URL returns the Lambda-observed caller IP instead of a client-supplied header. Only without an event does it fall back to `trusted_request_context`, which still refuses Function URL contexts. `request_context` goes through `trusted_request_context` as well (SEC-31).

## 0.128.0

### Added

- `webbpulse.tenancy.crypto` adds pooled per-org key encryption. `PooledKeyProvider` holds per-org KEKs under the shared CMK, with a bounded 15-minute cache, on-demand rotation, `shred` and `rotate_shared_key`. `TenantKeyring` offers `ensure_org_key`, `encrypt`, `decrypt`, `seal_object`, `open_object`, `s3_put_params`, `rotate_now` and `shred`. `S3SseParams` and `ShreddableObjectError` are new (PLAT-243).
- `webbpulse.tenancy.lifecycle.delete_org` crypto-shreds an org: deleting, shred, deleted, audit, then a best-effort purge. `provision_org_key` is new too (PLAT-243).
- `webbpulse.tenancy.sealed` adds SealedSecret v1 (`SealedSecret`, `seal_secret`, `open_secret`), `SealedObject` with its `x-amz-meta-wp-sealed` header (`seal_object`, `open_object`), and the KEK id helpers `kek_key_id`, `parse_kek_key_id` and `check_key_id_org` (PLAT-243).
- `webbpulse.tenancy.core` adds `KekRef`, `WrappedKek`, `ShredReceipt`, the `KekStore` and `OrgKeyProvider` protocols, and `OrgKeyMissing`. `webbpulse.tenancy.store` adds `DynamoKekStore`, `kek_store_table_spec`, `KEK_STORE_TABLE_NAME` and `KEK_ENTITY`, and `webbpulse.tenancy` re-exports the new names (PLAT-243).
- `webbpulse.identity.api_key_routes.router(...)` serves tenant API-key management: create, list, rotate with an optional grace period, and revoke, over the shared `api-keys` table. Products inject the principal, permission check, scope vocabulary, optional owner parameter and change hooks (PLAT-325).
- `webbpulse.identity.api_keys` adds `KeyFormat`, whose `HEX32` member covers DSN-style public keys. It also adds `DEFAULT_FORMATS`, `resolve` with `ResolvedKey` for ingest paths, `display_prefix`, `is_key_shaped` and `key_format_of`. `ApiKeyRecord` gains `owner_id`, `ApiKeyStore` gains `set_expiry`, and `expires_at` is enforced (PLAT-325).
- `tenancy.core.WriteCondition` is a structural Protocol that every boto3 condition satisfies. `OrgScopedRepository.put` and the `OrgScopedTable` Protocol accept `WriteCondition | str | None`, so a product can write optimistic-concurrency conditions (PLAT-349).
- A product's `e2e/conftest.py` can implement the `pytest_e2e_slashed_routes(env)` hook to exempt fixed trailing-slash operations, each with a reason. `TestCoverage::test_slashed_route_declarations_are_live` fails on blank, unserved or unslashed entries. `concrete_path` keeps a trailing slash (PLAT-384).
- `BATCH_WRITE_LIMIT` (25) is exported from `webbpulse.dynamodb` (PLAT-347).
- `create_checkout_session` on `BillingGateway`, `StripeGateway` and `FakeStripeGateway` takes `line_items`, a sequence of the new `CheckoutLineItem(price_id, quantity=None)`, for a base-plus-metered Checkout. A metered price is sent without a quantity. `price_id` is now optional, and single-price callers are unchanged. `checkout_line_items` validates the two shapes and raises `ValueError` if both are given, if neither is, or if `line_items` is empty (PLAT-388).

### Changed

- The e2e suite fixtures (`expected_unavailable`, `route_probes`, `route_coverage`, `uncovered_routes`, `RouteProbe`, `probe_every_route`) move to `webbpulse.e2e.suite_fixtures`. The plugin registers that module, so importing the `Test*` classes and `pytest_generate_tests` is enough. `suite` still re-exports every name (PLAT-345).
- When pytest is already loaded, importing `webbpulse` registers assertion rewriting for `webbpulse.e2e` and `webbpulse.testing`, so a conftest that imports from `webbpulse.e2e` early keeps rewritten asserts (PLAT-350).
- The `stripe` extra allows `stripe>=15.6,<18.0`. The development lock moves to stripe 17.1.0 and webauthn 3.0.1, and the minor-patch dependency group is bumped, with pytest held at 9.1.1 (PLAT-330).

### Security

- `webbpulse.identity.claims.trusted_request_context` reads the API Gateway request context from the raw event Mangum stores in the ASGI scope (`aws.event`) before the `x-amzn-request-context` header. When there is no such event it falls back to the header. It raises the new `UntrustedRequestContext` (a `ClaimsUnavailable`, so a 401) for a Lambda Function URL context. `read_authorizer_claims`, `gate_claims` and the identity router's claims read all go through it (SEC-27).

### Fixed

- Passkey registration sets `backup_eligible` from the credential's device type (multi-device), not from whether it is already backed up. `backup_state` still reports the backup flag. Rows stored before this fix keep their old value (PLAT-400).
- `Repository.put_many` and `delete_many` send chunked `BatchWriteItem` requests and retry only the unprocessed requests, with doubling backoff. After `max_attempts` (default 5) they raise `UnprocessedItems` instead of retrying forever. `UnprocessedItems.unprocessed` names the leftover items or keys, including chunks that were never sent (PLAT-347).

### Breaking

- `webbpulse.tenancy.core.KmsClient` declares only `generate_data_key_without_plaintext`, `decrypt` and `rotate_key_on_demand`, with keyword-only parameters. boto3 clients are unaffected. A hand-written fake typed as `KmsClient` must match the new signatures (PLAT-243).

## 0.127.0

### Added

- `Repository.update_attributes` and `Repository.update_attributes_action` build a `SET`/`REMOVE` update from keyword values, with an optional condition, for a direct call or a `TransactWriteItems` action. An empty update with a condition raises `ValueError` (PLAT-342).
- `Repository.count` returns the number of matching items with `Select=COUNT`. `up_to` stops the walk at a cap, and `consistent` sends `ConsistentRead` on table reads only (PLAT-342).
- `iter_query` and `iter_scan` accept `page_size=None`, which lets DynamoDB size the pages. With `max_items` set, each request asks only for the items still wanted. A negative `max_items` raises `ValueError`, and `0` returns before any request (PLAT-342).
- `ReturnValues` is a `Literal` alias for the update methods' `return_values` (PLAT-342).
- `cached_verifier` takes a `timeout` for key set fetches. The timeout is part of the cache key, so callers with different timeouts never share a verifier (PLAT-322).

### Changed

- `identity.verifier.DEFAULT_TIMEOUT` is 10 seconds instead of 3, so a key set fetch survives a cold start of the issuer's Lambda (PLAT-322).

## 0.126.2

### Added

- `webbpulse.e2e.logs_client(session)` builds a CloudWatch Logs client with adaptive retries and 10 attempts (PLAT-323).

### Fixed

- The e2e access-log reader retries `FilterLogEvents` throttling with a capped exponential backoff and paces its per-request reads, so a suite that checks many request ids no longer fails on the account's FilterLogEvents rate limit (PLAT-323).
- The 0.126.0 entry listed a widened `stripe` extra range that had not merged; that line is removed. The extra is still `stripe~=15.6`.

## 0.126.1

### Fixed

- `record_id` returns the identifier Lambda matches a partial batch failure against: `dynamodb.SequenceNumber`, then `kinesis.sequenceNumber`, then SQS `messageId`. It no longer falls back to `eventID`, which Lambda never matches, so a failed DynamoDB stream record reported by `handle_records` is now actually retried instead of being dropped. A record with none of these yields "" (PLAT-334).

## 0.126.0

### Security

- `configure_logging` holds the `httpx` and `httpcore` loggers at WARNING, alongside `botocore` and `urllib3`. At INFO httpx logged every request URL, and a webhook URL carries its secret token, so services on 0.125.0 or earlier that call webhooks through httpx were writing those tokens to their logs (PLAT-335).

### Added

- `webbpulse.dynamodb.ensure_time_to_live(client, spec, prefix="")`, public, returning whether it sent `UpdateTimeToLive`. Local table scripts call it after creating a spec's table, and for a table that already existed, so a table created without its TTL converges (PLAT-331).

### Changed

- `create_identity_tables` enables the declared TTL on identity tables it skips because they already exist (PLAT-331).
- `TailSamplingSpanProcessor.on_end` never calls the exporter. Traces resolved early, by the per-trace cap or by eviction, join the export queue under the processor lock and go out on the next `force_flush`, so a slow export can no longer stall the thread ending a span (PLAT-326).

## 0.125.0

### Added

- `webbpulse.tenancy.core.SUSPENDED_ORG_PERMISSIONS` and `can_in_org(role, status, permission)`, matching `@webbpulse/tenancy` (PLAT-324).
- `webbpulse.tenancy.fastapi.declared_org_permissions(route)` and `SUSPENDED_WRITE_PERMISSION` (PLAT-324).

### Changed

- `org_context_dependency` lets a write through to a suspended org when the route declares `billing:manage` through `require_org_permission` and the caller's role keeps every declared permission while suspended (owner and billing), so a suspended org can pay to lift its suspension. Every other write still gets 403 `org_suspended` (PLAT-324).

## 0.124.0

### Added

- `TailSamplingSpanProcessor(max_export_batch_size=256, max_queue_size=2048, clock=None)`, with `queued_spans` and `dropped_spans`; `configure_tracing(max_export_batch_size=..., max_queue_size=...)`; and `instrument_fastapi(record_parentless_aws_calls=False)` (PLAT-314).
- `webbpulse.identity.is_recently_authenticated`, a pure step-up freshness predicate, with the `amr_of` and `auth_time_of` claim readers and `SECOND_FACTOR_METHODS` (`otp`, `recovery`, `swk`, `hwk`) (PLAT-210).
- `require_recent_auth(..., methods=...)` optionally demands one of those `amr` values. The default `None` keeps the freshness-only check (PLAT-210).

### Changed

- `force_flush` exports kept spans in chunks against a deadline instead of one exporter call per trace, so a cold start's buffered spans no longer stall the first request. Spans it does not reach stay queued for the next flush, and a full queue drops and counts them (PLAT-314).
- The per-request flush defaults to a hard 50 ms budget instead of the 1 s export timeout. An explicit `flush_timeout_millis`/`timeout_millis` is still honoured as the budget (PLAT-314).
- Once `instrument_fastapi` has run, the root sampler drops parentless AWS SDK spans, such as lifespan and import-time calls. Pass `record_parentless_aws_calls=True` to keep them (PLAT-314).
- `require_recent_auth`, the OAuth link step-up and the email change step-up evaluate freshness through `is_recently_authenticated` (PLAT-210).

## 0.123.0

### Added

- `webbpulse.tenancy`: the shared org tenancy model (PLAT-242), installed with the new `tenancy` extra.
  - `core`: `Org`, `Membership`, `OrgContext`, the role matrix with `require_permission` and `assert_not_last_owner`, ULID org ids, slug validation, `partition_key`, `KeyMode` and `KEY_MODES`, and the `OrgScopedTable` and `OrgDirectory` Protocols. It is vendorable, importing only the standard library and pydantic. `Org` carries `key_mode: KeyMode = "pooled"` and `kek_version: int | None`.
  - `store`: the org-keyed `OrgScopedRepository`, `DynamoOrgDirectory` and `DynamoWebhookEventStore`, with `org_scoped_table_spec` and `directory_table_spec` built on `TableSpec`. `org_scoped_table_spec` declares `KEYS_ONLY` indexes by default, `include={"gsi1": (...)}` makes an index `INCLUDE`, and `OrgScopedRepository.from_spec` refuses any `ALL` projection. `DynamoOrgDirectory` adds `set_kek_version`, `set_metered`, `metered_org_ids`, `put_usage_report` and `get_usage_report`, with `USAGE_REPORT_TTL_SECONDS` (400 days).
  - `fastapi`: `org_context_dependency`, `require_org_permission` and `scoped_session_dependency`.
- `webbpulse.tenancy.sealed`, a vendorable org-bound envelope encryption core (PLAT-309): the `KeyProvider` protocol and `DataKey`; `Envelope` with `to_attribute`/`from_attribute` for a compact versioned v1 string that fits one DynamoDB attribute; `seal` and `open_` (AES-256-GCM, bound to an encryption context that always carries `org_id`); `encryption_context`, `tenant_key_alias`, `EnvelopeOpenFailed`, `InvalidEnvelope` and `LocalKeyProvider`. It imports only the standard library and `cryptography`.
- `webbpulse.tenancy.kms.SharedKmsKeyProvider`, which wraps data keys with the product's shared KMS key, `alias/<product>-<env>/tenant` by default (PLAT-309). It calls only `GenerateDataKey` and `Decrypt` with the encryption context `{org_id, product, purpose}` and imports boto3 lazily.
- `BaseServiceSettings` now owns the settings plumbing STUP, CAR, PORT and TF each copied (PLAT-174).
  `environment_aliases` (default `DEFAULT_ENVIRONMENT_ALIASES`: `dev`/`development`/`local` to
  `local`, `testing` to `test`, `stage` to `staging`, `prod` to `production`, matched case
  insensitively) is applied to every source before `environment` validates; `unknown_environment`
  (default `None`, which rejects) names where an unrecognised spelling lands instead.
  `legacy_field_map` mirrors a subclass's own field names onto the base fields in one
  `mode="before"` validator, so mirrored values go through the base fields' validation; a supplied
  legacy field wins, and an unsupplied one feeds its default only when the base field was not
  supplied either. `localhost_origins` are added to `cors_allow_origins` only when the environment
  was explicitly a local spelling. `cors_allow_origins` accepts CSV or a JSON list from any source,
  not only the environment. `aws_region` reads `AWS_REGION`, then `AWS_DEFAULT_REGION`, with blank
  or `auto` as `None`. `is_deployed` is true in staging and production, next to `is_production`
  (production only). `base_urls(host, *, frontend_prefix="", local_frontend=..., local_api=...)`
  returns a `BaseUrls(frontend, api)` named tuple keyed by environment.
  `resolve_secret(name)` reads the environment first, then the `APP_SECRETS_ARN` JSON through
  `webbpulse.security.app_secrets`, returning `None` when neither has a non-empty value.
  `require_secrets(*names)` raises one `MissingSecretsError` listing every missing name, and a
  `ValueError` for a name outside `secret_names` when a class declares them.
  `oauth_client_secrets(keys=DEFAULT_OAUTH_CLIENT_SECRET_KEYS)` replaces the products'
  `build_oauth_client_secrets`.
- Reply-to, a recipient gate, a sender builder and a never-raise `deliver` in `webbpulse.identity.email` (PLAT-188).
  `EmailMessage.reply_to` is a tuple of addresses sent as SES `ReplyToAddresses` when non-empty,
  refused at construction when it is a bare string, blank or carries CR or LF, and passed through
  by `render_branded(reply_to=...)`. `RecipientGate(sender, verified)` drops any recipient outside
  the allow-list `verified()` returns (case-insensitive, read per send, empty means unrestricted),
  returning an empty id or raising `RecipientNotAllowed` with `raise_on_block`, and never masks the
  wrapped sender's own refusals. `deliver(sender, message, *, event)` answers whether the provider
  accepted the message, never raises, and logs the event, `purpose`, a reason and the SES error
  code but never the address. `build_email_sender(settings, *, client, cap, verified_recipients,
  region_name)` composes SES, `CappedEmailSender` and `RecipientGate`, gate outermost, and returns
  `None` without an `email_from`. `EmailSenderSettings` is the settings protocol it and
  `SesV2EmailSender.from_settings` read.
- `DynamoUsersHooks.allow_unverified`: set it `True` on a subclass to let an account with an unconfirmed address sign in. The disabled refusal still applies. Defaults to `False`, which keeps the current verified-only policy. (PLAT-184)
- `DynamoUsersRepository.sparse_attributes`: attributes a subclass names here are left off the stored item while they are `None` or empty, and `update` removes them instead of storing a null. Defaults to empty, which writes every field as before. (PLAT-184)
- `webbpulse.email_unsubscribe`: `mint_unsubscribe_token`, `read_unsubscribe_token` and `UnsubscribeGrant` for signed one-click unsubscribe links bound to the `webbpulse:unsubscribe` audience, raising `UnsubscribeTokenExpired` or `UnsubscribeTokenInvalid`, which subclass `security.ExpiredToken` and `security.InvalidToken`. Also adds `list_unsubscribe_headers` for the RFC 8058 `List-Unsubscribe` and `List-Unsubscribe-Post` headers. (PLAT-208)
- `RateLimiter` accepts a `clock` callable used when `check` or `clear` is given no `now`, and `rate_limit_middleware(..., clock=...)` passes it on to the limiters it builds (PLAT-303).

### Changed

- `BaseServiceSettings.environment` accepts the default alias spellings (`prod`, `dev`, `stage`,
  any case) where it used to reject them.
- `SesV2EmailSender` raises `EmailSendFailed` with the SES error code in its message instead of the
  `ClientError` text, which quotes the recipient address (PLAT-188). The `ClientError` is still the
  `__cause__`.
- CI fails on any unpinned dependency, action or image (PLAT-283).

### Breaking

- `webbpulse.tenancy` changed shape on main before this first release (PLAT-242): `Org.kms_key_arn` is removed in favour of `key_mode` and `kek_version`; `org_scoped_table_spec` declares `KEYS_ONLY` indexes unless `include=` names attributes, and `OrgScopedRepository.from_spec` refuses `ALL`; the `OrgDirectory` Protocol adds `set_kek_version(org_id, version) -> Org`.

## 0.122.0

### Added

- `webbpulse.http.GitHubSignatureMiddleware`, the ASGI signature gate for one GitHub webhook path (PLAT-204).
  `GitHubSignatureMiddleware(app, *, path, secret, max_body_bytes=GITHUB_MAX_PAYLOAD_BYTES)` caps the
  body before reading it (413 on a declared `Content-Length` over the cap, and again as a streamed
  body crosses it), refuses with 503 while `secret()` returns no secret, verifies
  `X-Hub-Signature-256` with `verify_hmac_signature` (401 on any mismatch), and replays the verified
  body to the app unchanged. Refusals carry the standard error envelope with `error_code`
  `GITHUB_WEBHOOK_REFUSED`. Other paths and non-HTTP scopes pass through. `GITHUB_MAX_PAYLOAD_BYTES`
  (25 MiB, GitHub's ceiling), `GITHUB_SIGNATURE_HEADER`, `GITHUB_DELIVERY_HEADER` and
  `WEBHOOK_REFUSED_ERROR_CODE` are exported alongside it.
- `webbpulse.identity.crypto.PurposeEnvelope`, one envelope that seals and opens a product secret under a key derived for a named purpose (PLAT-206). `PurposeEnvelope.for_purpose(master, info, *, prefix="webbpulse/", legacy=None)` derives the key with HKDF-SHA256 from the master with info `<prefix><info>`, and `seal(plaintext, *, context)` / `open(sealed, *, context)` bind each value to a caller-supplied context. The master is a `SecretStr` or a `MasterKeySource` read on every call. A missing or unusable master raises `MasterKeyUnavailable`, and a failed open raises `EnvelopeDecryptionFailed`.
- `LegacyExpandedKey` and `LegacyRawKey` reproduce the existing product cipher builders byte for byte, so values already stored open unchanged (PLAT-206). `PurposeEnvelope.legacy(master, derivation)` keeps writing the old scheme, and `for_purpose(..., legacy=derivation)` reads the old scheme and writes the new `purpose-hkdf-v1` (`SCHEME_PURPOSE_HKDF`).
- `SecretEnvelope`, the key-source-agnostic seal/open protocol, and `KeyDerivation`, the protocol a scheme implements (PLAT-206).
- `SealedSecret.to_fields(prefix)` and `SealedSecret.from_fields(item, prefix)` write and read the `<prefix>_ciphertext`, `_nonce`, `_salt` and `_scheme` attributes (PLAT-206).
- `webbpulse.dynamodb.TableSpec`, `IndexSpec`, `KeyAttribute` and `ProvisionedCapacity`: one declaration of a table's keys, indexes, projection, TTL, stream and billing for every environment (PLAT-180). A spec validates at construction what `CreateTable` would reject: an attribute declared with two types, duplicate index names, an `INCLUDE` projection without attributes, or capacity that does not match the billing mode. `create_table_request(prefix)` and `time_to_live_request(prefix)` build typed `CreateTable` and `UpdateTimeToLive` requests. `table_name`, `key_schema`, `attribute_definitions`, `global_secondary_indexes`, `index(name)` and `key_attribute_names` expose the parts. The `KeyType`, `ProjectionType`, `StreamViewType` and `BillingMode` literals and `DEFAULT_BILLING_MODE` are exported with them.
- `webbpulse.dynamodb.create_tables(client, specs, prefix, *, wait=True, allow_aws=False)` creates the missing tables, waits for them, and enables TTL wherever it is not already on the declared attribute, so a re-run is safe (PLAT-180). It raises the new `RealAwsRefused` (a `PermissionError`) when the client targets an AWS endpoint, unless `allow_aws=True`. Tests under moto pass `True`. `is_aws_endpoint(url)` exposes the check.
- `webbpulse.dynamodb.TableResolver(prefix, *, region_name, endpoint_url)` provides `.name()`, `.table()`, `.client`, `.resource` and `.check_ready(*tables)` on the package's cached resource, which `Repository` shares (PLAT-180). It replaces the per-product client modules.
- `webbpulse.http.send_with_retry`, one rate-limit-aware retry loop for outbound HTTP calls (PLAT-207).
  It calls a zero-argument `send` and retries the statuses in a frozen `RetryPolicy`'s
  `retry_statuses` (default 429, 500, 502, 503, 504) and `httpx.TransportError`, waiting what a
  `wait_from` hook reads from the body, else `Retry-After`, else exponential backoff from
  `base_delay`, with every wait capped at `max_delay`. `max_attempts` bounds the attempts and an
  optional `deadline` the whole call, waits included. When the budget runs out the last response
  is returned or the last transport error raised; any other error, `safe_client` refusals
  included, propagates at once. `retry_when` replaces the status check for refusals such as
  GitHub's rate-limited 403. `parse_retry_after(response, *, now)` reads both the delta-seconds
  and the HTTP-date form, and `DEFAULT_RETRY_STATUSES` and `RETRY_AFTER_HEADER` are exported.
  `httpx` is imported lazily, so `webbpulse.http` still imports without it.

### Changed

- `SecretMasterKeyCipher` seals and opens through the same internal HKDF core as `PurposeEnvelope`, and its output is unchanged (PLAT-206).
- `webbpulse.identity.storage.TableSpec`, `TableIndex` and `TableAttribute` are now aliases of `webbpulse.dynamodb.TableSpec`, `IndexSpec` and `KeyAttribute` (PLAT-180). Constructing one uses the general fields: `partition_key`/`sort_key` as `KeyAttribute`, `gsis`, and `IndexSpec(hash_key=KeyAttribute(...), projection=...)`. `create_table_request` now returns `CreateTableInputTypeDef`. Every identity request is unchanged, except that the order of the `api-keys` `AttributeDefinitions` follows key order.

### Deprecated

- Building `SecretMasterKeyCipher` directly to seal a product secret is deprecated in favor of `PurposeEnvelope` (PLAT-206). The class stays the identity TOTP cipher and emits no warning.

## 0.121.0

### Added

- `webbpulse.http.safe_client`, one SSRF-safe outbound client for user-supplied URLs (PLAT-168).
  `safe_client(...)` and `async_safe_client(...)` return `httpx` clients that accept only
  `https` (plus `http` with `allow_http=True`), refuse credentials, zone ids and numeric hosts in
  any form but a dotted quad (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`), resolve each
  request's host once, refuse it unless every answer is a public unicast address, and connect
  to that literal address with the original `Host` header and TLS server name, so DNS
  rebinding cannot swap the address. Redirects are off by default; with `max_redirects` above
  zero every hop is re-resolved, re-checked and re-pinned. `max_bytes` (default 1 MiB, read
  with `Accept-Encoding: identity`) and `deadline_seconds` (default 10, one wall clock across
  every hop and body chunk) cap each request, and environment proxies are ignored.
  `is_public_address`, `resolve_public` (with `prefer_ipv4` for an IPv4-first fallback),
  `vet_url` and `parse_destination` expose the same checks for save-time validation. Every
  refusal is a `SafeHttpError` (an `httpx.RequestError`) whose `category` is one of
  `invalid_url`, `non_public`, `dns_failure`, `timeout`, `too_large`, `connection_failed`,
  `tls_error`, `redirect_refused` or `http_error`; `classify(error)` and
  `category_for_response(response)` map anything else onto the same set. Install the
  `safe-http` extra.

### Changed

- `webbpulse.http` is now a package; every existing import from it is unchanged.
- `PinnedAddressTransport` moved to `webbpulse.http.safe_client`;
  `webbpulse.identity.pinned_transport` re-exports it, so existing imports keep working.
- `PublicUrlGuard` for SSO uses the shared `is_public_address`, which also refuses reserved and
  unspecified addresses and judges NAT64 local-use, Teredo and IPv4-compatible forms by the
  IPv4 addresses they carry, as well as by their own.

## 0.120.0

### Added

- Identity app secrets can be read lazily, on first use (PLAT-151). `webbpulse.security.LazySecrets(loader)`
  is a read-only mapping that calls its loader on first access and keeps the result for the
  process; a loader that raises is retried on the next access. `OAuthService`, `ProviderTokens`
  and so `build_identity_router(oauth_client_secrets=...)` keep a `LazySecrets` as it is rather
  than copying it, so pass one instance and every service the router builds shares one read.
  `webbpulse.identity.LazyCipher(factory)` is a `TotpCipher` built on the first `seal` or
  `open`, so `SsoService(cipher=LazyCipher(...))` needs no master key at construction. Building
  the app then makes no Secrets Manager call, and a request that never touches OAuth or SSO
  never reads the secret. Plain mappings and ciphers behave as before.

## 0.119.0

### Added

- Per-request telemetry flush for Lambda now covers metrics as well as spans (PLAT-138).
  `TelemetryFlushMiddleware` (the end-of-request flush `instrument_fastapi` installs on
  Lambda) calls `flush_tracing` and then the new `flush_metrics`, which runs `force_flush`
  on the global meter provider when it is an SDK one. Under the Lambda Web Adapter uvicorn
  outlives each invocation and the sandbox can freeze between them, so this replaces the
  app-side `force_flush` middleware products carried. `install_telemetry_flush(app)` wraps
  an app that is not instrumented by `instrument_fastapi`; both default on only when
  `AWS_LAMBDA_FUNCTION_NAME` is set and take `enabled=` to force it.

## 0.118.0

### Added

- The identity user purge is now a plain callable (PLAT-135).
  `webbpulse.identity.UserPurge(flows)` has `purge_record(record)` and `handle(event)`, so a
  zip worker can dispatch the users stream by `eventSourceARN` beside its other consumers
  without FastAPI. `handle` answers the `ReportBatchItemFailures` envelope. It takes anything
  with `purge_user` (the `UserPurger` protocol) and an optional `key_attribute`.
  `register_user_purge_events` is now a thin wrapper over it.
- `webbpulse.events.handle_records(event, handler, *, event_names=None, log_event=...)` is the
  per-record loop with the batch failure envelope, callable without FastAPI. The
  `register_stream_consumer` route delegates to it.

## 0.117.0

### Security

- `identity_claims` now refuses authorizer-context claims whose `exp` is at or before now,
  and fails closed when `exp` is missing or not numeric (PLAT-140). A cached Lambda
  authorizer result can outlive its token, so every reader built on it, `identity_subject`,
  `subject_dependency`, `require_scopes`, the ephemeral and device grant routes and the
  `principal_identity` rate limit key, now treats such claims as absent. The refusal logs
  `identity.claims_expired`. The new `claims_unexpired(claims, *, now=None)` is the check.

## 0.116.0

### Added

- Sign in with Apple tokens are revoked at account deletion (PLAT-108). A link now keeps
  Apple's refresh token sealed with the `totp_cipher` cipher, and `purge_user`, unlink and
  orphan-link cleanup call `POST /auth/revoke` once. A failed revoke logs
  `oauth.provider_token_revoke_failed` and the deletion carries on. A link with no token, or a
  deployment with no cipher, deletes as before. `IdentityFlows` takes `oauth_client_secrets`,
  `OAuthService` takes `kms_client`, and `PurgeResult` gains `provider_tokens_revoked`.
- `POST <prefix>/oauth/apple/notifications`, mounted only with Apple enabled, verifies Apple's
  signed account notifications against its JWKS (PLAT-108). `email-disabled` and
  `email-enabled` update the link, `consent-revoked` ends sessions and drops the token,
  `account-deleted` ends sessions and removes the link. None deletes the local account.
  `apple_notification_audiences` widens the accepted `aud`.
- The optional `ProviderAccountEventHooks.on_provider_account_event` hook gives a product its
  own policy for those events, and returning `True` skips the default (PLAT-108).

## 0.115.0

### Added

- `require_verified_email(request, claims, *, allowed_routes)` in `webbpulse.identity` (PLAT-106):
  the 403 `EMAIL_NOT_VERIFIED` gate behind `unverified_sessions`. The product passes the routes an
  unconfirmed session may reach, each matched on a segment boundary. Claims that do not say
  `email_verified` false always pass, so API keys and older tokens are unaffected.

## 0.113.0

### Fixed

- Span export failures after `SIGTERM` now log at WARNING under uvicorn (PLAT-110). Every
  entrypoint configures tracing before `uvicorn.run`, and uvicorn replaced the hook, so the
  demotion window opened only at the ASGI lifespan shutdown, after the failures it exists to
  demote. The lifespan wrapper now installs the hook again on top of uvicorn's handler, which
  still runs, so graceful shutdown is unchanged. Failures on a healthy process stay at ERROR.

## 0.112.0

### Fixed

- A span export frozen between signing and sending is signed and sent again when it thaws
  (PLAT-109). X-Ray refused it with `403 Signature expired`, which the exporter does not retry,
  so the batch was lost and a healthy sandbox logged two ERROR lines on its way out. Only that
  rejection is resent, once, with a new signature and a timeout held inside the shutdown flush
  budget, and it logs one INFO line. A second rejection and every other 403 still log as before.

## 0.111.0

### Added

- Sign in with Apple as an OAuth provider, `APPLE_PROVIDER` (PLAT-107). New settings
  `apple_client_id` (the Services ID), `apple_team_id` and `apple_key_id`, with the `.p8`
  under `apple` in `oauth_client_secrets`. The provider stays unlisted and cannot start until
  all four are set. `"apple"` joins the default `oauth_providers`.
- `POST <prefix>/oauth/callback`, mounted only when Apple has a client id, so no other
  deployment gains a route. It redirects to the GET callback so the `Lax` binding cookie is
  sent, and keeps Apple's first-sign-in name on the state row as `profile_name`.

### Changed

- OAuth authorize URLs encode spaces as `%20` rather than `+`, as Apple documents for `scope`
  (PLAT-107). Google and GitHub accept both.

### Fixed

- A linked sign-in whose provider sends no email keeps the stored `provider_email_verified`.

## 0.110.0

### Changed

- `webbpulse-config secret set` and `unset`, and `SecretStore.set`, `set_many` and `unset`, need
  `secretsmanager:UpdateSecretVersionStage` on the secret as well as
  `secretsmanager:PutSecretValue` (PLAT-104). Without it they fail with an error and `AWSCURRENT`
  stays where it was. Grant it to every role that writes through `SecretStore` before adopting
  this release.

### Fixed

- A secret write can no longer report success after losing a key written just before it
  (PLAT-104). `SecretStore` used to re-check the version with `DescribeSecret` and then call an
  unconditional `PutSecretValue`, so a stale read or a concurrent writer inside that window was
  overwritten. It now reads the value and its version id in one `GetSecretValue`, puts the new
  version under the `WEBBPULSE_CONFIG_PENDING` label, and moves `AWSCURRENT` with
  `UpdateSecretVersionStage` naming the version it read. A refused move re-reads with a backoff,
  then raises `ConcurrentChangeError`. A refused attempt leaves an unlabelled version behind.
- The `webbpulse-config` region error names `AWS_DEFAULT_REGION` instead of `AWS_REGION`, which
  boto3 does not read (PLAT-104).

## 0.109.0

### Changed

- `webbpulse.e2e.ephemeral.issue_verification_token` retries a gateway 403 after each delay in
  `GATEWAY_RETRY_DELAYS` and takes a `sleep` argument (PLAT-103). A 403 carrying an
  `error_code`, read by the new `is_application_refusal`, raises at once, as does every other
  failure. `attempt_ephemeral_user` shares the loop and behaves as before.
- `LinkService.issue` takes `mailed`, true by default.

### Fixed

- `IdentityFlows.issue_ephemeral_verification_link` no longer logs `email.verification_sent`,
  since it mails nothing. It logs only `identity.ephemeral_verification_link_issued`, and
  mailed links keep their event.

### Documentation

- `docs/e2e.md` covers `verified: false`, the verification link route, its refusals and the
  helpers.

## 0.108.0

### Security

- The `aws-otel` extra now requires `aws-opentelemetry-distro>=0.22.0` (PLAT-76). Every
  earlier distro release pins `opentelemetry-api` at or below 1.44.0, which CVE-2026-114603
  affects; 0.22.0 pins the fixed 1.45.1. Adopters relock to pick it up and can then drop
  their `--ignore-vuln CVE-2026-114603`.

### Fixed

- `webbpulse.otel` follows the OTLP exporter's move to a transport in
  `opentelemetry-exporter-otlp-proto-http` 1.45. The per-request credential pinning, the
  positive timeout clamp and the rejected-response body log all wrap private attributes the
  exporter no longer sends through, so without this they would stop working with no error.
  They now wrap `_client._transport`, and still wrap the exporter itself on older releases.

## 0.107.0

### Added

- Unverified ephemeral e2e users (PLAT-102). `POST /e2e/users` takes an optional
  `verified: false`, and `IdentityFlows.create_ephemeral_user(verified=False)` creates the
  account with `email_verified` false. The default is still verified.
- `POST /e2e/users/{user_id}/verification-link`, admin only and mounted under the same
  gates as the other ephemeral routes, issues a `verify_email` link for an unverified
  ephemeral user and returns its token without mailing it. It refuses a real account (403
  `NOT_EPHEMERAL_USER`), an unknown id (404), a verified user (409
  `EMAIL_ALREADY_VERIFIED`) and a deployment with no link store (503). The flow is
  `IdentityFlows.issue_ephemeral_verification_link`.
- `webbpulse.e2e.ephemeral`: `create_ephemeral_user` and `attempt_ephemeral_user` take
  `verified=False`, and `issue_verification_token(client, user, admin_token=...)` fetches the
  token, so a suite can drive signup, verify and first sign-in without collecting mail.

## 0.106.0

### Added

- `IdentitySettings.unverified_sessions` (PLAT-101), off by default so existing deployments
  are unchanged. On, `register` signs the new account in even while
  `email_verification_required` holds its address unconfirmed, instead of raising
  `EMAIL_VERIFICATION_REQUIRED`.
- Every access token minted by `IdentityFlows` and the device grant now carries
  `email_verified` from the user row, applied after `claims_for` so a product hook cannot
  set it, and re-read on each refresh. A row with no `email_verified` key gets no claim.
  The new `stamp_email_verified(claims, user)` does the stamping.
- `email_unverified(claims)` is true only for an explicitly false `email_verified` claim,
  and `EMAIL_NOT_VERIFIED_DETAIL` is the 403 detail a product returns when it refuses a
  route for that reason. `EMAIL_NOT_VERIFIED` and `EMAIL_VERIFIED_CLAIM` now live in
  `webbpulse.identity.claims`; `dynamo_hooks.EMAIL_NOT_VERIFIED` is the same value.

## 0.105.0

### Added

- A trusted e2e user marker in `webbpulse.identity` (PLAT-94). The ephemeral e2e route now
  creates the user with the reserved attribute `E2E_USER_ATTRIBUTE` (`"e2e_user"`) set to
  `True`, alongside `email_verified`, and the admin-supplied attributes cannot unset it.
  Registration drops the key from client input even when `registration_attributes` lists it;
  OAuth, SSO and SCIM never pass it. The new `is_e2e_user(user, settings)` is true for a
  marked user or an id in the new `IdentitySettings.e2e_user_ids` (`IDENTITY_E2E_USER_IDS`,
  a JSON array, empty by default), and always false in production, where a non-empty
  `e2e_user_ids` is refused at startup. The shared `User` model gains `e2e_user: bool = False`.
  `on_user_created` and its `via` are unchanged.

## 0.104.0

### Added

- `IdentitySettings.mcp_include_granted_scopes` (PLAT-56), off by default so existing
  deployments are unchanged. On, a step-up `/authorize` for the same user, client, tenant
  and resource keeps the scopes the client already held: `OAuthServerService.record_consent`
  stores the union of the granted and the approved scopes, in `mcp_scopes_supported` order
  and limited to it, and keeps the consent id, `granted_at` and the refresh families. The
  code and token from that authorization carry the union. A grant in another tenant or to
  another resource is never merged in, and a refresh still never widens a grant. The new
  `OAuthServerService.granted_scopes` and `authorized_request` expose the rule to a product
  that drives the service without the router.

## 0.103.0

### Added

- `webbpulse.identity.EmailMessage` takes an optional `headers` mapping of name to value
  (PLAT-92), empty by default so existing callers are unchanged. `SesV2EmailSender` sends
  them as `Content.Simple.Headers` only when there are any, `render_branded` takes
  `headers` and passes them through, and `RecordingEmailSender` keeps them on the recorded
  message. Construction raises `ValueError` for an empty name, a colon, CR or LF in a name,
  a CR or LF in a value, or a name in the new `RESERVED_HEADER_NAMES` (From, To, Cc, Bcc,
  Subject, Reply-To, Return-Path, Sender, Message-ID, Date, MIME-Version and Content-Type,
  compared case-insensitively). The intended use is headers such as `List-Unsubscribe` and
  `List-Unsubscribe-Post` for one-click unsubscribe.

## 0.102.0

### Fixed

- Dark-first `webbpulse.email_layout` emails keep the brand accent in the Gmail iOS app in
  dark mode (PLAT-90). Gmail's inversion and the PLAT-61 difference wrapper cancel only for
  greys, so the accent came out as its complement, a light blue, on the button, links and
  quote rules. Each of those now carries `wp-gmail-keep`, a Gmail-only
  `mix-blend-mode:difference` that undoes the wrapper's flip. Quote rules are drawn as their
  own 3px cell (class `wp-rule-fill`) instead of a left border, and the card's line is an
  outer gradient-filled cell (class `wp-line`) instead of a 1px border, so Gmail no longer
  inverts it to a light hairline. Products that snapshot dark-first HTML need to refresh
  their snapshots. The light scheme output is byte-identical to 0.101.0.

## 0.101.0

### Added

- `POST /sessions/revoke-others` in `webbpulse.identity` (PLAT-82) signs out every one of
  the caller's sessions except the one the access token's `sid` names, and answers 200
  `{"revoked": <count>}`, 0 when there was no other session. It needs a bearer like the
  other session routes, is scoped to the caller so another user's sessions are untouched,
  and logs `session.revoked_others`. `IdentityFlows.revoke_other_sessions` is the flow
  behind it and `SESSIONS_REVOKE_OTHERS_PATH` the path constant. A gateway that lists
  identity routes one by one needs an entry for the new path.
- `webbpulse.identity.browser_from_user_agent` (PLAT-83) names the coarse browser family a
  user agent sends: Edge, Opera, Samsung Internet, Firefox, Chrome or Safari, never a
  version, and `""` for anything else, including a client `client_from_user_agent` already
  names. Edge, Opera and Samsung Internet are checked before Chrome, and Chrome before
  Safari. The refresh token record stores it as `browser` at sign-in next to `client` and
  `platform`, a family started before the field existed takes it from the user agent on its
  next refresh, and `SessionSummary.browser` and the `GET /sessions` body expose it.

### Changed

- `wp-tf` config uploads (TF-119) leave out what git ignores when there is no
  `.terraformignore` and the upload root is inside a git work tree, falling back to the
  defaults when git is missing or the directory is not tracked. go-slug's defaults
  (`.git/`, `.terraform/` but not `.terraform/modules/`) always apply, and
  `.terraformignore` patterns follow go-slug: a pattern without a leading `/` matches at
  any depth even with a slash in the middle, and a `!` rule can reach inside a directory an
  earlier rule left out. Before the upload wp-tf prints `config bundle <size>, <n> files;`
  and which rules filtered it. The size limit is now the API's 250,000,000 bytes rather than
  250 MiB. `archive.build_bundle` returns a `ConfigBundle` with the tarball, file count and
  ignore source, and `build_tarball` still returns the bytes.

## 0.100.0

### Security

- `POST /register` now ignores client-supplied `attributes` unless the adopter allowlists
  them (PLAT-81). Before this, the anonymous register body's `attributes` object was
  merged into what `create_user` received, so a store that copies attributes onto the
  row could be handed `is_admin`, `is_superuser`, `subscription_tier`,
  `stripe_customer_id` or `is_service_account` at sign-up. `IdentityFlows.register` and
  the route now keep only the keys named in the new `IdentitySettings.registration_attributes`
  (default empty), drop a non-object `attributes` value whole, and always set
  `email_verified` themselves.
- To opt in, list the keys a sign-up form may set, for example
  `registration_attributes=["display_name"]` (or `IDENTITY_REGISTRATION_ATTRIBUTES='["display_name"]'`
  where settings come from the environment). Never list a role, billing or
  verification field. Adopters that passed `attributes` to `register` and relied on them
  must add those keys or they are silently dropped.
- Unchanged: the admin-only ephemeral e2e user route keeps its `attributes` override, and
  the OAuth, SSO and SCIM create paths build their attributes server side.

## 0.99.0

### Added

- Session lists now say where and how a session was last used (PLAT-79). Each refresh
  generation records `ip_last_seen`, a coarse `client` (the first non-browser product
  token of the user agent, such as `claude-code` or `Standupless`) and a `platform`
  (macOS, Windows, iOS and so on). The user agent itself is never stored.
  `SessionSummary` and `GET /sessions` gain `last_ip`, `client`, `platform` and
  `client_id` (the OAuth client of an MCP session). Rows written before this fall back
  to the sign-in IP and fill in the client on their next refresh.
- `client_from_user_agent`, `platform_from_user_agent`, `oauth_client_of_device` and
  `OAUTH_CLIENT_DEVICE_PREFIX` are exported from `webbpulse.identity`.
- The OAuth server's token route passes the caller's IP and user agent to the session it
  starts or rotates.

## 0.98.1

### Changed

- `wp-tf --help` now ends with a note that stock `terraform` drives `cloud {}` configs
  against the plane, and `wp-tf apply` describes itself as the legacy path (TF-100).

## 0.98.0

### Added

- `refresh_guard` on `OAuthServerService`, `build_oauth_server_router`,
  `build_identity_router` and `build_dynamo_router` (STUP-295). It is asked about
  the standing grant an MCP refresh continues before the refresh token is spent, and an
  explicit `False` refuses the refresh with `invalid_grant` while leaving the token live,
  so a product can close grants given before a tenant tightened its sign-in policy and
  reopen them if the policy is relaxed. An exception from the guard propagates.
  `PresentedSession` now carries the family's `device`, which is how the grant is found
  without rotating.

## 0.97.0

### Security

- SSO provider fetches can no longer be DNS rebound onto a private address (PLAT-71).
  `PublicUrlGuard.transport()` builds an `httpx` transport that checks every request, each
  redirect hop included, and connects to an address from that same check, with the `Host`
  header and TLS server name kept as the original host so the certificate is verified as
  before. `OidcSsoClient` and `fetch_saml_idp_metadata` use it by default with a
  `PublicUrlGuard`. A product that passes its own HTTP client should build it on
  `guard.transport()`, for example `HttpxClient(transport_factory=guard.transport)`.
- `PublicUrlGuard` also refuses IPv6 addresses that embed a non-public IPv4 address:
  IPv4-mapped, 6to4 and the NAT64 prefix `64:ff9b::/96`.

### Added

- `PublicUrlGuard.addresses(url)` returns the vetted addresses, and `HttpxClient` takes a
  `transport_factory`.

## 0.96.0

### Changed

- `webbpulse.identity.sso_saml` accepts a signed Response around an unsigned Assertion
  (PLAT-70), as Entra sends when set to sign the response only. The wrapping defences hold:
  exactly one assertion as a direct child of the Response, and every field is read from the
  element a verified signature covers. When the assertion carries its own signature as
  well, that one must also verify; a response with neither is refused.
- The SAML email falls back to the
  `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` claim and then to an
  emailAddress-format NameID even when a connection names its own `email_attributes`, so
  Okta and Entra defaults sign in without a hand-set `email` attribute.

## 0.95.0

### Added

- Self-service session list and sign-in address change in `webbpulse.identity` (STUP-293,
  CAR-5). `GET /sessions` lists the caller's live refresh families with the current one
  marked, and `DELETE /sessions/{family_id}` ends one of them, scoped to the caller so
  another user's id answers 404; the calling session answers 400 `CURRENT_SESSION`, since
  logout ends it. `POST /email/change` mails a single-use `change_email` link (one hour,
  `email_change_ttl`) to the new address and needs a sign-in inside `email_change_max_age`
  (ten minutes); `POST /email/change/confirm` re-checks the address is unused, moves it
  through the new optional `EmailChangeHooks.change_email` (implemented by
  `DynamoUsersHooks`, 501 `EMAIL_CHANGE_UNSUPPORTED` without it), marks it verified, revokes
  every other session and device login, and mails the old address a notice with the new
  one masked. Both POST routes share the verification resend limits.
- Reset, verification and email change links now carry the address they were mailed to,
  and confirming one refuses `INVALID_LINK` once the account signs in with another
  address, on every token store. A confirmed email change also spends the user's
  outstanding links where the store can find them, so a reset link that reached the old
  mailbox cannot take the account back. Links issued before 0.95.0 carry no address and
  run out on their usual expiry.
  `RefreshTokenStore.latest_by_family_for_user`, `SessionService.list_for_user` and
  `revoke_owned_family`, `SessionSummary`, and `render_email_change` and
  `render_email_changed` back them.

## 0.94.0

### Added

- `webbpulse.identity.scim`, a SCIM 2.0 provisioning router (RFC 7643 and 7644) for Okta
  and Entra ID (PLAT-68). `build_scim_router(service)` mounts Users and Groups (list with
  filters, `.search`, get, create, replace, PATCH, delete) and the public
  ServiceProviderConfig, ResourceTypes and Schemas endpoints, with `startIndex` and
  `count` paging, weak ETags and SCIM error bodies. The product stores directory users and
  groups through `ScimHooks`; `active` changes run `deactivate_user` and `reactivate_user`,
  and member-only group PATCHes go straight to `add_group_members` and
  `remove_group_members`. Bearer tokens are per-tenant `api_keys` keys with the `scim`
  scope, minted by `mint_scim_token` and stored only as hashes. Entra quirks are accepted:
  capitalised ops, string booleans, path-less dotted and URN keys, and filtered email paths
  that create the element. No new dependencies beyond the `identity` extra.
- `webbpulse.identity` per-tenant SAML 2.0 single sign-on (PLAT-67), behind the new `saml`
  extra (`signxml`, `lxml`, `httpx`, no `xmlsec`). `SsoConnection.saml` takes a
  `SamlConnectionConfig`, and `SsoService(saml_replay=...)` mounts
  `GET /sso/saml/{connection_id}/metadata` and the HTTP-POST assertion consumer
  `POST /sso/saml/{connection_id}/acs`. `POST /sso/start` answers an HTTP-Redirect
  AuthnRequest for a SAML connection.
- Response verification in `webbpulse.identity.sso_saml.SamlSsoClient`: a signed assertion
  is required and only the signed element is read, with destination, recipient,
  `InResponseTo`, audience and time checks, DOCTYPE refusal, and replay protection through
  any `AssertionReplayStore` such as `IdempotencyStore`.
- IdP metadata import by XML or URL: `parse_saml_idp_metadata` and
  `fetch_saml_idp_metadata`, the latter through `PublicUrlGuard`.
- SAML sign-in issues the same SSO session as OIDC, with `amr` `["sso", "saml"]`.
- The `sso-keycloak` CI job also signs in over SAML against the throwaway Keycloak.

## 0.93.0

### Added

- `webbpulse.identity` per-tenant OIDC single sign-on (PLAT-66), behind the new `sso`
  extra: `SsoConnection` with a sealed client secret, `SsoHooks` for the product's
  connection table and login policy, `SsoService` reusing the OAuth state and link tables
  with PKCE, nonce and RFC 9207 `iss` checks, and `PublicUrlGuard` refusing non-HTTPS and
  non-public provider URLs. `build_identity_router(sso=...)` mounts `POST /sso/start` and
  `GET /sso/oidc/{connection_id}/callback`.
- `IdentityFlows.issue_for_sso`: the session's `amr` carries `sso` and the protocol, the
  access token carries `sso_connection`, and both survive refresh. MFA and
  `may_authenticate` still apply.
- DNS TXT domain verification: `domain_verification_challenge`, `is_domain_verified` and
  `DnsPythonTxtResolver`, with a configurable `<prefix>-verification=<token>` record.
- A CI job signing in against a throwaway Keycloak.

## 0.92.1

### Fixed

- The e2e run-wide access log sweep waits for delivery (PLAT-64). When its first window scan
  correlates none of the run's request ids, `AccessLogLookup.correlate` rescans every poll
  interval within the lookup's wait budget, so a short suite that reaches the sweep before
  API Gateway delivers its lines (about 45 seconds) no longer fails
  `test_the_access_log_carries_this_runs_requests`. A run whose lines never land still fails.

## 0.92.0

### Changed

- A dark-first theme now stays dark in the Gmail phone apps (PLAT-61), which ignore
  `color-scheme` and invert the message themselves. The page and card fills repeat as one-colour
  `linear-gradient` background images, which Gmail does not invert. The header name, the card
  content and the footer sit in `mix-blend-mode` screen and difference wrappers. They apply only
  under Gmail's `u + .body` selector and keep the text light. The light scheme renders exactly
  as before.

## 0.91.0

### Added

- `EmailTheme.scheme` (STUP-211). `"dark"` makes a theme dark first: the dark palette and dark
  accent are inline, `color-scheme` is declared `dark light`, and the dark rules pin the
  message against client inversion, for a product whose app is dark by default. The default
  `"light"` renders as before.

### Changed

- The email shell repeats its dark rules under Outlook's `[data-ogsb]` as well as
  `[data-ogsc]`, and the body carries the page colour as `bgcolor`.

## 0.90.0

### Changed

- The refresh cookie name now defaults per environment (STUP-210): `wp_refresh` in
  production, local and test, and `wp_refresh_<environment>` anywhere else, such as
  `wp_refresh_staging`. A production cookie on the registrable domain also reaches a staging
  API at `api.staging.<domain>`; under one shared name only one cookie survives parsing, so a
  staging browser session dropped to sign-in whenever a production tab rotated its token. An
  explicit `IDENTITY_COOKIE_NAME` still wins. Staging sessions sign in once more after the
  upgrade, since the old cookie name is no longer read.

## 0.89.0

### Added

- Browser to desktop session handoff (PLAT-55). With `IDENTITY_DESKTOP_HANDOFF_SCHEMES` set,
  the identity router mounts `POST /desktop-handoff`, where a browser session mints a
  single-use, PKCE S256 bound code for an allowlisted custom scheme, and
  `POST /desktop-handoff/exchange`, where the desktop app redeems it with its verifier for
  the same session a sign-in issues, at the same MFA level. Codes live
  `desktop_handoff_code_ttl` (60 seconds, at most 2 minutes) as hashed `desktop_handoff` rows
  in `identity-tokens`. See `docs/identity-flows.md`.
- `IdentityTokenRecord.attributes`, purpose-specific data a token row carries.

## 0.88.0

### Added

- `webbpulse.integrations.stripe.StripeGateway`, the subscription billing calls
  CarModPicker and Standupless share (PLAT-36): `find_price_id`, `ensure_customer`,
  `create_checkout_session`, `create_portal_session`, `retrieve_subscription`,
  `set_quantity`, `cancel_subscriptions`, `cancel_owner_subscriptions` and
  `verify_webhook`, behind the `BillingGateway` Protocol. See `docs/stripe.md`.
- `ensure_customer` creates at most one customer per owner: a metadata search answers an
  existing one (the oldest of legacy duplicates), and the create carries the deterministic
  idempotency key `webbpulse-customer-v1-<owner_key>-<owner_id>`, so concurrent checkouts
  get the same customer. This closes the duplicate-customer race in CAR-11.
  `StripeCustomerConflict` is raised only when Stripe refuses the key and no customer is
  found.
- `cancel_owner_subscriptions(owner_key, owner_id)` cancels every live subscription of the
  owner's customers at once, idempotently and without the owner's row, for account delete
  (CAR-10).
- `StripeEvent`, a frozen parsed event with `subscription_id`, `customer_id` and
  `reference_id`; `customer_idempotency_key`, `customer_search_query`,
  `CUSTOMER_IDEMPOTENCY_PREFIX` and `ENDED_SUBSCRIPTION_STATUSES`.
- `webbpulse.testing.FakeStripeGateway`, an in-memory `BillingGateway` whose
  `verify_webhook` checks `sign_stripe_payload` headers.

### Changed

- `webbpulse.integrations.stripe` imports `stripe` only when a client or gateway is built,
  so the settings and errors load without the extra installed.
- `claim_webhook_event` accepts any event with an `id`, including a `StripeEvent`.

## 0.87.0

### Fixed

- `webbpulse.e2e.browser.browser_is_available` now checks the build Playwright will
  actually launch (PLAT-18). It used to answer yes when any build directory for the engine
  existed under `PLAYWRIGHT_BROWSERS_PATH` or `~/.cache/ms-playwright`, so an older
  revision, or a cache redirected through `XDG_CACHE_HOME`, passed the check and the launch
  then failed with "Executable doesn't exist". The check now resolves the cache root by
  Playwright's own rules (`PLAYWRIGHT_BROWSERS_PATH`, with `0` meaning the driver
  package's `.local-browsers`, then `XDG_CACHE_HOME`, then `~/.cache` on Linux), reads the
  exact revision from the installed Playwright's `browsers.json`, and requires that build's
  `INSTALLATION_COMPLETE` marker. When `browsers.json` cannot be read it falls back to any
  completed build of the engine under the resolved root.

### Added

- `browser_is_available` takes `headless` (default `True`). A headless Chromium is the
  `chromium-headless-shell` build, a headed one is full Chromium, and the `playwright`
  fixture passes `E2E_HEADLESS` through.
- `playwright_browsers_root` and `expected_browser_dirs` in `webbpulse.e2e.browser`, the
  two halves of the check.

## 0.86.0

### Changed

- An OAuth-only sign-in no longer carries `mfa` in its `amr` (PLAT-52). `access_token_amr`
  used to add `mfa` whenever the `amr` held more than one distinct value, so the
  `["oauth", "<provider>"]` an OAuth sign-in records read as two factors and minted
  `["oauth", "<provider>", "mfa"]` on sign-in, refresh, step-up and the consent subject.
  `mfa` is now added only when the `amr` holds two or more distinct methods from the new
  `webbpulse.identity.mfa.AMR_FACTOR_METHODS` (`pwd`, `otp`, `recovery`, `swk`, `hwk`,
  `pin`, `oauth`); the provider name is not a factor. OAuth plus TOTP, OAuth plus a
  passkey, password plus TOTP and a user-verified passkey still carry `mfa`.
- Adopters whose policies read `mfa`, including `session_tenant_resolver` policies and
  route checks on the `amr` claim, will now see OAuth-only sessions without it, which is
  the correct reading: such a session must step up with TOTP or a passkey to satisfy an
  MFA policy. Access tokens minted before the upgrade keep their old `amr` until they
  expire; the next refresh mints the corrected claim. A policy that wanted any federated
  sign-in should test for `oauth`, not `mfa`.

## 0.85.0

### Changed

- A step-up keeps the session's sign-in `amr` (PLAT-45). `step_up`, `step_up_with_passkey`
  and `step_up_with_password` used to mint `amr` with a literal `pwd` first factor, so an
  OAuth or passkey session read as a password session after a step-up until its next
  refresh. They now mint the refresh family's stored sign-in `amr` plus the step-up factor,
  with `mfa` added when more than one method is present, exactly as a refresh of the same
  family does. A family that recorded no `amr` falls back to `pwd` as before. A password
  session stepping up with its password still reads `["pwd"]`.
- `RefreshTokenStore.family_amr(family_id)` reads a family's sign-in `amr`, implemented by
  the in-memory and DynamoDB stores; the base raises `NotImplementedError`, which
  `SessionService.family_amr` reports as empty. `PresentedSession` carries `amr`, and
  `webbpulse.identity.mfa.access_token_amr` is the deduplicate-and-add-`mfa` rule the token
  minting uses.

### Added

- The OAuth server's consent step can see how the session signed in (PLAT-46).
  `AuthorizationSubject` carries `amr`, read from the presented token or, for a cookie-only
  browser, from the refresh family. A new `session_tenant_resolver` keyword on
  `build_identity_router`, `build_dynamo_router` and `build_oauth_server_router`
  takes a `SessionTenantResolver`, `Callable[[AuthorizationSubject], Sequence[TenantChoice]]`,
  and wins over `tenant_resolver` for both the consent list and the re-check of the chosen
  tenant, so a product can leave out a tenant whose sign-in method policy the session does
  not meet. Existing one-argument `tenant_resolver` callables are unchanged.

### Adopter impact

- None required. A product that enforces a sign-in method policy on tenants passes
  `session_tenant_resolver=` and reads `subject.amr`. A custom `RefreshTokenStore` that
  does not implement `family_amr` keeps today's `pwd` step-up `amr`.

## 0.84.0

### Fixed

- `webbpulse.audit` keeps the API key display prefix (PLAT-48). The `wpk_` and `wps_` value
  patterns in `DEFAULT_SECRET_VALUE_PATTERNS` now need more than the eight characters
  `display_prefix` shows after the prefix, so `{"prefix": display_prefix(key)}` on an
  `api_key.created` or `api_key.revoked` event is stored as is. A full key is still
  `[redacted]`.
- Stored audit rows are no longer scrubbed again on read (PLAT-48). The new
  `AuditEvent.restore` builds an event from a stored row, checking its shape but keeping
  `payload`, `before` and `after` as written, and `DynamoAuditLogStore` reads through it.
  Redaction still runs whenever an `AuditEvent` is built for a write.
- `AuditRecorder.build` and `record` keep a target that has only a label (PLAT-50). The
  empty target is used only when `target` is `None`, and `target_key` is still written only
  when the target has both a type and an id.
- `assert_audit_log_contract` covers both: a recorded display prefix and a label-only target
  read back unchanged, and a full API key is scrubbed.

### Adopter impact

- A row stored before adoption with a credential-shaped value, or under a secret key name,
  now reads back as stored instead of `[redacted]`. Products that relied on read-time
  scrubbing of legacy rows should scrub those rows once in place.
- A custom `AuditLogStore` should build read events with `AuditEvent.restore`.
- Standupless can drop its `dataclasses.replace` workaround and call `AuditRecorder.record`
  with the label-only target.

## 0.83.0

### Security

- The identity environment fails closed (PLAT-34 L4). `IdentitySettings.environment` and
  `BaseServiceSettings.environment` used to default to `local`, so a deployment that forgot
  `IDENTITY_ENVIRONMENT` or `ENVIRONMENT` got the local allowances: an `http://` issuer, the
  in-process signer, the local authorizer and no rate limits. Both now default to
  `production`, exposed as `UNSET_ENVIRONMENT`, and a blank `IDENTITY_ENVIRONMENT` reads the
  same way. An explicitly set value is kept exactly as before.
- The ephemeral e2e user routes only touch e2e accounts (PLAT-34 L5). `POST
  /api/auth/e2e/users` answers 400 `EPHEMERAL_EMAIL_REQUIRED` unless the address is
  `e2e-<run>@e2e.invalid`, the convention the e2e plugin and the sweep already use, and
  `DELETE /api/auth/e2e/users/{user_id}` answers 403 `NOT_EPHEMERAL_USER` for a user whose
  address is not one, deleting nothing. A user that is already gone still answers
  `deleted: false`.
- The OAuth callback puts the MFA ticket in the URL fragment, `#mfa_ticket=<ticket>`, not the
  query (PLAT-34 L6), so it never reaches a server log, a proxy or a `Referer` header. The
  other callback parameters stay in the query.

### Adopter impact

- L4: a local stack, test suite or CI job that relied on the `local` default must set
  `IDENTITY_ENVIRONMENT=local` (or `test`), and `ENVIRONMENT=local` where it builds a
  `BaseServiceSettings` subclass that does not set the environment itself. Deployed
  services that set the variable see no change.
- L5: no change for suites using the `webbpulse.e2e` plugin. A caller creating ephemeral
  users with any other address gets a 400.
- L6: frontends must read `mfa_ticket` from `location.hash`. Release
  `@webbpulse/auth` with `readOAuthCallback` reading the fragment and `stripOAuthParams`
  clearing it, and redeploy the adopter frontends (CarModPicker, Standupless) before this
  version is tagged, because adopters pick up the newest `webbpulse` at build time. Until a
  frontend does, an MFA-enrolled user signing in with OAuth lands back on the login page
  without the code prompt.

## 0.82.0

### Added

- `webbpulse.audit`, an append-only tenant audit log (PLAT-44). One partition per tenant
  with a ULID sort key, so newest first and time ranges are key conditions, and a sparse
  `target_key-event_id-index` for one target's history. `AuditEvent` scrubs `payload`,
  `before` and `after` of secret-looking keys and credential-shaped values on construction.
  `AuditRecorder` is the best-effort write path with an optional TTL retention,
  `AuditCatalogue` labels actions and holds per-action payload allowlists, listings are
  tenant-scoped with signed cursors, and `audit_csv` exports with a formula guard.
  `AuditAttributes` maps stored names so an existing table (Standupless) adopts it with no
  data migration. `DynamoAuditLogStore` and `InMemoryAuditLogStore` (`FakeAuditLogStore`).
- `webbpulse.testing.assert_audit_log_contract` runs the shared contract against any
  `AuditLogStore`.

## 0.81.0

### Added

- `webbpulse.http.client_ip` also reads a request context nested under `requestContext` in
  the `x-amzn-request-context` header, and the `requestContext` of the `aws.event` scope key
  Mangum sets, each with HTTP API v2 `http.sourceIp` before REST v1 `identity.sourceIp`
  (PLAT-36). Order: the flat header context, the nested header context, the Mangum event,
  then the peer address or `"unknown"`. Callers that only send the flat header see no
  change. `MANGUM_EVENT_SCOPE_KEY` names the scope key.
- `webbpulse.identity.cached_verifier(issuer, audience, *, jwks_uri=None)`: one process-wide
  `JwksVerifier` per issuer, audience set and JWKS URI, or None when the issuer or every
  audience is blank. `clear_verifier_cache()` drops them for tests.
- `webbpulse.identity.verified_bearer_subject(request, verifier)`: the `sub` of the
  request's Bearer token verified in process, or `""` for no header, no verifier or a token
  that does not verify. `verifier` is a `JwksVerifier` or any claims callable, such as
  `TokenService.verify_access_token`.
- `webbpulse.http.TrailingSlashMiddleware(app, router)` serves a path whose trailing slash
  no route declares by rewriting it to the spelling that matches, with no redirect, and
  `webbpulse.http.DomainHeaderMiddleware(app, domain, *, header=DOMAIN_HEADER)` stamps every
  response with the application that answered. `DOMAIN_HEADER` (`x-webbpulse-domain`) and
  `MONOLITH_DOMAIN` (`monolith`) come with them.

## 0.80.0

### Added

- Refresh families record the sign-in `amr`, and every access token `/refresh` mints carries
  it (PLAT-43). Before, a refreshed token always said `["pwd"]`, so a session that signed in
  with a second factor, a passkey or OAuth lost that after its first access token expired.
  `RefreshTokenRecord.amr`, `IssuedRefresh.amr` and `SessionService.start_family(amr=...)`;
  `DynamoRefreshTokenStore` writes the `amr` attribute only when non-empty. Rows written
  before this release have no attribute and keep refreshing with `["pwd"]`. A step-up still
  raises `amr` on its own access token only.
- `IDENTITY_PASSKEYS_SECOND_FACTOR` (`passkeys_second_factor`, off by default): a registered
  passkey answers the login MFA challenge. Password and OAuth sign-ins of a passkey holder
  return `passkey` in `factors`, even with no TOTP enrolled, and
  `POST /login/mfa/passkey/options {mfa_ticket}` plus
  `POST /login/mfa/passkey/verify {mfa_ticket, challenge_id, credential}` complete it with
  `amr` `["pwd", "swk", "mfa"]`. Needs the TOTP stores, which hold the ticket.
  `IdentityFlows.passkey_second_factor_enabled`, `begin_mfa_passkey`,
  `complete_mfa_with_passkey`, `PASSKEY_FACTOR`, `LOGIN_MFA_PASSKEY_OPTIONS_PATH`,
  `LOGIN_MFA_PASSKEY_VERIFY_PATH`.
- `MfaService.redeem_ticket` returns an `MfaTicket` of user id and first-factor `amr`;
  `MfaService.ticket_subject` reads a ticket without spending it; `issue_challenge` takes
  `amr`.

### Fixed

- A session completed through `/login/totp` after an OAuth sign-in, or after a passkey login
  without user verification, reported `amr` `["pwd", "otp", "mfa"]`. The MFA ticket now
  carries the first factor, so it reports `["oauth", "<provider>", "otp", "mfa"]` or
  `["swk", "otp", "mfa"]`.

## 0.79.0

### Added

- `wp-tf var list|get|set|unset -w <workspace>` reads and writes control plane workspace
  variables (PLAT-41). `set` keeps the stored category, `hcl` flag, description and
  sensitivity unless `--category`, `--hcl`/`--no-hcl`, `--description` or `--sensitive` says
  otherwise, and takes the value from `--value-stdin` so a secret stays off the command line.
  Sensitive values are never printed: `list` and `get --json` redact them and `get` refuses
  them. A 403 names the missing `variables:read` or `variables:write` scope and the
  `wp-tf login --add-scope` that grants it; a 401 `STEP_UP_REQUIRED` says to sign in again.
- `ControlPlane.list_variables`, `get_variable`, `put_variable` and `delete_variable`.

## 0.78.0

### Security

- Refused TOTP and recovery codes now count toward a per-user progressive lockout (PLAT-29).
  Before, they were rate limited only per IP, so an attacker holding the password could keep
  guessing codes from rotating addresses. `complete_mfa`, `step_up`, `disable_totp` and
  `regenerate_recovery_codes` check and record attempts under the new `mfa_key(user_id)`
  (`mfa#<user_id>`) in the existing `login-attempts` table, with the same threshold, doubling
  delay and fifteen minute cap as password lockout. A correct code clears the count; a correct
  password does not. A locked step raises `RateLimited` and the routes answer
  `429 TOO_MANY_ATTEMPTS` with `Retry-After`.

### Added

- `webbpulse.identity.mfa_key`.
- `ip`, `user_agent` and `now` keyword arguments on `IdentityFlows.step_up`, `disable_totp` and
  `regenerate_recovery_codes`, and `now` on `complete_mfa`.

### Changed

- `POST /totp/disable`, `POST /recovery-codes` and a code `POST /step-up` can now answer 429
  for a locked account, not only for a busy address.
- The lockout refusal log line reads "Attempt refused by progressive lockout." and second
  factor routes log `<purpose>.locked` and `<purpose>.failure` events (`mfa`, `mfa_step_up`,
  `totp_disable`, `recovery_regenerate`).

## 0.77.0

### Security

- An OAuth login is now bound to the browser that started it, as a link already was (PLAT-30).
  `GET /oauth/{provider}/start` sets the `wp_oauth_link` binding cookie in login mode too, the
  state row keeps its digest, and the callback refuses with `OAUTH_STATE_INVALID` unless the
  cookie matches. This closes login CSRF, where a victim finishing an attacker's authorization
  URL was signed into the attacker's account. Every callback outcome now clears the cookie,
  including the MFA ticket and `LoginRejected` redirects.

### Changed

- The callback refuses a state row with no binding, so OAuth logins and links already in flight
  when this version deploys fail once with `OAUTH_STATE_INVALID` and must be started again.
- `OAuthService.start` keeps `binding` on a login row as well as a link row.

## 0.76.0

### Added

- `webbpulse.email_layout.EmailPalette` and `EmailTheme` let a product hand the email shell its
  own design tokens: light and dark palettes, font and mono stacks, the two on-accent text
  colours and the card, button and inline radii (PLAT-40). `DEFAULT_THEME`, `DEFAULT_LIGHT` and
  `DEFAULT_DARK` are the previous values, so a brand that names no theme renders as before.
- `EmailBrand.theme` and `EmailBrand.dark_accent_color`. Dark-mode clients now repaint the
  button, its text and the quote rule in the dark accent, and dark links are clamped from it.
  `with_accent` takes an optional dark accent and otherwise uses the new accent in both schemes.
- `IdentitySettings.email_dark_accent_color` and `email_theme`, so the identity emails can share
  the product's theme.

## 0.75.0

### Added

- `webbpulse.dynamodb.encode_start_key` and `decode_start_key` carry a `LastEvaluatedKey`
  across the wire as an opaque, URL-safe cursor (PLAT-39). Values keep their DynamoDB types,
  so a `Decimal` or binary key round-trips exactly, and an optional `scope` binds a cursor to
  the read it came from. A malformed, oversized, tampered or foreign-scoped token raises
  `InvalidStartKey`, which is both a `DynamoError` and a `ValueError`.
- `webbpulse.dynamodb.iter_all_pages` and `read_all_pages` follow `LastEvaluatedKey` over a
  raw boto3 `Table.query` or `Table.scan`, with an optional `max_items` cap. An empty
  filtered page with a cursor still set does not end the walk.

## 0.74.0

### Added

- `webbpulse.e2e.ephemeral.attempt_ephemeral_user` returns the created user or the reason the
  deployment does not offer the route, and `is_route_refusal` tells the route's own 403 from
  the gateway's (PLAT-20).
- `webbpulse.e2e.runwide.write_worker_warnings` and `read_worker_warnings` hand worker
  warnings to the controller through the run directory.

### Changed

- `create_ephemeral_user` no longer reads every 403 as "not offered". Only a 403 whose
  `error_code` is `ADMIN_REQUIRED` or `EPHEMERAL_USERS_DISABLED`, the route's own refusal,
  falls back with 404 and 405. Any other 403, such as an HTTP API authorizer's
  `{"message": "Forbidden"}` on a cold start, is retried after 1, 2 and 4 seconds and then
  raises rather than running the worker as the shared durable user.
- A run that could mint and still falls back to the durable user warns, and the warning is
  printed under `webbpulse e2e durable user fallback` in the terminal summary, from every
  worker under xdist.

## 0.73.0

### Added

- `webbpulse.email_layout`, a branded email shell (STUP-79). `EmailBrand` names the product,
  a PNG logo URL, an accent colour, a home URL, footer links and a legal line; `render_email`
  renders `Heading`, `Paragraph`, `Button`, `Quote`, `Code` and `BulletList` blocks into a
  table-based HTML part with inline styles and dark-mode rules, and a plain-text part from
  the same blocks. Every value is escaped and links must be http, https or mailto.
- `webbpulse.identity.render_branded` renders blocks into an `EmailMessage`, and
  `email_brand(settings)` builds the identity brand. `IdentitySettings` gains
  `email_accent_color` and `email_legal_line`.

### Changed

- The verification, password reset, registration notice and password changed emails render
  through the shell. With no new settings they show the product name in the default accent,
  so existing products need no change.

## 0.72.0

### Added

- `wp-tf apply`, `wp-tf confirm` and `wp-tf discard` (PLAT-19). `apply` uploads a directory,
  plans, prints the change counts and asks for `yes` as `terraform apply` does, then confirms
  the run and streams the apply log. `--auto-approve` skips the prompt. Any other answer
  discards the run and exits 1, and a stdin that is not a terminal is refused unless
  `--auto-approve` is given. `confirm` and `discard` act on an existing run and take
  `--comment`. `ControlPlane` gains `create_apply_run`, `confirm_run` and `discard_run`.
- `wp-tf login --add-scope SCOPE` asks for the standard set plus the named scope, so asking
  for one more scope no longer drops the rest. `--scope` still asks for exactly the scopes
  named, and the two cannot be combined. `wp-tf login --help` explains the choices and lists
  the standard set.

## 0.71.2

### Fixed

- Device login approval works in a real browser (PLAT-17). The device pages sent `Referrer-Policy: no-referrer`, so Chrome posted the approval form with `Origin: null` and the origin check refused every approval with 403. The pages now send `Referrer-Policy: same-origin`, and the origin check also accepts `Origin: null` when the browser sends `Sec-Fetch-Site: same-origin`. Cross-site posts are still refused. A Chromium test now drives the real page; it skips where no Chromium is installed.

## 0.71.1

### Security

- The `security`, `identity` and `github` extras require PyJWT 2.15.1 or later, for
  PYSEC-2026-4141 and CVE-2026-102275 (PLAT-15).

## 0.71.0

### Added

- `identity`: the RFC 8628 OAuth device authorization grant, so a CLI signs a person in
  through the browser. Off by default behind `device_grant_enabled`, with
  `device_clients` and `device_scopes_supported` required when on. Routes under the
  identity prefix: `POST /device/code`, `POST /device/token` (device code and
  `refresh_token` grants), `GET /device` and `POST /device/approve` (the approval page,
  which needs a signed-in person whose sign-in is newer than `device_approval_max_age`,
  otherwise a step-up through `device_login_url`), `POST /device/revoke`, and
  `GET`/`DELETE /device/grants` for the person's own sessions. User codes are eight
  consonants shown as `XXXX-XXXX`. The access token is the usual RS256 JWT for an hour,
  carrying `grant: "device"`, the grant id as `sid`, and only the approved scopes, which
  are intersected with the user's held scopes again at every refresh. The refresh token
  (`wpdr_<grant>.<secret>`) rotates on every use; presenting a used one revokes the grant,
  and the grant ends `device_session_ttl` (12h) after approval whatever the activity.
  `device_explicit_scopes`, such as apply and admin scopes, are granted only when named.
  Polling faster than `device_poll_interval` answers `slow_down`. `device_grant_is_live`
  lets a resource server refuse a revoked session at once. Storage is two tables with the
  identity TTL and hashing rules: `device-codes` (hash `device_code_hash`, GSI
  `user_code_hash-index`, TTL `expires_at`) and `device-grants` (hash `grant_id`, GSI
  `user_id-index`, TTL `expires_at`), through `dynamo_device_grant_stores`.
- `device_login`: `DeviceLoginClient`, the client side of the device grant behind the new
  `device-login` extra. It prints the verification URL and code, polls with `slow_down`
  backoff, keeps the tokens in the OS keyring and refreshes them transparently. Tokens
  never reach stdout, logs, argv, exception messages or a repr.
- `tf`: `wp-tf login [--scope ...]` and `wp-tf logout`. Other commands use the stored
  session when no `WP_TF_TOKEN` or `TF_TOKEN_<host>` is set, before the `terraform login`
  file. The session sends the staging access gate header like every other request. The
  `tf` extra now includes `keyring`.
- `identity` device grant hardening: device access tokens carry their own audience,
  `device_token_audience` (`<issuer>/device` unless `device_audience` is set), and every
  browser-session route (`_claims_from_request`, the subject resolver, MCP authorize and
  consent, step-up, password, TOTP, logout-all, device approval, e2e users) refuses any
  token with a `grant` or `client_id` claim. A resource server opts in to device tokens by
  adding that audience to its gateway JWT authorizer, or with
  `JwksVerifier.from_settings(..., accept_device_tokens=True)` and
  `LocalAuthorizerMiddleware(..., accept_device_tokens=True)`, and must then pass the
  grant store as `claims_or_api_key(..., device_grants=stores.grants)`, which checks the
  grant is live with a cache of at most five seconds (`DeviceGrantLiveness`). Without
  `device_grants`, `claims_or_api_key` refuses any claims carrying `grant: "device"`, so
  an unwired product fails closed. The OAuth subject resolver does not fall back to the
  refresh cookie when the request presents a device or MCP token. Password change and
  reset revoke device grants. `purge_user` deletes the user's grants when
  `IdentityStores.device_grants` is set, and their decided device requests and failed
  lookup counters when the new `IdentityStores.device_codes` is set, reported as
  `PurgeResult.device_grants` and `PurgeResult.device_codes`; a decided request is found
  through an `owner#<user>` item in `device-codes`, so the purge needs no scan. The
  approval HMAC and refresh secrets use keys derived from the identity master key
  (`totp_master_key`, `IDENTITY_TOTP_MASTER_KEY` or the app secret's `mfa_master_key`),
  with no fallback, and `build_identity_router` raises `DeviceGrantKeyMissing` at startup
  when the grant is on without one. `DeviceGrantKeyMissing`, `DeviceGrantLiveness` and
  `claims.is_browser_session` are exported from `webbpulse.identity`. `POST /device/approve` needs an
  `Origin` equal to the issuer's, and `DELETE /device/grants/{id}` one equal to the issuer
  or `frontend_base_url`. Failed user code lookups are capped per user as well as per IP,
  IP limits group IPv6 by /64 (`ratelimit.identity_from_ip_prefix`), and `/device/grants`
  is rate limited. A refresh token presented again within 30 seconds of its rotation gets
  the same successor instead of revoking the grant. An unknown or used device code answers
  `invalid_grant`. User code collisions retry through a conditional put. No table schema
  change: the per-user counter and user code reservations are items in `device-codes`, and
  `rotated_at` is a plain attribute on `device-grants`. The service role needs
  `TransactWriteItems`, `PutItem`, `UpdateItem`, `DeleteItem` and `GetItem` on both tables.
- `device_login`: refreshes run under a file lock in the user cache directory, the
  plaintext and fail keyring backends are refused, and an entry too large for the Windows
  credential store drops the access token. `logout` returns `LogoutResult` and warns when
  the server did not confirm the revocation. `wp-tf` refuses an `--issuer` whose origin
  (scheme, host and port) differs from the API's, since the session and the gate header
  are sent only there.

### Fixed

- `tf`: a credential provider that fails to load, such as the login provider without
  `botocore[crt]`, is a skipped access gate read rather than an unhandled error.

## 0.70.0

### Added

- `identity`: `POST /e2e/users/sweep`, a staging-only admin route behind the same gate as
  the other ephemeral e2e routes (`ephemeral_users_enabled`, never mounted in production).
  It deletes ephemeral users older than `older_than_seconds` (default three hours, floor one
  hour, at most 100 per call), matched on the `e2e-<run>@e2e.invalid` marker, which no real
  or durable user can carry. Users are found through an optional
  `list_ephemeral_users(created_before)` hook, or else by scanning the package `Repository`
  that `user_repository()` returns or wraps. A product with neither answers 501.
- `identity`: `IdentityStores.api_keys`, and `api_keys=True` on `dynamo_stores` and
  `build_dynamo_router`. With a key store configured, `purge_user` deletes the purged user's
  API keys and counts them in `PurgeResult.api_keys`. A failed delete raises, so the stream
  retries. Keys whose subject is not that user, such as `run-*` tokens, are untouched. Opt in
  only where the identity module creates the `api-keys` table and grants the purge access.
- `e2e`: `e2e_hygiene` asks the deployment to sweep leftover ephemeral users once at session
  start, from the first worker of a minting, non read-only run, through
  `E2EClient.unrecorded` so the run-wide checks never see the call. A 403, 404, 405 or 501
  means the backend offers no sweep and is ignored, so an older deployment keeps working.
  Any other failure is a warning.
- `integrations.github`: typed reads for the App client. `get_commit`, `compare_commits`,
  `get_pull_request`, `list_pull_request_commits`, `list_pull_request_files`,
  `list_commit_pull_requests`, `list_check_runs`, `list_issue_comments`, `list_tags`,
  `list_releases` and `get_release_by_tag`, plus `download_tarball` and
  `download_release_asset`, which stream to a file under `max_bytes` and answer a `Download`
  with its size and SHA-256. Reads and downloads retry a 5xx, a dropped connection or a
  refused token with backoff; writes still never retry. Downloads follow GitHub's redirect
  only to `TARBALL_HOSTS` or `ASSET_HOSTS`, without the token. `CheckRun` gains `name`,
  `head_sha`, `external_id` and `app_id`, and `IssueComment` gains `body`, `user_login` and
  `user_type`, all defaulted.
- `wp-tf`: when `WP_TF_GATE` is unset and AWS credentials are available, the access gate
  value is read from SSM `/<prefix>/access-gate/origin-verify` with decryption. The prefix
  comes from the new `--gate-prefix` flag, then `WP_TF_GATE_PREFIX`, then the known WebbPulse
  Terraform host. The value is never printed or logged. The `tf` extra now pulls in `boto3`.

### Fixed

- `e2e`: the `ephemeral_user` docstring and teardown warning no longer promise a start sweep
  that did not exist.

## 0.69.0

### Added

- `ratelimit`: `identity_from_principal` and `principal_identity(fallback)`, identity functions
  for `rate_limit_middleware` and `rate_limit` that key a verified authorizer `sub` as
  `user:<sub>`, falling back to the source IP for anonymous callers and every unverified
  credential, API keys included. Two users behind one address no longer share a bucket.

## 0.68.1

### Fixed

- `testing`: the plugin now clears FastAPI's `functools.lru_cache` memos after every test
  through an autouse fixture, and exposes the same step as `clear_fastapi_caches()`.
  FastAPI 0.141 caches callable classification with `maxsize=4096`, so each
  `app.dependency_overrides[dep] = lambda: ...` stayed pinned with its closure and
  long-lived pytest-xdist workers grew to about 3 GB. Only already-imported `fastapi.*`
  modules are touched, and nothing happens when FastAPI is absent.

## 0.68.0

### Changed

- Local test runs cap pytest-xdist at 4 workers (`--maxprocesses=4` in addopts), so `-n auto` on a many-core box no longer spawns one 0.5 to 2 GB worker per core.

### Added

- `ops`: the `webbpulse-admin` console script (`webbpulse.ops.admin`) grants, revokes and
  lists admins in a product's identity `users` table, finding a user by email through
  `email_lower-index` or by id. It requires an explicit `--profile`, writes with one
  conditional `UpdateItem` so a repeat is a no-op, records `admin_granted_by` and
  `admin_granted_at` (or the `admin_revoked_*` pair) from the `sts:GetCallerIdentity` ARN,
  prints one JSON audit line per change, supports `--dry-run`, and only ever prints masked
  addresses.
- `ratelimit`: plan-tier limits keyed by API key or token id, user id and tenant id,
  alongside the per-IP classes. Pass `tiers=TieredLimits(resolver=..., plans=...,
  default_plan=...)` to `rate_limit_middleware`; the app's resolver returns a
  `RateLimitSubject` naming the plan and keys, and each plan's `PlanLimits` sets a
  per-minute cap and optional daily quota for reads and writes per scope. Unknown plans
  fall back to `default_plan`. A resolved request is counted by key instead of by IP, one
  conditional `UpdateItem` per limited key holding the minute and day counters together,
  with an in-process lease for hot keys and in-memory refusal after a 429. Refusals carry
  `Retry-After` and the `X-RateLimit-*` headers. Without `tiers` nothing changes.
  `TieredRateLimiter.check_key` counts one key directly.

### `email_cap`: outbound email send caps (minor)

New `webbpulse.email_cap` with `EmailSendCap`, `EmailCapPolicy` and `EmailCapLimits`, and
`CappedEmailSender` in `webbpulse.identity`, which puts any `EmailSender` behind a cap.
Counters run per recipient within an app-supplied tenant, per tenant, and per app per UTC
day, on the existing `<prefix>-rate-limits` table with one conditional write per send. A
capped send is skipped, logged as `email.capped` and counted as `EmailCapped` in
`WebbPulse/Email`. `send_checked` returns an `EmailSendResult`, and `send` returns an empty
id. It raises `EmailCapExceeded` only with `raise_on_cap=True`. A DynamoDB failure fails
open. Transactional identity mail (verification, reset, MFA) has its own counters, and its
limits may not be lower than the standard ones. Every limit is off by default, so current
adopters see no change. See [Outbound email send caps](https://standupless.dev/w/webbpulse/documents/01M9CKDB3HGX9XR6QZ9CK7VE1R).

### `http`: conditional GET with weak ETags (minor)

New `conditional_response`, `not_modified_response`, `weak_etag`, `etag_matches` and
`CONDITIONAL_CACHE_CONTROL`. A GET or HEAD whose `If-None-Match` holds the current weak
ETag (`W/"<32 lowercase hex>"`) gets a 304 with an empty body. Every answer carries `ETag`
and `Cache-Control: private, no-cache`. `DEFAULT_CORS_ALLOW_HEADERS` now includes
`If-None-Match`, and `create_app` exposes `ETag`. The header contract for pollers is in
[docs/http.md](docs/http.md#conditional-get).

## 0.67.2

### Fixed

- `e2e`: `TestBrowser::test_protected_routes_redirect_anonymous_visitors` now runs in
  read-only mode, including a gated production smoke. It visits every protected route with
  no session, so the per-parameter read-only skip no longer applies to it. The sign-in, the
  guest-only redirect and the protected render cases stay skipped.

## 0.67.1

### Fixed

- `otel`: the per-request flush middleware now holds back the final `http.response.body`
  message until the trace has been flushed. Under the Lambda Web Adapter that message ends
  the invocation, so the flush used to be frozen mid-export and sent later with an expired
  SigV4 signature, which X-Ray rejected with 403 "Signature expired". Earlier streaming
  chunks still pass through, the flush keeps its timeout bound, and a request that raises
  still flushes before the exception propagates.

## 0.67.0

### `e2e`: gate cookies for a gated production smoke (minor)

New `E2E_PRODUCTION_GATED` opt-in. A production run with it set, `E2E_READ_ONLY` on and the
three `E2E_GATE_*` web gate variables set mints the web gate cookies through the same
signer staging uses, so the browser smoke reaches a gated SPA. It is refused without
`E2E_READ_ONLY` or without the gate variables, and ignored outside production. Without it,
production refuses the mint exactly as before.

## 0.66.0

### `tf`: `wp-tf` sends the key only to a trusted https origin (patch)

The discovered API origin must be https on the login host or a subdomain of it. Anything
else is refused with `UNTRUSTED_API_ORIGIN` before the key is sent. An explicit `--api-url`
or `WP_TF_API_URL` must be https, except on `localhost`. Local `*.tfstate` files are never
uploaded. The 250 MB cap is enforced while archiving, and the workspace list follows
`next_cursor`.

### `tf`: the `wp-tf` plan CLI (minor)

New `tf` extra and `wp-tf` console script for the WebbPulse Terraform control plane. It works
like a remote `terraform plan`: it uploads a directory, starts a plan-only run and streams the
log. It also has `logs`, `status` and `workspaces`. It uses the key `terraform login` stored,
or `TF_TOKEN_<host>`, or `WP_TF_TOKEN`. It honours a workspace's working directory and
`.terraformignore`. It never confirms or applies.

## 0.65.0

### `identity`: safer linked-account management (minor)

Behaviour change: linking and unlinking a Google or GitHub account now needs a sign-in
from the last ten minutes. Set `oauth_link_max_auth_age=0` to turn the check off. The new
`oauth_link_max_auth_age` setting (default ten minutes, zero turns it off) gates
`POST /oauth/{provider}/link`, `DELETE /oauth/{provider}/link` and
`GET /oauth/{provider}/start?mode=link`, answering 401 `STEP_UP_REQUIRED` with `max_age`
and the RFC 9470 challenge, like `require_recent_auth`.

A link start also sets the `wp_oauth_link` cookie (HttpOnly, `Lax`, the refresh cookie's
path and domain, ten minutes). The state row stores only its SHA-256, and the callback
refuses a link finished in a browser that did not start it with `OAUTH_STATE_INVALID`.
This closes link CSRF, where a victim who completes an attacker's authorization URL would
attach their provider account to the attacker's user. Login states are unchanged.

The unlink guard now counts a passwordless passkey as a way back in when `OAuthService`
gets the new `passkeys` store, which `build_identity_router` passes. `GET /oauth/links`
adds `login`, the GitHub username, stored on the new `OAuthLinkRecord.provider_login`.
`OAuthService.link` refuses a user that no longer exists with `OAUTH_ACCOUNT_MISSING`. An
identity already linked to another user is still refused with `OAUTH_ALREADY_LINKED` and
never moved. Everything is additive: new fields default to empty, and a state row written
before this release carries no binding and completes as before.

## 0.64.1

### `identity`: a refresh never widens the consented scopes (patch)

`OAuthServerService.refresh` used to answer every `mcp_scopes_supported` scope when the
request named none, and any supported scope when it named one, so a grant widened silently
whenever a product added scopes. A refresh now carries the scopes the user consented to, or
the requested subset of them (RFC 6749 section 6). Asking beyond the consent answers
`invalid_scope` before the refresh token is spent. Consented scopes the server no longer
supports are dropped. Clients holding an older, narrower grant must authorize again to gain
new scopes.

## 0.64.0

### `identity`: a brandable consent screen (minor)

The MCP consent screen is redesigned and themeable. `build_identity_router` and
`build_oauth_server_router` take `consent_theme`, a `ConsentTheme` of light and dark
`ConsentPalette`s, a colour scheme, logos, `FontFace`s, `scope_labels` and a `revoke_note`.
Scopes read as plain language through the new `describe_scopes`, grouped under read and
write. The screen names the signed-in account with a "Switch account" link to
`mcp_login_url` with `prompt=login`, shows a workspace picker, and disables Allow when a
tenant resolver returns nothing. The response now carries a nonce-based CSP with no script,
`form-action` limited to the redirect and login origins, and `frame-ancestors 'none'`.
`ConsentContext` gains `tenant_required`, `product_name`, `account_email`, `account_name`
and `switch_account_url`; `AuthorizationSubject` gains `email` and `name`.

## 0.63.1

### `e2e`: the shared identity cases no longer spend or end `user_session` (patch)

`refresh(session)` now stores what a 200 rotated on the session it was given: the rotated
refresh token or cookie and the new access token, under the session's lock, the same way a
lazy refresh does. It used to return the response and keep the spent token, so the next
refresh presented it as a replay, the rotation detection revoked the family, and every later
case on `user_session` failed, `stepped_up_session` first. Its `refresh_path` now defaults to
the session's own. `logout(session)` now sends the session's refresh cookie, without which the
identity logout route ended nothing, and `TestIdentity.test_logout_ends_the_session` signs in
a session of its own instead of logging out the shared one. Adopters can drop any conftest
hook that reordered those two cases last.

The `xdist_group` markers now reach `--dist loadgroup`. xdist's worker writes the `@group`
node id suffix it schedules by in its own `pytest_collection_modifyitems`, which pluggy called
before this plugin's, so the markers arrived too late and no case was ever grouped. The
grouping now runs as a `tryfirst` plugin (`GroupingPlugin`), and the plugin's own probe classes
(`INDEPENDENT_PREFIXES`) stay schedulable even when a case carries `e2e_writes`, so the
authenticated reachability probes still spread across workers.

## 0.63.0

### `identity`: browser sign-in for the MCP authorization server (minor)

`/authorize` and its consent post now recognise a browser signed in by its refresh cookie.
An MCP client opens the authorize URL in a plain tab that carries no bearer, so a signed-in
user used to get 401 `login_required`. The subject is resolved from the bearer or authorizer
claims first, then from the `cookie_name` cookie through the new read-only
`SessionService.peek`, which refuses revoked, expired, capped and rotated-out tokens, writes
nothing and never trips reuse detection. The user must still load and pass
`may_authenticate`.

New settings: `mcp_login_url` (`IDENTITY_MCP_LOGIN_URL`) sends a browser with no session to
the product's login page with `mcp_login_return_param` (default `returnTo`) set to the full
authorize URL, rebuilt from the issuer; unset keeps the 401. `mcp_consent_max_age` (default
off) sends a session whose `auth_time` is older than the window back through that login page
with `prompt=login`. The consent signature now also binds the signed-in user id, and a consent
post with `Sec-Fetch-Site: cross-site` is refused with 403. `build_oauth_server_router` gains
`authorization_subject_resolver`, returning the new `AuthorizationSubject`.

## 0.62.0

### `identity`: `require_recent_auth` step-up gate and password step-up (minor)

`webbpulse.identity.require_recent_auth(max_age_seconds, *, claims_dependency=None)` is a
FastAPI dependency factory that refuses a login older than `max_age_seconds`, or a token with
no `auth_time`, with a 401 carrying `error_code` `STEP_UP_REQUIRED`, a top-level `max_age` and
`WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="A more
recent authentication is required", max_age=<n>`. API keys pass. It composes with
`require_scopes` through `claims_dependency`. `STEP_UP_REQUIRED_ERROR_CODE`,
`STEP_UP_REQUIRED_MESSAGE` and `step_up_challenge` are exported alongside it.

`POST /step-up` now accepts `{"password": "..."}` and is mounted whether or not MFA is
configured. `IdentityFlows.step_up_with_password` runs the password check login uses, now
shared as one helper, under the same lockout key, so a wrong password gives login's 401
`INVALID_CREDENTIALS` and counts toward lockout, and a locked account is a 429. A password is
enough even for a user with MFA. A user with neither a password nor a second factor gets 503
`MFA_NOT_CONFIGURED`; with passwords off the route answers 403 `PASSWORDS_DISABLED`.

`auth_time` is now persisted on the refresh family: set at login, recorded by every step-up
(`SessionService.record_reauthentication`, `RefreshTokenStore.set_family_auth_time`) and
carried across rotation. A refresh used to stamp `auth_time` with the refresh time, which
made every refresh look like a fresh login; it now keeps the family's value. Rows written
before this release fall back to the family's start time. `RefreshTokenRecord` gains
`auth_time`, and a custom `RefreshTokenStore` that does not implement
`set_family_auth_time` keeps working with step-ups lasting only until the next refresh.

`register_error_handlers` renders an `extra` mapping inside an `HTTPException` detail as
top-level envelope keys, never overriding a base key and never on a 5xx.

`webbpulse.e2e.step_up(session, password, *, step_up_path=DEFAULT_STEP_UP_PATH)` steps an
`IdentitySession` up through the password path and refreshes once onto the new `auth_time`,
raising `StepUpFailed` otherwise. The plugin adds a `stepped_up_session` fixture.

## 0.61.0

### `ops.config`: `config set` creates a missing parameter (minor)

`webbpulse-config config set KEY VALUE` no longer exits `3` when `/<prefix>/config` does not
exist. It creates the parameter as a Standard tier `String` holding `{"KEY": VALUE}`, with the
description the platform-modules `operator-config` module sets (`CONFIG_PARAMETER_DESCRIPTION`),
and prints `created parameter ... holding KEY`, so a fresh environment is seeded before the
module imports it on its first plan. The create uses `Overwrite=False`; if another writer
creates it first, the key is merged through the usual version-checked path. `WriteResult`
gains `created`. An existing parameter, `config get` and `config unset` behave as before.

## 0.60.0

### `integrations.stripe`: Stripe settings, client and webhook receiver (minor)

A new `stripe` extra (`stripe~=15.6`) and `webbpulse.integrations.stripe`, shaped like
`integrations.github`. `StripeSettings` reads `STRIPE_API_KEY` (a restricted `rk_` or secret
`sk_` key, required), `STRIPE_WEBHOOK_SECRET` (`whsec_`, optional) and `STRIPE_API_VERSION`
(optional) as `SETTINGS_KEYS` spells them. `load_stripe_settings` reads the `app` secret
through `app_secrets` and lets a non-empty environment variable win per key, raising
`StripeNotConfigured` naming missing or invalid keys, never their values. `stripe_client`
builds a `stripe.StripeClient` from the settings with an injectable `http_client`.
`verify_webhook_event` checks the `Stripe-Signature` header against the raw body bytes and
answers the `stripe.Event`, raising `StripeSignatureError` for a missing, wrong, malformed or
stale signature and `StripeNotConfigured` without a signing secret; both are
`StripeIntegrationError`. `claim_webhook_event` claims `stripe:event:<id>` through any
`EventClaimStore`, which `IdempotencyStore` and `FakeIdempotencyStore` satisfy, so the extra
does not pull in `dynamodb`. `webbpulse.testing.sign_stripe_payload` signs a body the way
Stripe does, for receiver tests without the network. Keys are set with `webbpulse-config`,
and a webhook signing secret never passes through Terraform.

### `logging`: a colliding `extra` key no longer raises (patch)

The standard library raises `KeyError` from `Logger.makeRecord` for an `extra` key that names a
`LogRecord` attribute (`created`, `name`, `lineno`, `process` and the rest) or is `message` or
`asctime`, which failed every run of a job that logged `extra={"created": n}`.
`configure_logging` now installs a class-level `Logger.makeRecord` override, once, that keeps
such a key as `extra_<key>` (`EXTRA_COLLISION_PREFIX`) and leaves the record's own attribute
alone. It covers loggers created before configuration, and non-colliding keys are unchanged.

## 0.59.0

### `ratelimit`: a metric when the limiter fails open (minor)

A failed `check` or `clear` still logs its WARNING unchanged and now also emits one
`RateLimitFailedOpen` count through `webbpulse.metrics`, in the `WebbPulse/RateLimit`
namespace, dimensioned by `LimitClass` (the limiter's `namespace`) and `Operation` (`check`
or `clear`). `RateLimiter` takes `metrics_namespace=` and `metrics_enabled=`; left unset,
emission is gated on `metrics_enabled_from_env()`. A failing emitter is swallowed, so fail
open never raises into the request. No alarm is added.

## 0.58.0

### `testing`: a guard that rejects non-primary keys the way DynamoDB does (minor)

moto 5 checks a `GetItem`, `UpdateItem` or `DeleteItem` key against the key attributes of
the table and of its indexes, so a key carrying a GSI attribute beside the primary key
passes there and fails in DynamoDB with `ValidationException: The provided key element does
not match the schema`. `enforce_primary_keys()` is a context manager that raises that same
`ClientError` from a botocore handler, and `primary_keys_only` is its fixture. It covers
`GetItem`, `UpdateItem`, `DeleteItem`, `BatchGetItem`, the deletes of `BatchWriteItem`, and
every keyed entry of `TransactGetItems` and `TransactWriteItems`, whether the call comes from
a `Repository`, a boto3 `Table` or a bare client. Each yields the `CheckedKey` of every key
it checked. It is opt in; the recommended adoption is an autouse fixture in a product's
`conftest.py` that requests `primary_keys_only`. The package's own suite now runs under it.

## 0.57.0

### `identity`: revoking an authorized OAuth client (minor, behaviour change)

`OAuthServerService.revoke_authorization(user_id, client_id, tenant_id="")` deletes the
user's consents to that client (every tenant's, or one tenant's) and revokes the refresh
families started for each tenant whose grant went, plus any pre-binding family once the
user holds no grant to the client at all. It answers an `AuthorizationRevocation` naming the
deleted consents and how many refresh records changed.

**Behaviour change:** `refresh()` now requires a consent for the user and the presented
`client_id`. With none, the rotated family is revoked and the refresh answers
`invalid_grant`, so deleting a consent is what ends a client's access. Before this, a refresh
with no matching consent minted a token with an empty tenant claim. A deployment with live
refresh families whose consent row is missing must backfill those rows before upgrading, or
those clients are sent back through authorization.

**Behaviour change:** refresh families are now bound to the tenant they were issued for.
New families carry the device label `mcp:<client_id>:<tenant_id>`, and a refresh continues
only that tenant's consent: with it gone the family is revoked, rather than moving to
another tenant's grant. Families started earlier carry `mcp:<client_id>` and keep today's
lookup, any grant the user holds to the client, so nobody is signed out by the upgrade. A
family whose label names another client, or no client (a browser session), is refused.

The refresh stamps the consent through the new `ConsentStore.mark_used(consent_id,
last_used_at)`, which only updates a present row and answers whether it was there, so a
stamp racing a revocation never writes the grant back. The DynamoDB store uses an update
conditioned on the key existing; the base default is best effort. `IssuedRefresh` gains
`device`, the label its family was started under.

`record_consent` now replaces an earlier grant for the same client, tenant and resource,
keeping its `consent_id` and `granted_at`, rather than adding a row per authorization.
`ConsentRecord` gains `last_used_at`, set at consent and on every refresh.

`ConsentStore` gains concrete `list_for_client`, `delete_for_client` and `delete_for_tenant`,
built on the four abstract methods, so every implementation has them. `RefreshTokenStore`
gains `revoke_all_for_device(user_id, device)`, implemented for the in-memory and DynamoDB
stores over the existing user index, and `SessionService.revoke_device` wraps it, reporting
zero with a warning where the store cannot enumerate a user's families.

### `integrations.github`: a redirect is a failure (patch, behaviour change)

**Behaviour change:** only a 2xx is success. The client never followed redirects, but it
raised only from 400 up, so a 3xx, such as the 301 GitHub answers for a renamed
repository's old path, came back parsed as if the call had succeeded, writes included.
A 3xx now raises the new `GitHubRedirected` (a `GitHubError`) carrying `location`. Reads
were not working through a redirect before either, so nothing that worked stops working.
A caller that hands in its own `httpx.Client(follow_redirects=True)` keeps httpx following
them, and only the final answer is judged.

## 0.56.0

### `integrations.github`: a GitHub App client (minor)

A new `github` extra (`httpx`, `PyJWT[crypto]`) and module, hoisted from Standupless's
`github_api.py`. `GitHubAppClient` signs the App JWT (RS256, `iat` backdated 60 seconds,
nine minute lifetime), exchanges it for installation tokens cached per installation until
five minutes before expiry, and creates and updates check runs, creates commit statuses,
creates and updates issue comments, reads an installation (`get_app_installation`), lists
its repositories, and resolves the installation a repository belongs to.
`convert_manifest_code` finishes the App manifest flow without any App configuration and
answers the new App's credentials as `SecretStr`.
`GitHubAppSettings` and `load_github_app_settings` read the standard `GITHUB_*` keys from
the `app` secret and the environment, with every secret held as `SecretStr`. Failures map
by status to `GitHubError` subclasses, and no key or token reaches a repr, message or log.
`AppManifestConversion.app_secret_values()` maps a conversion onto those keys.

### `ops.config`: `SecretStore.set_many` (minor)

Merges several keys into the secret as one new version under the same concurrent change
guard as `set`, so a manifest conversion lands its five credentials in a single write.

## 0.55.0

### `ops`: the `webbpulse-config` console script (minor)

App configuration is moving out of terraform variables. Secrets live only in each app's
`<prefix>/app` Secrets Manager JSON secret, and private non-secret configuration in an SSM
String parameter `/<prefix>/config` holding a JSON object; terraform creates both with
`ignore_changes` on the value, and operators set values with their own AWS SSO identity.

`webbpulse-config` is that operator path, available through `uv run` in every product repo.
`secret set KEY` reads the value from a hidden prompt or stdin, so it never reaches argv or
shell history, and merges it into the secret with `put_secret_value`; `secret unset` and
`secret keys` (names only) complete it, and nothing prints a secret value. `config set`,
`config get` and `config unset` manage the parameter, parsing values as JSON when they
parse. Each write re-checks the current version before writing and retries from a fresh
read when another writer got there first, so concurrent operators cannot lose each other's
keys. Missing resources, non-object values and concurrent changes each exit with their own
code. The dev dependencies gain the `ssm` boto3 stubs.

## 0.54.0

### `e2e`: a 401 from the application is no longer read as a stale token

`is_expired_credential` treated every 401 as a credential the session could refresh its way
past. Its docstring said so outright: "A 401 always qualifies: whoever answered it, the
credential is the thing being refused." That is false for a route that authenticates a
machine token inside the function rather than at the gateway. Such a route answers a user
bearer with a 401 meaning "you are the wrong kind of principal", which no refresh can fix.

The client refreshed against it anyway, the refresh endpoint refused the refresh, and
`_refresh_locked` raised `RefreshFailed`, which is terminal. A correct product answer became
a suite error and the session was left with no credential for every case that followed. It
showed up on WebbPulse-Terraform staging as three runs routes that authenticate a runner
token in the Lambda and are declared `authorization_type = "NONE"` at the gateway:
`POST /api/v1/runs/{run_id}/artifact-uploads`, `GET /api/v1/runs/{run_id}/bundle` and
`POST /api/v1/runs/{run_id}/phase-result`. All three failed within 1.3 seconds on one xdist
worker, while the neighbouring authenticated runs routes passed.

The two cases are distinguishable by inspection, so no product-side declaration is needed.
Only `webbpulse.http.error_body` writes `error_code`, and it runs inside the function, so the
field's presence proves the application authenticated the caller and then refused on its own
terms. The gateway and its authorizers answer before the function runs and can only produce a
bare `{"message": ...}` object, an empty body or a non-JSON one. `is_expired_credential` now
asks that one question for a 401 and a 403 alike, through the new shared
`carries_error_envelope`, so the two arms cannot drift apart. A 401 carrying an `error_code`
no longer refreshes; an envelope-less 401 refreshes exactly as before, including an empty or
unreadable body, so genuine session expiry is untouched. The 403 arm additionally keeps
requiring the gateway's bare `Forbidden`, which is unchanged.

## 0.53.0

### `e2e`: the client sends form-encoded bodies

`E2EClient.request` took `json=` and nothing else, so every body it could send was a JSON one.
The package's own identity OAuth server does not accept that on the endpoints that matter:
RFC 6749 requires the token and consent endpoints to read `application/x-www-form-urlencoded`,
and the server's request reader only looks at a form body there. A product's suite therefore
could not exercise its own OAuth flow through the shared client and kept a plain httpx fixture
beside it, losing the pacing, the cookie hygiene and the access log record capture that the
shared client exists to provide.

`request` now takes a keyword-only `data` mapping alongside `json`, threaded through to httpx,
which form-encodes it and sets the content type itself. The convenience verbs forward it with
everything else they already forward, and a form request is paced, retried on a 429, retried
once after a refresh on an expired credential and recorded exactly as a JSON one is, with the
same empty cookie jar. Passing both `json` and `data` is a caller error: it raises `ValueError`
before any request goes out, since a request carries one body.

## 0.52.0

### `e2e`: the run-wide 5xx sweep honours expected-unavailable routes

0.50.0 added `pytest_e2e_expected_unavailable`, so a product can declare the routes that
answer 503 with a stable error code until an integration is configured. The per-route checks
honoured it from the start: both reachability cases and the route cut probe pass on a declared
route while it answers its declared 503. The run-wide sweep over the access log did not. It
failed on every entry with a status at or above 500, so a run whose per-route cases were all
green still went red with "requests answered 5xx" listing the 503s the excused routes had
answered. It showed up on Standupless staging as seven access log rows for
`GET /api/github/callback` and `POST /api/github/webhooks`.

`no_request_was_answered_with_a_server_error` now takes the declaration and skips an entry
whose status is 503 and whose route matches it. The lookup key is the entry's route key, split
into a method and the route template, because the request path carries the path parameter
values the request was made with while the declaration names the template. The error code is
not checked here: the access log carries no body, so that check stays with the per-route
assertions, which see the response. A 503 on an undeclared route, and any other 5xx on a
declared one, fail exactly as before with the same message. Both consumers pass the mapping
through, the `TestAccessLogHealth` method from the existing `expected_unavailable` fixture and
the xdist controller through one shared resolver, so the two scheduling modes cannot excuse
different routes.

## 0.51.0

### `e2e`: the client keeps no cookie jar

`E2EClient` wrapped a default `httpx.Client`, so every cookie an answer set was stored and
replayed on the next request that client made. The anonymous client is session scoped and it
is the one `login` posts through, so the login response's refresh cookie sat in its jar for
the rest of the run. The suite then probes `POST /api/auth/refresh` anonymously, for
reachability and for the route cut, and only `/api/auth/logout` is held back from probing.
Each of those probes therefore presented the session's refresh cookie, and the identity
router rotates the refresh token on every call it reads one from. The session's own later
refresh sent the cookie it had captured at login, which by then was spent, the rotation
detection read the replay and revoked the whole family, and every remaining case in that
xdist worker failed with `RefreshFailed`. It showed up on WebbPulse-Terraform staging as six
of them in one worker.

The client now clears the underlying jar after every attempt, the 429 retries included, so a
`Set-Cookie` never reaches a later request. Only what a caller passes as a header goes out.
The refresh material stays where the design already put it, on the `IdentitySession`, which
reads it off the login response and sends it explicitly when it refreshes. Which routes are
probed is unchanged.

## 0.50.0

### `identity`: touch tolerates the package's own read-only refusal

`DynamoApiKeyStore.touch` and `DynamoShareTokenStore.touch` are best effort by contract: they
stamp `last_used_at` on the authorization path and a failed write must never refuse a good
credential. Until now they caught only `ClientError`, which made the two environments
disagree. A domain that holds the api-keys or share-tokens table read-only, matching the IAM
grant it actually has, got an `AccessDeniedException` in AWS and that was swallowed, but locally
and under test the same write came back as `ReadOnlyTable`, a `PermissionError` that escaped
and turned `verify()` into a 500.

Both methods now swallow `ReadOnlyTable` alongside `ClientError`, logging at the same debug
level, so a read-only holder behaves the same way everywhere. Nothing else changes: a write
that is meant to land still lands, and a real failure is still only a debug line.

### `e2e`: declare routes that answer 503 until an integration is configured

A 5xx fails the reachability group and the route cut probe. Some routes answer one on
purpose: a webhook receiver whose upstream app does not exist yet answers 503 rather than 200
or 404, so the sender queues the delivery and retries it once the app is created. Until now
the only way to keep such a route green was to weaken the 5xx bar for every route.

The new optional `pytest_e2e_expected_unavailable(env)` hook returns a mapping keyed exactly
like the `pytest_e2e_uncovered_routes` allowlist, of `(method, path)` to
`"ERROR_CODE: reason"`. Both reachability cases and the route cut probe consult it. A
declared route passes only while it answers a 503 whose error envelope carries that exact
`error_code`; any other status, including a 200, and a 503 carrying a different code fail as
a stale entry naming the route to remove. The declaration therefore retires itself once the
integration is configured rather than excusing a real outage forever. A route not named there
behaves exactly as before, and any other 5xx still fails. A value that does not parse fails
the run with a message naming the entry, rather than reading as no declaration.

`RouteProbe` now carries the `error_code` its response envelope held, because the response
itself is not kept and the route cut probe judges a declared route on the code as well as the
status. The new `expected_unavailable` session fixture exposes the parsed mapping.

## 0.49.0

### `e2e`: sessions refresh their access token

`IdentitySession` logged in once and carried that access token for the whole run. The
identity access token's TTL is ten minutes by default and a full suite runs well past it on
one worker, so every call after the tenth minute was answered `{"message": "Forbidden"}` by
the gateway authorizer or 401 by the app. That included the fixtures that create the
resources a case then asserts on, so the failures read as product bugs in whichever cases
happened to run late.

The session now owns the token rather than the client. `user_session.client` asks it for a
credential on every request, and it refreshes through `DEFAULT_REFRESH_PATH` when the current
token is within `refresh_skew` seconds of the `exp` it declares, 60 by default. The `exp` is
read by decoding the payload without verification, the same way `decode_claims` reads the
rest; a token carrying no readable `exp` falls back to `access_token_ttl` measured from when
it was issued. Refresh is lazy, so a run that finishes inside the TTL makes no extra calls.

A refusal the expiry check did not predict is recovered from too. A 401, or a 403 whose body
is the gateway's bare `{"message": "Forbidden"}` with no `error_code`, refreshes once and
retries the request once, and the second answer is surfaced as it is. A product 403 carries
an `error_code` in the shared error envelope and is not retried: it means authenticated and
not permitted, and retrying it would double every permission assertion in the suite and
report the same refusal a call later.

The refresh endpoint rotates the refresh token, so the body and the cookies it answers with
replace what the session held, mirroring what `login` stores. Keeping the spent one would
present it again on the next refresh, which the rotation detection reads as a replay and
answers by revoking the family. A refresh that is itself refused raises the new
`RefreshFailed` naming the session's user, rather than surfacing a generic 401 from a route
nobody asked about.

The refresh is guarded by a lock, so concurrent callers refresh once between them and none
loses the rotated token to another. Ephemeral and durable users share the path, both arriving
through `login`. A `with_token` clone carries no token source, because asking for one specific
token means that token, which is what the minted-token cases assert on.

### `e2e`: ephemeral users on the reserved domain and EmailStr

The plugin mints each run's login user on `e2e.invalid`, the domain RFC 2606 reserves so a
product's new-account mail can never reach a real inbox. `email-validator`, which Pydantic's
`EmailStr` uses, refuses special-use domains outright, and no option re-admits this one:
`test_environment=True` exempts `.test` alone and `globally_deliverable=False` does not touch
the special-use check at all. A product whose persisted user record model annotates the
address `EmailStr` therefore answers 500 on `POST /api/auth/e2e/users`, and every ephemeral
fixture then errors in a way that reads like a product bug rather than a model annotation.

The shared path is not itself affected and is unchanged: the identity route takes a raw JSON
body and `create_ephemeral_user` only lower cases and strips, so nothing in `webbpulse`
validates the address against the RFCs. The reserved domain stays as it is, because being
undeliverable is the point.

What changed is the failure report. `create_ephemeral_user` already raised with the status
and a bounded body excerpt; it now appends a one-line hint naming `EmailStr` and the reserved
domain, offered only on a 500, for an address on that domain or a body that mentions email
validation, and withheld on every other status so a gateway or throttling failure on the same
address is not given a misleading cause.
`email_validation_hint` and `RESERVED_EMAIL_DOMAIN` are importable from
`webbpulse.e2e.ephemeral`. A successful creation is untouched. The gotcha and the
request-schema-only pattern are written up in `docs/e2e.md`, and the `users` record contract
in `docs/identity-data-model.md` carries the same line.

### `http`: exception groups no longer take down the worker

`create_app` now installs `ExceptionGroupMiddleware` on every application it builds, always
and with no flag. Starlette's `BaseHTTPMiddleware` runs the application inside an `anyio`
task group, and a task group raises a `BaseExceptionGroup`. Starlette collapses a group
holding one leaf, but a group with several leaves, or one nested inside another group,
escapes. Handlers are registered against the plain exception type and a group is not a
subclass of its leaves, so nothing matched.

A group whose leaves are all `Exception` is an `ExceptionGroup`, which is an `Exception`, so
the catch-all handler rendered a flat 500 and discarded the handler its leaf deserved. A
group holding a cancellation beside a fault is a `BaseExceptionGroup`, which is not an
`Exception`, so nothing matched it and it reached uvicorn. Under the Lambda Web Adapter that
kills the worker, which takes every other in-flight request in that execution environment
with it and makes the gateway report `INTEGRATION_FAILURE` on unrelated paths.

The middleware unwraps to the leaves, reports the first that is not a cancellation, and
routes it through the application's registered handlers, falling back to the standard 500
envelope with the request id and the CORS headers `CORSMiddleware` would have added. A group
of only cancellations is re-raised untouched, and a response that has already started logs
and re-raises the leaf rather than sending a second response. `guard_exception_groups` is
exported for an application assembled without `create_app`. The guard sits beneath
`ServerErrorMiddleware`, leaving that layer on top so the OpenTelemetry instrumentor still
instruments a stack guarded before `instrument_fastapi` ran, as `build_domain_app` does.
Products carrying their own `BaseExceptionGroup` guard can drop it.

## 0.48.0

### `e2e`: run-wide access log checks read the gateway fields correctly

Two of the four shapes `TestAccessLogHealth` swept for in 0.47.0 were built on a wrong
reading of the HTTP API access log fields, and both failed every real suite.

`$context.integrationStatus` is the status AWS Lambda returned for the invocation, not the
status the function returned. For a Lambda proxy integration it is 200 whenever the function
ran, so a product 401, 403, 404 or 422 all log it as 200, and a gateway-side refusal that
never invoked anything logs `-`. The check that failed a 401 or 403 whose `integrationStatus`
was 200 therefore had it exactly backwards: 200 is the proof the product answered. It is
removed rather than inverted, and not replaced by a variant keyed on `authorizerError` or
`errorType`, because a run-wide "the authorizer refused something" check cannot be sound:
the suite's own route probes and every negative auth case are refused on purpose, and the
run has no way to tell an expected refusal from an unexpected one. The function's own status
is `$context.integration.status`, which the `platform-modules` `http-api` default access log
format does not emit.

`no_integration_reported_an_error` now reads `integrationErrorMessage` alone. It used to
prefer `$context.error.message`, which is an API Gateway error message populated on every
gateway-side refusal, including the authorizer refusing the unauthenticated probes the suite
sends deliberately. On a 1232-entry CarModPicker staging run `integrationErrorMessage` was
`-` on every entry while `errorMessage` was set on each refusal.

`AccessLogEntry` gains `authorizer_error`, `error_type` and an `integration_invoked`
property, true when `integrationStatus` parsed to a non-zero value or an integration latency
was recorded. The diagnostic line a failing check prints now says `invoked=yes|no` and names
the authorizer error where there is one, instead of printing an `integrationStatus` that is
200 for every invocation whatever the function answered.

Step-up re-authentication now takes a passkey as well as a TOTP or recovery code, for a
product that wants a confirm button gated on a fresh WebAuthn gesture rather than a code
typed out of an app.

`POST {prefix}/step-up/passkey/options` is the new route, bearer authenticated and rate
limited like the passkey login options route. It answers the same `{challenge_id, publicKey}`
shape, but the challenge is scoped: `allowCredentials` is the subject's own registered
passkeys and `userVerification` is `required`, so a discoverable credential belonging to
somebody else cannot answer it. It is deliberately not gated on `passkeys_passwordless`,
which decides whether a passkey is a way *into* an account and says nothing about
re-authenticating inside one. A subject with no passkey gets `PASSKEY_NONE_REGISTERED` as a
404, an honest answer because the caller is asking about their own account, and a deployment
with passkeys off keeps the existing `PASSKEYS_DISABLED` 501.

`POST {prefix}/step-up` keeps taking `{"code": "..."}` unchanged and now also takes
`{"challenge_id": "...", "credential": {...}}`. The assertion must answer a step-up challenge
minted for this subject, present a credential this subject owns, and report user
verification; each of the three is refused with the envelope the passkey login verify route
already uses. A body carrying neither field, or both, is the existing 422 rather than a
silent preference for one factor. Success is byte for byte the code path's body, with `amr`
`["pwd", "swk"]` plus `mfa`, a fresh `auth_time`, no new refresh family and no cookie.

Behind them, `PasskeyService.begin_step_up` and `finish_step_up`, `IdentityFlows`
`begin_passkey_step_up` and `step_up_with_passkey`, and a third `step_up` value on the
`webauthn-challenges` table's `purpose` attribute, which keeps the three ceremonies apart so
a login challenge can never be spent as a re-authentication. `IdentityFlows.step_up` is
unchanged, and `STEP_UP_PASSKEY_OPTIONS_PATH` is exported from `webbpulse.identity`.
Five gaps `webbpulse.composition` and its isolation check hit on the first product to
migrate onto them. All five are source-compatible: every default is the behaviour that
shipped, so an adopter changing nothing sees no change.

- `domain_entrypoint` takes a `configure_logging` callable, given this domain's service
  name, defaulting to the package's own. A product whose log format is not the package's
  now passes its own and keeps `settings`, instead of passing `settings=None` and redoing
  logging, tracing and the secrets check inside `check` to keep the documented order.
- `entrypoint_imports` defaults `package_root` to `"app.domains."`, the default
  `assert_entrypoint_isolation` already had and the docs already implied.
- `entrypoint_imports` and `assert_entrypoint_isolation` take `allowed_foreign`, the
  exception list for a foreign module every domain legitimately imports, such as the
  identity glue a product's shared local authorizer is built from. A collection applies to
  every domain and a mapping applies per domain; anything outside it is refused as before.
  A listed module covers its own submodules, and the packages between it and `package_root`
  are allowed exactly, since Python cannot import a submodule without its parents. Naming
  one module of a domain never opens the rest of it.
- `Domain` gains `metadata`, a mapping the builder never reads, for product facts such as a
  `seeds` flag. `extra` is documented as `create_app` keyword arguments and nothing else,
  since it is forwarded verbatim.
- `docs/composition.md` gains a migration section on the fields a migrating product must
  set explicitly, `router_prefix` and `service_name_template`, whose package defaults
  silently unprefix a product's routes and rename its logged service.

The tenant-facing half of `webbpulse.identity.api_keys` and `webbpulse.identity.share_tokens`,
so a multi-tenant product can list, cap and revoke its own credentials without a table beside
the package's. Everything here is additive: every new field is optional with a default, every
new store method is concrete on the base class, and no existing caller changes.

A share token now names a target. `ShareTarget` is a type and an id, stored flat as
`target_type`, `target_id` and a `target_key` of `"<type>#<id>"`, and `record.target` reads it
back. `list_for_target` and `revoke_all_for_target` answer "every link onto this issue" and
"revoke everything pointing at this view" through the new `tenant_id-target_key-index` GSI,
hash `tenant_id` and range `target_key`, which is one query on an exact key rather than a
tenant read filtered afterwards. That distinction is the point: a filtered listing fetches
rows for targets the caller may not be allowed to see, and a product whose authorization rule
is "never fetch an invisible project's links" cannot use one. The index name and keys are a
contract with `platform-modules/aws//modules/identity`, which is adding the same index. The
attribute is sparse, so a token minted with no target stays out of the index and resolves
exactly as before. Never a scan.

An API key record gained `key_id`, `kind`, `created_by` and `metadata`. `key_id` is a revoke
handle that is not the hash, allocated by `mint` and spent by `revoke_api_key_by_id`, so a
settings page revokes by a name in a URL rather than by a value one hash away from the
credential. `kind` is free-form and defaults to `"user"`; `created_by` records who minted a
key whose subject is not a person, and is `None` rather than `""` when unrecorded; `metadata`
round-trips through the store untouched. `count_for_tenant` is the per-create cap check, and
`DynamoApiKeyStore` answers it with a paginated `Select="COUNT"` query on
`tenant_id-created_at-index` that counts index entries server side and returns no rows at all.

Records written before any of this load unchanged. A row with no `key_id` comes back with an
empty one and `revoke_handle` falls back to the hash, which `revoke_by_id` also accepts, so an
old key stays revocable by the same call as a new one; nothing is backfilled, so a listing
renders an id for a new key and a hash for an old one. A missing `kind` defaults, a missing
creator is `None`, and missing metadata is an empty mapping.

`webbpulse.testing` gained `assert_api_key_store_contract` and
`assert_share_token_store_contract`, which hold a product's own store implementation to all of
the above from one test, in the shape `assert_users_repository_contract` already had.

Standupless deletes `backend/app/common/db/dynamo/share_links.py` and the
`WorkspaceApiKeyStore` half of `api_keys.py` once it adopts. `ws_target-index` becomes
`tenant_id-target_key-index`, `list_for_target` and `list_for_targets` map straight across,
`project_id` and `title` move into `capability`, `new_key_id` becomes `new_api_key_id`,
`ApiKeyRepository.revoke(workspace_id, key_id)` becomes `revoke_api_key_by_id`, and
`count_for_workspace` becomes `count_for_tenant`. The `svc#<workspace_id>` service subject and
the 25-key cap stay the product's own: the package stores the subject a product hands it and
counts rows, and neither the prefix nor the number is the package's to choose. The package's
count includes revoked rows, so a product capping only live keys subtracts them itself.

## 0.47.0

Two whole-run checks in `webbpulse.e2e`, from the Standupless test hardening build, plus the
collection fix that build needed locally.

`TestAccessLogHealth` sweeps the gateway's own access log for this run and fails on four
shapes a per-case assertion cannot see: any 5xx, any 401 or 403 whose `integrationStatus` is
200, any non-`OPTIONS` request that matched no route key, and any integration error message.
The middle one is the one that matters most: a rejection the function never saw is the
authorizer or the gate refusing, and from outside it reads exactly like a product permission
check. The error message is read through `log_field`, so the literal `-` the gateway renders
for an unset context variable is not reported as an error on every healthy request. The
group is guarded by `test_the_access_log_carries_this_runs_requests`, which fails when
nothing correlated, because an empty sweep is what a wrong log group produces and the four
checks below would all pass on it. It skips where `E2E_ACCESS_LOG_GROUP` is unset.

`TestRouteCoverage` asks the inverse of every other group: which served operations nothing
exercised. Concrete request paths are matched back to templated routes by specificity, the
way API Gateway matches them, so `/api/issues/7/comments` is credited to
`/api/issues/{issue_id}/comments` rather than to `/api/issues/{issue_id}`. Products supply
only their allowlist, through the new `pytest_e2e_uncovered_routes` hook; the matching, the
staleness check and the empty-reason check are the package's. An entry naming a route the
deployment no longer serves fails as stale, so an allowlist cannot outlive the gap it
excuses. Both groups read the run through the new `suite_requests` fixture, which is the
shared record every client already appends to, so no case has to register itself.

Both whole-run groups are gathered so the measurement is genuinely whole-run in both
scheduling modes. Session fixtures under xdist are per worker, so a group scheduled onto a
worker sees only that worker's requests, and `--dist loadgroup` was free to put it anywhere:
`test_every_served_route_was_exercised_or_is_allowlisted` would have failed on staging as
soon as a product picked the release up, reporting every route the other workers exercised as
uncovered. A serial run had no ordering guarantee either, since a product test file that
sorts after `test_shared.py` ran after coverage was measured.

Serially, the plugin now orders both groups after every other case during collection, health
before coverage, and they stay ordinary tests. Under xdist they skip on the worker with a
reason naming the controller, each worker writes its own requests to a JSON file at
`pytest_sessionfinish` under a directory keyed on `E2E_RUN_ID` and the worker id, and the
controller reads every file once the workers have finished, runs the same checks over the
union, prints the verdicts in the terminal summary and sets the exit status to tests-failed
on any failure, so a controller-side finding turns the job red although every individual test
passed. The run directory is removed afterwards, and the access log half is skipped where
`E2E_ACCESS_LOG_GROUP` is unset exactly as the fixture skips it. Both paths call the same
check functions in the new `webbpulse.e2e.runwide`, one per check returning a failure message
or None, so the two modes cannot drift.

`RequestRecord.path` now records the path alone, through the new
`webbpulse.e2e.client.recorded_path`. A caller that inlines a query string rather than passing
`params=` would otherwise have its request matched against no served template and reported as
a request to a route the deployment does not serve, rather than as coverage of the one it
reached.

A shell with no `E2E_*` set now collects and skips instead of erroring. `pytest_generate_tests`
and `e2e_env` both went through `E2EEnvironment.from_environ()`, which raises, so any
`pytest` or `--collect-only` over a product's whole tree died at collection naming variables
the run never needed, and each product was working around it locally. `environment_for_collection()`
returns None for a wholly unset shell and the suite parametrises a skipped placeholder. A
partially configured shell still raises, because that is a wiring mistake and skipping past
one is how a suite goes green against nothing.

## 0.46.0

Two gaps in the `webbpulse.e2e` plugin found while adopting it in the Terraform runner.

`ephemeral_user_attributes` is a new session-scoped fixture yielding the attributes
`ephemeral_user` creates this run's login user with, an empty mapping by default. A product
that grants write scopes only to an admin or a verified row previously had to override the
whole `ephemeral_user` fixture to pass one argument, and so reimplemented the create call,
the worker-id suffix and the delete-failure warning alongside it. Overriding the new fixture
alone is now enough, and the mapping is copied into the request body, so a session-scoped
mapping cannot be mutated through it. The default is empty, so no existing caller changes.

The shared browser sign-in case reads the signed-in marker through `.first`. A SPA header
carrying both a brand link and a nav link to the same route resolves the marker to two
elements, and Playwright's strict mode raises on a multiple-match `is_visible`, which failed
the case against an app that was working. Nothing is weakened: one visible match is what the
assertion always meant, and the two `count() == 0` assertions after signing out are
unchanged, so a session the app never cleared still fails.

## 0.45.0

Two generic helpers the Standupless and Terraform-runner builds were each keeping a local
copy of.

`Repository(..., read_only=True)` in `webbpulse.dynamodb` makes every write raise the new
`ReadOnlyTable`, a `PermissionError` that is deliberately not a `DynamoError`, so a
broad data-layer handler cannot swallow it. It mirrors a
function whose IAM policy grants only reads on a table, so a route that writes where it
holds no grant fails a unit test instead of returning an AccessDenied in staging. The
refusal names the table and the method and appends the caller's `read_only_hint`, so the
message can point at the registry entry and the Terraform grant that have to move together.
The guarded names are exported as `WRITE_METHODS`, and the guard is installed on
`Repository` itself, so a product subclass inherits it. A test classifies every public
method on the class as a read or a write, so a new write method cannot be added without
being guarded. The refusal happens before the table resource is resolved, so no credentials
are needed to refuse. The flag is opt in and defaults to `False`, so no existing caller
changes.

This replaces Standupless's local `ReadOnlyRepository` and `ReadOnlyTable` in
`backend/app/common/db/dynamo/base.py` with zero behaviour change. Delete the local
`ReadOnlyTable`, `WRITE_METHODS`, `ReadOnlyRepository` and `_refusing`, import
`ReadOnlyTable` from `webbpulse.dynamodb`, and have `_package_repository` pass
`read_only=read_only` with the product's existing sentence as `read_only_hint` rather than
choosing a class. The local guard list and the package's are the same thirteen methods.

`Redactor` in `webbpulse.logging` masks registered secret values in text before it is
emitted, for a process that streams output it does not control. Registration is longest
first, so a secret containing a shorter registered one is masked whole; empty values and
anything shorter than `MIN_REDACTABLE_LENGTH` (4) are ignored. `webbpulse.logging` imports
nothing beyond the standard library, now held by test, so a runner that wants only this
pays no import cost for the rest of the package.

`configure_logging` already took `stream=` as of 0.8.0, so the stdout-to-stderr redirection
both products wrap locally needs no package change.

`webbpulse.testing.create_table` now takes the raw `CreateTable` pieces a table needs beyond
a hash key, a range key and a TTL: `attribute_definitions`, `global_secondary_indexes`,
`stream_specification`, and `request` for a whole keyword mapping, such as the one
`webbpulse.identity.storage.TableSpec.create_table_request` builds. Keys in `request` win
over the ones the helper builds and `TableName` is always the `name` argument, so a product
whose tables carry indexes or streams creates them through the helper and still gets the
waiting and the TTL, which `CreateTable` never covers. The existing keyword-only signature is
unchanged.

`webbpulse.testing.dynamodb_reset_hooks` is a new overridable fixture yielding the callables
`dynamodb_resource` runs on setup and teardown. The package's own `reset_resource_cache`
always runs first and is not in the list, which is empty by default. A product that memoises
its own boto3 resource returns its reset from an override in its `conftest.py` and deletes
the wrapper fixture it needed before, and everything depending on `dynamodb_resource` picks
the override up.

Tenant-scoped API keys and share tokens, the two credential gaps the Standupless M6 build
had rebuilt product-side.

`webbpulse.identity.api_keys`: the `api-keys` spec gains a `tenant_id` attribute and the
`tenant_id-created_at-index` GSI, `ApiKeyStore` gains concrete `list_for_tenant` and
`revoke_all_for_tenant` (default empty, never a scan), and `verify_for_tenant`, exported as
`verify_api_key_for_tenant`, refuses a key presented against another tenant with `None`. In
`scopes`, `claims_or_api_key(tenant=...)`, `require_tenant`, `claims_tenant` and
`tenant_matches` enforce the binding on a route; a mismatch is a 401, not a 403, so it never
confirms that a tenant exists. Session JWTs carry no tenant and count as unbound.

`webbpulse.identity.share_tokens` is a third credential kind: a `wps_` bearer with 256 bits
of entropy, stored as its SHA-256, whose authority is one opaque `capability` mapping.
`mint_share_token`, `verify_share_token`, `revoke_share_token`, `claims_or_credential` (JWT,
then API key, then share token) and `share_token_capability` ship with in-memory and
DynamoDB stores. A share carries no `scope`, so `require_scopes` refuses it and a route opts
in through `share_token_capability`.

The `share-tokens` table is ahead of the identity terraform module; `docs/identity.md`
holds the exact table contract and the Standupless migration.

`webbpulse.composition` is the layer above `create_app` that three products each kept a
near-identical copy of. It adds `Domain` and `DomainRegistry` for the descriptor a product
declares, `build_domain_app` for the one builder both composition roots go through,
`domain_entrypoint` returning the `(build_app, main)` pair a per-domain `entrypoint.py`
binds, plus `configure_logging`, `configure_tracing`, `check_secrets`, `local_authorizer`,
`RepositoryScope` and `scope_for`. `webbpulse.testing` gains `assert_entrypoint_isolation`
and `entrypoint_imports`, the subprocess check both products test today, parameterised by
the registry.

Three choices are load-bearing. `Domain.load_routers` is a callable, not a list of routers,
because importing the registry must import no domain package and that lazy import is what
keeps one domain's image free of the others' code. `configure_tracing` sits behind
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, because with that unset the exporter falls back to
this region's X-Ray endpoint and a function with no X-Ray grant then retries a 403 on every
export for the life of the process, in silence. `configure` hooks run before the routers
and `after_routers` after, so product middleware sits inside the CORS and request id
middleware while anything needing the finished route table still sees it.

`Domain.tables`, `read_tables` and `bundle_for` are not folded in: they resolve through a
product's own registry and bundle type, so they stay in the product and read `scope_for`.

### Migration for adopters

Before and after for a `wiring.py`, an `entrypoint.py` and the isolation test are in
[composition.md](docs/composition.md#migration-for-adopters), with what each of the three
products keeps locally. The Dockerfile CMD does not change.

The DynamoDB glue three products were hand-writing to mount `webbpulse.identity` is in the
package: a product's glue is now its `claims_for` override and its table prefix.
`webbpulse.identity.dynamo_stores(prefix, *, region_name=None, endpoint_url=None)` builds the
`IdentityStores` from the package's own table constants, `dynamo_login_attempts` the lockout
store, and `build_dynamo_router(settings, hooks, *, prefix=None, ...)` is
`build_identity_router` with those stores and the signing client built for you; every other
argument passes through and `stores`, `attempts` and `kms_client` override what would be built.
Neither factory makes an AWS call at import.

`webbpulse.identity.users` holds the shared account row, `User`, and `DynamoUsersRepository`,
generic over the model so a product with extra fields passes a subclass. `update` aliases every
attribute name and rewrites `email_lower` whenever `email` is set. `users_repository` accepts
either `prefix` or `table_name`, and both is a `ValueError`. `User.email` is a plain `str`, not
`EmailStr`, so `email-validator` stays out of every Lambda.

`DynamoUsersHooks(BaseIdentityHooks)` implements every hook over that repository except
`claims_for`, with `ACCOUNT_DISABLED` and `EMAIL_NOT_VERIFIED` behind one `REFUSAL_MESSAGE`.
`create_identity_tables(client, prefix="", *, skip_existing=True, include_users=True)` creates
every identity table and applies each TTL, for a local stack or a test suite. `webbpulse.testing`
gains the `identity_tables` fixture and `assert_users_repository_contract(repository)`.

Nothing here changes behaviour. The before-and-after for `package_glue.py`, `identity_hooks.py`
and `users.py` is in [Identity standard: the data model](https://standupless.dev/w/webbpulse/documents/01M9CKDEZ96RA060SRBH3WVW9Z) section 4.5.
## 0.44.0

Three gaps the Standupless M5 build found on 0.43.0: an HKDF the products were hand-rolling,
the stream sequence number a consumer dedupes on, and a mail outage answering 500.

`webbpulse.security.derive_key(master, info, length=32, *, salt=b"")` is HKDF-SHA256 to
RFC 5869, extract then expand, and it is now the one HKDF in the package: the identity TOTP
cipher's `SecretMasterKeyCipher._derive` was calling `cryptography`'s HKDF and now composes
the same primitive, which is byte for byte what it produced before, so no sealed seed needs
rewrapping. One stored secret becomes a key per purpose, because two `info` strings under one
master give independent keys and leaking one says nothing about another or about the master.
`info` is text rather than bytes because it is a context label and not key material, and the
advice is to version it and include everything the key is scoped to in a fixed order, so two
scopes can never render the same string. The default salt is empty, which is the RFC's own
zero-filled default and is what makes a key that must be re-derived on every request
reproducible; a random salt stored beside the ciphertext belongs to a fresh derivation, as
sealing a secret is. Over 255 times the hash length raises rather than wrapping the block
counter and silently repeating the output, and a negative length raises rather than being an
empty key.

`extract_key` and `expand_key` are public as well, which is the part that matters for
adoption. A product whose master key is already high-entropy random commonly hashed it and
expanded from that with no extract step, and those keys are in production: `derive_key` does
**not** reproduce them, because the extract step changes the output. `expand_key(sha256(
master).digest(), info, length)` does, exactly, so an existing derivation swaps to
`expand_key` with no key rotation and anything new starts on `derive_key`.

`webbpulse.events.record_sequence(record)` reads a DynamoDB Streams record's
`dynamodb.SequenceNumber`, which is what a consumer orders and dedupes on and which every
consumer was otherwise reading by hand. An event source mapping retries a whole batch, so a
handler sees a record it has already applied and skips it by storing the highest sequence
applied per item. The value comes back as an `int` rather than the decimal string the record
carries, because one far exceeds 64 bits: `int` is arbitrary precision so the comparison is
exact, while string comparison orders `"100"` before `"99"` and a float loses the low digits.
Ordering holds within one partition key only. A record with no sequence number, an SQS one
for instance, raises `ValueError` rather than reporting zero, which would replay everything
already applied.

An identity send that the provider refuses on a path that reports failures, which is
`request_password_reset` and the deliberate `request_verification` resend, now answers **503
with `EMAIL_UNAVAILABLE`** instead of surfacing `EmailSendFailed` as a 500. A mail provider
being down is retryable and is not the service being broken, and the two statuses tell a
client different things about whether to try again. The refusal is built from nothing but the
failure: its message is the fixed `EMAIL_UNAVAILABLE_MESSAGE`, naming neither the address
asked about nor the provider's reason, so the body is identical for every account and a
caller reads no account's existence out of an outage. The provider's reason stays in the log.
Every other send is unchanged and still best effort, so a registration or a password change
still succeeds when its notice cannot be delivered.

## 0.43.0

Five gaps the Standupless M3 build found on 0.42.0: a REMOVE update, stream source
discrimination, the upload allow list, a list envelope under an API's own plural key, and the
events path variable the platform module has been emitting all along.

`Repository.remove_attributes(key, names)` is the counterpart to `set_attributes` and what a
sparse global secondary index needs. Such an index holds only the items carrying its key
attribute, so an item leaves one by having that attribute deleted; setting it to null or to an
empty string keeps the item in the index and in every query that reads it, which is how an
"unread" index ends up never emptying. Aliasing follows `set_attributes` in its own `#rm{index}`
namespace, so a conditional removal cannot collide with the `#n{index}` placeholders boto3 mints
for an `Attr` condition. Removing an attribute the item does not carry is a no-op to DynamoDB and
so idempotent, an empty sequence returns `None` rather than sending an empty `UpdateExpression`,
a repeated name is sent once because DynamoDB refuses an expression naming one path twice, and a
failing condition raises `ConditionFailed` the way every other conditional write does.

`webbpulse.events.source_table(record)` reads the table name out of a DynamoDB Streams record's
`eventSourceARN`, so a consumer behind two streams tells them apart without hand parsing. The
name comes back as the stream carries it, which is the physical name and still prefixed, so the
comparison to write is against `table_name("issues")` rather than against `"issues"`. A record
with no source ARN, or one that is not a DynamoDB stream ARN, raises `ValueError`: a record that
cannot be placed would otherwise be routed to whichever handler happened to be first.

`webbpulse.storage` gains `UPLOAD_CONTENT_TYPES`, `is_allowed_upload` and `disposition_for`,
which every product taking an upload was about to rewrite. The allow list covers the common
image types, PDF, plain text, CSV, JSON, zip and the six Office types in both the legacy and the
OOXML spellings, since a browser sends whichever one the source application stamped on the file.
What is absent is the point: `text/html`, because an HTML attachment served from the
application's own origin is stored cross-site scripting and no downstream check makes it safe,
and `application/octet-stream`, because it is what a browser sends when it recognises nothing, so
admitting it admits everything. The check belongs before the signing rather than after the object
lands, since the type goes into the signature and refusing it there is what keeps the object from
existing at all. `disposition_for(content_type, filename)` answers `inline` for the handful of
types a browser displays natively and `attachment` for everything else, which makes an
unrecognised type safe by default because a downloaded file is inert while an inline one renders
in the application's origin; `image/svg+xml` is an allowed upload and never an inline one,
because an SVG is scripted markup. The filename is quoted per RFC 6266, with the quotes inside it
escaped so a name cannot close the parameter and inject another, and a name that is not ASCII is
sent twice, a transliterated `filename` and the RFC 5987 `filename*` carrying the real UTF-8
name. Any directory separator and any control character is stripped, since the filename is a
display name and a header value, never a path.

`webbpulse.http.cursor_page(item_type, items_key)` builds a `CursorPage` whose items render
under an API's own plural key, `{"issues": [...]}` rather than `{"items": [...]}`, which is a
house style a product otherwise keeps by hand-rolling the envelope and losing `from_page`,
`has_more` and the cursor with it. The result is a real subclass of `CursorPage[ItemT]`, so only
the wire name moves: the field is still `items` in Python, `page.items` reads the same whichever
model a route returns, and a helper written against `CursorPage` keeps working. It is an alias
rather than a renamed field, which is what keeps `items` working for every existing caller, and
`CursorPage` itself is unchanged on the wire. `serialize_by_alias` makes a response render under
the plural key without a route remembering `by_alias=True`, and FastAPI reads the alias for the
OpenAPI document too, so the schema and the body agree. Models are cached per item type, key and
name, because two structurally identical models sharing a name collide in the OpenAPI document
and come out as `IssuesPage` and `IssuesPage1`.

`events_path()` now reads `APP_EVENTS_PATH` between `IDENTITY_EVENTS_PATH` and
`AWS_LWA_PASS_THROUGH_PATH`. The `lambda-function` module has been emitting one `events_path`
input as both `AWS_LWA_PASS_THROUGH_PATH`, for the adapter, and `APP_EVENTS_PATH`, for the
application, precisely so the two cannot drift apart, and this side was reading only the
adapter's half. Both come from the one input, so they agree whichever is consulted first.

## 0.42.0

Three gaps the Standupless build hit on 0.41.0, filled in the DynamoDB repository, plus a
presigned S3 GET.

`Repository.put`, `update` and `delete` now raise `ConditionFailed` when a condition
expression does not hold, instead of letting a botocore `ClientError` out. The type, its
docs and its 409 mapping through `install_dynamodb_error_handlers` already existed and
nothing ever raised them, so a lost uniqueness race surfaced as an opaque 500 and each
product wrote the same `except ClientError` decode around every conditional write. Only
`ConditionalCheckFailedException` is translated; every other error code is re-raised
untouched, so a throttle or an access denial stays a fault rather than becoming a conflict,
and the original `ClientError` remains on `__cause__`. This changes behaviour for a caller
that caught `ClientError` around a `Repository` conditional write; the identity and rate
limiter stores that did so moved with it.

`Repository.set_attributes(key, attributes)` applies a partial update, aliasing every
attribute name against DynamoDB's reserved words. The aliases use a `#set{index}` namespace
rather than `#n{index}`, which collides with the placeholders boto3 mints for an `Attr`
condition from its own `#n0` counter: the name maps merge into one request, the later
definition wins, and the update silently writes to the attribute the condition named.

`Repository.get_many(ids)` batch-reads a table keyed on one attribute and returns the items
keyed by that id, adding the de-duplication `BatchGetItem` requires and the pairing back to
the requesting id an unordered batch response needs. Misses are omitted, the way `get`
answers `None`.

`webbpulse.storage` gains `presigned_get`, the reading half of `presigned_put`, so a private
bucket stays private and a browser fetches an object directly rather than through a Lambda
that would buffer the bytes and pay for the time. It takes the same shape and client handling
as the upload: bucket, key, `expires_in` defaulting to `DEFAULT_EXPIRES_IN` and capped at
SigV4's `MAX_EXPIRES_IN`, an injectable client, and a region and endpoint for the client
cached per pair. It returns a frozen `PresignedDownload` carrying `url`, `bucket`, `key` and
`expires_in`. The upload bounds a PUT with a signed content type and content length; the GET
equivalents are the response header overrides, so the optional `response_content_type` and
`response_content_disposition` go into the signature as `ResponseContentType` and
`ResponseContentDisposition`, and S3 returns them with the object while a holder of the URL
cannot change them. Omit one and S3 serves the stored metadata. Validation mirrors the upload
path and runs before any signing, so an empty bucket or key, an `expires_in` outside the
range, or either override passed as an empty string is a `ValueError` rather than a URL S3
rejects. The URL is a bearer credential for one key until it expires, which the docs say
plainly. `webbpulse.testing.FakePresigner` covers it unchanged.

## 0.41.0

Five feature sets landed together: DynamoDB counters and idempotency, S3 presigned uploads,
API keys with scope enforcement, the producing side of events with signed webhooks, and an
OAuth 2.1 authorization server for remote MCP servers.

`Repository.increment(key, attribute, by=1)` allocates from a DynamoDB counter in a single
`ADD` update and returns the new value, creating the item if absent, for gap-tolerant issue
key sequences. `new_ulid()` mints a lexicographically time-sortable ULID with no new runtime
dependency. `IdempotencyStore.claim(key, ttl_seconds)` wins or loses a one-shot claim through
a conditional put with a TTL, so a redelivered message does the work once, with
`FakeIdempotencyStore` in `webbpulse.testing`. `UnprocessedItems` now renders as a 503 with
`Retry-After` through `install_dynamodb_error_handlers`, configurable with
`unprocessed_message`, instead of an opaque 500. The new `webbpulse.storage` module adds
`presigned_put`, signing a bounded S3 PUT whose content type and content length are inside the
signature, with `FakePresigner` alongside it.

Added `webbpulse.identity.api_keys` and `webbpulse.identity.scopes`. API keys are minted once
and stored only as a SHA-256 hash with a display prefix, verified through an `ApiKeyStore` with
DynamoDB and in-memory implementations, and revoked by plaintext or hash. A verified key adapts
to the same `AuthorizerClaims` the gateway produces, so one authorization path serves both
callers. `effective_scopes` intersects a key's stored ceiling with its minter's live membership,
keeping a key from outliving the role it was minted under. `claims_or_api_key` accepts either
credential and fails closed, and `require_scopes` refuses a caller missing any named scope with
a 403 in the package's error envelope. The `api-keys` table joins `TABLES` for the platform
identity module to provision.

`webbpulse.events` gains the producing side: `EventEnvelope` is the shape a domain event is
published in, `enqueue` puts one on an SQS queue, defaulting the FIFO group to the envelope's
scope and the deduplication id to its event id, and `deserialize_image` reads a DynamoDB Streams
record image back into plain Python values through botocore's own `TypeDeserializer`. The new
`webbpulse.events.webhooks` dispatches outbound signed webhooks: HMAC-SHA256 over the timestamp
and the body together under `X-Webhook-Signature` and `X-Webhook-Timestamp`, a replay window, a
bounded retry policy with jittered exponential backoff that retries transport failures and the
not-now statuses but never a permanent 4xx, and a dead-letter hook called once when every attempt
has failed. `webbpulse.http` gains `verify_hmac_signature`, the receiving half of that scheme and
of GitHub's `X-Hub-Signature-256`, which compares in constant time and raises `SignatureMismatch`
rather than returning a boolean a caller can forget to check, plus `CursorPage` with
`encode_cursor` and `decode_cursor` for opaque, tamper-evident pagination cursors that bridge
`dynamodb.Page` without `http` importing `dynamodb`. `webbpulse.messages.extract_mentions` returns
the ordered unique `@handle` mentions in a Markdown body, ignoring code spans and code blocks.
`webbpulse.testing` gains `FakeQueue` and `FakeWebhookSender`. `events` is a package now so
`events.webhooks` sits beside the consumer route it complements, and its public surface is
unchanged.

Added an OAuth 2.1 authorization server for hosting a remote MCP server, in
`webbpulse.identity.oauth_server`, mounted by `build_identity_router` behind `mcp_oauth_enabled`
and off by default. It implements the MCP authorization spec (2025-06-18) over RFC 8414, 9728,
7591, 7636, 8707 and 7009: authorization server and protected resource metadata, an authorization
code grant with PKCE S256 required and an RFC 8707 `resource` bound into the token audience, a
consent step that binds the token to one tenant, dynamic client registration for public clients,
and revocation. Tokens are the same RS256 access tokens `TokenService` already mints, so an
existing API Gateway JWT authorizer and `coerce_claims` handle them unchanged. Turning the flag on
also extends the OIDC discovery document with `authorization_endpoint`, `token_endpoint`,
`registration_endpoint`, `code_challenge_methods_supported`, `scopes_supported` and
`response_types_supported`. New stores `OAuthClientStore`, `AuthorizationCodeStore` and
`ConsentStore` ship with DynamoDB and in-memory implementations and a separate
`OAUTH_SERVER_TABLES`, so a product that leaves the flag off provisions nothing extra.

The claims dependencies answer again. `identity.claims` imported `Request` only under
`TYPE_CHECKING`, so under postponed annotations FastAPI could not resolve `request: Request` on
the dependencies `subject_dependency` and `authorizer_claims` build, read the parameter as a query
field, and every route depending on either answered 422 before the dependency ran. Both now bind
`fastapi.Request` into the module globals through `_bind_fastapi_request`, as `router` and the
other route modules do, and are covered by requests through a test client rather than by direct
calls alone.

The only dependency change is dev-time: `boto3-stubs` gains the `s3` extra for mypy. There is no
new runtime dependency, `webbpulse.storage` using the boto3 already in the `dynamodb` extra.

## 0.40.0

TOTP seeds can be sealed under a master key from the app secret instead of a KMS key.

`IDENTITY_TOTP_CIPHER` picks the cipher. `kms` stays the default and is unchanged: a per-seed
data key wrapped through `GenerateDataKey` under `IDENTITY_DATA_KEY_ARN`. `secret` is new and
derives a per-seed key with HKDF-SHA256 from a base64 32 byte master key, so an environment
that uses it needs no symmetric KMS key and makes no KMS call when a user enrols or logs in.
The key is resolved on first use from `IDENTITY_TOTP_MASTER_KEY` where set and from the
`mfa_master_key` entry of the app secret otherwise; a deployed environment should use the
secret, since a variable would hold the key in the function's configuration in plaintext.

Both ciphers bind `{"user_id", "purpose"}` into the ciphertext, the `secret` one through the
HKDF info rather than a KMS encryption context, so a seed moved to another row still fails to
open. Stored rows are self describing: the `secret` format writes `secret_scheme`, the `kms`
format omits it and reads back as the envelope, and each cipher refuses the other's records.
The formats are not interchangeable, so switching an environment or rotating the master key
means every enrolled user re-enrols.

Settings validation refuses `secret` without a base64 32 byte master key, at startup rather
than at the first enrolment.

## 0.39.0

The local-stack authorizer moved into the shared package, and the identity router's route
annotations now resolve.

`LocalAuthorizerMiddleware` stands in for the API Gateway JWT authorizer on a stack that has
no gateway. Deployed, the gateway verifies the access token and the Lambda Web Adapter hands
the function its claims in `x-amzn-request-context`; a local e2e stack has neither, so a
valid token arrives with no claims and every authorized route answers 401. The middleware is
pure ASGI: it strips any inbound copy of that header so a caller can never present claims of
its own, verifies the `Authorization: Bearer` token in process against the key set the local
signer derives, and injects the verified claims in the shape `identity_claims` and
`identity_subject` already read. The verifier is built lazily through the new
`InProcessKeyClient`, a kid-indexed in-memory key client, so `JwksVerifier` never fetches the
JWKS over HTTP from the process serving it. Constructing it outside the local environment
raises, taking the environment from `IdentitySettings.environment` unless one is passed
explicitly. The first product copy of this lived in WebbPulse-Portfolio; every product's
`e2e-local.yml@v3` stack now adds the shared one in its composition root instead.

The identity route handlers are annotated `-> JSONResponse` under postponed annotations, and
`JSONResponse` was visible only under `TYPE_CHECKING`, so FastAPI could not resolve the
return annotation and `app.openapi()` raised `PydanticUserError` on any app mounting the
identity router. `_bind_fastapi_request` in `router`, `oauth_routes`, `passkey_routes` and
`ephemeral_routes` now binds `JSONResponse` into the module globals alongside `Request`,
which keeps the package's rule that importing `webbpulse.identity` imports no fastapi.

## 0.38.3

The ephemeral e2e user routes now verify a bearer token in process where no authorizer ran.

`refuse_non_admin` resolved its caller through the API Gateway authorizer's claims alone, so
a deployment whose identity surface sits behind one coarse route key with the staging access
gate on it and no JWT authorizer refused every call with 401 `NOT_AUTHENTICATED`, whatever
token the caller held. That is exactly CarModPicker staging, where a valid KMS-minted admin
token arrives with no claims attached to it.

Both routes now resolve the caller the way the rest of the identity router already does:
verified authorizer claims win where an authorizer ran, and the `Authorization: Bearer` token
is verified in process with the router's own `TokenService` where none did. The subject and
the roles both come from whichever source answered, with `roles` coerced to a list on either
path, since an authorizer flattens a single-element array claim to a bare string while a
token verified in process carries the native list. The 401 and 403 split is unchanged, and a
token that fails verification is 401 rather than 500. `register_ephemeral_routes` takes a
`tokens` argument to do this, which `build_identity_router` passes.

## 0.38.2

A failing ephemeral e2e user route now says why it failed.

`create_ephemeral_user` raised a message naming only the status, so today's CarModPicker
staging 422 reported that the route answered 422 and nothing about the cause, which was a
validation error the shared envelope described in full. The raised message now renders that
envelope: `error_code`, `message`, `request_id` and one compact line per `details` entry,
with a raw `loc`/`msg` detail read as well as the `field`/`message` shape. A body that is
not JSON is excerpted to 300 characters, and an empty body says so rather than rendering as
nothing. Only the response is read, so neither the generated password nor the admin token
can reach a message.

Cleanup gained the same rendering through the new `describe_delete_failure`, which returns
why a delete failed instead of discarding it, and the session teardown warning now names
that reason. `delete_ephemeral_user` keeps its boolean contract and its promise never to
raise.

`admin_mint_token` no longer swallows a mint failure in silence. A run that asked to mint
and could not now warns with the exception type and message before falling back to the
durable user, so a denied KMS call is visible in the run output rather than looking like an
ordinary durable-user run. No token value reaches the warning.

## 0.38.1

The ephemeral e2e user routes answer requests again. FastAPI resolved the handlers'
`request` parameter against a `Request` that existed only under `TYPE_CHECKING`, so it read
the parameter as a required body field and every `POST /e2e/users` and `DELETE
/e2e/users/{user_id}` answered 422 before the handler ran. The module now binds
`fastapi.Request` into its globals the way the identity router does, and the routes are
covered by requests through a test client rather than by flow calls alone.

## 0.38.0

A `local` environment kind for the e2e plugin, and the identity pieces a local stack needs.

The `webbpulse.e2e` plugin can now run against a stack built from source on a CI runner:
one composed FastAPI app, DynamoDB Local and a vite preview server, with no AWS API call at
all. `E2E_ENVIRONMENT=local` is the switch, and the contract is the two base URLs, the
region, the run id and a user the product seeds itself. `E2E_API_ID` and
`E2E_ACCESS_LOG_GROUP` are no longer required there, and `E2E_GATE_SSM_PARAMETER` and
`E2E_MINT_ENABLED` are ignored. Setting the mint flag locally turns nothing on, because a
local stack has no KMS key, so `admin_mint_token` is empty and the run falls back to the
durable user from `E2E_USER_EMAIL` and `E2E_USER_PASSWORD`. Read-only stays governed by
`E2E_READ_ONLY` alone, and the pacer is off because one runner is one source IP bucket.

No fixture on the local path builds an AWS client. `gate_headers` yields an empty mapping
without reading SSM, `gateway_authorizers` is empty, `access_log` skips rather than
constructing a logs client, and `CollectionInputs` no longer imports boto3 at all there:
the route table is synthesized from the product's own OpenAPI document through the new
`routes_from_openapi`, one route per declared operation with the authorizer flag taken from
the operation's declared security. `gate_cookies`, `admin_mint_token` and `minted_token`
now pull `boto3_session` lazily, so a run that has no gate and cannot mint constructs no
session anywhere.

Group behaviour follows from what a local stack can prove. `TestRouteCut` is skipped whole,
since it needs the deployed route table, the forwarded API Gateway request context and the
CloudWatch access log. `TestCoverage` runs degraded: the route resolution cases compare the
document to a table synthesized from that same document, and the authorizer case skips.
`TestReachability`, `TestIdentity` minus the three minted-token cases, `TestFrontend`,
`TestBrowser` and `TestHygiene` all run, and those are where a local run earns its place: a
broken handler, a broken login, a broken bundle and a broken page are all caught before the
branch is deployed. Every skip reason says it is a gateway concern that runs post deploy, so
a skipped case does not read as a passed one.

This release also carries the identity work that landed unreleased. `webbpulse.identity.storage`
gained `TABLES`, the ten identity tables as `TableSpec` values transcribed from
`platform-modules/aws//modules/identity`, with `TableAttribute`, `TableIndex`,
`create_table_request()` and `time_to_live_request()`, so a local bootstrap and the deployed
module cannot drift. `LocalSigner` is a supported signer implementing the same two-method
`KmsClient` protocol `TokenService` signs through, with a 2048-bit RSA key derived
deterministically from a seed so `kid` is stable across restarts, reached through the new
`IdentitySettings.signer` and `local_signer_seed` and the `signing_client(settings)` helper.
It refuses production twice over, at settings validation and in the constructor, the way
`mint_test_token` does. `RATE_LIMIT_FREE_ENVIRONMENTS` gained `"local"`. Two hash and range
key rows in `docs/identity-data-model.md` were wrong and are corrected.

One login defect the CarModPicker staging runs surfaced. `IdentityFlows.login` recorded a
lockout failure against the empty email key whenever the address was blank, so the
anonymous reachability probe, which posts an empty login on every run, walked the empty
key up to the fifteen minute delay and every later empty submission answered 429. A blank
address is now refused with the ordinary invalid-credentials answer before lockout is
consulted and records no attempt: lockout protects one account, and the empty key names
none.

## 0.37.0

Concurrent e2e runs, a parallel suite, and three pacing and correlation defects the
CarModPicker staging and production runs surfaced.

An e2e run can now create its own login user instead of sharing one durable account. The
profile, social-link and sign-in journeys all mutate whichever account they run as, so a
single durable user forced every caller to serialise behind a per-branch concurrency group.
Where minting is available the plugin now creates a fresh user at session start and deletes
it at the end, and callers can drop that concurrency group. The address is under the
RFC 2606 reserved `e2e.invalid` domain so no mail can reach a real inbox, and the generated
password lives in memory for the session, reaches only the login call and the browser's
`fill`, and is kept out of the `Credentials` repr. The durable user remains the fallback
wherever the route is not offered, and a read-only run still signs in as nobody. The new
`credentials` fixture is what the suite and the browser layer now sign in through, so both
pick up the ephemeral user transparently.

The routes behind it are `POST /api/auth/e2e/users` and
`DELETE /api/auth/e2e/users/{user_id}`, mounted only when the new `ephemeral_users_enabled`
identity setting is true. They are gated twice, because creating a verified account with a
chosen password and no email round trip is exactly the capability an attacker wants: the
flag is off by default, and the router refuses to mount the routes in a production
environment whatever the flag says, so a misconfigured production deployment has no route to
reach rather than a route that answers 403. The caller must present a token carrying `admin`
in its `roles` claim. Delete removes only the product's users row and leaves the identity
rows to the users-table stream purge, so every run exercises the same deletion path
production uses; a product enabling the flag implements the new `delete_user` hook.

The suite runs under pytest-xdist. The route cut and reachability cases are independent
read-only probes and are left schedulable, while everything sharing the session user or the
one Playwright page is marked into a single `xdist_group` during collection, so
`-n auto --dist loadgroup` parallelises the probes and keeps the rest together and in order.
Session fixtures are per worker rather than per run, which is safe by construction rather
than by locking: each worker creates and deletes its own user keyed on its worker id, and
the access-log window scan is unfiltered, so overlapping windows cost an extra CloudWatch
read rather than a wrong answer.

Pacing now treats the `X-RateLimit-Remaining-Minute` header as the budget rather than as a
ceiling on a fixed local count. The products limit per route class, so no single number
describes a GET class allowing two hundred a minute and an auth class allowing ten; taking
the lower of the header and a fallback of ten meant the header could only ever lower the
budget, and a production sweep paced itself into a full window wait every ninth call. A
production read-only run spent about thirty-six minutes that way while the gateway access
log showed no request over five seconds and not one 429. Answers arriving without the header
came from the gateway, the access gate or the authorizer, never reached the application and
spent none of its limiter's budget, so they are no longer counted against it. The fallback
is now configurable through `E2E_RATE_LIMIT_PER_MINUTE` and still defaults to ten.

The access-log fallback no longer burns its whole budget on reads that do nothing. The
window scan is throttled to one CloudWatch read per poll interval across all callers, and
`find` was using that throttled scan inside its own wait loop, so a lookup entering the loop
just after another case had scanned slept the poll interval, read nothing, and repeated
against an unchanged cache. Where in the throttle window a case happened to start decided
how much of the budget it burned, which is why two CarModPicker route-cut cases cost sixty
one and forty three seconds while the rest cost milliseconds. Every iteration now forces a
real read, and the lookup gives up once a scan begun after the delivery grace period has
finished without the entry, since a window already read past that point is evidence the
entry is not coming rather than that it is late.

`TestCoverage`'s authorizer assertion is aware of the identity mode it is checking. In
native JWT mode the products publish coarse `ANY` and `{proxy+}` routes and verify tokens in
process, so a coarse route carries no per-operation opinion to compare against and the case
now skips it and leaves the claim to the reachability group. A per-route authorizer in front
of an operation declaring `requires_auth` false is accepted under the identity prefix, where
the authorizer is the optional-identity one, and is still a failure anywhere else. Gate mode
keeps the strict equality. The mode is read from the route table itself rather than from a
new environment variable. This removes thirty one failures a healthy CarModPicker production
deployment was producing.

## 0.36.0

Four defects in `webbpulse.e2e` that the CarModPicker staging runs found, all of them cases
failing on a healthy deployment.

The minted-token cases judge where the answer came from rather than what status it carried.
On CarModPicker the access-gate authorizer verified a minted token across all ninety-six
route keys and invoked the integration, and the application then answered 401 because it
maps `sub` to a stored user id. A case asserting only that the status was not 401 therefore
failed on an authorizer that was working. All three cases now read `X-WebbPulse-Route-Key`,
which the shared request-id middleware sets on every response the function produces and
which a gateway or authorizer denial never carries. The accepted-token case requires it to
be present, so an app-level 401 or 403 on an admin-only probe passes, and its failure message
reports the status and the first 200 bytes of the body rather than restating the expectation.
The wrong-audience and expired cases require it to be absent alongside the 401 or 403, which
is what separates a gateway refusal from an application refusal carrying the same status.
The new `_looks_like_a_gateway_denial` recognises the gateway's bare one-key `Unauthorized`
and `Forbidden` bodies as a secondary signal, sharing its body check with the existing
`_looks_like_a_gateway_404`.

The default minted subject is now a fixture of its own. `minted_subject` reads the `sub`
claim off the durable e2e user's access token and `minted_token` defaults to it, with an
explicit `subject=` still overriding. A session whose token carries no `sub` skips rather
than minting a token that names no real subject, and the docstrings of the wrong-audience
and expired cases, which already claimed the subject was the durable user's own, are now
true of what the fixture does.

`ConsoleErrors.record` drops report-only Content Security Policy violations unconditionally,
through the new `is_report_only_csp_violation`. The AdSense iframe reports its own
`frame-ancestors` policy against `www.google.com` and the browser states that it took no
further action, so the app under test can neither cause it nor fix it, and it failed
`public:/` on an otherwise clean render. The match is on `report-only Content Security
Policy`, case insensitively; an enforced violation names no report-only directive and still
fails the route.

The sign-in and sign-out steps wait for the page to settle rather than for one marker. A
header that reads the session store shows the signed-in marker as soon as the store holds a
user, which is before the router has swapped the login route away, so for a frame the marker
and the login form are both on the page. `sign_in` returned inside that frame, the sign-out
click landed mid-transition, and the signed-out wait was then satisfied instantly by the
login form that had never left, so the assertion read the header of a page still showing the
old session and called a correct sign-out a failure. `sign_in` now also waits for the submit
button to detach, and the new `sign_out` waits for the signed-in marker to detach before
reading the signed-out one. That second wait matters on its own: the shared `@webbpulse/auth`
client holds `isAuthenticated` true while the logout call is in flight, deliberately, so the
marker stays up until the call settles and an assertion made before then is reading a session
the app is still in the middle of ending. A session the app genuinely never clears still
fails, which is the defect the case exists for.

## 0.35.0

Five defects the first staging runs of the browser layer found, four in `webbpulse.e2e` and
one in `webbpulse.identity`.

`ExpectText` polls instead of reading once. It waited for the locator, read `inner_text` a
single time and asserted immediately, so a heading read part way through a lazy-chunk
transition or a profile field read milliseconds after a submit click failed a correct app.
It now re-reads on the same 250 ms tick `ExpectUrl` uses, up to the browser timeout, and the
failure names the last text seen rather than the first.

`_settle` waits for a real redirect. Returning on the first unchanged 400 ms tick called the
protected path settled while the guard was still working, and measured redirects land
between 750 and 980 ms, so the guard cases reported a phantom security failure. It now polls
to a deadline of five seconds, or the browser timeout when that is smaller, short-circuiting
as soon as the URL reaches the path the caller expects. The redirect-loop refusal is
unchanged.

The shared `@webbpulse/auth` client's cold-load session probe is exempt in both collectors
whatever `ignore_guard_statuses` says. That client sends `POST /api/auth/refresh` on every
cold load to learn whether a refresh cookie exists, and before any sign in the API correctly
answers 401 `NO_SESSION`. Signed-in cases do not set the guard flag, so that one console
error failed the sign-in journey and every product journey starting from a cold load. The
new `is_session_probe` matches on the URL path under this product's API base plus that one
status, because the console listener may only ever see the message text and a URL. Nothing
else gains an exemption and the existing guard semantics are untouched.

Playwright traces no longer carry the durable e2e user's password. Playwright records a
`fill` step's parameters verbatim, and every other typing path it offers records the value
just as verbatim, so there is no way to type a password that keeps it out of the recording.
The trace is now written to a temporary file, every occurrence of the password is replaced
with `[redacted]` in every entry of the zip, `.trace`, `.network` and resource files alike,
and only then is it moved into the artifacts directory. The new `redact_zip` does the work
and the result stays openable by `playwright show-trace`.

`build_identity_router` declares the statuses its routes really answer. Every route carried
FastAPI's default 200 plus 422 alone, so an adopter's published OpenAPI document promised
statuses the routes do not keep and the post-deploy suite flagged them. The three new tables
`IDENTITY_ROUTE_RESPONSES`, `OAUTH_ROUTE_RESPONSES` and `PASSKEY_ROUTE_RESPONSES` are keyed
by method and unprefixed path and applied to whatever the deployment mounted, so a route the
deployment did not mount is simply absent. `POST /register` declares 201, `GET
/oauth/callback` declares the 303 every browser leg takes, `DELETE /oauth/{provider}/link`
and `DELETE /passkeys/{credential_id}` declare the 409 that refuses removing the last way
into an account, and every rate limited route declares 429 whatever this deployment's
limiter setting is. Adopters carrying their own stopgap table can delete it.

## 0.34.0

`webbpulse.identity` gains `JwksVerifier`, which verifies an access token against the
issuer's published JWKS over HTTPS rather than through `kms:GetPublicKey`. `TokenService`
reads its keys from KMS and so builds only where the signing key ARNs and that grant are,
which is the identity function alone; a domain function holding nothing but the issuer and
the audience now has a supported way to resolve a bearer token in process. That is what an
optional-auth route needs, because the gateway publishes claims only for the route keys it
enforces a token on and an optional-auth route is never one of those.

RS256 only, with `iss`, `aud`, `exp` and `nbf` all verified and `exp`, `iat`, `iss` and
`sub` all required. `alg` is checked against the header before any key is fetched, so an
`alg: none` or HS256 token is refused without a network call, and `typ` is asserted
positively against `access` unless a caller names another. Every rejection is
`InvalidToken`, the same type `TokenService.verify_access_token` raises.

The key set is cached across invocations by `PyJWKClient`, with `lifespan` bounding how
long a set is served and `cooldown_duration` bounding how often an unknown `kid` may
trigger a refetch, so a signing key rotation is picked up without an unbounded fetch loop.
`discovery_jwks_uri` resolves the `jwks_uri` from the issuer's discovery document and
refuses one that points at another origin; passing `jwks_uri` directly skips that fetch.
`JwksVerifier.from_settings` builds one from `IdentitySettings` without reading a signing
key ARN. New exports: `JwksVerifier`, `discovery_jwks_uri`, `DEFAULT_CACHE_LIFESPAN`,
`DEFAULT_COOLDOWN` and `DEFAULT_TIMEOUT`.

## 0.33.0

The e2e route cut group proves a cut from the response rather than from the access log, and
where it still needs the log it pays one delivery lag for the whole group instead of one per
route. On the first full CarModPicker staging run that group was 3393 s of a 60 minute wall,
147 routes at a median of 27 s each, and the run ran out of OIDC credentials before it
finished.

`RequestIdMiddleware` now echoes the gateway's matched `routeKey` as `X-WebbPulse-Route-Key`
on every response in every environment, read verbatim from the request context the Lambda
Web Adapter forwards and absent when that header is not there. `webbpulse.http` exports
`ROUTE_KEY_HEADER`, `route_key` and `request_context`.
`TestRouteCut.test_access_log_names_this_route_key` reads that header as its primary proof
and falls back to the access log only for a request the gateway answered before the function
ran, which is what an identity rejection, a gate rejection and the gateway's own 404 look
like.

A new session-scoped `route_probes` fixture probes every live route up front, with the same
method, path and precedence-shadowing rules the per-route case used, and opens the lookup's
delivery window at the first probe. `AccessLogLookup` gains `open_window`, `scan_window` and
`read_one`: `find` consults the cache, scans the whole window unfiltered, and only then
polls, with a rescan throttled to one per poll interval across every caller. The
per-request-id filtered read stays as `read_one` for a single lookup outside the window.
`DEFAULT_WAIT_SECONDS` and `DEFAULT_POLL_SECONDS` mean what they meant, and a miss inside
the budget is still a miss. The three per-route cases and their parametrisation are
unchanged, so the junit shape is the same.

`E2EClient` gains `put` and `patch`, through the same `request` path as the other four, so
pacing, the 429 retry and the request record apply to them.

Two minted-token defects are fixed. `minted_token` defaults its subject to the durable e2e
user's own id instead of a made-up `<prefix>mint`, which named no real user, so the API
refused every minted token on subject resolution and the two negative cases passed for the
wrong reason; the fixture needs the user session and therefore skips in read-only mode, and
the three mint cases carry `e2e_writes`. The accepted-token case now treats a 403 as proof
the token authenticated, since the probe is whichever auth-requiring operation the
configuration offers first and on a product with an admin surface that is an admin route;
only a 401 fails it. Those messages say "the API" rather than "the authorizer", because a
product that verifies tokens in process has no gateway JWT authorizer.

## 0.32.1

`build_identity_router` defaults `limiter_enabled` to the same convention: `None` now means
`rate_limits_apply(settings.environment)`, so the login, MFA and email flow limits are off
in staging without the product passing anything. An explicit `True` or `False` still wins.

## 0.32.0

Staging is never rate limited, as one convention shared by the services and the e2e suite.
`webbpulse.config` gains `RATE_LIMIT_FREE_ENVIRONMENTS`, `rate_limits_apply(environment)`
and the `BaseServiceSettings.rate_limiting_enabled` property; wire every limiter a service
has through the property, including `rate_limit_middleware(enabled=...)`. Reaching staging
already takes the access gate, and the full suite runs there, so throttling it only paces
the tests. Every other environment keeps its limits.

`E2EEnvironment.rate_limited` reads the same convention and the `anon` client's budget is
zero against staging, so `Pacer` never waits there; a zero `per_minute` now means unpaced.

## 0.31.0

Adds an anonymous read-only mode to `webbpulse.e2e`, for the run that follows a production
deploy. The full suite runs against staging; production has no durable e2e user, so only an
anonymous smoke runs there. `e2e.yml` v3.5.0 exports `E2E_READ_ONLY=true` for production and
leaves `E2E_USER_EMAIL` and `E2E_USER_PASSWORD` empty.

`E2EEnvironment` gains `read_only`, read from `E2E_READ_ONLY`, and a `signs_in` property the
fixtures ask instead of the raw flag. When the flag is set the two user variables are no
longer required at collection; every other variable still is, so a workflow wired wrong is
still refused up front. The flag is independent of the stage name, so the mode is testable
against staging.

The mode is enforced in one place rather than per test. A new `e2e_writes` marker names a
case that signs in, writes or mutates, and a `pytest_collection_modifyitems` hook skips every
marked case with one shared reason when the flag is set. A product that marks a new mutating
test of its own gets the production skip for free and cannot ship one that runs there by
forgetting a conditional. The `user_session` fixture skips rather than attempting a login
with no credential, which is the backstop for a case that forgot the marker: it can only
skip, never sign in.

The browser cases are skipped per parameter, not per test, because the render case covers
both a protected route and every public one. A read-only run keeps the public route
parameters and skips the protected ones, and skips a journey declaring `signed_in=True` or
`mutates=True` while keeping the rest.

`pytest_e2e_cleanup` is not invoked at all in read-only mode, in either phase. The run
creates nothing of its own, and the start phase deletes stale resources, which is exactly
what a read-only run must not do.

What still runs anonymously: the route cut, gateway coverage, anonymous reachability
including that a protected operation answers 401 or 403 to an anonymous caller, frontend
hygiene, the protected-routes-redirect-anonymous-visitors check, every declared public route
rendering clean, and every journey declaring neither `signed_in` nor `mutates`. Minting stays
governed by `E2E_MINT_ENABLED` alone and is unchanged.

## 0.30.2

Fixes two more `webbpulse.e2e` bugs, found by running the suite against CarModPicker
staging. Neither is a product defect.

The two page collectors now agree about the same HTTP event. `FailedRequests` already
ignored the 401 or 403 an anonymous visit is meant to provoke, but `ConsoleErrors` recorded
every `console.error` unconditionally, and the shared `@webbpulse/api-client` calls
`POST /api/auth/refresh` on load, which anonymously returns 401 and which the browser logs
as a resource-load console error. Every public route failed the "renders clean" check on a
healthy app. `ConsoleErrors` now carries the same `ignore_guard_statuses` flag on the same
status set and the same anonymous versus signed-in rule, and ignores a console message only
when it reads as a resource-load report naming 401 or 403 for a URL under this product's API
base. The URL is read from the message's `location` when it carries one and from the message
text otherwise. Chromium's, Firefox's and WebKit's phrasings are all matched. Any other
console error, including a 404, a 500 and every uncaught page error, still fails the route.
New `resource_load_status` and `message_location_url` in `webbpulse.e2e.browser`.

The minted-token probe no longer picks a route with no handler for the probed method.
0.30.1 replaced `_first_authorized_route` with `_first_identity_route`, but that still
returned a bare `Route` the callers turned into a method with `_probe_method`, so the
CarModPicker shape of `ANY /api/admin/db-ops` in the route table with only
`POST /api/admin/db-ops` in the OpenAPI document was still wrong: the fallback looked for
`GET /api/admin/db-ops` among the declared operations, did not find it, and skipped. The
probe now resolves to a `ProbeTarget` carrying the matched operation's own method and path,
so the request reaches the auth dependency rather than a FastAPI 404, and an operation that
resolves to a `{proxy+}` key is probed at its own concrete path. Candidates are ordered
safest first: a GET, HEAD or OPTIONS, then a mutation with a path parameter pointed at an
absent id. A mutation with no path parameter is never a candidate, because the accepted-token
probe carries an admin token and the request would execute for real, and the logout path is
never one because probing it would end the run's own session.

## 0.30.1

Fixes four `webbpulse.e2e` bugs the first full run against the Portfolio staging deployment
turned up. All four are plugin bugs, not product defects.

An access log field the gateway had no value for is written as a literal `-`, not as an empty
string, because the access log format names every field it wants and the gateway renders an
unset `$context` variable that way. `parse_entry` read that as a value, so a healthy request
carrying `"integrationErrorMessage":"-"` looked like a failed integration and
`TestRouteCut::test_access_log_names_this_route_key` failed on a successful login. Every
string field now reads `-` as empty, through a shared `log_field` helper.

The staging access gate is no longer counted as identity authorization. It is a REQUEST
authorizer admitting any caller that presents `x-origin-verify` or the signed gate cookies,
and the `http-api` module attaches it to every route it creates, deliberately public ones
included, so `TestCoverage::test_authorizer_matches_the_operation` failed for every public
operation and the minted-token probes were handed a public route. The plugin now reads the
API's authorizers and recognises the gate from the configuration itself, by REQUEST type plus
the `<prefix>-access-gate-origin-verify` name `modules/staging-access-gate` always gives it,
so no new environment variable is needed. Only a non-gate authorizer counts as identity, and
the minted-token probes pick a route that actually requires one. Where the gate is the only
authorizer on the API, which is what `identity_jwt = null` deploys, the gate's own Lambda
verifies the identity token and no route carries a separate identity authorizer; the route
table cannot say which operations need one, so that check is skipped with that reason rather
than failing. New `gateway_authorizers` and `gate_authorizers` fixtures, and new
`Authorizer`, `fetch_authorizers`, `gate_authorizer_ids`, `route_requires_identity` and
`identity_authorization_is_observable` in `webbpulse.e2e.gateway`.

The "route renders clean" failure message now names the locator that was actually tried. A
`RouteSpec` carrying its own `root_locator` was reported against the shared `ROOT_SELECTORS`
it never looked at, so the message pointed at selectors that had nothing to do with the
failure.

`TestBrowser::test_sign_in_and_out_through_the_ui` no longer requires the path to change on
sign out. An app that renders its login form in place, as Portfolio `/admin` does, could never
pass that. Sign out is now judged by what the page shows: the signed-in marker is gone, the
login form is visible again, and a reload does not bring the marker back, which is still the
assertion that catches a session cleared in memory but left in storage.

## 0.30.0

Adds the browser layer to `webbpulse.e2e`, so the post-deploy suite exercises the deployed UI
and not only the API behind it.

`webbpulse.e2e.gate` signs the staging web gate's CloudFront cookies. `mint_gate_cookies`
reads the RSA key from SSM with decryption and builds the same custom policy the gate's login
Lambda builds, byte for byte, because the CloudFront viewer function regex-matches the decoded
policy. The `gate_cookies` fixture yields them for the session, or None when no gate is
configured, and the `http` fixture now carries them so the frontend checks reach the origin
through the gate rather than bouncing off it. The policy and the signature are kept out of the
dataclass repr, so a failure report cannot leak a live session.

`webbpulse.e2e.browser` supplies the `playwright`, `browser`, `context`, `page`,
`console_errors`, `failed_requests`, `login_form` and `signed_in_page` fixtures. The context
carries the gate cookies and the web base URL and records a trace; a failing test writes that
trace and a screenshot into `E2E_BROWSER_ARTIFACTS_DIR`, and a passing one writes nothing. A
machine with no browser binary skips the group with a reason instead of erroring.

Three optional hooks declare the product's UI contract: `pytest_e2e_login_form`,
`pytest_e2e_routes` and `pytest_e2e_journeys`, returning `LoginForm`, `RouteSpec` and
`Journey` values. `TestBrowser` parametrises them at collection, one route or one journey per
junit case: sign in and out through the UI, every protected route bounces an anonymous
visitor, every guest-only route bounces a signed-in one, every declared route paints with no
console error and no failed API call, and every declared journey runs. A journey that sets
`mutates=True` must carry a `Record` step, and the refusal happens at construction, so a
journey that would leak a resource fails collection rather than the stage.

New configuration: `E2E_GATE_SIGNING_KEY_SSM_PARAMETER`, `E2E_GATE_KEY_PAIR_ID` and
`E2E_GATE_COOKIE_DOMAIN`, which are set together or not at all, plus `E2E_BROWSER`,
`E2E_HEADLESS`, `E2E_BROWSER_ARTIFACTS_DIR` and `E2E_BROWSER_TIMEOUT_MS`.

The `e2e` extra gains `playwright` and `cryptography`.

## 0.29.0

Hoists the scaffolding the products had each written for themselves, and replaces the CI
domain matrix helper with a post-deploy end to end plugin.

`webbpulse.events` is the stream and queue consumer primitive. `register_stream_consumer`
mounts the adapter's pass-through route on a router, `stream_consumer_app` is the
entrypoint-shaped wrapper with root routes and error handlers and nothing else, and
`event_records`, `record_id` and `batch_item_failures` read and answer the
`ReportBatchItemFailures` envelope. The gateway guard is on by default and refuses with a
404. `identity.events` is rewritten on the primitive with every public name kept.

`webbpulse.messages` is the refusal copy catalogue. `STATUS_MESSAGES` is the table the
error handlers already rendered, made public, and `refusal`, `forbidden`, `unauthenticated`,
`not_found`, `conflict`, `validation_failed` and `rate_limited` build a sentence from a
safe default. The one rendered change: the rate limiter's 429 now says "Try again shortly."
rather than "Try again later.", matching the status table.

`webbpulse.ratelimit` can now express what the product limiters do. `LimitClass` and
`classify` name a cap and window per request class, `rate_limit_middleware` binds the whole
app with one counter row per class, `RateLimiter` gains `anchor` (clock aligned by default,
`first_request` for a lockout), `count_attribute` and `clear`, and a `renderer` owns the
429 body so each product keeps its own envelope. A failed-open response carries no
RateLimit headers.

`webbpulse.identity.claims` reads the staging gate shape as well as the native authorizer
shape: `GATE_CLAIMS_KEY`, `gate_claims`, `identity_claims`, `identity_subject` and
`subject_dependency`, with an absent authorizer answering `None` rather than raising.

`webbpulse.testing.FakeKms` is the one reconciled fake, taking one key or a mapping and a
`failing` set of key ids, with `fake_kms` and `rsa_key` fixtures.

`webbpulse.dynamodb` gains `scan` and `iter_scan`, `batch_get` with a capped retry of
`UnprocessedKeys` that raises `UnprocessedItems` when exhausted, and `transact_write` with
`put_action`, `delete_action`, `update_action` and `condition_check`.

`webbpulse.security` gains the one-secret-per-service wrapper: `app_secrets`,
`flatten_secret`, `load_app_secrets`, `apply_app_secrets` and `reset_secret_cache`, over a
new `config.read_json_secret`. Key names are logged, values never.

`webbpulse.e2e` is a pytest plugin and generic suite run against a deployed stage: route
cut, coverage, reachability, identity, frontend and hygiene, with the access log confirming
which route key served each probe and a paced client under the per-IP limiter. It ships as
the `e2e` extra and is driven by the organisation's reusable `e2e.yml` workflow.

Removed: `webbpulse.ci`. The reusable `python-ci.yml` v3 discovers domains itself, so the
helper had no caller left. CI and publishing run through the v3 uv workflows.

## 0.28.1

Fixes the stream route refusing the pass-through it exists for. The AWS Lambda Web Adapter
stamps `x-amzn-request-context` on every invocation, and on a pass-through the value is the
literal `null`; 0.28.0 read any non-empty header as a gateway caller and answered 404, so the
event source mapping consumed each `REMOVE` record without purging anything. The guard now
refuses only a request whose context is a JSON object, and no longer reads `x-amzn-requestid`.

## 0.28.0

Adds the asynchronous half of account deletion. `IdentityFlows.purge_user` deletes every
identity row for one user: refresh token families, credentials, passkeys, the TOTP factor,
recovery codes, OAuth links, outstanding identity tokens and WebAuthn challenges. It returns
a `PurgeResult` carrying a count per table, and logs one `identity.user_purged` event. It is
idempotent, so a user with no rows succeeds with zero counts and a retry of a partially
applied purge converges.

Refresh tokens are deleted rather than revoked. A purge is not a logout: nothing is left to
replay a token against, and a revoked row would outlive the user it belonged to.

Every store that could not already delete by user gained `delete_all_for_user`, abstract, in
memory and on DynamoDB. `Repository.delete_many` batches the deletes for the tables holding
many rows per user, and `DynamoRecoveryCodeStore.delete_for_user` now uses it instead of a
row at a time.

The `identity-tokens` and `webauthn-challenges` tables carry no user index, so their DynamoDB
stores raise `NotImplementedError` rather than scanning. `purge_user` records those in
`PurgeResult.unsupported` instead of failing, and both tables carry a TTL, so nothing is
retained permanently.

`build_identity_router` mounts a DynamoDB Streams route wherever the flows mount. Identity
Lambdas run behind the AWS Lambda Web Adapter, which posts a non-HTTP invocation as a JSON
body to its pass-through path and returns the response body as the function's result, so the
stream handler is an ordinary route rather than a second entrypoint. It handles only `REMOVE`
records, reads the user id from `dynamodb.Keys`, and answers with the `ReportBatchItemFailures`
shape so the event source mapping retries only the records that raised.

The route takes no auth and returns 404 to any request carrying an API Gateway request context
or request id, so it is reachable only through the adapter's pass-through. It sits at an
absolute path outside the issuer prefix, because that is where the adapter posts.

`IDENTITY_EVENTS_PATH` sets the path, falling back to the adapter's own
`AWS_LWA_PASS_THROUGH_PATH` and then to `/events`. `IDENTITY_USERS_KEY_ATTRIBUTE` names the
users table key attribute holding the user id, defaulting to `id`.

Adopters must enable the users table DynamoDB stream and an event source mapping to the
identity Lambda with `ReportBatchItemFailures`, or the purge never runs.

## 0.27.0

Restores an application level request log. `create_app` installs `RequestLoggingMiddleware`,
which emits one INFO line named `request` per HTTP request, carrying the method, the matched
route template, the status, the duration in milliseconds, the request id and, when one is
bound, the authenticated subject.

The API Gateway access log already records the same request at the edge. This line is the
in-process view: it sees the route template rather than the raw path, the handler's own
duration, and the subject the gateway never learns.

Nothing that can carry a secret is logged: no body, no header, no token and no query string.
The path is the matched template, so an id in a path segment does not give every request a
distinct value.

The middleware is pure ASGI rather than a `BaseHTTPMiddleware`, because `call_next` runs the
application in a child task whose context a `BaseHTTPMiddleware` cannot read back, and a user
id bound by `user_id_dependency` would never have reached the line.

Pass `request_log=False` to `create_app` where the gateway access log is the only per-request
record a service wants.

`bind_user_id` takes an optional `request`, and records the cleaned id on the request scope as
well as the context variable. `user_id_dependency` now passes it, which is what lets the log
line report a subject bound inside a route handler. Both remain backwards compatible.

OpenAPI advertises the error envelope the handlers actually render. `ErrorResponse` and
`ValidationErrorDetail` model the `"detailed"` shape, and `error_envelope_responses` builds the
`responses` mapping `create_app` passes to FastAPI, replacing the default `HTTPValidationError`
on the documented statuses.

## 0.26.0

Restores the security property that 0.25.2 could only degrade gracefully: a password change
or a password reset signs every other device out again.

### `refresh-tokens` has a user index, and the store uses it

0.25.2 stopped `change_password` answering 500, but it did so by reporting nothing revoked.
The user's other sessions kept working with the old password, which is the behaviour a
password change exists to prevent. v2.16.0 of the `identity` Terraform module adds
`user_id-family_id-index` to `refresh-tokens`, and `DynamoRefreshTokenStore.revoke_all_for_user`
now queries it rather than raising.

The query pages through every family the user holds, skips `except_family_id` so a password
change spares the session it was made from, and revokes each record with the same point write
`revoke_family` makes. The index projects `KEYS_ONLY`, which carries `token_hash`, `user_id`
and `family_id` and nothing else, so the hot rotation path pays for nothing it does not use.

Because a `KEYS_ONLY` row cannot say whether a record is already revoked, the revoking write
now carries that test as a condition. The returned count is how many records the call
changed, not how many it saw, and a concurrent revoke is no longer double counted.

### The index name comes from the environment

`DynamoRefreshTokenStore` reads `IDENTITY_REFRESH_USER_INDEX`, which the identity module sets
from v2.16.0, and falls back to `REFRESH_USER_INDEX` (`user_id-family_id-index`). Both are
exported from `webbpulse.identity`.

Passing `user_index=""` declares a table with no such index, and then `revoke_all_for_user`
raises `NotImplementedError` exactly as before. `SessionService.revoke_all_for_user` still
catches it, logs `session.revoke_all_unsupported` and returns 0, so a product whose table
predates the index keeps working unchanged.

**Upgrading:** apply the module at v2.16.0 first and let the index backfill report `ACTIVE`
before deploying this version. DynamoDB builds the index asynchronously and a query against
it returns partial results until then, which would revoke some of a user's sessions and not
others.

## 0.25.2

Fixes a 500 on `POST /api/auth/password`. Changing a password on the DynamoDB-backed
identity Lambda rehashed the password, then raised `NotImplementedError` while revoking the
user's other sessions, so a request that had already succeeded answered 500.

### A store that cannot enumerate now reports nothing revoked

`refresh-tokens` is keyed by token hash and carries no user index, because indexing the cold
path would cost a write on every rotation of the hot one, so `DynamoRefreshTokenStore.revoke_all_for_user`
raises rather than scanning. `logout_all` and `confirm_password_reset` both pass `family_ids`
and never reach it; `change_password` passed only `keep_family_id` and did.

`SessionService.revoke_all_for_user` now catches that `NotImplementedError`, logs a warning
under the event `session.revoke_all_unsupported` and returns 0. The store's contract is
unchanged: it still refuses to guess, and the docstring now says that a caller wanting anything
revoked on such a store has to pass `family_ids`. The in-memory store, which does have the
index, is untouched and still revokes everything.

### Change-password passes what it knows

`IdentityFlows.change_password` takes `family_ids` the way `logout_all` already did, and the
route forwards an optional `family_ids` array from the body alongside the `sid` it reads from
the verified claims.

**Behaviour change.** On DynamoDB, a password change no longer signs other devices out unless
the caller names their families. It succeeds and answers `{"changed": true}`; the caller's own
session is kept, as before. Sign-out-everywhere is unaffected, and a user who wants other
sessions gone should use it.

## 0.25.1

Quietens the span exporter's teardown logging, stops the tracer provider being shut down
twice, and logs the body of a rejected export so the X-Ray `403` can be diagnosed. No API
change beyond two new helpers, `shutdown_signalled` and `note_shutdown_signal`.

### The demotion window opened after the failure it explains

An export that fails because the process is going away is not a fault, so it logs at WARNING.
That judgement was made from `_tearing_down`, which is only set inside the processor's
`shutdown`. Under the Lambda Web Adapter the last request's synchronous flush runs between
uvicorn's "Shutting down" and "Waiting for application shutdown", so its `Failed to export
span batch code: 403` was emitted before anything had set the flag and kept its ERROR.

The window now opens at the first sign of shutdown. `configure_tracing` installs a `SIGTERM`
handler that chains whatever handler was already there, so uvicorn's graceful shutdown is
unchanged, and the lifespan wrapper flips the same flag when the ASGI shutdown event arrives.
`shutdown_signalled` reports the state and `note_shutdown_signal` opens it from any other
shutdown path. The OTLP exporter's own logger carries a filter for the life of the process that
demotes ERROR only once a signal has been seen, so a steady-state export failure is untouched.

### The provider was shut down twice

`configure_tracing` never passed `shutdown_on_exit=False`, so the SDK's own `atexit` hook shut
the provider down again after the lifespan had already done it, and the exporter answered
`Exporter already shutdown, ignoring call`. The flag is now passed and this package owns the
hook, registering an idempotent `atexit` so a process that never ran a lifespan still flushes.

There was a second source of the same line in `shutdown_tracing` itself: it shuts this
processor down for the bounded flush and then shuts the provider down, and the provider walks
its processor list and calls the same processor again. `TailSamplingSpanProcessor.shutdown` is
now idempotent, so only the first call reaches the exporter.

### A rejected export now says why

The OTLP HTTP exporter reports a failed batch as a status and a `reason` and discards the
response body, which is the only place the endpoint explains a `403`. The exporter's `_export`
is now wrapped so a non-2xx response logs one line carrying the status, the first 300
characters of the body, and the `x-amzn-requestid` and `x-amzn-errortype` headers when present,
at whatever level the teardown demotion decides. Only response data is read, never request
headers, so no credential or signature can reach the logs. This is a diagnostic and it stays in
the release.

## 0.25.0

`create_app` now allows the `X-Request-ID` and `X-Retry-Attempt` request headers through CORS by
default, and takes a `cors_allow_headers` override.

### A retried browser request failed its preflight

`@webbpulse/api-client` sets `x-request-id` on every request and adds `x-retry-attempt` once it
retries. The CORS allow list was hardcoded to `Accept, Authorization, Content-Type, Origin,
X-Request-ID`, so the first attempt passed its preflight and the retry was answered 400
`Disallowed CORS headers`. The browser then reported a CORS failure rather than the original
error that caused the retry, and no `create_app` argument could widen the list.

The default list is now `DEFAULT_CORS_ALLOW_HEADERS`, which adds `X-Retry-Attempt` alongside
`Accept-Language` and `Content-Language` so it covers the CORS safelisted request headers in
full. `RETRY_ATTEMPT_HEADER` is exported beside `REQUEST_ID_HEADER`. Passing
`cors_allow_headers` replaces the default outright.

Infrastructure in front of the app applies its own allow list. An API Gateway HTTP API with a
`cors_configuration` answers preflights itself on the routes it owns, so that list needs
`X-Retry-Attempt` too.

## 0.24.1

Fixes the intermittent `Failed to export span batch code: 403, reason: Forbidden` from the
X-Ray OTLP exporter. Exports are now single-flight across threads, and one SigV4 signature
always resolves its credentials once. No API change.

### Two threads signing at once produced a signature that did not match itself

`SigV4Auth.add_auth` does not read a credentials object once. It reads `token` while rewriting
headers, `secret_key` while deriving the signing key, and `access_key` while building
`Credential=` in the `Authorization` header: four separate attribute reads per signature.
`_ReresolvingCredentials` re-resolved on every one of them, and its non-refreshable branch
re-resolves by nulling `session._credentials` so the next `get_credentials` rebuilds it, which
mutates state every thread shares.

Nothing serialised the exporter either. `TailSamplingSpanProcessor._export` ran outside the
buffer lock by design, so the per-request flush, the lifespan shutdown flush and the provider
shutdown could all be inside `exporter.export` at once; a probe saw three. Two overlapping
signatures could then interleave, and a request went out with the access key id of one
resolution beside a signature derived from another's secret. X-Ray cannot verify that and
answers 403.

That explains the shape of the failure exactly: a minority of exports, never during request
handling, and clustered 20 to 160 ms after `Shutting down`, because the shutdown flush is the
one moment an in-flight request's flush reliably overlaps another export. Steady-state
single-threaded exports were always correctly signed, which is why spans kept landing.

A harness driving the real signing path measured 0.05 to 1.2 percent of signatures mixed
before the fix and none after, over 9600 signatures a run.

Two changes, because either alone leaves a hole. `_ReresolvingCredentials.pinned` scopes one
frozen snapshot to one signature, per thread and reentrant, and `_PinnedCredentialSession`
enters it around each request so every read inside agrees; re-resolution happens under a lock.
Outside a pinned scope each read still resolves afresh, so the credential refresh this class
exists for is unchanged. An `_export_lock` then makes export, the exporter's own `force_flush`
and its `shutdown` single-flight, which costs nothing in the steady state where the
per-request flush is already the only caller.

### Teardown export noise is no longer logged at ERROR

The OTLP exporter reports a failed batch through its own logger, which this package does not
route, so `Failed to export span batch due to timeout, max retries or shutdown.` and the read
timeout behind it arrived at ERROR. On the teardown path both are the expected outcome of a
flush deliberately bounded well under Lambda's grace period, not a fault, so they paged for
working as designed. `shutdown` now demotes that logger's ERROR records to WARNING for the
teardown window only, and never drops one. Every other export failure, the 403 included, keeps
its ERROR.

## Earlier releases

- **0.24.0** - `dynamodb_errors` and `dynamodb_error_handlers` accept a `DynamoDBErrorHandlerOptions` instead of only a bool, so the handler messages are actually configurable, and `install_dynamodb_error_handlers` gains `internal_error_message` for the 500 branch.
- **0.23.0** - `webbpulse.http` gains an `error_envelope` option choosing the whole error body shape, and `webbpulse.dynamodb` gains `ItemNotFound`, `ConditionFailed` and `TransactionCanceled` plus the handlers that render them.
- **0.22.0** - `instrument_fastapi` wraps the application's lifespan so buffered spans are flushed and the tracer provider shut down on container teardown, with a bounded flush timeout and quieter logging for a failed export on the way out.
- **0.21.0** - The `passkeys` extra widens to `webauthn>=2.7,<4` for py_webauthn 3.x, with `passkeys.SUPPORTED_COSE_ALGS` naming EdDSA, ES256 and RS256 explicitly so the ceremony is identical on either major.
- **0.20.0** - `POST /logout-all` names its own token families instead of relying on a user indexed scan, so it no longer answers 500 on a DynamoDB deployment; the release also carries the repository wide comment cleanup.
- **0.19.0** - Two `webbpulse.otel` workarounds for Lambda: SigV4 export credentials resolve afresh per signature rather than latching at cold start, and a frozen and thawed sandbox's non-positive export timeout no longer raises `ValueError` out of the exporter.
- **0.18.0** - `webbpulse.ci` adds domain discovery for the per-domain pytest matrix in the organisation's reusable `python-ci.yml`, driven by a `[tool.webbpulse.ci]` table with `domains` and `pytest-args` commands.
- **0.17.0** - A public anonymous `GET <prefix>/passkeys/availability` route answering `{"enabled", "passwordless"}`, so a frontend stops probing the passkey login options route to find out.
- **0.16.0** - A public anonymous `GET <prefix>/oauth/providers` discovery route with `display_name` on each provider, plus `OAuthService.start` refusing a provider that has a client id but no client secret.
- **0.15.0** - Identity M5: passkeys, with WebAuthn registration and passwordless sign-in, credential management, seven routes, single use challenge rows and two new DynamoDB tables behind a `passkeys` extra.
- **0.14.0** - Identity M6: OAuth sign-in and account linking against Google and GitHub, with five routes, the `oauth-states` and `oauth-links` tables, an `oauth` extra and a defaulted `has_other_sign_in_method` hook.
- **0.13.0** - Identity M4 security fix, breaking for two contracts: `POST /totp/disable` and `POST /recovery-codes` now require a `code` proving possession of the second factor.
- **0.12.1** - Housekeeping: `hash_password` and `needs_rehash` resolve `DEFAULT_ROUNDS` at call time rather than freezing it at import, and `uv.lock` is ignored.
- **0.12.0** - Identity M4: TOTP with KMS envelope encryption, recovery codes, the MFA ticket, step-up, and `amr` and `auth_time` on the access token, across six new routes and two new tables.
- **0.11.0** - Identity M3: email verification and password reset over SES, with the `EmailSender` interface, the single-use `LinkService`, four routes and an opt-in deployed-service contract suite.
- **0.10.0** - Identity M2: the password and session flows, register, login, change password, refresh with rotation and reuse detection, logout and logout-all, with every route moving under the issuer's path.
- **0.9.0** - Identity M1 foundations: `IdentitySettings`, the `IdentityHooks` seam, `TokenService` with key rotation, the authorizer claim reader and the storage interfaces, with the flows deliberately absent.
- **0.8.0** - Adoption ergonomics from two consuming services: `user_id_dependency` and `bind_user_id` for the sync dependency trap, `stream=` and `formatter=` on `configure_logging`, and `metrics_enabled_from_env`.
- **0.7.0** - The two observability primitives hoisted out of CarModPicker: `webbpulse.log_context` for request and correlation context on ContextVars, and `webbpulse.metrics` writing CloudWatch Embedded Metric Format to stdout.
- **0.6.0** - The M0 slice of the identity standard: `KmsSigner`, `public_jwk_from_kms` and `identity_router` serving the JWKS and discovery documents, proving an API Gateway JWT authorizer verifies a KMS signed token.
- **0.5.0** - `webbpulse.security`, the genuinely shared half of both backends' `security.py`: bcrypt hashing with `hash_password`, `verify_password` and `needs_rehash`, plus PyJWT `create_token`, `decode_token` and `bearer_claims`.
- **0.4.0** - `exception_map` and `ErrorSpec` let a service hand its own repository exception types to the package, so a repository that translates a `ClientError` before it escapes needs no handlers of its own.
- **0.3.0** - The `{success, status, message, request_id}` envelope gains opt-in `error_codes` and `validation_details`, a public `error_body`, the botocore `install_dynamodb_handlers`, and envelope rendering for Starlette's raw routing errors.
- **0.2.0** - `webbpulse.otel` switches to tail sampling with `TailSamplingSpanProcessor` so errors are always kept, adds an `aws-otel` extra with a SigV4 signed X-Ray exporter, and flushes once per request under the Lambda Web Adapter.
- **0.1.0** - First release: `config`, `logging`, `otel`, `http`, `dynamodb`, `ratelimit`, `lambda_entry` and `testing`.
