# webbpulse

Shared infrastructure code for WebbPulse FastAPI services on AWS Lambda. Every WebbPulse
backend had grown its own copy of the same concerns: settings and secret loading, JSON
logging, tracing, the FastAPI app factory, rate limiting, the DynamoDB access layer, password
hashing and JWTs, app-managed identity, the Lambda entrypoint, and the test fixtures. This
package is one typed and tested implementation of each, so a service imports them instead of
maintaining them. Nothing here runs an AWS call at import time, and the optional dependencies
sit behind extras, so a service installs only the surface it uses.

It is a library, with some operator and agent command line tools, for the people and agents
building WebbPulse products. It needs Python 3.13 or later, is published only to the private
WebbPulse CodeArtifact repository, and is under the
[PolyForm Strict License 1.0.0](LICENSE).

- [Install](#install) and [extras](#extras)
- [Module map](#module-map) and [console scripts](#console-scripts)
- [Local development](#local-development), [tests and CI](#tests-and-ci) and [releasing](#releasing)
- Guides: [wiring a FastAPI domain Lambda](#wiring-a-fastapi-domain-lambda),
  [GitHub App client](#github-app-client), [Stripe](#stripe), [step-up gate](#step-up-gate),
  [session payload](#session-payload), [page-load budget](#page-load-budget),
  [product hooks](#hooks-a-consuming-project-implements) and [gotchas](#gotchas)

## Install

Products install it with uv. Name the CodeArtifact index in the product's `pyproject.toml` and
point the package at it, so everything else still comes from PyPI. `<domain-owner>` is the
`--domain-owner` value in the pip command below:

```toml
[project]
dependencies = ["webbpulse[fastapi,dynamodb,otel]>=<version>"]

[[tool.uv.index]]
name = "codeartifact"
url = "https://aws@webbpulse-<domain-owner>.d.codeartifact.us-west-2.amazonaws.com/pypi/python/simple/"
explicit = true

[tool.uv.sources]
webbpulse = { index = "codeartifact" }
```

uv authenticates through the `keyring` CLI with the `keyrings.codeartifact` backend, which uses
your AWS credentials:

```bash
uv tool install keyring --with keyrings.codeartifact
export UV_KEYRING_PROVIDER=subprocess
export PYTHON_KEYRING_BACKEND=keyrings.codeartifact.CodeArtifactBackend
uv sync
```

With pip, log in to the repository first:

```bash
aws codeartifact login --tool pip \
  --domain webbpulse --domain-owner 432410731887 \
  --repository python --region us-west-2

pip install "webbpulse[fastapi,dynamodb,otel]"
```

To install the command line tools on their own, use the `uv tool install` command under
[GitHub token CLI](#github-token-cli-webbpulse-gh-token).

### Extras

The base install carries only `pydantic` and `pydantic-settings`. Everything else is opt-in:

| Extra | Pulls in | Needed by |
| --- | --- | --- |
| `dynamodb` | `boto3`, `botocore` | `webbpulse.dynamodb`, `webbpulse.ratelimit`, `webbpulse.storage`, secret loading in `webbpulse.config` |
| `fastapi` | `fastapi`, `starlette`, `uvicorn` | `webbpulse.http`, `webbpulse.lambda_entry`, the `webbpulse.ratelimit` dependency |
| `otel` | the OpenTelemetry SDK, the OTLP HTTP exporter, the FastAPI and botocore instrumentations | `webbpulse.otel` |
| `aws-otel` | botocore and the OTLP/HTTP exporter | the SigV4 signed X-Ray exporter |
| `security` | `PyJWT`, `bcrypt` | `webbpulse.security` |
| `identity` | `PyJWT[crypto]`, `bcrypt`, `fastapi` | `webbpulse.identity`; its DynamoDB stores also need `dynamodb` |
| `oauth` | `httpx` | OAuth sign-in, on top of `identity` |
| `safe-http` | `httpx`, `fastapi`, `starlette` | `webbpulse.http.safe_client`, the SSRF-safe client for user-supplied URLs |
| `sso` | `httpx`, `dnspython`, `PyJWT[crypto]` | Per-tenant OIDC single sign-on and DNS domain verification, on top of `identity` |
| `saml` | `signxml`, `lxml`, `httpx` | Per-tenant SAML 2.0 single sign-on, on top of `sso` |
| `device-login` | `httpx`, `keyring` | `webbpulse.device_login`, a CLI signing in through the identity device grant |
| `github` | `httpx`, `PyJWT[crypto]` | `webbpulse.integrations.github` |
| `stripe` | `stripe` | `webbpulse.integrations.stripe` |
| `tenancy` | `boto3`, `botocore`, `fastapi`, `starlette`, `PyJWT[crypto]` | `webbpulse.tenancy.store` and `webbpulse.tenancy.fastapi`; `webbpulse.tenancy.core` needs only the base install |
| `passkeys` | `webauthn` | `webbpulse.identity.passkeys`, only when `passkeys_enabled` |
| `testing` | `moto`, `pytest`, `httpx2` | `webbpulse.testing` |
| `e2e` | `httpx`, `boto3`, `pytest`, `pytest-xdist`, `playwright`, `cryptography` | `webbpulse.e2e` |
| `status-page` | `boto3`, `botocore` | `webbpulse.status_page` |
| `gh-token` | `boto3`, `botocore`, `httpx`, `PyJWT[crypto]`, `keyring` | `webbpulse-gh`, `webbpulse-gh-token` and `webbpulse-gh-review` |
| `tf` | `httpx`, `boto3`, `botocore`, `keyring` | `wp-tf` |

A typical service installs `webbpulse[fastapi,dynamodb,otel]` at runtime and adds `testing` in
its dev dependencies.

## Module map

| Module | What it provides | Reference |
| --- | --- | --- |
| `webbpulse.config` | `BaseServiceSettings`, the pydantic-settings base; `load_json_secret` for one Secrets Manager JSON secret | [Configuration and settings](https://standupless.dev/w/webbpulse/documents/01M9CKD91PN91HHZQEEK1MYDJB) |
| `webbpulse.logging` | `configure_logging`, `get_logger`, `JsonFormatter`: one JSON object per line with `level` and an RFC 3339 `timestamp`; an `extra` key that collides with a `LogRecord` attribute is emitted as `extra_<key>` | [Logging, context, and metrics](https://standupless.dev/w/webbpulse/documents/01M9CKDMR2MXBTJZ2BAQBKDJAH) |
| `webbpulse.log_context` | `set_request_id`, `set_user_id`, `task_context`, `bind_context`, `LogContextFilter`: request and correlation context on ContextVars | [Logging, context, and metrics](https://standupless.dev/w/webbpulse/documents/01M9CKDMR2MXBTJZ2BAQBKDJAH) |
| `webbpulse.url_redaction` | `redact_url`, `redact_query`, `redact_path`, `redact_route`, `redact_urls_in_text`, `redact_urls_in_data`: replace tokens in URLs, including URLs nested in a query value, before they reach a log or a span | [Logging, context, and metrics](https://standupless.dev/w/webbpulse/documents/01M9CKDMR2MXBTJZ2BAQBKDJAH) |
| `webbpulse.metrics` | `emit`, `timed`, `MetricsEmitter`, `metrics_enabled_from_env`: CloudWatch Embedded Metric Format on stdout | [Logging, context, and metrics](https://standupless.dev/w/webbpulse/documents/01M9CKDMR2MXBTJZ2BAQBKDJAH) |
| `webbpulse.otel` | `configure_tracing`, `instrument_fastapi`, `TailSamplingSpanProcessor`: tracing with errors always sampled | [Tracing](https://standupless.dev/w/webbpulse/documents/01M9CKDRWJNZ1VG2Y3NF65E5V1), [Tracing: sampling and the Lambda flush](https://standupless.dev/w/webbpulse/documents/01M9CKDR96KMC66403HTPHNA77) |
| `webbpulse.http` | `create_app`, `mount_all`, `health_router` with `deployed_commit`, `RequestIdMiddleware`, `user_id_dependency`, the shared error envelope, `verify_hmac_signature`, `CursorPage` with `cursor_page`, `encode_cursor` and `decode_cursor`, and `conditional_response`, `not_modified_response` and `weak_etag` for ETag and 304 polling | [HTTP: the app factory and the error envelope](https://standupless.dev/w/webbpulse/documents/01M9CKDDM2KWQ5ZKAQCT1W7PRC), [Error handlers for DynamoDB and custom exceptions](https://standupless.dev/w/webbpulse/documents/01M9CKDCBDE53920SB2MZ04S6Y) |
| `webbpulse.http.safe_client` | `safe_client` and `async_safe_client`, `httpx` clients for user-supplied URLs that refuse non-public addresses, pin each connection to the checked address, re-check every redirect hop and cap body size and wall clock time; `vet_url`, `resolve_public`, `is_public_address`, `PinnedAddressTransport`, and `classify` with the `ErrorCategory` a sender stores | PLAT-168 |
| `webbpulse.http.retry` | `send_with_retry`, `RetryPolicy`, `parse_retry_after`: a rate-limit-aware retry loop for outbound HTTP calls | |
| `webbpulse.http.webhook_signature` | `GitHubSignatureMiddleware`: checks `X-Hub-Signature-256` over the raw body before a GitHub webhook route sees it | |
| `webbpulse.composition` | `Domain`, `DomainRegistry`, `build_domain_app`, `domain_entrypoint`, `configure_tracing`, `check_secrets`, `local_authorizer`, `scope_for`: the domain registry and the one builder both composition roots go through | [Composition](https://standupless.dev/w/webbpulse/documents/01M9CKD8CNDN45X6QE1RD57GHS) |
| `webbpulse.events` | `stream_consumer_app`, `register_stream_consumer`, `events_path`: the one route a DynamoDB Streams or SQS consumer serves behind the Web Adapter; `RetryLater`, raised by a handler to wait for an upstream without spending a receive; `EventEnvelope`, `enqueue`, `deserialize_image` and `source_table` on the producing side | [Stream and queue consumers](https://standupless.dev/w/webbpulse/documents/01M9CKDCZAHJ9DRM2ECJPD4ZZW) |
| `webbpulse.events.webhooks` | `WebhookDispatcher`, `WebhookSender`, `RetryPolicy`, `signature_headers`: signed outbound webhooks with jittered retries and a dead-letter hook | [Outbound webhooks](https://standupless.dev/w/webbpulse/documents/01M9CKDSE2JZPNVQBN4Z9RR4K4) |
| `webbpulse.messages` | `STATUS_MESSAGES`, `refusal`, `forbidden`, `unauthenticated`, `rate_limited`: the user-facing sentence each refusal renders; `extract_mentions` for `@handle` mentions in Markdown | [Error handlers for DynamoDB and custom exceptions](https://standupless.dev/w/webbpulse/documents/01M9CKDCBDE53920SB2MZ04S6Y) |
| `webbpulse.pagination` | First page first: `PageResult` (items and `next_cursor`), `PageSource`, and `iter_all(source, reason=...)`, the one way to fetch every page, whose `reason` must be a `FullFetchReason`; `AsyncPageSource` and `aiter_all` are the async twins | PLAT-698, PLAT-723 |
| `webbpulse.dynamodb` | `Repository` with `set_attributes`, `remove_attributes` and `get_many`, `Page`, `encode_start_key` and `decode_start_key`, `query_pages`, `scan_pages` and `page_source` for `iter_all`, `count_pages` for a bounded count, `table_name`, `ttl_at`, `ttl_in`, `encode_numbers`, `new_ulid`, `IdempotencyStore`, and the `DynamoError` family, whose `ConditionFailed` every conditional write raises | [Data access and rate limiting](https://standupless.dev/w/webbpulse/documents/01M9CKD9NQ351ECD852TZJE0K9) |
| `webbpulse.dynamodb.bundle` | `RepositoryRegistry`, `RepositorySpec`, `RepositoryBundle`: repositories declared once and built on first access, so a process loads only the data layer its routes use and asking for any other raises `RepositoryNotInBundle` | |
| `webbpulse.listing` | Real list totals without a Scan: `PagedResponse[T]` (`items`, `next_cursor`, `total`, `total_is_lower_bound`, total on the first page only), `ListTotal`, `include_total_query`; `CounterTable` for maintained counter rows changed atomically with the item write, with de-duplication claims, `GetItem` and `BatchGetItem` reads and a version-checked `backfill`; `count_within_budget` over `Repository.count_pages` for a bounded `Select=COUNT` fallback | PLAT-743 |
| `webbpulse.seed` | Idempotent staging-scale DynamoDB seeding: `Profile`, `EntitySpec` and size distributions, deterministic `generate`, `SeedJob` writers, `run` (one manifest read when current, otherwise only missing items), `purge`, the fail-closed `check_guard`, and `python -m webbpulse.seed --profile module:obj [--dry-run] [--report PATH]` | [Changelog 0.186.0](CHANGELOG.md#01860) |
| `webbpulse.storage` | `presigned_put`, `PresignedUpload`: a presigned S3 PUT bounded by a signed content type and content length; `presigned_get`, `PresignedDownload`: a presigned S3 GET with optional signed response headers; `UPLOAD_CONTENT_TYPES`, `is_allowed_upload` and `disposition_for` for what an upload may declare and how it is served back | [Data access and rate limiting](https://standupless.dev/w/webbpulse/documents/01M9CKD9NQ351ECD852TZJE0K9) |
| `webbpulse.ratelimit` | `rate_limit`, `rate_limit_middleware`, `LimitClass`, `classify`, `identity_from_principal`, a fixed window limiter on one DynamoDB table, failing closed unless `on_error="open"` | [Data access and rate limiting](https://standupless.dev/w/webbpulse/documents/01M9CKD9NQ351ECD852TZJE0K9) |
| `webbpulse.allowance` | `MonthlyAllowance`, `AllowanceDecision`, `month_resets_at`: an amount per tenant per UTC month, such as bytes downloaded, taken in one conditional write on the rate limits table, failing closed unless `on_error="open"` | [Data access and rate limiting](https://standupless.dev/w/webbpulse/documents/01M9CKD9NQ351ECD852TZJE0K9) |
| `webbpulse.email_layout` | `EmailBrand`, `render_email` and the blocks (`Heading`, `Paragraph`, `Button`, `Quote`, `Code`, `BulletList`): one branded, table-based, dark-mode safe email shell with a plain-text alternative, stdlib only | [Branded email shell](https://standupless.dev/w/webbpulse/documents/01M9CKDBQAPW1AJVWM0ZA4T7RC) |
| `webbpulse.email_cap` | `EmailSendCap`, `EmailCapPolicy`, `EmailCapLimits`: outbound email caps per recipient, per tenant and per app day on the rate limits table, off by default, failing closed unless `on_error="open"` | [Outbound email send caps](https://standupless.dev/w/webbpulse/documents/01M9CKDB3HGX9XR6QZ9CK7VE1R) |
| `webbpulse.email_unsubscribe` | `mint_unsubscribe_token`, `read_unsubscribe_token`, `UnsubscribeGrant`, `list_unsubscribe_headers`: signed one-click unsubscribe links bound to the `webbpulse:unsubscribe` audience, so no session or access token decodes as one or vice versa, and the RFC 8058 `List-Unsubscribe` headers | PLAT-208 |
| `webbpulse.audit` | `AuditRecorder`, `AuditCatalogue`, `DynamoAuditLogStore`, `InMemoryAuditLogStore`, `audit_csv`: an append-only tenant audit log with secret scrubbing, tenant-scoped cursors and a formula-safe CSV export | [Tenant audit log](https://standupless.dev/w/webbpulse/documents/01M9CKD7MVQAGW8YDXB9MNE86T) |
| `webbpulse.security` | `hash_password`, `verify_password`, `needs_rehash`, `create_token`, `decode_token`, `bearer_claims` | [Passwords and JWTs](https://standupless.dev/w/webbpulse/documents/01M9CKDQ4Y95DYWXW3B5WQZ50Z) |
| `webbpulse.jose` | `jwk`, `build_jwks`, `build_discovery_document`, `kid_for_der`, `rsa_public_numbers`, `b64url`, `JWKS_PATH`, `DISCOVERY_PATH`: the JWK, JWKS and OIDC discovery builders with only the standard library, for a cold-start-sensitive issuer that must not import `webbpulse.identity`, boto3 or FastAPI; vendorable as one file. `jwk` and `webbpulse.identity.tokens.KmsSigner` take an explicit `kid` | [Changelog 0.194.0](CHANGELOG.md#01940) |
| `webbpulse.tenancy` | The org model shared by every product: `Org`, `Membership`, `OrgContext`, the role matrix and `require_permission`, `partition_key` and the org-keyed `OrgScopedRepository`, `DynamoOrgDirectory` and `DynamoWebhookEventStore` with their `TableSpec` builders, and the FastAPI `org_context_dependency`, `require_org_permission` and `scoped_session_dependency`. `tenancy/core.py` imports only the standard library and pydantic so it can be vendored | PLAT-242 |
| `webbpulse.tenancy.sealed` | `seal` and `open_`, with `seal_secret` and `seal_object`: AES-256-GCM envelopes bound to one org, with data keys from a `KeyProvider`. `webbpulse.tenancy.kms` has `SharedKmsKeyProvider`, which wraps data keys with one shared KMS key; `webbpulse.tenancy.crypto` has `PooledKeyProvider`, one key-encryption key per org that can be shredded | |
| `webbpulse.tenancy.lifecycle` | `provision_org_key` and `delete_org`: an org's encryption key from creation to shredding | |
| `webbpulse.tenancy.export` | `TenantExporter`, `S3ExportStore`, `ExportSource`: a queued whole-tenant export to a zip in S3 behind a short-lived link | |
| `webbpulse.identity` | App-managed identity: password, session, email link, TOTP, OAuth and passkey flows, plus a KMS-backed `TokenService` and a JWKS | [`webbpulse.identity`](https://standupless.dev/w/webbpulse/documents/01M9CKDM1KMTVRNY0YPB1WYM0V), [The WebbPulse unified identity standard](https://standupless.dev/w/webbpulse/documents/01M9CKDKCAACG99CP0Q6H3HX6P) |
| `webbpulse.identity.sso` | `SsoService`, `SsoConnection`, `SsoHooks`: per-tenant OIDC and SAML single sign-on issuing sessions whose `amr` carries `sso`. `OidcSsoClient` and `PublicUrlGuard` are in `webbpulse.identity.sso_oidc`, the SAML client in `webbpulse.identity.sso_saml` and the DNS TXT helpers in `webbpulse.identity.domain_verification` | [Single sign-on](https://standupless.dev/w/webbpulse/documents/01M9CKDJRJTMST83049BH2S1FW) |
| `webbpulse.identity.scim` | `build_scim_router`, `ScimService`, `ScimHooks`, `mint_scim_token`: SCIM 2.0 user and group provisioning for Okta and Entra ID, with per-tenant bearer tokens | [SCIM provisioning](https://standupless.dev/w/webbpulse/documents/01M9CKDJ6T44ZMJRFAV22S5N7Y) |
| `webbpulse.identity.oauth_server` | An OAuth 2.1 authorization server for hosting a remote MCP server: discovery, PKCE code grant, dynamic registration, consent | [Identity: the OAuth 2.1 authorization server](https://standupless.dev/w/webbpulse/documents/01M9CKDNA69CXKX9YJ10SDVT0D) |
| `webbpulse.identity.workload` | `AwsWorkloadVerifier`, `OidcWorkloadVerifier` and `OidcTrust`: prove which workload is calling from a signed STS request or an OIDC token, with no stored key | [Gotchas](#gotchas) |
| `webbpulse.identity.device_grant` | `DeviceGrantService`, `build_device_grant_router`: the OAuth device authorization grant (RFC 8628), so a CLI can sign a person in | |
| `webbpulse.identity.share_tokens` | `mint_share_token`, `verify_share_token`, `claims_or_credential`: bearer tokens for public read-only links, stored as hashes, each granting only its stored capability | |
| `webbpulse.identity.desktop_handoff` | `DesktopHandoffService`, `DesktopRedirectPolicy`, `ChromeExtensionRedirectPolicy`: hands a browser session to a desktop app or Chrome extension with a single-use PKCE code | |
| `webbpulse.identity.local_signer` | `LocalSigner`, and `LocalAuthorizerMiddleware` in `webbpulse.identity.local_authorizer`: in-process stand-ins for KMS signing and the API Gateway JWT authorizer on a local stack | |
| `webbpulse.identity.ephemeral_routes` | Admin-only routes that create, sweep and delete throwaway e2e login users | |
| `webbpulse.device_login` | `DeviceLoginClient`: the CLI side of the device grant, keeping its tokens in the OS keyring | |
| `webbpulse.integrations.github` | `GitHubAppClient`: the App JWT, cached installation tokens, check runs, commit statuses, issue comments, releases, deployments and installation reads, with an optional per-call hook for metering; `load_github_app_settings` for the standard `GITHUB_*` keys; `convert_manifest_code` for the App manifest flow; `GitHubUserAccess`, which proves from the install's user authorization `code` which installations a user can reach | [GitHub App client](#github-app-client) |
| `webbpulse.integrations.github_install` | Multi-tenant GitHub App installs: a signed single-redeem install `state`, `InstallationStore` binding an installation to one org, and `github_install_router` (install start, a setup callback that binds only an installation GitHub lists for the installing user through the OAuth `code`, signed webhook ingress) that hands `(org_id, event)` to `GitHubInstallHooks` and drops unknown, revoked or suspended installations; it needs the `github`, `fastapi` and `tenancy` extras | |
| `webbpulse.integrations.stripe` | `load_stripe_settings` for the standard `STRIPE_*` keys; `stripe_client` for a `stripe.StripeClient`; `verify_webhook_event` and `claim_webhook_event` for a verified, exactly-once webhook receiver; `StripeGateway` for checkout, portal, one customer per owner, seats and cancel on delete | [Stripe](#stripe), [Stripe billing gateway](https://standupless.dev/w/webbpulse/documents/01M9CKDQQ7FCRR5C38BN927Q7Z) |
| `webbpulse.integrations.stripe_sync` | `SubscriptionSync`: one Stripe customer per billing owner, Checkout for a price, and the owner's stored subscription kept in step from verified webhooks; the product supplies a `BillingOwnerStore` | |
| `webbpulse.billing` | `PlanCatalogue`, `Entitlements` and the frontend's `BillingSummary` (with `is_free`) in the vendorable `billing/core.py`; `BillingService` for Checkout, the portal, comp grants and verified, out-of-order-safe Stripe webhook plan sync that keeps the `METERED` list; `load_billing_stripe_settings` reads the Stripe secrets from SSM SecureStrings. `webbpulse.billing.fastapi` adds `billing_router` and `require_entitled` (402); it needs the `tenancy` extra, and Stripe calls need `stripe` | [Shared multi-tenant interface](https://standupless.dev/w/webbpulse/documents/01M9CXXND7YSGM5B902176N6F0) |
| `webbpulse.billing.metering` | `UsageAggregator`, `DynamoUsageCounter`, `require_quota`, `reserve_quota` and the handlers that report usage to Stripe meters: batched usage counters, a ledger and quotas. `webbpulse.billing.usage` has `CounterUsageReader`, which fills `BillingSummary.usage` | |
| `webbpulse.abuse` | The `Detector` protocol over an org's `SignalWindow`, answering a `Verdict` (allow, flag or suspend) with a reason; `SignupVelocityDetector` per IP or card fingerprint on a `RateLimiter`, and `WebhookFloodDetector`; `SuspensionService` suspends and unsuspends through the org directory with a `webbpulse.audit` event (merge `ABUSE_AUDIT_ACTIONS` into the catalogue) and an `OrgSuspended` EMF count to alarm on. `webbpulse.abuse.fastapi` adds `abuse_admin_router` for operator suspend and unsuspend; it needs the `tenancy` extra | [Shared multi-tenant interface](https://standupless.dev/w/webbpulse/documents/01M9CXXND7YSGM5B902176N6F0) |
| `webbpulse.lambda_entry` | `run_uvicorn`, `is_lambda`, `resolve_port`: the AWS Lambda Web Adapter entrypoint, with no Mangum and no handler | [Packaging: the Lambda entrypoint and the container image](https://standupless.dev/w/webbpulse/documents/01M9CKDNZJ70T852DFQG5NMR2P) |
| `webbpulse.testing` | Pytest fixtures: `test_client`, `create_table`, `rate_limit_table`, `make_request_context_headers`, `FakeKms`, `FakeIdempotencyStore`, `FakePresigner`, `FakeQueue`, `FakeWebhookSender`, `FakeStripeGateway`, `sign_stripe_payload`; `assert_entrypoint_isolation` for the per-domain image check; `assert_audit_log_contract` for any `AuditLogStore`; `primary_keys_only` (or `enforce_primary_keys`) makes moto refuse a key that is not exactly the table's primary key, as DynamoDB does; `count_dynamodb_reads` (or the `dynamodb_reads` fixture) counts a block's DynamoDB reads and `assert_at_most(n)` gates N+1 reads | [Packaging: the Lambda entrypoint and the container image](https://standupless.dev/w/webbpulse/documents/01M9CKDNZJ70T852DFQG5NMR2P) |
| `webbpulse.e2e` | A pytest plugin and generic post-deploy suite: route cut, coverage, reachability, identity, frontend and hygiene against a real stage | [End to end tests: the `webbpulse.e2e` plugin](https://standupless.dev/w/webbpulse/documents/01M9CKDADKB8D2BRGPVF0V9ZZS) |
| `webbpulse.e2e.isolation` | `check_app_isolation`, `run_isolation`: calls every route as one org with another org's ids and expects a refusal. `webbpulse.isolation_markers` has `isolation_public` and `isolation_exempt`, which mark a route as not org-scoped without importing pytest | |
| `webbpulse.e2e.iam_probes` | `probe_org_isolation`, `assume_org_session`: checks that a session tagged for one org cannot reach another org's data through IAM | |
| `webbpulse.e2e.page_budget` | `PageBudgetHarness`: page-load measurements for a staging e2e case | [Page-load budget](#page-load-budget) |
| `webbpulse.e2e.visual` | `VisualReview`: images of the product's pages from a local e2e stack, for review on a pull request | [Visual review](#visual-review) |
| `webbpulse.status_page` | A Lambda that renders a status page to S3 from CloudWatch alarms and operator incidents, deployed by the `status-page` Terraform module; the handler is `webbpulse.status_page.handler.handler` | |
| `webbpulse.ops.config` | The `webbpulse-config` console script: operators set keys in the `<prefix>/app` secret and the `/<prefix>/config` parameter | [Operator config CLI](#operator-config-cli) |
| `webbpulse.ops.gh` | The `webbpulse-gh` console script: runs `gh` with the App token, failing closed when no usable token can be obtained, plus its own `stack` command (`webbpulse.ops.gh_stack`) for native stacked pull requests | [GitHub token CLI](#github-token-cli-webbpulse-gh-token) |
| `webbpulse.ops.gh_token` | The `webbpulse-gh-token` console script: mints a short-lived WebbPulse Agent GitHub App installation token for an agent session | [GitHub token CLI](#github-token-cli-webbpulse-gh-token) |
| `webbpulse.ops.gh_review` | The `webbpulse-gh-review` and `webbpulse-gh-review-verify` (`webbpulse.ops.gh_review_roles`) console scripts: submit and check pull request reviews as the WebbPulse Reviewer App | [Reviewing](#reviewing-as-the-reviewer-app-webbpulse-gh-review) |
| `webbpulse.ops.gh_authorship` | The ledger of which agent opened or pushed what, and the git hooks that feed it: `webbpulse-gh-pre-push` and `webbpulse-gh-hooks` (`webbpulse.ops.gh_hooks`) | [Reviewing](#reviewing-as-the-reviewer-app-webbpulse-gh-review) |
| `webbpulse.ops.admin` | The `webbpulse-admin` console script: operators grant, revoke and list admins in a product's identity `users` table | [Operator admin CLI](#operator-admin-cli) |
| `webbpulse.ops.tables` | The `webbpulse-tables` console script: creates local DynamoDB tables, exports their specs for Terraform and seeds the e2e user | [Local tables CLI](#local-tables-cli) |
| `webbpulse.presets` | The `webbpulse-presets` console script: vendors the shared ruff and pyright settings into a repository | [Lint presets CLI](#lint-presets-cli) |
| `webbpulse.tf` | The `wp-tf` console script: device-flow login, speculative plans and run operations on the WebbPulse Terraform control plane, for what stock `terraform` cannot do | [Terraform CLI](#terraform-cli-wp-tf) |

### Console scripts

| Script | Use | Section |
| --- | --- | --- |
| `webbpulse-config` | Set a product's secret and config values | [Operator config CLI](#operator-config-cli) |
| `webbpulse-admin` | Grant, revoke and list a product's admins | [Operator admin CLI](#operator-admin-cli) |
| `webbpulse-tables` | Create, export and seed local DynamoDB tables | [Local tables CLI](#local-tables-cli) |
| `webbpulse-presets` | Vendor the shared ruff and pyright settings | [Lint presets CLI](#lint-presets-cli) |
| `webbpulse-gh`, `webbpulse-gh-token` | Call GitHub as the WebbPulse Agent App | [GitHub token CLI](#github-token-cli-webbpulse-gh-token) |
| `webbpulse-gh-review`, `webbpulse-gh-review-verify` | Submit and check reviews as the Reviewer App | [Reviewing](#reviewing-as-the-reviewer-app-webbpulse-gh-review) |
| `webbpulse-gh-hooks`, `webbpulse-gh-pre-push` | Record which agent pushed a branch | [Reviewing](#reviewing-as-the-reviewer-app-webbpulse-gh-review) |
| `wp-tf` | Work with WebbPulse Terraform runs and variables | [Terraform CLI](#terraform-cli-wp-tf) |

## Local development

uv owns the environment from `pyproject.toml` and the committed `uv.lock`. `uv sync` installs
the `dev` group, which brings in the extras the tests need:

```bash
uv sync --locked
source .venv/bin/activate
ruff check src tests scripts && ruff format --check src tests scripts
mypy
python -m pytest -n 4 --cov=webbpulse --cov-branch
```

## Tests and CI

Tests live in `tests/`, with the larger suites under `tests/domains/`. pytest turns warnings into
errors and caps xdist at four workers. Hypothesis tests carry the `property` marker:

```bash
python -m pytest tests/test_config.py
python -m pytest -m property
```

On every pull request `.github/workflows/ci.yml` runs the lint, format and mypy checks above, the
tests against minimum line and branch coverage, the property tests again under a logged seed,
`bandit`, `pip-audit`, and workflow, dependency-pin and standards checks. Changes to the identity
package, its SSO tests, `pyproject.toml`, `uv.lock` or `ci.yml` also run SSO tests against a
Keycloak container. The required check is `all-checks-passed`. Code scanning and a weekly mutation
run are separate workflows.

## Releasing

There is no staging branch: pull requests go to `main`, and a release is part of a pull request.

1. Bump the version in `src/webbpulse/_version.py`, its only source, and add a
   [CHANGELOG.md](CHANGELOG.md) entry.
2. End the pull request title with `, release X.Y.Z`. When the squash commit lands on `main`,
   `release.yml` reads that subject and pushes the tag `vX.Y.Z`.
3. The tag runs `publish.yml`, which publishes the package to CodeArtifact through the `publish`
   GitHub Environment and attaches the status page Lambda, `status_page_generator.zip` and its
   `.sha256`, to the GitHub release.
4. Once the tag exists, sync the lint presets. The shared Standards check reads them from a copy
   in [WebbPulse/.github](https://github.com/WebbPulse/.github), and a repository that pins a
   version missing there fails its check. In a worktree of that repository, run
   `python3 actions/standards/sync_presets.py --write` and open a pull request, or update the
   sync pull request that is already open. Read the preset diff, not only the green comparison,
   which proves the copy is exact and not that the rules are good, and call out any loosened
   rule in the pull request body.

More detail is in [CI and releases](https://standupless.dev/w/webbpulse/documents/01M9CKDPH5EVKSQAGV33C5Y9JT).

## Wiring a FastAPI domain Lambda

A complete domain, from settings to the process the Web Adapter talks to.

```python
# app/posts/settings.py
from functools import lru_cache

from webbpulse.config import BaseServiceSettings


class Settings(BaseServiceSettings):
    table_prefix: str = "webbpulse-staging"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
```

```python
# app/posts/repository.py
from webbpulse.dynamodb import Repository


class Posts(Repository):
    logical_name = "posts"
```

```python
# app/posts/api.py
from fastapi import APIRouter, Depends

from webbpulse.ratelimit import rate_limit

router = APIRouter(prefix="/posts", tags=["posts"])


@router.post("", dependencies=[Depends(rate_limit(limit=10, window_seconds=900, namespace="posts"))])
async def create_post() -> dict[str, str]:
    return {"status": "created"}
```

```python
# app/posts/app.py
from fastapi import FastAPI

from webbpulse.http import create_app

from app.posts.api import router
from app.posts.settings import get_settings


def build_app() -> FastAPI:
    return create_app(
        [router],
        service_name="posts",
        version="1.4.0",
        settings=get_settings(),
        dynamodb_error_handlers=True,
    )
```

```python
# app/posts/entrypoint.py
from webbpulse.lambda_entry import run_uvicorn
from webbpulse.logging import configure_logging
from webbpulse.otel import configure_tracing

from app.posts.app import build_app


def main() -> None:
    configure_logging(level="INFO", service="posts", environment="staging")
    configure_tracing("webbpulse-staging-posts", environment="staging")
    run_uvicorn(build_app())


if __name__ == "__main__":
    main()
```

`create_app` adds, in the order a request traverses them, CORS when any origins are configured,
`RequestIdMiddleware`, the request log, gzip compression, the structured error handlers, and a
`GET /health` route. Every error renders in one envelope,
so a validation failure, an unhandled exception and a request to a path that does not exist
all have the same shape and none leaks a stack trace:

```json
{"success": false, "status": 422, "message": "...", "request_id": "..."}
```

The container image, the Web Adapter environment variables and the Dockerfile are in
[Packaging: the Lambda entrypoint and the container image](https://standupless.dev/w/webbpulse/documents/01M9CKDNZJ70T852DFQG5NMR2P).

## Operator config CLI

Every product keeps its secrets in one Secrets Manager JSON secret, `<prefix>/app`, and its
private non-secret configuration in one SSM String parameter, `/<prefix>/config`, holding a
JSON object. Terraform creates both and ignores their values; operators set the values with
their own AWS SSO identity through `webbpulse-config`. Every product already depends on
`webbpulse` with boto3 (the `dynamodb` extra), so the script is on the path in each product
repo:

```bash
export AWS_PROFILE=CarModPicker-Staging/AgentToolkit

uv run webbpulse-config --prefix carmodpicker-staging secret set OAUTH_GITHUB_CLIENT_SECRET
openssl rand -base64 32 | uv run webbpulse-config --prefix carmodpicker-staging secret set SECRET_KEY
uv run webbpulse-config --prefix carmodpicker-staging secret keys
uv run webbpulse-config --prefix carmodpicker-staging secret unset OLD_KEY

uv run webbpulse-config --prefix carmodpicker-staging config set ALLOWED_EMAILS '["a@b.c"]'
uv run webbpulse-config --prefix carmodpicker-staging config get ALLOWED_EMAILS
uv run webbpulse-config --prefix carmodpicker-staging config unset ALLOWED_EMAILS
```

| Command | Does |
| --- | --- |
| `secret set KEY` | Reads the value from a hidden, confirmed prompt on a terminal, otherwise from stdin with one trailing newline dropped, and merges it into the secret |
| `secret unset KEY` | Removes one key |
| `secret keys` | Prints key names, one per line; no command prints a secret value |
| `config set KEY VALUE` | Stores VALUE as JSON when it parses, otherwise as a string; `--string` forces a string. Creates a missing parameter holding just that key |
| `config get [KEY]` | Prints one value (a string raw, anything else as JSON), or the whole object |
| `config unset KEY` | Removes one key |

A secret write stages a new version under the `WEBBPULSE_CONFIG_PENDING` label and moves
`AWSCURRENT` to it with `UpdateSecretVersionStage`, naming the version it read, so Secrets Manager
refuses the move if anything else became current in between. The tool then re-reads and retries,
and exits with the conflict code if the value keeps moving. A refused or conflicting attempt leaves
an unlabelled version behind and never changes what readers see. The identity needs
`secretsmanager:UpdateSecretVersionStage` as well as `secretsmanager:PutSecretValue`.

Target options go before or after the subcommand. `--prefix` resolves both names;
`--secret-id` and `--parameter-name` override either for an estate with non-standard names
(Portfolio's secret is `webbpulse-<env>/app`). `--profile` and `--region` default to the AWS
SDK chain, so `AWS_PROFILE` and the profile's region work unchanged.

Every write re-reads the current object, changes one key and keeps every other key. SSM has no
conditional write, so a parameter write checks the version again just before writing, which
narrows the race without closing it. If another writer landed in between it
retries from a fresh read, and after three retries it gives up without writing. Setting a
key to the value it already holds, or unsetting an absent key, writes nothing. Empty keys
and empty secret values are refused, and a secret key that is not UPPER_SNAKE draws a
warning.

`config set` on a parameter that does not exist yet creates it as a Standard tier `String`
holding `{"KEY": VALUE}`, with the description the platform-modules `operator-config` module
sets, and prints that it did. That seeds a fresh environment before its first plan imports the
parameter, with no raw `aws ssm put-parameter`. The create never overwrites: if another writer
created the parameter first, the key is merged into theirs as usual. Tags are not set, so an
estate whose provider has `default_tags` sees the import plan an in-place tag update. `config
get` and `config unset` on a missing parameter still exit `3` and create nothing.

Data goes to stdout and diagnostics to stderr. Exit codes: `0` ok, `1` AWS or SDK error, `2`
usage or a refused value, `3` the secret or parameter does not exist (apply terraform
first), `4` the stored value is not a JSON object, `5` a concurrent change outlasted the
retries, `6` `config get` found no such key.

## Operator admin CLI

A product admin is a row in the product's identity `users` table (`<prefix>-users`) with
`is_admin` set. `webbpulse-admin` grants, revokes and lists admins, finding a user by address
through the `email_lower-index` or by id:

```bash
uv run webbpulse-admin --profile CarModPicker-Staging/AdministratorAccess \
    --prefix carmodpicker-staging grant --email someone@example.com
uv run webbpulse-admin --profile CarModPicker-Staging/AdministratorAccess \
    --prefix carmodpicker-staging revoke --user-id 3f2c0e1a-0000-0000-0000-000000000000
uv run webbpulse-admin --profile CarModPicker-Staging/AgentToolkit \
    --prefix carmodpicker-staging grant --email someone@example.com --dry-run
uv run webbpulse-admin --profile CarModPicker-Staging/AgentToolkit \
    --prefix carmodpicker-staging list
```

| Command | Does |
| --- | --- |
| `grant (--email E \| --user-id ID) [--dry-run]` | Sets `is_admin`, `admin_granted_by` and `admin_granted_at`, and removes the revoke attributes |
| `revoke (--email E \| --user-id ID) [--dry-run]` | Clears `is_admin`, sets `admin_revoked_by` and `admin_revoked_at`, and removes the grant attributes |
| `list` | Prints each admin as `<user id>\t<masked email>`, sorted by id |

`list` and `--dry-run` only read, so `AgentToolkit` is enough; a `grant` or `revoke` that writes
needs `AdministratorAccess`. `--profile` is required: the tool never falls back to `AWS_PROFILE`
or the default credential chain. `--region` defaults to the profile's region. `--prefix` resolves `<prefix>-users` and
`--table-name` overrides it. Target options go before or after the subcommand.

Each write is one conditional `UpdateItem` requiring the row to exist and to be in the
opposite state, so a repeated grant or revoke writes nothing and says so, and a lost race
with another operator reads back as a no-op. The acting identity is the ARN
`sts:GetCallerIdentity` returns. Every `grant` and `revoke`, dry runs and no-ops included,
prints one JSON audit line on stdout (`event`, `action`, `user_id`, masked `email`, `table`,
`actor_arn`, `at`, `changed`, `dry_run`); the row itself keeps who made the latest change and
when. There is no separate audit table. Addresses are only ever printed masked, as
`t***@g***.com`.

Data goes to stdout and diagnostics to stderr. Exit codes: `0` ok, `1` AWS or SDK error, `2`
usage, `3` no such user, `4` the users table does not exist.

## Local tables CLI

`webbpulse-tables` (also `python -m webbpulse.ops.tables`) works from a product's `TableSpec`
list, named as `module:ATTR`:

| Command | Does |
| --- | --- |
| `create-local --specs module:ATTR` | Creates the product's tables and the identity tables on a local DynamoDB; `--no-identity` skips the identity ones |
| `export-json --specs module:ATTR --out FILE [--check]` | Writes the specs as JSON for Terraform; `--check` fails when the file is out of date instead |
| `seed-user [--admin] [--set KEY=VALUE]` | Creates the e2e user from `E2E_USER_EMAIL` and `E2E_USER_PASSWORD` |

`create-local` and `seed-user` need `--endpoint-url` or `DYNAMODB_ENDPOINT_URL` and refuse an AWS
host. The script needs the `dynamodb` extra, and `seed-user` also `security`. The table prefix is
`--prefix` or `DYNAMODB_TABLE_PREFIX`. Exit codes: `0` ok, `1` DynamoDB error, `2` usage, `3` endpoint refused, `4` the exported file is out of date.

## Lint presets CLI

`webbpulse-presets` copies the shared settings into a repository as `.webbpulse/ruff.toml` and
`.webbpulse/pyrightconfig.json`, and records the version in `.github/standards.toml`:

```bash
uv run webbpulse-presets sync
uv run webbpulse-presets check
```

`sync` refuses to overwrite a copy that differs unless `--force` is given. Both take `--root`.

## GitHub token CLI (`webbpulse-gh-token`)

Agent sessions call GitHub as the WebbPulse Agent GitHub App, not through a shared user
token, so each draws on the App installation's own rate limit and holds a credential that
expires within the hour (SEC-13). Install it with the `gh-token` extra and hand its output
to `gh` through `GH_TOKEN`:

```bash
export GH_TOKEN="$(webbpulse-gh-token)"
GH_TOKEN="$(webbpulse-gh-token)" gh pr checks 123 --watch
eval "$(webbpulse-gh-token --shell)"   # also exports GH_TOKEN_EXPIRES_AT
```

Install and upgrade with the same command. It authenticates to CodeArtifact through the
`keyring` CLI with the `keyrings.codeartifact` backend, named in the environment because the
global `keyringrc.cfg` no longer defaults to it (PLAT-465). Give a `>=` version floor, never an
exact `==` pin, and `--refresh` skips a cached index page that predates the release. A 401 whose trace ends in `TokenRetrievalError`
means the SSO session expired: run `aws sso login --sso-session webbpulse` and retry.

```bash
PYTHON_KEYRING_BACKEND=keyrings.codeartifact.CodeArtifactBackend \
  uv tool install --force --refresh --keyring-provider subprocess \
  --index-url https://aws@webbpulse-432410731887.d.codeartifact.us-west-2.amazonaws.com/pypi/python/simple/ \
  "webbpulse[gh-token,tf]>=<version>"
```

A bare `uv tool upgrade webbpulse`, or `uv tool install` without these flags, stays on the old
version (PLAT-468, PLAT-695). uv never writes credentials into the tool receipt, the `aws@`
username included, so a command that falls back to the receipt's index URL gets a 401, and
`uv tool upgrade` reports that as "Nothing to upgrade". An exact `==` pin in the receipt holds
the tool at that version even when the flags are right. The command above replaces both: it
supplies the username on every run and rewrites the receipt with the floor.

It reads the App id and private key from the Management account's
`webbpulse-platform/agent-github-app` secret with the `WebbPulse-Management/AgentToolkit` SSO
profile (`--profile`, `--secret-id`, `--region`), signs an RS256 App JWT, finds the App's
installation on `--organization` (default `WebbPulse`) unless the secret pins
`GITHUB_APP_INSTALLATION_ID`, and exchanges the JWT for an installation token. The token is
kept in the OS keyring until ten minutes before it expires, so separate shell calls reuse one
token an hour without touching AWS; a plaintext keyring is never used, and `--no-cache` mints
every time. The private key is never written anywhere, the token goes only to stdout, and a
terminal on stdout is refused. Exit codes: `0` success, `1` failure, `2` usage, or
stdout is a terminal.

`webbpulse-gh <gh args...>` is the fail-closed form (PLAT-458). An empty `GH_TOKEN` makes `gh`
fall back to the operator's own login, so the wrapper obtains the token in-process through the
same keyring-or-mint path and starts `gh` only once it holds a non-empty,
unexpired token. Every argument goes to `gh`; settings come from `WEBBPULSE_GH_ORGANIZATION`,
`WEBBPULSE_GH_PROFILE`, `WEBBPULSE_GH_REGION` and `WEBBPULSE_GH_SECRET_ID`. `gh` reads the token
from a private configuration directory (`GH_CONFIG_DIR`, mode `0700`, files `0600`) made for
that call, so the token is in neither its arguments nor its environment, where `ps -E` would
show it (PLAT-992). After the call that directory holds a dummy token, and a later call deletes
it once it is a day old: a `gh` that finds no sign-in there would use the operator's own login.
`GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` are removed, the
caller's own `config.yml` still applies, and `gh`'s exit code is the wrapper's. Any failure
exits `1` without starting `gh`. Commands that could print the token are refused with exit `1`
before any token is obtained (PLAT-463): every `auth` subcommand except `status`,
`git-credential` and `setup-git`, `auth status -t`/`--show-token`, `config`, `alias`,
`extension`/`ext`, `copilot`, and any first word that is not a `gh` built-in, which would run a
user alias or extension that can read the token. A flag before the command is refused too, so
write `webbpulse-gh pr list -R owner/repo`, not `webbpulse-gh -R owner/repo pr list`; only
`--help`, `-h` and `--version` may stand alone.
`GH_PAGER`, `GH_EDITOR` and `GH_BROWSER` are pinned to `cat`, `false` and `echo`. `auth
git-credential` still works as git's credential helper.

The wrapper never runs itself (PLAT-992). A `gh` on `PATH` that is `webbpulse-gh`, or a script
that runs it, is refused before a token is obtained, and `gh` runs with `WEBBPULSE_GH_ACTIVE`
set, which makes any `webbpulse-gh` started from inside it exit `1`. The one exception is git
asking for a credential, once. So a git hook that runs during `gh pr create` cannot call
`webbpulse-gh`.

`webbpulse-gh --webbpulse-version` prints the installed release (`webbpulse 0.211.0`) without
obtaining a token; `--version` is still `gh`'s own (PLAT-822). Set `WEBBPULSE_GH_MIN_VERSION`
to a release such as `0.211.0` and `webbpulse-gh`, `webbpulse-gh-token` and
`webbpulse-gh-review` refuse with exit `1`, before any token is minted, when the installed
release is older or the floor is not a dotted run of numbers. Unset or blank means no check.

Every `webbpulse-gh` process on a machine shares GitHub's rate limits, so they share three
safeguards (PLAT-916), kept under `$WEBBPULSE_GH_STATE_DIR` (default
`$XDG_CACHE_HOME/webbpulse/gh`, then `~/.cache/webbpulse/gh`; with no home they are off):

- **A concurrency cap.** Every `gh` call holds one of `WEBBPULSE_GH_MAX_CONCURRENCY` (default
  `4`) file-lock slots until it exits, so parallel agents cannot burst past GitHub's secondary
  limit. A call that finds every slot busy for two minutes is not run: it exits `71` and names
  the PIDs that hold them. Watch polls may use only half of the slots and stand back while a
  one-off call waits; a watch holds none between polls. A `gh` whose output is captured is
  stopped after five minutes, with exit `124`. A state directory that is a link, belongs to
  someone else or can be written by others is reported and not used.
  `auth`, `help`, `version` and `completion` take no slot. A value that is not a positive
  integer is refused before any token is minted.
- **Rate-limit retries for reads.** A read-only command (`view`, `list`, `status`, `diff`,
  `pr checks`, `search`, and `gh api` GETs) whose output is not a terminal has it captured; a
  403 or 429 that is a rate limit is waited out (GitHub's `retry-after` or reset, else a
  jittered backoff) and retried a few times, and the message names which limit it was: the
  secondary limit or the hourly quota. Writes run once and never retried.
- **Watches the wrapper drives itself.** `pr checks --watch` and `run watch <run id>` poll
  `gh ... --json` every `--interval` seconds (default 120, at least 30), refresh the one-hour
  App token between polls, and end by running `gh pr checks` or `gh run view [--exit-status]`
  once, with its output and exit code. A run that passed ends with one line instead, since
  `gh run view` asks for each job's annotations in turn. A rate limit prints one line and the watch keeps
  waiting; only two hours of nothing but rate limits, longer than the hourly quota takes to
  reset, ends it, with exit `74`. Only one process watches a given repository's pull request or run; a second
  one follows the first's status file instead of the API and exits with the same code, and
  takes over if the first stops without a result. `run watch` with no run id still runs as a
  child restarted on each fresh token (PLAT-512).

Other exit codes of the wrapper's own: `69` when `pr checks --watch` finds no checks registered
within five minutes, which is not a pass (PLAT-562); `75` when the token expired and no fresh one
could be obtained (PLAT-625); `130` when interrupted.

```bash
webbpulse-gh pr checks 123 --watch
```

`webbpulse-gh stack` is the wrapper's own command for GitHub native stacked pull requests
(PLAT-630), run in-process with the App token in a request header, never passed to `gh`: the
`gh stack` extension stays refused. `create` links open pull requests into a stack (or appends
with `--stack N`) and `list` shows the repository's stacks. `merge` squash-merges through the
async merge endpoint and then deletes each merged head branch; it takes only the bottom open pull
request unless `--through PR` names the top of a run to merge together, and it refuses a draft, a
merge state other than CLEAN (BLOCKED included), any pending or red check or status, and, unless
`--allow-unprotected` is given, a base with no required status checks. It never
bypasses rules. `sync` fetches `origin` and moves each local stack branch to the head GitHub
rebased it to, refusing a dirty worktree or a branch with unpushed commits; it never stashes.
Every command takes `--repo OWNER/NAME`, defaulting to the `origin` remote.

An async merge leaves no rule-suite entry, so `merge` proves each merge itself (PLAT-643): the
request had no `bypass_rules`, the pull request was CLEAN and not a draft beforehand, GitHub says
it merged, and every required status check of the base branch's effective rules concluded green
on the head commit before `merged_at`. A rule-suite entry for the merge commit, if GitHub has one,
must say `pass`. Each merged pull request prints
`verified: checks <n>/<n> green at merge, bypass_rules=false`; any failure exits non-zero and names
the context. `verify` of a merge it did not send prints `bypass_rules=not recorded` instead. A base
with no required status checks fails verification, naming the base, unless
`--allow-unprotected` accepts it and the verdict says so. `verify PR...` runs the same checks on
pull requests already merged, by any route, against the stack's base for a stacked pull request
and the branch it merged into otherwise; `--base BRANCH` reads another branch's rules. Treat
that line, not `rulesets/rule-suites`, as the post-merge check for an async merge.

```bash
webbpulse-gh stack create 21 22 23
webbpulse-gh stack merge 21
webbpulse-gh stack merge --through 23
webbpulse-gh stack sync
webbpulse-gh stack verify 21 22
```

### Reviewing as the Reviewer App (`webbpulse-gh-review`)

`webbpulse-gh-review --repo OWNER/NAME --agent-id ID --approve|--request-changes|--comment --body
TEXT NUMBER` submits one review as the WebbPulse Reviewer App and nothing else. It refuses to
approve a pull request that the approving agent opened or pushed, using the authorship ledger
`webbpulse-gh` keeps at `~/.local/state/webbpulse/gh-authorship.jsonl`. The gate compares agent
ids, so two subagents of one Claude Code session can approve each other's work; a ledger line
from 0.207.0, which names no agent, compares the session instead. An approval without an
`--agent-id` is refused with exit `3`.

`--commit SHA` names the reviewed commit, and an approval is refused unless it is the head. An
approval is also refused for a pull request the Agent App opened with no recorded author, and for a
closed one unless it merged into `staging`. When `WEBBPULSE_AGENT_ID` is set, `--agent-id` must
match it. Exit codes: `0` submitted, `1` failure, `2` usage, `3` refused. `WEBBPULSE_GH_LEDGER`
moves the ledger.

An agent names itself with `WEBBPULSE_AGENT_ID` on every command that opens or pushes a pull
request, because Claude Code gives a subagent's shell no id of its own. A script that pushes or
opens a pull request needs it in its environment too:

```bash
WEBBPULSE_AGENT_ID=a0b1c2 webbpulse-gh pr create --fill
WEBBPULSE_AGENT_ID=a0b1c2 git push origin HEAD:tw/my-branch
```

Inside an agent session both commands are refused, and nothing is recorded, while
`WEBBPULSE_AGENT_ID` is unset, blank or malformed. Outside one, neither is affected.
Install `webbpulse-gh-pre-push` as git's `pre-push` hook in each agent worktree so every push
is recorded under the branch it actually updates, over HTTPS or SSH; it aborts a push it cannot
record:

```bash
webbpulse-gh-hooks install --worktree <repo>/.claude/worktrees/<slug>
```

This sets only that worktree's `core.hooksPath`, to hook scripts kept in
`~/.local/share/webbpulse/git-hooks`, which run the repository's own hooks from `.git/hooks`
after recording the push. Inside an agent session a missing `webbpulse-gh-pre-push` aborts the
push. `webbpulse-gh-hooks uninstall --worktree <path>` removes the setting again. Both default to
the current worktree. `install` refuses a repository whose shared config sets `core.bare=true` or
`core.worktree`, or where another scope sets `core.hooksPath`.

`--role sec` marks a security review (PLAT-1049). It is refused unless
`~/.config/webbpulse/review-roles.json`, which the hub writes, lists the `--agent-id`:

```json
{"version": 1, "roles": {"sec": ["a0b1c2"]}, "updated_at": "2026-12-28T00:00:00Z"}
```

The review body then ends with `Review-Role: sec` and `Reviewed-Head: <sha>`. A body that starts
with "SEC review" is refused without `--role sec`, and no body may contain those trailer lines
itself. Reviews without a role never read the roster.

`webbpulse-gh-review-verify` exits `0` only when `--commit` is the pull request's head and the
latest review by that role there is an approval; a later role review of any other kind, a comment
included, ends it. Exit `3` means no approval, `1` that it could not be checked:

```bash
webbpulse-gh-review-verify 395 -R WebbPulse/webbpulse-python --role sec --commit <sha>
```

An optional `--agent-id` satisfies local command hooks that require one; it does not affect the
result.

`webbpulse.ops.gh_review_roles.is_role_approval` makes the same decision in Python. An approval
without trailers counts only if it was submitted before `CUTOVER` in that module and its first
line is exactly `SEC review: APPROVE at <sha>`, optionally followed by ` (stacked on #<n>)`. A "SEC review" that requested changes or was
dismissed counts against an approval with or without trailers, whenever it was submitted.

This prevents mistakes; it is not a security boundary. An agent can name any id, any process
running as the same user can edit the ledger or the roster, the trailers are plain text, and
anyone who can mint the Reviewer App's token can post them directly.

## Terraform CLI (`wp-tf`)

`wp-tf` covers what the stock `terraform` CLI cannot do against the WebbPulse Terraform
control plane. For a configuration with a `cloud {}` block, prefer stock `terraform`:
`terraform login`, then `terraform plan`, `apply`, `state` and `import` work against the plane
directly. Reach for `wp-tf` for device-flow `login` (a short-lived keyring session, the agent
path), `confirm`, `discard`, `status`, `logs`, `runs` and `wait` on VCS-triggered runs, `workspaces`, `var`, and
`plan -w WS DIR` for a speculative plan of a configuration that carries no `cloud {}` block.
`wp-tf apply` is legacy: it keeps working but gets no new features.

`plan` tars a directory, starts a run on a control plane workspace and streams the log. It uploads the
configuration as speculative, so only a plan can use it and a workspace bound to a repository takes it too;
`apply` on such a workspace is refused before anything uploads, since the plane applies only its tracked branch.
Install it with the `tf`
extra (the CodeArtifact `uv tool install` command under the GitHub token CLI, or add the extra to a
project).

```bash
terraform login terraform.webbpulse.com
wp-tf plan -w my-workspace                  # plan the current directory
wp-tf plan infra/prod -w ws-... --detailed-exitcode --destroy
wp-tf plan -w my-workspace --no-follow      # print the run id and return
wp-tf plan -w my-workspace -m "Why"         # label the run; apply takes -m and --destroy too
wp-tf apply infra/prod -w my-workspace      # legacy: plan, ask, then stream the apply
wp-tf apply -w my-workspace --auto-approve  # legacy: apply without asking
wp-tf confirm run-... [--comment ...] [--no-follow]
wp-tf discard run-... [--comment ...]
wp-tf logs run-... [--phase apply] [-f] [--tail 100]
wp-tf status run-...
wp-tf runs my-workspace [--pr 123] [--sha 4ebd8df] [--status applied] [--limit 20] [--json]
wp-tf wait run-... [--until planned|applied|finished] [--timeout 3600] [--interval 10]
wp-tf workspaces
wp-tf var list -w my-workspace              # key, category, flags, value; sensitive ones redacted
wp-tf var get region -w my-workspace [--json]
wp-tf var set region us-west-2 -w my-workspace [--category env] [--hcl] [--description ...]
printf %s "$SECRET" | wp-tf var set api_key --value-stdin --sensitive -w my-workspace
wp-tf var unset region -w my-workspace
wp-tf login [--add-scope state:download]    # sign in through the browser
wp-tf logout
```

- **Key.** It looks for `WP_TF_TOKEN`, then `TF_TOKEN_<host>`, then the `wp-tf login`
  session in the OS keyring (refreshed as needed), then the key `terraform login` wrote to
  `credentials.tfrc.json`.
- **Login.** `wp-tf login` prints a URL and a code, you approve in the browser, and the
  session lasts up to 12 hours. `wp-tf logout` revokes the session on the server and forgets
  it.
- **Scopes.** With no flag, `wp-tf login` gets the control plane's default set.
  `--add-scope SCOPE` asks for the standard set (every read and write scope plus
  `runs:apply`) and the named scope, so adding one never drops the rest. `--scope SCOPE`
  asks for exactly the named scopes, for a narrower session. `state:download` and `admin`
  are granted only when named. `wp-tf login --help` lists the standard set.
- **Apply (legacy).** Prefer stock `terraform apply` with a `cloud {}` block. `wp-tf apply` uploads and plans like `plan`, prints the change counts, then asks
  `Only 'yes' will be accepted to approve.` on stderr and reads the answer from stdin. Any
  other answer discards the run and exits `1`. Without `--auto-approve` it refuses a stdin
  that is not a terminal instead of waiting. Confirming needs `runs:apply`; a 403 says to run
  `wp-tf login --add-scope runs:apply`. `confirm` and `discard` act on an existing run.
  Ctrl-C while the apply streams stops following and leaves the apply running.
- **Variables.** `wp-tf var` reads and writes a workspace's variables. `set` keeps the stored
  category, `hcl` flag and description unless `--category`, `--hcl`/`--no-hcl` or
  `--description` is given, and a sensitive variable stays sensitive. Pass a secret with
  `--value-stdin` (one trailing newline is dropped) so it never lands on a command line or in
  shell history; a value starting with `-` goes after `--`. The plane never returns a
  sensitive value, so `list` and `get --json` show `<sensitive>` and `get` refuses it. Reads
  need `variables:read`, writes `variables:write`; a refusal names the missing scope.
  Changing a sensitive variable as a person also needs a sign-in within 15 minutes.
- **Agent credentials for variables.** Agents write variables through a `wp-tf login`
  session, not a stored key: `wp-tf login --add-scope variables:write` (the standard set
  already includes it) is approved by a person in the browser, held in the OS keyring and
  lasts up to 12 hours. The session is used ahead of the `terraform login` key, which
  usually has only `variables:read`, so the two can sit side by side. No long-lived
  `variables:write` key goes in an app secret or environment variable; `WP_TF_TOKEN` and
  `TF_TOKEN_<host>` override the session, so leave them unset when writing variables.
- **Host.** `--host` or `WP_TF_HOST` sets the host, defaulting to
  `terraform.webbpulse.com`. The API origin comes from the host's discovery document and must
  be https on the host or a subdomain. `--api-url` or `WP_TF_API_URL` can name it instead; it
  must be https, except on a local stack (`localhost`). `login` and `logout` take `--issuer`, or
  `WP_TF_ISSUER`, for the identity issuer.
- **Access gate.** A gated host needs the gate's origin-verify value. `WP_TF_GATE` wins when
  set. Otherwise, with AWS credentials that can read it, `wp-tf` reads the SecureString
  `/<prefix>/access-gate/origin-verify` from SSM. The prefix comes from `--gate-prefix`, then
  `WP_TF_GATE_PREFIX`, then the host: `webbpulse-terraform-prod` for `terraform.webbpulse.com`
  and `webbpulse-terraform-stg` for `staging.terraform.webbpulse.com`. The region is the AWS
  profile's, else `us-west-2`. When the environment sets no `AWS_PROFILE`,
  `AWS_DEFAULT_PROFILE` or `AWS_ACCESS_KEY_ID`, the read uses the host's own profile if it is
  configured: `WebbPulse-Terraform-Production/AgentToolkit` for `terraform.webbpulse.com` and
  `WebbPulse-Terraform-Staging/AgentToolkit` for `staging.terraform.webbpulse.com`. A profile
  you set is never overridden. With no credentials it goes on without a gate. A host default
  that cannot be read prints a warning naming the parameter and the profile that can read
  it, and a prefix named on purpose that cannot be read fails the command.
- **What a pending run is waiting on.** `wp-tf status` prints the run's JSON to stdout. For a
  `pending` run it also prints one line to stderr, such as `run-... is pending: Queued behind
  run-..., which is applying.` Other reasons are a speculative plan slot, a start the plane never
  made, and an execution that has not picked the run up yet. The line comes from the plane's
  `waiting_on` field. A plane too old to send that field gets the same reason worked out from
  `queued_behind` and `execution_arn`, with one extra read of the run ahead.
- **For agents: find a run, then wait on it.** Use `wp-tf runs` and `wp-tf wait` instead of
  reading the API with a token of your own.
  - `wp-tf runs <workspace>` takes a name or `ws-` id and prints one tab-separated line per run,
    newest first: id, status, source (`PR #N`, else the branch, else what started it), short
    commit, created time and `+add ~change -destroy`. `--pr N` keeps one pull request's runs,
    `--sha` a commit prefix, and `--status` some statuses (repeatable or comma-separated).
    `--limit` caps the count (default 20), and `--json` prints the same fields as a list. The
    plane returns the workspace's whole run list and the filters apply locally.
  - `wp-tf wait <run>` reads the run every `--interval` seconds without printing its log, then
    prints one line and exits with a code you can branch on:

    | Exit | `--until planned` | `--until applied` | `--until finished` (default) |
    |---|---|---|---|
    | 0 | the plan finished with no changes | applied, or ended at a plan with no changes | ended any way but a failure |
    | 1 | errored, cancelled or discarded | the same | the same |
    | 2 | the plan finished with changes | ended at a plan with changes, never applied | never |
    | 3 | `--timeout` ran out (default 3600 seconds) | the same | the same |

    For example, `wp-tf runs Standupless-staging --pr 123 --limit 1` finds the pull request's
    speculative plan, and `wp-tf wait <run> --until planned` returns 2 when that plan has changes.
- **Working directory.** When a workspace has a working directory, run `wp-tf` from that
  directory. The upload is rooted that many levels up, as HCP Terraform does.
- **What the upload skips.** go-slug's defaults always apply: `.git/` and `.terraform/` are
  left out and `.terraform/modules/` is kept. A `.terraformignore` at the upload root then
  filters it with HCP Terraform's rules: a pattern without a leading `/` matches at any
  depth, a trailing `/` matches directories, `!` brings a path back and the last match
  wins. Without a `.terraformignore`, inside a git work tree, every path git ignores is
  left out too, so a gitignored `.venv` or `node_modules` never ships; with no git it falls
  back to the defaults. Local `*.tfstate` files are always skipped, and `.tfvars` files are
  configuration, so they are uploaded. wp-tf prints the bundle size, file count and the
  rules it used before the upload. Uploads over 250 MB (250,000,000 bytes, the API limit)
  are refused, and so are symlinks by the runner.
- **Output and exit codes.** Log lines go to stdout and progress to stderr. It exits `0` when
  the plan or apply succeeds and `1` on any failure or a declined apply. It exits `2` under
  `--detailed-exitcode` when the plan has changes, and `130` after Ctrl-C, which cancels a
  run that is still planning; Ctrl-C in `wp-tf wait` leaves the run alone. Tokens and the gate
  value are never printed.

## GitHub App client

`webbpulse.integrations.github` (the `github` extra) is a small synchronous client for a
GitHub App. It reads its configuration from the standard keys in the `<prefix>/app` secret,
with a non-empty environment variable of the same name winning per key:

| Key | Required | Holds |
| --- | --- | --- |
| `GITHUB_APP_ID` | yes | The App id |
| `GITHUB_PRIVATE_KEY` | yes | The App private key as PEM, PKCS1 or PKCS8, with real newlines; a literal `\n` is not unescaped |
| `GITHUB_APP_INSTALLATION_ID` | no | Pins one installation; without it the installation is looked up per repository and cached |
| `GITHUB_CLIENT_ID` | no | The App's OAuth client id, for the product's own use |
| `GITHUB_CLIENT_SECRET` | no | The App's OAuth client secret, for the product's own use |
| `GITHUB_WEBHOOK_SECRET` | no | The webhook signing secret, for the product's own use; check it with `webbpulse.http.verify_hmac_signature` |

```python
import os

from webbpulse.integrations.github import CheckRunOutput, GitHubAppClient, load_github_app_settings

settings = load_github_app_settings(os.environ["APP_SECRETS_ARN"])
with GitHubAppClient.from_settings(settings) as github:
    github.create_check_run(
        "WebbPulse/example",
        name="Example",
        head_sha=sha,
        conclusion="success",
        output=CheckRunOutput(title="Passed", summary="All checks passed."),
    )
```

Installation tokens are cached per client instance until five minutes before they expire.
Every failure is a `GitHubError` subclass chosen by status (`GitHubNotFound`,
`GitHubRateLimited` with `retry_after`, and so on). Only a 2xx is success: redirects are
never followed, and a 3xx, such as a renamed repository's 301, raises `GitHubRedirected`
with its `location`. A 403 whose body names a secondary rate limit is a `GitHubRateLimited`
too, and `retry_after` is always set: `Retry-After`, else the time to `X-RateLimit-Reset`
(at least a second) when the primary budget is spent, else `SECONDARY_RATE_LIMIT_SECONDS` (60).
To meter calls against a budget of your own, pass `call_hook=`: an object with
`before_call(call)`, which may raise to refuse the call, and `after_call(call, status_code,
headers)`, which sees each answer's `X-RateLimit-*` headers. `call.installation_id` is None
for App JWT calls. The private key, client secret,
webhook secret and tokens stay out of reprs, error messages and logs. Webhook routing and
product naming stay in the product.

Typed reads cover repositories, accounts by id, commits, comparisons, pull requests with
their commits and files, check runs and check suites, deployments and their statuses, issues
and their comments, labels, reviews, native stacks, tags and releases; releases can also be
created and updated. Reads retry a 5xx, a dropped connection or a refused
token (re-minted) up to `read_attempts` times with doubling backoff; writes never retry.
Listings take 100 per page and stop at a short page or after `max_pages` (default 10), so a
result of `100 * max_pages` items may be truncated. `download_tarball` and
`download_release_asset` stream to a file with a `max_bytes` limit and answer its size and
SHA-256. The redirect GitHub answers is followed only to its own archive and asset hosts,
without the installation token, and the signed URL never appears in errors or logs.

An App is created per environment through GitHub's manifest flow: the product posts its
manifest to `https://github.com/settings/apps/new` (or
`https://github.com/organizations/<org>/settings/apps/new`) with a `state`, GitHub redirects
back with a one-time `code`, and `convert_manifest_code(code)` answers the new App with its
credentials masked. It needs no App configuration. Write the credentials into the `app`
secret under the keys above in one version with
`SecretStore(client, secret_id).set_many(app.app_secret_values())` from `webbpulse.ops.config`,
or by hand with `webbpulse-config secret set`. The writer needs `secretsmanager:GetSecretValue`,
`secretsmanager:DescribeSecret`, `secretsmanager:PutSecretValue` and
`secretsmanager:UpdateSecretVersionStage` on that secret only, and the app-secrets module needs
`json_preserve_unmanaged` so an apply keeps the keys.

## Stripe

`webbpulse.integrations.stripe` (the `stripe` extra) configures the official `stripe`
package from the standard keys in the `<prefix>/app` secret, with a non-empty environment
variable of the same name winning per key. Each product has its own Stripe account, so each
product and environment holds its own keys:

| Key | Required | Holds |
| --- | --- | --- |
| `STRIPE_API_KEY` | yes | A restricted key (`rk_`), preferred, or the secret key (`sk_`); a publishable key is refused |
| `STRIPE_WEBHOOK_SECRET` | no | The webhook endpoint's signing secret (`whsec_`); needed only to receive webhooks |
| `STRIPE_API_VERSION` | no | Pins the API version the client sends; left unset, the SDK's own version, which its types describe |

The keys are set by an operator with the `webbpulse-config` CLI, never through Terraform. A
webhook signing secret in particular must never pass through a Terraform variable, resource
or data source, since plan and state hold it in plaintext; the app-secrets module needs
`json_preserve_unmanaged` so an apply keeps the keys.

```bash
uv run webbpulse-config --prefix carmodpicker-staging secret set STRIPE_API_KEY
uv run webbpulse-config --prefix carmodpicker-staging secret set STRIPE_WEBHOOK_SECRET
```

```python
from webbpulse.integrations.stripe import (
    StripeSignatureError,
    claim_webhook_event,
    load_stripe_settings,
    stripe_client,
    verify_webhook_event,
)

settings = load_stripe_settings()
client = stripe_client(settings)
session = client.v1.checkout.sessions.create(params={"mode": "subscription", ...})

@router.post("/stripe/webhooks")
async def stripe_webhook(request: Request) -> Response:
    try:
        event = verify_webhook_event(await request.body(), request.headers.get("stripe-signature"), settings, client=client)
    except StripeSignatureError:
        return Response(status_code=400)
    if not claim_webhook_event(event, idempotency_store):
        return Response(status_code=200)
    handle(event)
    return Response(status_code=200)
```

`verify_webhook_event` takes the raw body bytes only, never a parsed and re-serialised
copy, and refuses a delivery signed more than five minutes ago. A missing signing secret
raises `StripeNotConfigured`; a missing, wrong, malformed or stale signature raises
`StripeSignatureError`; both are `StripeIntegrationError`. `claim_webhook_event` claims
`stripe:event:<id>` for seven days through any store with an `IdempotencyStore`-shaped
`claim`, and answers False for a redelivery; release `event_claim_key(event.id)` when the
work fails so Stripe's retry can win. In tests, `webbpulse.testing.sign_stripe_payload`
signs a body the way Stripe does, and `FakeIdempotencyStore` stands in for the table.

`StripeGateway` wraps the billing calls on top: Checkout and portal sessions, one customer
per owner however many checkouts race, seat changes, cancel on account delete, and a
`verify_webhook` that answers a parsed `StripeEvent`. See [Stripe billing gateway](https://standupless.dev/w/webbpulse/documents/01M9CKDQQ7FCRR5C38BN927Q7Z).

## Step-up gate

`require_recent_auth(max_age_seconds)` guards a sensitive route on how recently the person
signed in, read from the `auth_time` claim. It composes with the scope check by taking it as
its claims dependency, and API keys pass it, since a key has no login to age:

```python
from fastapi import Depends

from webbpulse.identity import claims_or_api_key, require_recent_auth, require_scopes

claims = claims_or_api_key(store=api_keys)
admin = require_scopes("workspace:admin", claims_dependency=claims)
sudo = require_recent_auth(600, claims_dependency=admin)


@router.delete("/workspaces/{workspace_id}")
def delete_workspace(workspace_id: str, caller=Depends(sudo)) -> None: ...
```

A login older than the window, or a token with no `auth_time`, is refused with a 401 in the
shared envelope and an RFC 9470 challenge, so a frontend can prompt for step-up and retry. Pass
`methods=SECOND_FACTOR_METHODS` (from `webbpulse.identity.recent_auth`) to also require a second
factor or passkey:

```
HTTP/1.1 401
WWW-Authenticate: Bearer error="insufficient_user_authentication", error_description="A more recent authentication is required", max_age=600

{"success": false, "status": 401, "message": "A more recent authentication is required.",
 "request_id": "...", "error_code": "STEP_UP_REQUIRED", "max_age": 600}
```

The client steps up on `POST <issuer path>/step-up` with a bearer token and one of
`{"password": "..."}`, `{"code": "123456"}` or `{"challenge_id": "...", "credential": {...}}`,
and gets `{"access_token", "token_type": "Bearer", "expires_in"}` back with no cookie change.
The password is checked exactly as login checks it and counts toward the same lockout; it is
enough on its own even when the user has MFA, as in GitHub sudo mode. A user with neither a
password nor a second factor gets 503 `MFA_NOT_CONFIGURED`. Step-up records its `auth_time` on
the refresh family, and a refresh carries the family's `auth_time` rather than bumping it, so
refreshing never counts as signing in again. In an e2e suite, `webbpulse.e2e.step_up(session,
password)` or the `stepped_up_session` fixture steps up the run's user and refreshes onto the
new `auth_time`. Tokens minted by the OAuth authorization server for MCP clients carry no
`auth_time`, so the gate refuses them by design.

## Session payload

A product can let one token response restore the session, the user and the web app's boot
data together. Implement `session_payload(user) -> SessionPayload | None` on the identity
hooks (`SessionPayloadHooks`; `BaseIdentityHooks` returns `None`):

```python
from webbpulse.identity import BaseIdentityHooks, SessionPayload


class Hooks(BaseIdentityHooks):
    def session_payload(self, user) -> SessionPayload | None:
        return {"user": {"id": user["id"], "name": user["name"]}, "boot": {"plan": user["plan"]}}
```

`user` and `boot` are then added to the success body of `POST /refresh`, login, the MFA
second leg, sign-up and the desktop handoff exchange, after `access_token`, `token_type`,
`expires_in` and anything the flow adds; `@webbpulse/auth`'s `receiveBootData` reads them.
The contract:

- Only `user` and `boot`, each any JSON value. Any other key, or one the body already holds,
  raises `SessionPayloadRejected` and fails the request, so the hook can never replace a
  token field, `mfa_*` or `factors`.
- Only the signed-in user's own data that the user may see. Never a token, a secret, a
  password hash or another user's data: the body reaches the browser.
- It runs synchronously, once per response, after the sign-in or refresh is accepted and
  the tokens are minted. A refused refresh (401, reuse detection, rate limit), a failed
  login and an MFA challenge never call it. `user` is the row the flow already loaded, so
  keep further reads to a minimum.
- Without the hook, or when it returns `None`, the body is exactly the one it was before.
  Step-up responses never carry it.

## Page-load budget

`webbpulse.e2e.page_budget` measures how fast a page becomes usable in a staging e2e case and
records it for the shared e2e workflow gate. Each page is opened cold several times under one
fixed throttling profile, `slow4g`, and every run reports its outcome timings, `ready_ms` (until
the page's usable-content marker shows) and `lcp_ms` (Largest Contentful Paint), alongside its
request count, critical-path waterfall depth, duplicate requests and per-entity fan-outs, so a
regression points at its cause.

Nothing in the module fails on a budget. The workflow gate takes each page's median over the
runs and fails only on the timing ceilings. Request count and depth are proxies, so their
ceilings are report-only everywhere: an overage shows in the job summary and never fails.

Adopt it in one PR. List the plugin after `webbpulse.e2e` in `e2e/conftest.py`, and override
the templater when your URLs carry ids of your own shape:

```python
import pytest

from webbpulse.e2e.page_budget import PathTemplater

pytest_plugins = ["webbpulse.e2e", "webbpulse.e2e.page_budget"]


@pytest.fixture(scope="session")
def page_budget_templater() -> PathTemplater:
    return PathTemplater().with_patterns(r"[A-Z][A-Z0-9]{1,9}-\d+")
```

Put the ceilings in `page-budget.json` at the repository root. The fixture reads the nearest
one at or above the pytest root, and the workflow gate reads the same file. Every key but
`pages` is optional. The run count comes from `PERF_RUNS`, which the shared workflow
exports from its `runs` input, then from `runs` here, then defaults to 5:

```json
{"runs": 5, "pages": {"home": {"max_ready_ms": 4000, "max_lcp_ms": 3000, "max_requests": 32, "max_depth": 7}}}
```

Under `slow4g` each navigation first times a fixed script in the unthrottled browser
(`cpu_benchmark_ms`). With `"cpu_benchmark_target_ms"` in the file, the DevTools CPU throttling
rate becomes the target over that benchmark, clamped to 1x through 16x, so a fast runner and a
slow one emulate the same device; without it the fixed 4x applies. Set the target to four times
the median benchmark the runner reports, so the timings stay comparable with a 4x baseline.

Then record each page with a signed-in browser context:

```python
from webbpulse.e2e.page_budget import PageBudgetHarness


def test_home_page_load(page_budget: PageBudgetHarness, signed_in_context) -> None:
    page_budget.record(signed_in_context, "/w/acme", "Shipped this week", name="home")
```

`record` measures the page `runs` times and checks each run as it lands: the row goes to the
job summary with any overage named, and, when `PERF_RESULTS_PATH` is set, one JSON line per run
goes to that file carrying `page`, `run`, `ready_ms`, `lcp_ms`, `inp_ms`, `request_count`,
`waterfall_depth` and `network`, plus `cpu_benchmark_ms` and `cpu_rate`. A timing that was not measured is null; `inp_ms` stays null
until the harness drives interactions. The gate reads those names, so they do not change.
`measure` and `check` do one run each when you need them apart.

`ready` is the exact text whose appearance means the page is usable, or a callable that takes
the Playwright page and returns once it is. Set each timing ceiling from your own staging
medians under `slow4g` with some headroom, and lower it when a fix lands, so the gain cannot
quietly regress.

| Fixture | Default | Override to |
|---|---|---|
| `page_budget` | A `PageBudgetHarness` throttled to `E2E_PERF_NETWORK` that records every run | Use as is |
| `page_budget_templater` | ULIDs, UUIDs, numbers and long hex ids become `{id}`; query values are dropped | Add your id shapes with `PathTemplater().with_patterns(...)`, or return any `Callable[[str], str]` |
| `page_budget_request_filter` | Requests to the host of `E2E_API_BASE_URL`, CORS preflights aside | Narrow to a path prefix with any `Callable[[method, url], bool]` |
| `page_budget_file` | The nearest `page-budget.json` at or above the pytest root, or none | Return a `PageBudgetFile` |
| `page_budget_ceilings` | The file's `pages`, or none | Return a mapping of page name to `PageBudget` |
| `page_budget_runs` | `PERF_RUNS`, else the file's `runs`, else 5 | Return an int |
| `page_budget_cpu_benchmark_target_ms` | The file's `cpu_benchmark_target_ms`, or none | Return the target in milliseconds, or `None` for the fixed 4x |
| `page_budget_summary_title` | `Page-load budget` | Name the product in the job summary |

`slow4g` is Lighthouse's Slow 4G: 150 ms RTT, 1.6 Mbps down, 750 kbps up and a 4x CPU
slowdown, applied through the DevTools protocol, which needs a Chromium browser. It is the
default; set `E2E_PERF_NETWORK=none` only on a local stack. A run fails when the page made no
API call at all, raising `PageMeasurementError`, because that means the filter matched
nothing. Without the fixture, `summarize`, `budget_breaches`, `critical_path`, `duplicates`,
`fan_outs`, `trend_row`, `write_step_summary` and `append_result` work on any list of
`ApiCall`s. Importing the module does not import Playwright.

## Visual review

`webbpulse.e2e.visual` takes an image of each page you list at phone, tablet and desktop size,
in light and dark, so an agent can see what a pull request did to the interface. It also records
pages that scroll sideways and errors in the console. The `visual-review.yml` workflow in
WebbPulse/.github compares the images with the base branch's and comments on the pull request.

List the plugin in `e2e/conftest.py`:

```python
pytest_plugins = ["webbpulse.e2e", "webbpulse.e2e.visual"]
```

Then list the pages in `e2e/visual_review.py`. The name keeps the suite from collecting it, so
the pages are captured only when the workflow asks:

```python
import pytest

from webbpulse.e2e.visual import VisualPage, VisualReview

PAGES = (
    VisualPage("sign-in", "/login", ready="input[type=password]", signed_in=False),
    VisualPage("issue", "/w/{slug}/issues/{issue}", ready='text="Reproduced twice"'),
)


@pytest.fixture(scope="module")
def seeded(api_client) -> dict[str, str]:
    """Create what the pages show and return the values their paths need."""


@pytest.mark.parametrize("visual_page", PAGES, ids=lambda page: page.name)
def test_capture(visual_review: VisualReview, visual_page: VisualPage, seeded: dict[str, str]) -> None:
    """Capture one page at every size."""
    visual_review.capture(visual_page, seeded)
```

`ready` is a selector for something that appears only once the page's data has loaded, such as
a seeded title. To see the images, run the file against a local stack and look in `e2e-visual`:
`uv run pytest e2e/visual_review.py -o addopts=`.

An unchanged page must give the same image twice. The browser's clock is fixed, the API's
timestamps move onto it, animations and the caret are off, other hosts are blocked, and an
image is kept once two frames in a row match. The seed has to do its part:

- Give it fixed names.
- Put a date without a time, such as `2026-06-19`, near `FIXED_NOW`. It is shown as it is.
- Set a date with a time relative to the real now, such as `datetime.now(UTC) + timedelta(days=14)`.
  It keeps that distance from `FIXED_NOW`. A fixed one would read differently on every run.
- List a selector in `masks` for anything still random.

It runs against a `local` stage only, with its web app and API on a loopback address. Images from a public repository are public, so they may
only ever show seeded data.

| Fixture | Default | Override to |
| --- | --- | --- |
| `visual_viewports` | `DEFAULT_VIEWPORTS`: 390, 820 and 1440 pixels wide | Return other `Viewport`s |
| `visual_init_script` | Nothing | Return JavaScript to run before the app, for an app that stores its own theme |

| Variable | Default | What it does |
| --- | --- | --- |
| `E2E_VISUAL_DIR` | `e2e-visual` | Where the images and `captures.json` go |
| `TARGET_SHA` | `GITHUB_SHA` | The commit `captures.json` names |

## Hooks a consuming project implements

Everything below is a seam the package deliberately leaves to the product. Only
`IdentityHooks` is needed by a service that mounts identity; the identity storage ABCs all ship with
both a DynamoDB and an in-memory implementation, so a product subclasses one only to change
where the data lives.

| Hook | Kind | File | What the product owns |
| --- | --- | --- | --- |
| `IdentityHooks` | Protocol, `runtime_checkable` | `src/webbpulse/identity/hooks.py` | Who may sign in and what they may do: `load_user_by_id`, `load_user_by_email`, `may_authenticate`, `claims_for`, `on_user_created`, `create_user`, `mark_email_verified`, `delete_user` (used only with ephemeral users), `user_repository`, `has_other_sign_in_method` |
| `BaseIdentityHooks` | Concrete base class | `src/webbpulse/identity/hooks.py` | The same surface plus the optional hooks below, where a missing hook raises `HookNotImplemented` at the call rather than at instantiation. `claims_for`, `on_user_created`, `has_other_sign_in_method`, `on_provider_account_event` and `session_payload` have safe defaults instead |
| `EmailChangeHooks` | Optional Protocol | `src/webbpulse/identity/hooks.py` | `change_email(user_id, email)`, for a product that offers email change |
| `ProviderAccountEventHooks` | Optional Protocol | `src/webbpulse/identity/hooks.py` | `on_provider_account_event(event)`: react to a verified provider event for a linked account; returning `True` skips the package default |
| `SessionPayloadHooks` | Optional Protocol, `runtime_checkable` | `src/webbpulse/identity/hooks.py` | `session_payload(user) -> SessionPayload \| None`: the caller's own `user` and `boot` data added to token responses. See [Session payload](#session-payload) |
| `CredentialStore` | ABC | `src/webbpulse/identity/storage.py` | Where passwords live. `DynamoCredentialStore` and `InMemoryCredentialStore` ship |
| `RefreshTokenStore` | ABC | `src/webbpulse/identity/storage.py` | Refresh families and their rotation state |
| `IdentityTokenStore` | ABC | `src/webbpulse/identity/storage.py` | Single-use emailed verification and reset links |
| `TotpFactorStore` | ABC | `src/webbpulse/identity/storage.py` | Enrolled TOTP factors, holding only sealed seeds |
| `RecoveryCodeStore` | ABC | `src/webbpulse/identity/storage.py` | Hashed recovery codes |
| `PasskeyStore` | ABC | `src/webbpulse/identity/storage.py` | Registered WebAuthn credentials |
| `WebAuthnChallengeStore` | ABC | `src/webbpulse/identity/storage.py` | Single-use WebAuthn challenges |
| `LoginAttemptStore` | ABC | `src/webbpulse/identity/lockout.py` | Failed login attempts behind the progressive lockout |
| `OAuthStateStore` | ABC | `src/webbpulse/identity/oauth.py` | The in-flight authorization state |
| `OAuthLinkStore` | ABC | `src/webbpulse/identity/oauth.py` | The provider-to-user attachment |
| `ApiKeyStore` | ABC | `src/webbpulse/identity/api_keys.py` | Long-lived machine keys, stored as hashes. `list_page_for_tenant` answers one page of a tenant's keys and a cursor. `DynamoApiKeyStore` and `InMemoryApiKeyStore` ship |
| `ShareTokenStore` | ABC | `src/webbpulse/identity/share_tokens.py` | Share tokens, stored as hashes |
| `DeviceCodeStore`, `DeviceGrantStore` | ABC | `src/webbpulse/identity/device_grant_storage.py` | Pending device codes and the approved device grants |
| `OAuthClientStore`, `AuthorizationCodeStore`, `ConsentStore` | ABC | `src/webbpulse/identity/oauth_server_storage.py` | The OAuth authorization server's clients, codes and consents |
| `EmailSender` | ABC | `src/webbpulse/identity/email.py` | Sending mail. `SesV2EmailSender`, `RecordingEmailSender` and `CappedEmailSender` ship |
| `KmsClient` | Protocol | `src/webbpulse/identity/tokens.py` | The KMS surface `TokenService` signs with, so a test can substitute one |
| `KmsDataKeyClient` | Protocol | `src/webbpulse/identity/crypto.py` | The KMS surface `EnvelopeCipher` seals TOTP seeds with |
| `HttpClient` | Protocol | `src/webbpulse/identity/oauth.py` | The OAuth provider leg. `HttpxClient` ships |
| `SsoHooks` | ABC | `src/webbpulse/identity/sso.py` | The product's connection table, tenant lookup and `on_sso_login` policy |
| `ScimHooks` | ABC | `src/webbpulse/identity/scim/service.py` | The product's side of SCIM user and group provisioning |
| `IdentityEventSink` | Protocol | `src/webbpulse/identity/event_sink.py` | What the product does after the DynamoDB identity stores write something worth auditing |
| `UserPurger` | Protocol | `src/webbpulse/identity/events.py` | Deleting every identity row for a removed user, driven by the users table's stream. `IdentityFlows` implements it |
| `TxtResolver` | Protocol | `src/webbpulse/identity/domain_verification.py` | TXT lookups for domain verification. `DnsPythonTxtResolver` ships |
| `SesV2Client` | Protocol | `src/webbpulse/identity/email.py` | The SES v2 surface `SesV2EmailSender` calls; `build_ses_client` builds one with short time limits |

`IdentityStores` in `src/webbpulse/identity/storage.py` is the container that carries the
store instances into `build_identity_router`:

```python
import boto3

from webbpulse.identity import IdentitySettings, TokenService, build_identity_router

settings = IdentitySettings()  # reads IDENTITY_* from the environment
tokens = TokenService(settings, boto3.client("kms"))

app.include_router(build_identity_router(settings, hooks, stores, tokens=tokens))
```

## Gotchas

- **Do not call `set_user_id` from a sync (`def`) FastAPI dependency.** Starlette runs a sync
  dependency in a threadpool, which *copies* the context, so the binding is discarded and
  `user_id` reads `"-"` for the rest of the request. Nothing raises. Use
  `webbpulse.http.user_id_dependency`, which wraps the resolver in an `async def`, or `await
  webbpulse.http.bind_user_id(...)`. Portfolio shipped the broken shape to production.
- **MCP `/authorize` reads the refresh cookie, so keep `cookie_path` at or above the
  issuer path.** A browser tab opened by an MCP client carries no bearer. Narrow the cookie
  path and a signed-in user is sent to `mcp_login_url`, or answered 401, every time. The
  login page must allowlist the returned authorize URL by exact origin and path.
- **`OidcWorkloadVerifier` accepts no key older than `key_ttl_seconds` unless you opt in.** While
  an issuer cannot be reached, its cached keys verify until they are ten minutes old, then
  tokens get `WorkloadIdentityUnavailable`. `outage_grace_seconds`, zero by default, extends
  that, and a key withdrawn during the outage keeps working for as long. A product that sets
  it needs SEC's review and Tyler's yes, asked for through the hub.
- **Mount the identity router with no prefix.** The gateway builds the discovery URL as
  `issuer + "/.well-known/openid-configuration"`, so the issuer decides where the routes
  live and `build_identity_router` places itself there. A prefix of your own doubles the
  issuer path and hides both documents from the gateway.
- **Bind the port the Web Adapter polls.** `run_uvicorn` reads `AWS_LWA_PORT`, then `PORT`,
  then 8080. Binding anything else presents as the readiness check never passing and the
  function timing out with no application logs at all.
- **Copy the adapter to `/opt/extensions/lambda-adapter`.** Lambda starts only what it finds
  in `/opt/extensions`; anywhere else the adapter never runs and every invoke times out.
- **`AWS_LWA_READINESS_CHECK_PATH` must point at a route that does no I/O.** `GET /health`
  from `create_app` is that route. A health check that queries DynamoDB runs on every cold
  start.
- **The rate limiter fails closed, and `rate_limit_middleware` opts out.** When the counter
  cannot be reached, `rate_limit`, `RateLimiter` and `TieredRateLimiter` refuse with a short
  `Retry-After`, log at WARNING with `rate_limit_failed_closed=True` and count
  `RateLimitFailedClosed` in the `WebbPulse/RateLimit` namespace. Pass `on_error="open"` where
  serving uncounted is the lesser harm; that logs `rate_limit_failed_open=True` and counts
  `RateLimitFailedOpen`. The middleware fronts every route, so its `LimitClass` defaults to
  `open`: set `on_error="closed"` on a class that guards sign-in. Alarm on both metrics.
- **A spent monthly quota answers a `Retry-After` of up to 31 days.** With `Quota(per_month=...)`
  the refusal has `decision.window == "month"`; render it apart from a burst, and never sleep on
  the header uncapped. `RateLimitSubject(multiplier=seats)` scales the tenant's month only.
- **A deployed limiter needs its table.** On Lambda a limiter raises
  `RateLimitTableUnavailableError` with no `DYNAMODB_TABLE_PREFIX`, and the first one that fails
  closed reads `<prefix>-rate-limits` once and raises when it is missing or not granted. Mounting
  the identity flows runs the same check, in staging too. Grant `GetItem` and `UpdateItem`.
- **Login lockout fails closed.** `DynamoLoginAttemptStore` answers an unreadable history with
  an `unreadable` attempt, which locks for five seconds and counts `LockoutFailedClosed` in
  `WebbPulse/Identity`. A store of your own should do the same; one that raises from `recent`
  locks the same way. Every password or code check first writes a `pending` row, which counts
  as a failure until its outcome is written, so a store that refuses writes refuses the attempt
  with the same five-second 429 and a failure that cannot be written is still counted. Login,
  step-up and password change share the account's email key.
- **CORS cannot allow credentials with a wildcard origin.** `create_app` raises `ValueError`
  when it is asked to, rather than letting the browser reject the response and make a server
  misconfiguration look like a client bug.
- **An empty `Page.items` with a non-`None` cursor is normal** and does not mean no results.
  Use `iter_query`, which follows `LastEvaluatedKey` across pages.
- **TTL attributes are epoch seconds, not milliseconds.** `ttl_at` and `ttl_in` produce the
  right unit. A TTL is a storage reclaim mechanism on DynamoDB's own schedule, never an
  access control.
- **`encode_numbers` converts `float` to `Decimal` via `str`.** boto3 refuses a float
  outright, and going through `str` avoids the binary float error `Decimal(0.1)` carries.
- **Every authorizer claim arrives as a string**, `exp` and `iat` included. `authorizer_claims`
  coerces them; reading the raw mapping and comparing `exp` as an integer will not work.
- **Passwords are truncated to 72 bytes internally.** bcrypt reads no more, and libraries
  disagree about the overflow: bcrypt 4.x truncates silently, 5.0 raises. `hash_password`
  truncates on a byte boundary so it behaves identically on both and still agrees with every
  hash already written.
- **Settings belong behind an `lru_cache` accessor, not at import.** A missing environment
  variable should fail a request, not the whole cold start.
- **`load_json_secret` is a function, never a module-level call.** An import that reaches
  Secrets Manager turns every cold start into a synchronous dependency on another service.
- **Use `test_client` from `webbpulse.testing`.** Without its injected API Gateway request
  context a `TestClient` request has none, so `client_ip` falls back to the peer address and
  rate limit tests pass while never covering the branch that runs in production.
- **Avoid `print()`.** Lambda captures it as plain text whatever the log format setting, which
  defeats both `application_log_level` filtering and the `{ $.level = "ERROR" }` metric filter.

## Further reading

| Document | Covers |
| --- | --- |
| [The WebbPulse unified identity standard](https://standupless.dev/w/webbpulse/documents/01M9CKDKCAACG99CP0Q6H3HX6P) | The locked auth standard: goals, architecture, token design and security controls |
| [Identity standard: request flows](https://standupless.dev/w/webbpulse/documents/01M9CKDFK2828777YE7S31BPCA) | Standard section 2.6: the nine request flows, step by step |
| [Identity standard: the data model](https://standupless.dev/w/webbpulse/documents/01M9CKDEZ96RA060SRBH3WVW9Z) | Standard section 4: the tables, keys, indexes and every TTL |
| [Identity standard: the configuration surface](https://standupless.dev/w/webbpulse/documents/01M9CKDE9A1501R5VFJVYWS052) | Standard section 6: `IdentitySettings`, mounting, and 6.3 `IdentityHooks` |
| [Identity standard: the frontend contract](https://standupless.dev/w/webbpulse/documents/01M9CKDG8AY22E4YX1DEV2T39H) | Standard section 7: the frontend contract and the error codes |
| [`webbpulse.identity`](https://standupless.dev/w/webbpulse/documents/01M9CKDM1KMTVRNY0YPB1WYM0V) | The identity package: routes, services, stores and wiring |
| [Identity: OAuth sign-in and account linking](https://standupless.dev/w/webbpulse/documents/01M9CKDGXP26CGDC7FB91C0ZES) | OAuth sign-in and account linking |
| [Single sign-on](https://standupless.dev/w/webbpulse/documents/01M9CKDJRJTMST83049BH2S1FW) | Per-tenant OIDC and SAML single sign-on and DNS domain verification |
| [SCIM provisioning](https://standupless.dev/w/webbpulse/documents/01M9CKDJ6T44ZMJRFAV22S5N7Y) | SCIM 2.0 provisioning: hooks, tokens, routes and IdP quirks |
| [Identity: the OAuth 2.1 authorization server](https://standupless.dev/w/webbpulse/documents/01M9CKDNA69CXKX9YJ10SDVT0D) | The OAuth 2.1 authorization server for a remote MCP server |
| [Identity: passkeys](https://standupless.dev/w/webbpulse/documents/01M9CKDHKJDQB8022AF12CNW0P) | WebAuthn registration, passwordless sign-in and credential management |
| [HTTP: the app factory and the error envelope](https://standupless.dev/w/webbpulse/documents/01M9CKDDM2KWQ5ZKAQCT1W7PRC) | `create_app`, the error envelope shapes, and conditional GET |
| [Branded email shell](https://standupless.dev/w/webbpulse/documents/01M9CKDBQAPW1AJVWM0ZA4T7RC) | The branded email shell and `render_branded` |
| [Outbound email send caps](https://standupless.dev/w/webbpulse/documents/01M9CKDB3HGX9XR6QZ9CK7VE1R) | Outbound email send caps and `CappedEmailSender` |
| [Tenant audit log](https://standupless.dev/w/webbpulse/documents/01M9CKD7MVQAGW8YDXB9MNE86T) | The tenant audit log: table, recorder, redaction, queries, cursors and CSV export |
| [Error handlers for DynamoDB and custom exceptions](https://standupless.dev/w/webbpulse/documents/01M9CKDCBDE53920SB2MZ04S6Y) | DynamoDB and custom exception handlers |
| [Stream and queue consumers](https://standupless.dev/w/webbpulse/documents/01M9CKDCZAHJ9DRM2ECJPD4ZZW) | The stream and queue consumer route, and publishing an event |
| [Outbound webhooks](https://standupless.dev/w/webbpulse/documents/01M9CKDSE2JZPNVQBN4Z9RR4K4) | Signed outbound webhooks: the scheme, the retries and the fake |
| [Data access and rate limiting](https://standupless.dev/w/webbpulse/documents/01M9CKD9NQ351ECD852TZJE0K9) | The repository base, counters, ULIDs, idempotency claims, presigned uploads and the rate limiter |
| [Logging, context, and metrics](https://standupless.dev/w/webbpulse/documents/01M9CKDMR2MXBTJZ2BAQBKDJAH) | JSON logging, log context and EMF metrics |
| [Tracing](https://standupless.dev/w/webbpulse/documents/01M9CKDRWJNZ1VG2Y3NF65E5V1) | Tracing setup |
| [Tracing: sampling and the Lambda flush](https://standupless.dev/w/webbpulse/documents/01M9CKDR96KMC66403HTPHNA77) | The tail sampler and the Lambda flush |
| [Passwords and JWTs](https://standupless.dev/w/webbpulse/documents/01M9CKDQ4Y95DYWXW3B5WQZ50Z) | Password hashing and JWTs |
| [Configuration and settings](https://standupless.dev/w/webbpulse/documents/01M9CKD91PN91HHZQEEK1MYDJB) | Settings and secrets |
| [Packaging: the Lambda entrypoint and the container image](https://standupless.dev/w/webbpulse/documents/01M9CKDNZJ70T852DFQG5NMR2P) | The Web Adapter entrypoint, the Dockerfile and the test fixtures |
| [End to end tests: the `webbpulse.e2e` plugin](https://standupless.dev/w/webbpulse/documents/01M9CKDADKB8D2BRGPVF0V9ZZS) | The post-deploy end to end plugin: env vars, fixtures and product wiring |
| [CI and releases](https://standupless.dev/w/webbpulse/documents/01M9CKDPH5EVKSQAGV33C5Y9JT) | CI, publishing and cutting a release |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
