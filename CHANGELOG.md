# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- The management manifest reported success and changed nothing when a role already held a listed
  permission with another effect. `plan()` now reports it and `apply()` replaces the grant: revoke,
  then grant with the held scopes (CONTRACT §27.6.1 item 5). A grant effect other than `'allow'`,
  `'deny'` or `null` is refused; it was read as allow.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).
- Local verification of access, ID, logout and security event tokens accepts `ES384` (P-384)
  beside `EdDSA`, each only with its own key type (CONTRACT §10.1, §12.4, §32.7). The DPoP
  verifier accepts `ES384` proofs, refuses a `jti` longer than 256 bytes and keeps a used `jti`
  for 5 s past the freshness window (§21.7.2).
- **Breaking.** Guard attributes declared on a parent class, trait, interface or overridden
  method were ignored, so the route was open. They are now enforced (CONTRACT §11.2 rule 14).
  The Symfony listener refuses a controller it cannot reflect, as the Laravel middleware did.
- The CSRF check of both guards also looks at the received method, so a `POST` with a method
  override to `GET` no longer skips it. A resource id with a trailing newline is refused.
- **Breaking.** A non-loopback `http` address is refused: base URL, gRPC target, revocation feed,
  SSF and JWKS addresses at construction, and discovered endpoints before the first request
  (CONTRACT §6).
- `customCa` now works on gRPC (the file path was passed where PEM text is expected) and adds to the
  system roots there too.
- `introspect` keeps `cnf`, `aud` and `permissions` (new members of `IntrospectionResult`), so a
  sender-constrained token can be told from a bearer token (CONTRACT §12.1).
- A batch answer with another number of results than checks is refused.
- **Breaking.** `resourceMetadataUrl` must point under `/.well-known/oauth-protected-resource`;
  any other path was exempted from authentication.
- An identifier in a management or UMA path that is not a UUID is refused before any request
  (CONTRACT §27.4 rule 2).
- Added for accounts with a second factor (CONTRACT §5.2 rule 4): the error
  `SecondFactorRequired` (a sub-type of `AuthzError`), `FactorProof`, the optional `stepUpToken`
  and `factorProof` arguments, and `webauthnStepUpStart()`.
- More than 100 checks in a batch, or an action or scope over 256 bytes, is refused before any
  request (CONTRACT §11.2 rule 15).
- **Breaking.** The `401` body of `AxiamMiddleware` and `AxiamAuthSubscriber` names the error
  `authentication_failed` (it was `AuthError`), as the access helpers do (CONTRACT §11.2 rules 5
  and 16).
- A call to the UMA Protection API carries the PAT alone: no session cookie or CSRF token; an
  empty PAT is refused (CONTRACT §20.2).
- A discovery document naming another issuer than `expectedIssuer` is refused (§12.3 rule 6).
- A data export cut short inside a gzip stream is an error, not a shorter success.
- Added: `MailedLink::fromUrl()` (the token of a mailed link is in the fragment, §25.4), the
  `callbackConfigId` and `iss` arguments of the SSO and provider-link completions (§12.1 rule
  12e), and `UserInfo::$emailVerified`.

### Changed

- Vendored contract 1.77 and regenerated the §27 layer (218 operations): `audit()->verify()` and
  `verifySystem()`, the new federation, OAuth2 client and certificate members. Response members new
  in 1.77 are optional when decoding, so a server up to 1.9.x still decodes.
- **Breaking** (positional construction only): generated request and response models gained members,
  and `keyAlgorithm`, `validityDays` and the PGP `algorithm` are now optional. Construct models with
  named arguments.

## [1.9.0] - 2026-12-31

### Fixed

- `platform()->health()`, `platform()->ready()` and `privacy()->cancelDelete()` need no session
  (CONTRACT §27.4 rule 1). They were refused with `AuthError`, so the owner of an account marked
  for deletion could not cancel it.

- A string path value of `''`, `.` or `..` was sent and named another route. It is now a
  `ValidationError` (management operations, the UMA `resource_set` calls, `SsfReceiver::poll`).
- `ReadModifyWrite::directoryConfig()` carries `linkDeletionGraceDays` (new with 1.76).
- `service_accounts.rotate_secret` of the account whose token the client holds drops that token.
- `AccountLockReport` and `AddressChange` no longer show addresses in `print_r()`/`var_dump()`.
  Their JSON is unchanged.
- The OIDC callback's `401` no longer carries the text of the exchange error; it is logged.
- The OIDC callback repeats nothing of an `error` link but a code of RFC 6749 §4.1.2.1 or §5.2;
  other values and every `error_description` are replaced by a fixed text (CONTRACT §12.8 rule 6).
- The `403` of `require_access` after the server refused the check itself carries the same fixed
  text as a denied decision, not the SDK's error message.
- A management call without the organization or tenant id it needs throws a `NetworkError`, as
  CONTRACT.md §27.4 rule 3 asks, not a bare `AxiamException` (its parent class).

- Health, ready and cancel_delete need no session

- Keep URL tokens out of errors and send cancel_delete once

- An upgraded read keeps its session headers

- A read follows a redirect only within its origin

- Do not echo headers that carry a URL

- Keep the export token, the broker password and the curl defaults safe

- The two exports return their content

- No connection error repeats the broker URL

- Repeat only a registered error code from the callback link

- A missing organization or tenant id is a NetworkError

- Keep the server's refusal text out of require_access's 403

- Keep the refusal reason off the OIDC callback and trace refused tokens

- Carry link_deletion_grace_days through the read-modify-write

- Leave the addresses of an account lock report out of debug output

- Drop a kept service-account token when its secret is rotated

- Refuse a path value that names another route

- Refuse a signed body that names another tenant

- Pin the library's leeway while decoding a proof

### Upgrade note: redirects

- A `GET` or `HEAD` follows a redirect only within the origin of the request (scheme, host,
  port), or from `http:80` to `https:443` of the same host; any other `3xx` is a `NetworkError`.
  Before, the session token, cookie and `X-Tenant-ID` went to another port of the host, and from
  `https` to `http`. Point the base URL at the address that answers. A discovery request carries no
  bearer, and the session's headers go only to the base URL's scheme, host and port.

### Breaking

- `privacy()->downloadExport()` and `tenants()->exportAudit()` return the export as a `string`,
  exactly as received (CONTRACT §27.8, "Raw bodies"). They returned nothing and threw the content
  away. `downloadExport()` is never retried.
- A failed broker connection (`AmqpsConnection::open()`, the reactor and authorization
  transports, `Consumer`) throws `NetworkError`; the php-amqplib exception is not chained.

### Security

- A broker connection error repeats no part of the AMQP URL, and the URL parameters are
  `#[\SensitiveParameter]`.
- No error echoes the value of a `Location`, `Content-Location`, `Refresh` or `Link` header.
- No error of `passwordResetContext()` or `cancelDelete()` holds its token, and `cancelDelete()`
  is never retried.
- No error of `downloadExport()` holds the link's token, in its message, cause or trace arguments.
- `downloadExport()` keeps the client's cURL options (the post-quantum group list among them);
  setting a per-request `curl` array replaced them.

Contract 1.76, the client side of AXIAM 1.9.0.

### Added

- `$client->emailTemplates()`, eight operations, and `privacy()->getOidcConsentClient()` (AXIAM 1.9.0
  or later). The management surface is 216 operations in 30 namespaces.
- Optional members: `ServiceAccountResponse::$tokensValidAfter`, `AccountLockReport::$addressHistory`,
  `linkDeletionGraceDays` on the directory configuration, and `algorithm` on `MfaMethodResponse`,
  `ComplianceReportEntry` and `WebauthnCredential`.
  **Upgrade note:** code that passes the optional constructor arguments of a generated model by
  position may need named arguments.
- `JwksVerifier` takes an optional PSR-3 `logger`; a refused token is a debug line and a failed key
  fetch a warning.

- WebauthnCredential::$algorithm; tests for contract 1.76

### Fixed: the AMQP event consumer refuses a body of another tenant (contract 1.76)

- A correctly signed message whose `tenant_id` is not the consumer's `$tenantId`, compared as UUIDs, is
  nacked without requeue as `malformed`; the handler does not run and the nonce is not recorded
  (CONTRACT.md §8).
- **Upgrade note:** `new Consumer(...)` now throws `InvalidArgumentException` for a `$tenantId` that is
  not a UUID (a tenant slug, for example). `bin/axiam-amqp-worker.php` passes `AXIAM_AMQP_TENANT_ID` to it.

### Fixed: DPoP proof decoding no longer follows the library's global leeway

- `DpopVerifier::verifyProof` pins firebase/php-jwt's `JWT::$leeway` to its own 60 s for the decode and
  restores it, as `JwksVerifier` does. Before, a large value set elsewhere in the process let an expired
  proof (`exp`) through, and at the default of 0 a proof from a clock slightly ahead was refused although
  it was inside the `iat` window.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendored `CONTRACT.md` (1.76), `openapi.json`, `management-registry.json` and `proto/`. The
  spec also gains the browser-only `POST /oauth2/authorize/logout`, which no SDK operation calls.

- Say that two plan or apply runs must not overlap; re-vendor CONTRACT.md

- re-vendor CONTRACT.md (1.76, amended); document it

- re-vendor CONTRACT.md (1.76, amended) and test the text path values

- Say that AXIAM asks before it signs a person out

- Describe contract 1.76 in the README and CHANGELOG

- re-vendor contract 1.76 and regenerate the management surface

- re-vendor openapi.json and management-registry.json

### Documentation

- README and examples: AXIAM (1.9.0) asks the person before it signs them out without a valid `id_token_hint` for the current session.

## [1.8.0] - 2026-12-28

### Fixed: a tenant given as a UUID is sent as `tenant_id` (CONTRACT §5.1)

- A client built with a tenant UUID sent it as `tenant_slug`, so the password sign-in failed. The
  password and OPAQUE sign-in, OPAQUE registration, passkey sign-in and password reset now send
  `tenant_id` for a UUID. A slug is sent as before.
- `Opaque\OpaqueEnrollment` could not be passed to `CreateUserRequest::$opaque` (`TypeError`);
  the new `toManagementModel()` converts it.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3 rule 1)

- A role manifest no longer carries an empty `tenant_scope` the server holds as an absent one, which
  would reach every tenant: the plan is refused before any write.

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- A sign-in request, the start of an OPAQUE login included, no longer carries the previous session's
  access or refresh cookie, CSRF cookie or header, or an adopted bearer. The federation binding
  cookie is still sent.

### Fixed: `loginOpaque` surfaces the pending MFA setup (§23.2)

- **Upgrade note:** a `403 mfa_setup_required` from the OPAQUE login is now the same
  `mfaSetupRequired` result `login` returns, not an `AuthzError`. Check that field before treating
  a result as signed in, as for `login`.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3)

- **Upgrade note:** `roles()->assignToUser`, `assignToGroup` and `assignToServiceAccount` with
  `tenantScope: []` now throw `ValidationError` and send nothing. Before, the field was left out,
  which assigns the role for every tenant it reaches. Pass `null` for that.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- re-vendor CONTRACT.md (1.75, §5.2.3 rule 1 clarified)

- Name the server version as AXIAM 1.8.0 or later

- Session behaviour after the re-check

- Document the id_token_missing reason and the rebind window

- Say whose identity the gate and the voter answer for

- Pin that refresh works once the access cookie has expired

- Use resource UUIDs and state what the gate and voter answer

- Bring README and examples in line with the contract 1.75 changes

### Fixed

- The auto-paging walk stops once the rows received reach the list's `total`; it no longer asks
  for one more, empty, page.
- An empty `scopeMap` of a token exchange trust is sent as `{}`. It went out as `[]`, which the
  server refuses with `400`.
- The docblock of `oauth2Clients()->revokeRegistrationToken()` said a second revocation throws;
  it succeeds.

**Upgrade note:** some response models gained required constructor members in this release:
`FederationConfigResponse::$managesAccounts`, and `TokenExchangeTrustResponse::$allowedClientIds`
and `$singleUse`. Code that only reads responses is unaffected; code that builds a response model by hand, in a test
double for example, has to pass them.

- `can:axiam` runs for a request authenticated by `axiam.auth` alone (Laravel skipped the ability
  for want of a Laravel user). Its values are route parameter names or quoted literals.

- Examples: the UMA resource server now serves requests and its client can reach it; the REST,
  gRPC and framework examples sign in as a service account; `par_login.php` read the ID token's
  subject wrongly.

- OPAQUE: reading the library's error message no longer raises a `TypeError`. A wrong password
  now raises `AuthError`, so the password fallback of an `optional` tenant runs.
- OPAQUE: a password containing a NUL byte is now refused with `NetworkError` before the native
  library is called. It was silently truncated at the NUL.
- AMQP consumer: when a handler error requeues a delivery, its nonce is released, so the
  redelivery reaches the handler. It was discarded as a replay and the event was lost. A handler
  that keeps failing is now retried until the message leaves the freshness window; throw
  `AmqpDropMessage` to drop it at once.
- The REST group list no longer drops P-521, X448 and the finite-field groups: a server that
  accepts only P-521 could not be reached on OpenSSL 3.5 or later.
- A JWKS key without an `alg` member now verifies access, ID and logout tokens when it is an
  Ed25519 key. It was skipped.

- Require symfony/config for tests and harden the voter pass

- Send a tenant UUID as tenant_id, and convert an enrolment for user requests

- Review findings (carried empty tenant scope, test of the refusal)

- A sign-in sends nothing of the previous session; refuse an empty tenant scope

- Stop the walk at total; send an empty scope_map as {}

- Read the signature header by the contract's rules; 40 vectors (contract 1.75)

- Only a 204 is success; a refused refresh is an error (contract 1.75)

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Measure the reactor's dispatch budget on a monotonic clock

- Revoke works for a public client

- Tokens a poll gets after a session change are dropped (R8, R9)

- A sign-in that sets no session fails and keeps the one held (R4)

- A request other than GET or HEAD reaches one server once (R2, R3)

- Account reads and ceremony starts are refreshed and replayed once (R7)

- A password or single-use proof is never sent again after a 401 (R1, R6)

- Logout ends only a session this client's sign-in created (R5)

- Refuse a code exchange answered without an id_token

- Do not send a gRPC call without an access token

- Abandon a poll on any session change

- Try the held token when the awaited refresh fails at logout

- Replay a late 401 without a second refresh

- Change the session only when a sign-in is adopted

- Drop the previous session when a bearer credential is adopted

- Page after the rows received, not the limit

- Read every page before planning a manifest

- Match manifest resources by name and parent (§27.6 rule 2)

- Keep late answers, logouts and sign-ins to their own session

- Do not memoize a decision that outlived its session (row 11)

- Stop a multi-request operation when its session changes (row 12)

- Keep replay entries through the whole acceptance window

- Do not repeat a request under another session or tenant

- Refuse a future nbf in logout and security event tokens

- Refuse a metadata URL with several audiences

- Keep a session's refresh and requests to that session

- Refuse manifest specs that share a natural name

- Use a UUID tenant as the /oauth2 tenant_id

- Round fractional time claims and refuse a null one

- Refuse an ID token or logout token that names nobody

- Let the Symfony voter answer in access_control

- Keep the nonce when only the ack failed

- Refuse a gate or voter question about another user

- Ask about the signed-in user in the Laravel gate and the Symfony voter

- Refuse empty keys and a token without a subject

- Bound a security event token's age (H-116)

- Fix the accepted JWK algorithms in the SDK (CA-07)

- Refuse signed time claims outside 0 to year 9999

- State the guard's audience and refuse permission tokens (H-059)

- Do not drop a requeued event as a replay (H-058)

- Refuse a NUL in an OPAQUE password (H-054)

- Read the OPAQUE library error without a TypeError (H-052)

### Added: the rest of contract 1.75

- `tokenExchange(..., clientIp: null)`: the end user's address as your backend saw it, sent as
  `axiam_client_ip` (§15.2 rule 11). It is a statement, not evidence.
- `oauth2Clients()->revokeRegistrationToken()` ends an initial access token that was not used
  (`ConflictError` for a used one), and `RegistrationTokenResponse::$revokedAt`.
- `AccountLockReport::$previousStatus`. After an unlock, do not assume the account is `Active`.
- `managesAccounts` on federation configurations and `allowedClientIds` and `singleUse` in the token
  exchange block; a server up to 1.7.1 does not send them and they read as `false`, `[]`, `false`.
- Vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are the final 1.75
  (207 operations).

### Added: `MyProviderLinks::$managed` (CONTRACT §38 rule 19, contract 1.75)

- `true` when a provider manages the account's links; `false` when the server does not send it.
- A `404` from a management or linking call now keeps the server's `message` and `reason_code`.

### Changed: the webhook signature header is read as the contract says (CONTRACT §13.3, contract 1.75)

- An element without `=` is a key with an empty value, so a bare `t` or `v2` counts; only spaces and
  tabs are removed around keys and values. The 40 shared vectors pass.
- The README deduplication example answers `503` for a delivery still in progress and `2xx` for a
  done one.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `logout()` now throws when the refresh it needs is refused with `401` (before:
  it returned), and for any answer of the logout other than `204`. The client is cleared either way.
  After an exception, do not tell the person that they are signed out.
- A refresh already running that fails, a `401` included, no longer ends the call: the logout is
  sent once with the access token held.

### Added: provider step-up, proof choice and link offers (contract 1.75, §38)

Released operations are unchanged.

- `startProviderLinkStepUp()`, `completeProviderLinkStepUp()` (`ProviderLinkStepUp`).
- `LinkProof::password()` / `LinkProof::stepUpToken()`, with `startProviderLinkWithProof()` and
  `unlinkProviderWithProof()`.
- `getProviderLinkOffer()` (`ProviderLinkOffer`), `declineProviderLinkOffer()`,
  `acceptProviderLinkOffer()`.
- `AuthzError::getLinkOffer()` on a `409` of `ssoComplete()`, `ssoCompleteOauth2()` and
  `ssoCompleteHandoff()`.
- `AuthError` and `AuthzError` have `getErrorCode()`, `getReasonCode()` and `getServerMessage()`
  for a refused REST call.
- `MyProviderLinks::$stepUp` and `$firstPassword`, `LinkedProvider::$canStepUp`; all optional.

### Fixed: a sign-in dropped the federation binding cookie

- A sign-in replaced the whole cookie jar, the server's `axiam_fed_bind` cookie included. It is now
  kept across a sign-in (`logout()` still drops it).

### Fixed: only AXIAM's own `404` counts as removed in a manifest `apply`

- `manifest()->apply()` took any `404` on an unassign for "already gone", a proxy's or an ingress's
  error page included, and reported the removal as done while the assignment was still in place.
  Only a JSON body whose `error` is `not_found` counts now; any other `404` fails the step.
  `NotFoundError::getErrorCode()` returns that body member (`null` without one).
- When an `Update`'s unassign found nothing and the assign then fails, the failure's message now
  says that the previous assignment was already gone and the subject holds no such binding.
- **Webhooks, after a `v1` result:** AXIAM's user-event bodies have no `event` member, so
  `eventType` is `null` for them. Do not read `X-Axiam-Event` instead; upgrade the server first.
  The README's deduplication example now claims the key atomically, and its manifest binding key is
  `(subject, role, resource)`.

### Fixed: a manifest `apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `manifest()->apply()` counts that as removed, for a `Remove` and for the first half of an
  `Update`, and goes on; other errors are reported as before. A direct `roles()->unassignFrom*()`
  call still throws `NotFoundError`.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- `AxiamWebhooks::verify()` takes `deliveryId` and `eventType` (the `X-Axiam-Delivery` and
  `X-Axiam-Event` headers) and checks the `v2` signature, which covers both. With a `v2` present
  and both given, a wrong `v2` is refused whatever `v1` says.
- New parameter `requireV2` (off by default) and new `WebhookEvent::$signatureVersion`. A header
  with only `v2` is accepted.
- **Behaviour changes:** `deliveryId` is no longer the body's `id`; it is the signed header value
  after `v2` and `null` after `v1`. After `v2`, `eventType` is the signed value. `t` must be digits
  only, and a stale delivery is refused as stale before its signature is checked.
- Deduplicate on webhook plus `deliveryId` from a `v2` result only, keep it at least 24 hours, mark
  it done after the work succeeded.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `requireV2` on.

### Fixed: the reactor's dispatch budget is measured in milliseconds

- A reply made within `timeout_ms` could be dropped as `deadline_passed` when a new wall-clock
  second started while the handler ran, and a late one sent when none did. The budget now runs from
  receipt on a monotonic clock. An injected `clock` still drives freshness and timestamps, no
  longer the budget.
- `ReactorEvent::deadline` keeps its meaning, receipt plus `timeoutMs`; with the system clock it now
  counts from the fraction of the second too.

### Security: a password or a single-use proof is sent once

- A request with `current_password` (and the federation callback) is no longer refreshed and sent
  again after a `401`. A wrong current password was counted twice toward the lockout.

### Security: writes are not redirected or re-sent

- A request other than `GET` or `HEAD` follows no redirect. A `307`/`308` used to send a sign-in or
  a write again, with its body, to whatever host it named.
- On cURL such a request uses its own connection, so libcurl cannot re-send it when a reused
  connection drops.
- **Upgrade note:** a `3xx` answer to a write is now an error; `baseUrl` must name the server
  itself. Writes open a new connection each (authorization checks still reuse).

### Security: a sign-in that sets no session fails

- A `200` sign-in without a usable `axiam_access` cookie raises `AuthError` and keeps the previous
  session. It used to clear it and report success.
- **Upgrade note:** a test double that answers a sign-in must set the `axiam_access` cookie.

### Changed: `logout` sends only a session of this client's own

- **Upgrade note:** for a device-certificate, client-credentials or device-grant token `logout`
  now sends nothing and succeeds; it used to send the token. An application that relied on that
  call ends the grant with `revoke()`.

### Fixed: account reads are refreshed once

- `mfaEnroll`, `resendOwnVerification`, `webauthnRegisterStart` and `listMyProviderLinks` refresh
  and replay once on a `401`.

### Fixed: a poll drops tokens that arrive after a session change

- Also when the poll would not adopt them, and also for a tenant switch there and back.

### Fixed: a public client can revoke a token

- `revoke` no longer raises `AuthError` without an `oidcClientSecret`: it sends `client_id` alone,
  which the server accepts for a public client. With a secret nothing changes. `introspect` still
  requires one.

### Security: a code exchange without an `id_token` is refused

- `oidcExchange` raises `AuthError` with reason `id_token_missing` when the answer has no
  `id_token`, and hands out none of its tokens. Before, it was accepted with nothing checked.

### Changed: a gRPC call without an access token fails locally

- The gRPC clients raise `AuthError` and send nothing when there is no access token, a client
  certificate or not. The server refused such calls anyway.

### Changed: a device or CIBA poll is abandoned on any session change

- A login, adoption, logout, close or acting-tenant switch on the client abandons a waiting device
  grant or CIBA poll with `AuthError`, also when the poll would not adopt its token. A sign-in that
  fails does not.
- **Upgrade note:** run a poll that must outlive sign-ins on its own `AxiamClient`.

### Fixed: logout tries the held access token when the running refresh fails

- If the refresh that `logout` waits for fails with a `5xx` or no answer, the logout is still sent
  once with the access token held. It succeeds if the server accepts it; otherwise the refresh
  failure is reported as before.

### Fixed: a late 401 no longer refreshes a second time

- A `401` (or gRPC `UNAUTHENTICATED`) for a token that has since been replaced is replayed once
  without another refresh.

### Fixed: a sign-in that fails no longer disturbs the session

- A refresh in flight when a sign-in starts is still committed if that sign-in fails or is answered
  with a challenge. Before, the rotated refresh token was thrown away and the next refresh ended the
  session. A call that needs a refresh while a sign-in runs is no longer refused.

### Security: adopting a bearer credential ends the previous session on this client

- **`adoptAsCredential: true`** (client credentials, device grant, native sign-in) now drops the
  previous session's cookies, CSRF token and remembered identifiers. Before, the cookies were
  sent beside the adopted token and the server used them, so calls ran as the earlier user (#112).
- **Upgrade note:** after adopting, the client is only the adopted identity. To keep a user
  session and use a second credential, use a second `AxiamClient`.

### Fixed: auto-paging skipped rows with a limit above 200

- **`ManagementTransport::walk` and `Page::nextRequest()`** continue after the rows received.
  They stepped by the requested `limit`, but the server puts at most 200 rows on a page.
  `PageRequest::next()` only sees the request and is unchanged: use it with limits up to 200.
- A walk over a list that ignores the offset (`organizations.list`) now ends.

### Fixed: a manifest plan read only the first 200 of each kind

- **`plan` and `apply` read every page** of every list they look up, however small the pages the
  server sends, so an object beyond the first is no longer planned as a create and an ambiguity
  is seen. A failing page, or one that repeats what was read, fails the plan.

### Fixed: a manifest matched resources by name alone (CONTRACT.md §27.6 rule 2)

- **A resource is matched by its name AND its parent**, so an update or a role binding no longer
  reaches a resource of the same name under another parent. The child of a parent that does not
  exist yet is a create. `plan` and `apply` refuse when the server holds two resources of one name
  under the declared parent, and two specs of one name under one parent are refused before any
  request. `BindingChange` gains `resourceKey`.

#### Upgrade note

- A resource declared without a parent is a root. If the server holds that name only under a
  parent, the plan now shows a create: declare the parent to match it.

### Fixed: guard and token checks

- **A guard with `resourceMetadataUrl` and several distinct audiences refuses to start.**
- **A logout token or security event token with a future `nbf` is refused** (beyond the clock
  skew, at most 60 s, and 300 s respectively).

### Fixed: replay stores

- **AMQP and reactor nonces and DPoP `jti`s are kept one second longer**, so none is forgotten
  in the last second its message is still accepted. A caller's `JtiStore` is handed the later
  time.

### Fixed: sessions (CONTRACT.md §9 rules 8 and 9)

- **A refresh that a login, logout or `close()` overtakes is discarded.** Its cookies and CSRF
  token are not stored and its callers get `AuthError`. This needs a program that keeps a promise
  pending, or a runtime that yields inside Guzzle; a plain synchronous script cannot hit it.
- **A request is not refreshed for, or repeated, under another session** (REST 401, §16 retries
  and gRPC), and a REST request is not repeated after the acting tenant was switched.
- **`logout()` and `close()` empty the client's cookies, CSRF token and adopted credential**,
  whatever the server answers; an authenticated call afterwards is `AuthError` without a
  request.

### Fixed: sessions, second pass (CONTRACT.md §9, §16, §17, §18)

For a client that is shared by Fibers, coroutines, pending promises or requests of a
long-running server. A plain synchronous script sees only the `logout()` and timeout entries.

- **A late answer writes nothing.** A response's cookies and CSRF token are stored only while
  the session it was sent under is still the current one, and an `/oauth2/*` answer stores none.
- **A sign-in takes effect in one step**, and only with a usable answer: a refused, challenged or
  undecodable one leaves no cookie behind. One that a `logout()`, `close()` or a later sign-in
  overtook throws `AuthError`.
- **`logout()` clears the client before it sends.** With an expired access token it refreshes once,
  with credentials only that logout sees, then logs out; a refresh already on the wire is waited
  for, not repeated. `mfaEnroll()` and `mfaConfirm()` fail without a request afterwards.
- **One refresh is shared by Fibers too.** A second caller waited for nothing and failed at once;
  a caller that is cancelled while sending no longer leaves the refresh slot occupied.
- **Login, refresh and logout requests end after 30 seconds**, body included.
- **A decision asked before a session change is not memoized**, and every successful refresh
  clears the memo.
- **`plan()`, `apply()` and `ManagementTransport::walk()` stop** before their next request once
  the session or the acting tenant has changed.
- **`deviceLogin()`, `devicePoll()`, `cibaPoll()` and `cibaAwait()` stop polling after a
  `logout()` or `close()`**; `deviceLogin()` with `adoptAsCredential` also after another sign-in.

### Added

- A manifest may give one role to one group or service account on several scopes. `plan()`
  reports each assignment (`BindingChange`); new ones are made before old ones are removed and
  carry the `tenant_scope` the existing ones share.

- Post-quantum key exchange: where libcurl runs on OpenSSL 3.5 or later, the REST transport also
  offers `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, after `X25519MLKEM768`, and keeps OpenSSL's
  other default classical groups. `postQuantumKexAvailable()` still reports on `X25519MLKEM768`
  only. There is no `preferStrongestKex` setting: the AMQP transport (PHP streams) cannot order
  groups.

- Vendor the final contract 1.75; client_ip and registration-token revocation

- MyProviderLinks::$managed; keep the server message of a 404 (contract 1.75)

- step-up, proof choice and link offers (contract 1.75)

- Verify the v2 signature (H-131, CA-08)

- Bind one role to one subject on several scopes (RS-1)

- Offer the two NIST hybrid groups and keep P-521 (PQ-1)

### Upgrade notes

- `logout()` without a usable access token now sends one `POST /api/v1/auth/refresh` before the
  logout. A test double that counts requests sees it.

- A manifest with two roles, groups or service accounts of one `name` under different keys,
  or one that binds a role on two resource keys of one name, is refused before any request.

- A client whose `tenant` is a UUID uses it as the `tenant_id` of `/oauth2/*` calls when no
  `oidcTenantId` is set (the code exchange after "Login with AXIAM" failed without it).

- **The gate and the voter refuse a question about another user.** `Gate::forUser($bob)`,
  `$bob->can('axiam', ...)` and Symfony's `isGrantedForUser($bob, ...)` are refused without a
  call; they answered with the signed-in user's decision. The application's own Laravel or
  Symfony user still gets answers. A hand-built `AxiamVoter` in an application with its own
  Symfony login needs `$tokens: '@security.token_storage'` (`AxiamBundle` supplies it to a
  declared one), or every check for that login is denied.

- **`AxiamGate` (`can:axiam`) and `AxiamVoter` now check the signed-in user.** They asked whether
  the application's own account may act, so a user without the permission passed when that account
  had it; that access is now refused, as is a request with no signed-in user. **Give the
  application's account a role granting `authz:check_as`**, or every check fails. A gate built by
  hand needs its identity closure, a voter the `RequestStack` (the Laravel provider and
  `AxiamBundle` supply both).
- **A guard must now be told which audience it accepts.** `AxiamMiddleware`, `AxiamAuthSubscriber`
  and `verifyLocally()` / `verifyWithProofs()` / `verifyLocallyOrFallback()` refuse with a
  `ValidationError` unless the client has `expectedAudience` (usually `'axiam:user'` for signed-in
  users, `'axiam:m2m'` for services; a list is allowed) or `acceptAnyTenantAudience: true`, and
  never both. With Laravel: `axiam.expected_audience` / `AXIAM_EXPECTED_AUDIENCE`, or
  `axiam.accept_any_tenant_audience` / `AXIAM_ACCEPT_ANY_TENANT_AUDIENCE`. Under PHP-FPM a guard
  is built per request, so a missing setting answers 500 to every guarded request; search the log
  for `AXIAM guard configuration error`.
- **UMA permission tokens (RPT) are refused.** A token with a `permissions` claim gets 401. A
  resource server that takes them sets `acceptPermissionTokens: true`
  (`axiam.accept_permission_tokens` / `AXIAM_ACCEPT_PERMISSION_TOKENS`).
- **A security event token has a maximum age.** `verifySet()` and `poll()` refuse an `iat` older
  than the replay window (seven days by default) or more than 300 seconds ahead, so a receiver
  needs a synchronized clock. A `ReplayStore` is now asked to keep a `jti` for the window plus
  600 seconds. The in-memory store forgets on restart and is not shared: use a persistent, shared
  store if you act on `session-revoked` or `credential-change`.
- **Empty keys are refused.** An empty AMQP signing key throws `InvalidArgumentException` from the
  `Consumer` constructor, `Hmac` and `ReactorProtocol::sign`/`verify`; an empty webhook secret
  makes `AxiamWebhooks::verify()` throw `WebhookVerificationException`.
- **`apply()` now removes role assignments a manifest does not list.** For a group or service
  account and a role its `roles` name, the listed scopes are the complete list: an assignment of
  that role on another scope, one made by hand included, is unassigned. Run `plan()` first. A role
  the `roles` do not name is untouched.
- **Moving a role with a manifest needs AXIAM 1.8.0 or later**, as does a
  second scope for one role. An older server answers `409`, `apply()` stops and the subject keeps
  the role where it was.
- `ChangeAction` has a new case, `Remove`: add it to any `match` without a `default`. A plan now
  lists each role binding as its own entry (`PlannedChange::$binding`) instead of turning the
  group or service account into an `Update` with a `roles` member.

### Security

- Fractional time claims (RFC 7519) are accepted on logout tokens and in a permission
  token's entries, and rounded so that a token never lives longer (`exp` down, `nbf` and `iat`
  up). A claim present as `null` is refused.

- An ID token without a non-empty string `sub` is refused (`invalid_signature`), and the
  token set with it. A logout token whose `sub` or `sid` is present but empty or not a string
  is refused.

- The Symfony voter now answers in `access_control` rules. `AxiamAuthSubscriber` records the
  signed-in user before the firewall (priority 9) and still refuses after it, so the
  application's own login and logout are not affected. It answered every such rule with a
  denial.

- The AMQP `Consumer` no longer releases a nonce when only the acknowledgement fails, so the
  redelivery of a handled message is discarded instead of handled again.

- `AxiamGate` and `AxiamVoter` authorize the request's signed-in user, not the application's own
  account. `require_access` refuses an identity with no user id.

- Guards no longer accept a token of any audience by default, nor a UMA permission token as a
  sign-in. With the opt-in, `require_access`, `AxiamGate` and `AxiamVoter` stay within the listed
  permissions, `require_role` and `require_scope` answer 403, and `axiam_user` carries the
  unexpired `permissions`. A client that opts in and builds `AxiamGate` or `AxiamVoter` itself
  passes the identity closure or the `RequestStack`.
- A signed `exp`, `nbf` or `iat` below 0 or after the year 9999 is refused on access, ID, logout,
  security event and DPoP proof tokens. Some such values were accepted: a huge `exp` never
  expired, and a logout token ignored a huge `nbf`.
- An empty AMQP key or webhook secret verified anything signed with an empty key.
- `verifyLocally()` and `JwksVerifier::verify()` refuse a token whose `sub` is not a non-empty
  string. Only the framework guards did.
- A captured security event token can no longer be replayed after the replay window ended.
- JWKS keys: the accepted algorithms are fixed by the SDK (`EdDSA`, Ed25519 only). A key whose
  `alg` says anything else, `""` and `null` included, now verifies no security event token either.

## [1.7.1] - 2026-12-22
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Bump shivammathur/setup-php from 2.40.0 to 2.41.0

## [1.7.0] - 2026-12-21

### Added

- Contract 1.74 (§34.18, §27.16, §38): the browser provider-link operations on `AxiamClient`
  (`listMyProviderLinks`, `startProviderLink`, `completeProviderLink`, `unlinkProvider`) and the models
  `MyProviderLinks`, `LinkedProvider`, `LinkableProvider`, `ProviderLinkStart`, `ProviderLinkResult`; management
  operations `users.list_lock_reports`, `get_lock_report`, `resolve_lock_report` and `invite_provider_link`
  (206 operations); optional `current_password` on `mfaConfirm`, `webauthnRegisterFinish`, `deleteMfaMethod` and
  `resetMfa`. The native link (§38 row 3, a MAY) is not implemented.

- Implement contract 1.74 — provider linking, lock reports, role sources, step-up
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- **Breaking (source), contract 1.74:** `UsersApi::listRoles()` returns `list<UserRoleAssignment>` (the role plus
  `source`, `groupId`, `groupName`) instead of `list<RoleAssignment>`; `UpdateUserRequest` gains `currentPassword`
  (a `Sensitive`), which, as the generated constructor orders members alphabetically, is now its FIRST positional
  parameter — pass named arguments; `OidcAuthorizeResponse` and `OidcCallbackResponse` gain required members
  (`state`, `externalAccount`). `deleteMfaMethod` and `resetMfa` gain an optional trailing `$currentPassword`.
- Contract 1.74: re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json`.
- Contract 1.74 (U-5): a sign-in refused for the account's status is `401` "invalid credentials"; a caller that
  matched the old "account is locked" or "inactive" text must branch on the `AuthError` type instead.
- Contract 1.73: re-vendored `CONTRACT.md`, which adds §6.3, the TLS 1.3 minimum (below, §34.17).
- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation. §8b's PHP row now names the amqps-enforcing `Consumer::consume` and
  `AmqpLibAuthzTransport::connect` entry points (documentation only).

- Share gRPC, bridge, SSO and poll helpers to remove duplicated code

- Leave generated code out of duplication detection

- Import coverage into SonarQube analysis

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- re-sync CONTRACT.md to 1.72 (SB-05)

### Fixed

- TLS 1.3 minimum (contract 1.73 §6.3) and SonarQube findings

- wave-7 review follow-ups (SB-30/SB-31, N22/N26/N27)

- Load the OPAQUE library by absolute path (SB-31, N26/N27)

- Stop presenting the tag gate as a release control (SB-25, N10)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

- Require amqps for the AMQP event consumer (SB-30, N22)

- Pin the DPoP proof algorithm to the key type (SB-29, N6)

### Security

- **TLS 1.3 minimum (CONTRACT.md §6.3, contract 1.73).** The REST transport (JWKS, discovery and §6.1 mTLS
  included) now sets Guzzle's `crypto_method` to `STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT` (cURL:
  `CURLOPT_SSLVERSION` = `CURL_SSLVERSION_TLSv1_3`) on the SDK's own clients, and `AmqpsConnection` pins the AMQP
  stream crypto method to TLS 1.3 (was TLS 1.2 or 1.3). **Breaking** only where a TLS 1.2-only terminator sits
  between the SDK and AXIAM: that hop now fails the handshake. No option lowers the floor. The gRPC transport is
  the exception — `ext-grpc` has no minimum-version setting; the README records it.
- The AMQP event consumer now requires `amqps://` (SB-30, N22; CONTRACT.md §8b rules 1, 5 and 7).
  `Consumer::consume()` used to take `host, port, user, pass, vhost` and open php-amqplib's plain-TCP
  `AMQPStreamConnection`, so broker credentials and every event crossed the network in clear against a broker
  with a plaintext listener. **Breaking:** the signature is now
  `consume(string $url, string $queue, callable $handler, ?string $caFile = null)`; an `amqp://` URL (loopback
  included) is refused with `InvalidArgumentException` before any socket opens, with peer and name
  verification always on. `bin/axiam-amqp-worker.php` reads `AMQP_URL` / `AMQP_CA_FILE` instead of
  `AMQP_HOST`/`AMQP_PORT`/`AMQP_USER`/`AMQP_PASS`/`AMQP_VHOST`. New `AmqpLibAuthzTransport::connect($url, $caFile)`
  is the amqps-enforcing constructor rule 7 requires for `AuthzRequester`.
- `DpopVerifier::verifyProof` no longer lets the proof's own `jwk` choose the algorithm (SB-29, N6).
  firebase/php-jwt's `JWK::parseKey` honours a `jwk.alg` member over its default, so a proof
  whose jwk said `"alg":"HS256"`, MACed with the (public) key bytes, verified and passed the
  `cnf.jkt` check. The algorithm is now pinned to the one the key type fixes: a jwk `alg` that
  differs, or a header `alg` that is not the derived one, is refused, `alg` is stripped before
  the library parses the key, and the parsed key's algorithm is asserted.
- **The OPAQUE library is never handed to `FFI::cdef` by bare or relative name on macOS or
  Windows (SB-31, audit lead N26).** With `AXIAM_OPAQUE_LIBRARY` unset, the loader passed
  `libaxiam_opaque_ffi.dylib` (Darwin) or `axiam_opaque_ffi.dll` (Windows) as a leaf name, leaving
  dlopen / LoadLibrary's search — which may include the working directory — to pick the image that
  later receives the password. On macOS and Windows `AXIAM_OPAQUE_LIBRARY` is now required; without
  it OPAQUE reports unavailable. Linux keeps the loader's search, which reads the working
  directory only through an empty or relative `LD_LIBRARY_PATH` element (refused, see below) or a
  relative `DT_RUNPATH`/`DT_RPATH` in the PHP binary (the deployer's). New: `OpaqueLibrary::candidatePathsFor(string $osFamily, ?string $override)`, the
  rule with the platform injectable.
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when
  `AXIAM_OPAQUE_LIBRARY` is unset (wave-7 review): the loader reads such an element as the working
  directory, so the bare name could find a planted library. OPAQUE then reports unavailable, naming
  both variables. `candidatePathsFor()` takes the `LD_LIBRARY_PATH` value as a third, optional
  argument. Windows: PHP FFI cannot restrict the DLL's own dependency search; see the README note.
- AMQP connections (`Consumer`, `AuthzRequester`, the reactor transport) now set the TLS crypto
  method explicitly to TLS 1.2 or 1.3 as a client, so the stated floor is the real one
  (SB-30 review, N22).
- **`AXIAM_OPAQUE_LIBRARY` must be an absolute path** on every platform (on Windows,
  drive-qualified or UNC). A relative value was resolved against the working directory; it is now
  refused and OPAQUE reports unavailable. **Upgrade note (macOS, Windows):** a library found only
  through the loader's default search is no longer loaded; set the variable to its absolute path.

## [1.6.0] - 2026-12-16
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

## [1.5.6] - 2026-12-10
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.5.1.

## [1.5.1] - 2026-12-07

### Added

- **Contract 1.70 §6.2 — post-quantum key exchange.** The REST transport offers `X25519MLKEM768` first
  (`CURLOPT_SSL_EC_CURVES` = `*X25519MLKEM768:*X25519:P-256:P-384`, set on the SDK's own Guzzle clients only)
  where libcurl 7.73.0 or later runs on OpenSSL 3.5.0 or later; the AMQP reactor connection offers it where the
  OpenSSL behind `ext-openssl` is 3.5.0 or later (its default); the gRPC transport declines, because `ext-grpc`
  exposes no group setting. Below those floors the handshake is classical and nothing fails. New
  `AxiamClient::postQuantumKexAvailable()` returns a `Tls\PostQuantumKexAvailability` (`rest`, `grpc`, `amqp`)
  derived from the loaded stack, with no network I/O. No process-global TLS state is touched. The negotiated
  group is not exposed: PHP's TLS stacks do not report it. Tested against a Go ≥ 1.24 hybrid-only and an
  X25519-only TLS 1.3 server built at test time (`tests/Contract170/`); CI installs Go for it.

- Offer X25519MLKEM768 first (contract 1.70 §6.2)
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- re-sync CONTRACT.md at 1.71 and claim contract 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

`CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored from `ilpanich/axiam`; `README.md`
states conformance to contract 1.71 §34.15.

### Added

- **Contract 1.71 §34.15 — ECDSA P-384 and P-521 keys.** `KeyAlgorithm` gains `EcdsaP384` and `EcdsaP521`
  (regenerated from the registry). It stays an open enum: an unrecognised `key_algorithm` decodes to
  `KeyAlgorithm::Unknown` with its text kept, and is refused locally if sent back. A §6.1 client identity may be a
  PKCS#8 P-384 or P-521 key; a real-handshake test against `openssl s_server` covers both, and a P-384/P-521 server
  chain trusted through `customCa`, with the test PKI generated at run time (no key is committed). `EcdsaP384` is the value for a `Server` certificate a browser will validate.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Accept OpenSSL 3.2+'s TLS 1.3 scheme name for the peer signature

- Generate the P-384/P-521 test PKI at run time, commit no keys

- ECDSA P-384/P-521 key algorithms and client identities (contract 1.71 §34.15)

- re-vendor contract 1.71 (§34.15: KeyAlgorithm gains EcdsaP384, EcdsaP521)

## [1.4.2] - 2026-12-05

### Fixed

- Type the cycle walk's state map for PHPStan 2.4

## [1.4.1] - 2026-12-05
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.4.0.

## [1.4.0] - 2026-11-28

`CONTRACT.md` is re-vendored at contract **1.69** (byte for byte from `ilpanich/axiam`); `README.md` states
conformance to 1.69.

### Security

- **C7 — login CSRF in the "Login with AXIAM" glue (CONTRACT.md §12.8 rule 1).** `OidcLoginFlow` kept the in-flight
  login keyed by `state` alone, so a callback loaded in a browser other than the one that started the login completed
  it, and `$onSuccess` ran with the attacker's tokens. `begin()` now draws 32 CSPRNG bytes, hands them back as the
  `__Host-axiam_oidc_bind` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`, no `Domain`; on a plain-HTTP
  loopback `redirect_uri` — `localhost`, `127.0.0.1`, `[::1]` — `axiam_oidc_bind` without `Secure`) and stores only
  its SHA-256 on the entry (`OidcStateEntry::$bindingDigest`). `complete()` consumes the entry first, then refuses —
  with the same `401 authentication_failed` / `unknown, expired, or already-used login state` an unknown state gets,
  without a token request and without `$onSuccess` — any callback that does not present the matching cookie
  (constant-time compare). Every callback outcome carries a clearing `Set-Cookie`. The Laravel and Symfony
  controllers set, read and clear the cookie. There is no switch to turn the binding off.
- **C6 — open redirect through `?return_to=` (§12.8 rule 3).** `return_to` is honoured only as a same-origin relative
  path (a single leading `/`; not `//` or `/\`; no backslash; no control character). It is validated when stored (a
  failing value is dropped, as if none were given) and again before the redirect (a stored value that fails is not
  followed; the JSON summary is returned). `OidcLoginFlow::__construct(…, ?\Closure $allowReturnTo = null)` is the
  integrator predicate that may widen the rule, consulted only for values the default rule refuses.
  `OidcLoginFlow::isSafeReturnTo()` is the shared predicate.
- **N14 — an MFA-challenge or WebAuthn-state JWT is no longer accepted as an access token (§10.1 rules 10–12).**
  `JwksVerifier::verify()`/`verifyWithProofs()` (so `verifyLocally()` and both framework guards) now refuse a token whose
  header `typ`, when present, is not `at+jwt` (ASCII case-insensitive, optional `application/` prefix) and a token whose
  claim set contains a `purpose` member (whatever its value). A header with no `typ` is still accepted. The ID-token,
  back-channel-logout and SET paths are unaffected. Rule 12 (a `kid` is required; no single-key fallback) was already
  enforced and is now pinned by a test.
- **N15 — `#[RequireRole]` no longer authorizes on OAuth2 scopes (§11.2 rule 11).** The `axiam_user` identity's
  `roles` was `roles ?? scope`; it is now the token's `roles` claim only — `null` when absent or malformed, `[]` when
  present and empty — and a new `scopes` member carries the `scope` claim. `AccessEnforcer::enforceRole()` fails
  closed (403) on `null` and `[]`. Added `Axiam\Sdk\Attributes\RequireScope`, `AccessEnforcer::enforceScope()` and
  `Axiam\Sdk\Auth\IdentityClaims`; both bridges (`AxiamAccessMiddleware`, `AxiamAccessAttributeListener`) enforce
  `#[RequireScope]`.
- **C5 — a forged `kid` no longer costs two outbound requests (§12.4 rule 2).** `JwksVerifier` re-fetched the JWKS
  (discovery, then `jwks_uri`) for every token naming an unknown `kid`. It now re-fetches at most once per 60 seconds
  (`JwksVerifier::UNKNOWN_KID_REFETCH_COOLDOWN_SECONDS`) while the cache is otherwise fresh, rejecting from the cache
  in between, and caches the resolved `jwks_uri` for the life of the key cache.
- **Ride-along — Laravel `AxiamAccessMiddleware` attribute mode fails closed.** When the route action cannot be
  reflected (a Closure route, an action that does not resolve, no matched route) the middleware returned `$next()`,
  silently turning the guard off for exactly those routes. It now answers `403 authorization_denied`.

### Added

- **The AMQP authorization requester (§8 "Signed authorization responses"; N2, D-9).** `Axiam\Sdk\Amqp\AuthzRequester`
  (`check(subjectId, action, resourceId, ?scope)` → `AuthzDecision`) publishes a signed `AuthzRequest` with a fresh
  unpredictable `correlation_id` and `nonce` and a private exclusive auto-delete broker-named `reply_to` queue, and
  accepts only a response that parses strictly, verifies (HMAC-SHA256, constant time) under the subkey of its own
  tenant and the `key_version` it sent over the **received bytes** with the trailing signature member cut out — never
  re-serialized, and the decision is decoded from those same bytes (C2) — and matches an outstanding request's
  `tenant_id`, `correlation_id` and `nonce`. Anything else is nacked without requeue, logged without any signature
  value, never an allow, and does not complete the request. An unsigned response is discarded too: there is no
  opt-out for it (see "Removed" below). Also `AmqpLibAuthzTransport` (over `php-amqplib`), the `AuthzTransport`/`AuthzDelivery` seams and
  `StrictJson`.
- `OidcLoginFlow::complete(…, ?string $bindingCookie = null, mixed $request = null)` and `bindingCookieName()` /
  `bindingCookieNameFor()`; `OidcLoginOutcome::$setCookie` and `withSetCookie()`; `$onSuccess` receives the request as a
  third argument (a closure declaring two parameters keeps working) (§12.8 rule 2).
- `AuthzDecision`, `AuthzRequester::REQUEST_QUEUE`, `AuthzRequester::KEY_VERSION`.
- `AuditLogEntry::$organizationId` (optional, from the regenerated §27 layer; see Changed).
- Tests: `tests/Contract168/` — the C5 window and `jwks_uri` cache, the N14 matrix (rules 10–12), the N15 matrix through
  both framework bridges with signed tokens, the C7/C6 matrix at the flow and at both controllers, the Laravel
  fail-closed middleware, and the requester (all four §8 vectors, tampered/other-nonce/other-correlation/other-tenant
  discards, unsigned, end to end with a fake channel, the `php-amqplib` adapter).
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- **`Consumer` is typed and takes its tenant** (CONTRACT 1.69 §8 step 2c, D-9): the constructor is now
  `new Consumer($signingKey, $tenantId, SignedEventType::AuthzRequest|AuditEventMessage, ...)`. The consumer checks
  the canonical bytes against that one type's layout only (`Hmac::hasLayout()` replaces `Hmac::hasSignedLayout()`), so
  a genuine signed body of the other type is refused as `malformed` before the HMAC and is never handed to the
  handler. `bin/axiam-amqp-worker.php` reads `AXIAM_AMQP_TENANT_ID` and `AXIAM_AMQP_EVENT_TYPE`.
- **`Consumer::verifyAndDispatch()` takes `$exchange` and `$routingKey` as required parameters** (as the broker reported them; `""` is a valid routing key, so `consume()` falls back to the queue name only when the broker reports none).
- **`JwksVerifier`/`AxiamClient` `$cacheTtlSeconds` is now nullable and defaults to `null`**: a configured value wins over an advertised `max-age` (clamped to 300 s); with none set the TTL is 300 s or the smaller `max-age`.
- **`JwksVerifier` gains an optional trailing `$telemetry` argument** (the §19 dispatcher), used for `config_clamped`.

- **JWKS and discovery requests carry a total deadline and follow no redirect.** Both pass `timeout` 10 s (one 10 s deadline for discovery plus JWKS together; a discovery that spends it leaves no second connection), `connect_timeout` 5 s and `allow_redirects => false` (a 3xx could otherwise bypass the `jwks_uri` same-origin check, https to http included). A header-dripping server now costs one connection and about 10 s.
- **Every TTL-driven refresh respects the 60 s window.** `max-age=0` or a configured TTL under 60 s no longer refetches on every verification while keys are held; discovery stays cached at least 60 s. A window that started more than one window in the future (clock stepped back) is over.

- **`ext-curl` is now required, and a `JwksVerifier` over a StreamHandler client is refused.** The `timeout` option is a total deadline only under the cURL handler; under the stream handler it is an idle timeout checked after the headers, so a header-dripping host held a verification for tens of seconds. The constructor throws `AxiamException` for a client built on `StreamHandler` (the default when ext-curl is absent).
- **A backward clock step of up to one window refreshes once.** A negative age makes a refresh due and bypasses the attempt window once, so a healthy endpoint is asked and the token accepted.
- **JWKS requests also set `stream => false`**, overriding a client-level streaming default; a client whose handler is itself a `StreamHandler` is refused, and when the base handler cannot be recognised and `curl_multi_exec` is missing the verifier refuses too. A closure that wraps a `StreamHandler` cannot be detected. A successful fetch resets the one-refresh-per-backward-step latch, so consecutive backward steps each refresh.
- **Synchronous PHP:** the one verification that triggers a due refresh waits for it, bounded by the 10 s deadline; other callers see the held set only in a separate process or coroutine. This SDK does not claim the cross-caller non-blocking of cross-SDK reading 8.

- **Minimum PHP raised from 8.2 to 8.3.** PHP 8.2 receives its last security fix on 2026-12-31, so the floor moves before that date rather than after it; 8.3 is supported until 2027-12-31. `composer.json` (`php: >=8.3`), `SupportedVersions::MIN_PHP`, the CI matrix and the README support table move together. Applications still on PHP 8.2 can stay on 1.3.1.
- **PHP 8.6 is the newest tested release.** It went GA on 2026-11-19; the gating matrix is now `['8.3', '8.6']` and `SupportedVersions::NEWEST_TESTED_PHP` is `'8.6'`.
- Every test fixture that mints an **access** token now carries `typ: at+jwt` (the server types access tokens so); the
  ID-token fixtures keep `typ: JWT`. Tests that pinned scope-as-roles, the pass-through of an unreflectable Laravel route and the unbound login callback were rewritten to the secure
  expectation, not removed.
- `tests/Fixtures/ed25519_signed_jwt.txt` is gone: the tests that read it now mint the same token, byte for byte, from
  the committed fixture key at run time, so no signed JWT sits in the tree for secret scanners to flag.
- **Regenerated §27 management layer.** `AuditLogEntry` gains the optional `organizationId` (after `ipAddress`, before
  `resourceId`). As the README already advises, construct generated models with **named arguments**: a positional
  call that passes `resourceId` as the tenth argument moves.

- Use a hex-letter tenant in the refresh-key case test (#96)

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md, openapi.json and the management registry

- Mint the fixture access token at run time instead of committing it

- Raise the PHP floor to 8.3 and test PHP 8.6 (monthly update 2026-11)

### Removed

- **The `AuthzRequester` unsigned-response opt-out** (`allowUnsignedResponses`, added earlier in this release cycle and never
  released) and the `AuthzDecision::$unsigned` flag: no AXIAM server sends an unsigned response to a reply queue, so
  the option could admit only a forged response (CONTRACT 1.69 §8, server axiam#881). The requester requires a 1.68
  server; against an older one use REST or gRPC authorization until every replica is upgraded. An unsigned response
  is discarded with reason `unsigned` and logged.

### Fixed

- **#96: the `oidc_refresh` single-flight is keyed per refresh token (CONTRACT.md §9).** `OidcClient::oidcRefresh()` joined
  whatever `oidc_refresh` flight was in the air, whatever token it carried, so a call with token B during (or just
  after the publish of) token A's flight returned A's token set and never sent B. `Session::refreshGuard()` now keeps
  one slot per flight identity (kind plus an optional `key`); `oidcRefresh()` resolves the tenant first (an invalid
  one fails before any slot exists) and keys its flight by the SHA-256 digest of the resolved, lower-cased tenant UUID
  (omitted, explicit-default and upper-case spellings are one key) and the refresh token (`OidcClient::refreshFlightKey()`,
  the raw token is never a key). Callers presenting the same
  token still form one burst; a different token gets its own wire call and result; a slot is removed once vacated
  (identity-checked). The §1 cookie-session refresh keeps its own slot and behaves as before.
- **D-8: every event-consumer discard logs the fixed security event.** One warning per discard with exactly
  `timestamp`, `exchange`, `routing_key`, `tenant_id` (the consumer's own, never read from the body) and `reason`
  (`malformed`, `unsigned`, `signature`, `key_version`, `stale`, `replay`), in the normative reason order (1)-(8); the
  body is decoded from the verified bytes before the v2 gates (a non-UUID `nonce`, an ill-typed member or a bad
  `issued_at` is `malformed`) and the nonce is recorded only after every gate passes. `verifyAndDispatch()` takes the
  delivery's `exchange` and `routingKey`, which `consume()` reads from the broker's delivery.
- **D-10: a byte-order mark or any prefix is refused, never stripped, and nothing escapes the delivery loop.**
  `StrictJson::isAmbiguousObject()` now requires the first byte to be `{` (it tolerated leading whitespace, so a body
  signed over a leading space verified); the event consumer and the `AuthzRequester` catch anything a check throws
  and discard the body as `malformed`.
- **D-10: the JWKS cache is stale-if-error, bounded** (§12.4 rule 2). TTL is the configured value or `Cache-Control:
  max-age`, clamped to 300 s (a clamped configured value emits `ConfigClampedEvent`); the age runs from the last
  successful fetch (a `200` with at least one key, or a `304` to a conditional request, `If-None-Match` with the held
  `ETag`). A failed refresh (transport error, other status, non-JWKS body, an empty key set) no longer replaces the
  held keys or moves the anchor; held keys verify until TTL + 300 s after the anchor and every token is refused after
  it until a fetch succeeds; a failed attempt (a failed first fetch included) counts toward the one-fetch-per-60-s window; a clock that moves backwards means refresh due, never fresh; entries are parsed one by one (an RSA key without `alg` is skipped, not a failed refresh; a `keys` array with no JWK object is a failed one); an `ETag` is echoed only if at most 256 printable ASCII bytes. The §10 access-token and
  §12.4 ID-token paths share it.

- **#882 — the AMQP event consumer verified a re-serialization.** `Hmac::verify()` decoded the body and re-encoded it
  with `json_encode`, which writes `\u00e9` for `é` and `\/` for `/` unless told otherwise, so a genuine message whose
  fields carried an escape the encoder spells differently failed verification, and the handler was given a different
  parse than the one that was verified. `Hmac::verify()` and the new `Hmac::verifiedCanonical()` now verify over the
  received bytes with the trailing `hmac_signature` member cut out, and `Consumer` hands the handler the value parsed
  from those same bytes. A body with a duplicate key at any depth, content after the object, or a signature that is not
  the trailing member is nacked without requeue and the handler never runs. The consumer also checks the signed layout (§8 step 2c): the top-level members must be those of an `AuthzRequest` or `AuditEventMessage` in declaration order (`Hmac::hasSignedLayout()`), so another tenant-signed shape (an `AuthzResponse`) is nacked.
- **#883 — the requester's security events carried no routing key or tenant.** Every discard of an authorization
  response logs one warning whose context is exactly `timestamp`, `exchange`, `routing_key` (the requester's reply
  queue), `tenant_id` (its own) and `reason` (`malformed`, `unsigned`, `signature`, `tenant`, `unknown_request`); never
  a signature value, a nonce or anything read from the body.
- **Contract 1.69 §8 alignment (the corrected text; axiam#882, #883).** The `AuthzRequester` discard reason is now the
  first that applies in the contract's normative order: a missing or ill-typed `allowed`, `tenant_id`, `nonce` or
  `correlation_id` is `malformed` before the HMAC is checked (it was reported as `signature` when the HMAC also
  failed), after `unsigned` (no `hmac_signature` member) and before `signature`, `tenant` and `unknown_request`. An
  answer delivered after `close()` is no longer decoded: it is nacked without requeue and logs no discard event. The
  reference-vector tests now feed the fixture's `wire_json` to the consumer and compare the producer's request with it
  byte for byte; the consumer already conformed to steps 2a–2g and rule 3 (no lenient mode exists).
- **PHP-R1-1 — `#[RequireScope]` could not be stacked** although the docs and CONTRACT §11.2 rule 11 (d) say a route
  needing several scopes stacks it: a repeated attribute threw `Error` (HTTP 500) in both bridges. It is now
  `IS_REPEATABLE` and both the Laravel middleware and the Symfony listener enforce every instance (all must pass).
- **PHP-R1-2, GLUE-R1-5 — the binding cookie was not cleared when the callback ended in an exception.** `complete()`
  now turns an exception from `$onSuccess`, the state store or the exchange into a `500 login_failed` outcome (a
  non-`AuthError`/`NetworkError` `AxiamException` of the exchange into the uniform `401`) that carries the clearing
  `Set-Cookie`; only the exception's class is logged. Documented as a deviation from letting the exception reach the
  framework's handler.
- **PHP-R1-4 — a non-finite timeout was accepted and a non-positive per-call one silently replaced.**
  `AuthzRequester` refuses `NaN`, `INF`, zero and negative timeouts, in the constructor and per call, with
  `\InvalidArgumentException`.
- **PHP-R1-5 — two `AuthzRequesterTest` cases tested less than they said.** The lost `\u` escapes are back: the
  "duplicate through an escape" case and the escaped-non-ASCII C2 case now exercise `StrictJson`'s key normalization
  and the verify-the-received-bytes rule.
- **Decision 7 — the callback's `Location` header is percent-encoded by the controllers** (`/a b` → `/a%20b`, `/café`
  → `/caf%C3%A9`, CR/LF → `%0D%0A`, an existing `%XX` kept): `OidcLoginOutcome::encodeLocation()`, used by both
  controllers. A destination an `allowReturnTo` admitted can no longer put a raw non-ASCII byte or a CR/LF in a header.
- **N1 — `MemoryOidcStateStore` was unbounded.** It holds at most 10 000 entries
  (`MemoryOidcStateStore::DEFAULT_MAX_ENTRIES`, constructor argument), evicting the oldest.
- **GLUE-R1-4 — pinned, not a defect.** `testCallbackWithAnotherLoginsCookieIsTheSame401` asserts the state is consumed after a refusal with another browser's cookie (a retry with the right cookie is a 401 and reaches no token endpoint).
- **#880 — back-channel logout token `kid`.** Not a defect here: `verifyLogoutToken()` already selected the key by
  `kid` and refused a kid-less token as `unknown_kid`. New tests pin the contract-1.69 shape (a token whose header is
  exactly `{"alg":"EdDSA","typ":"logout+jwt","kid":…}`, verified against a two-key JWKS with the signing key not
  first; kid-less and unknown-`kid` refusals; §10.1 rules 10 and 11 stay off the logout and ID-token paths).

- Key the refresh flight on the resolved, normalised tenant (#96)

- Key the oidc_refresh single-flight per refresh token (#96)

- OI-34 follow-up round 3 (axiam#883)

- OI-34 follow-up round 2 (axiam#883)

- OI-34 follow-up, readings 8 to 10 (axiam#883)

- OI-34 review round 2 (axiam#883)

- OI-34 review round 1 (axiam#883)

- Typed consume, discard event fields, BOM refusal, bounded JWKS stale-if-error (OI-34, axiam#883)

- Align with contract 1.69 §8 (OI-12 alignment, axiam#882, axiam#883)

- Add surrogate, above-U+10FFFF and truncation rows to the redirect matrix (OI wave B, round 2)

- Reach the AxiamException branch, pin GLUE-R1-4, tighten consumer and redirect tests (OI wave B, round 1)

- received-bytes consumer, no unsigned opt-out, discard event, glue fixes (OI-12, #92, axiam#880, axiam#881, axiam#882, axiam#883)

- JWKS refetch window, bound login glue, safe return_to, access-token rules, roles claim, authz requester (SA-22, C5/C6/C7/N14/N15/N2)

### Documentation

- PHP-R1-6: the `JwksVerifier::resolveJwksUriAsync()` docblock now says what the code does (an unusable 200 discovery
  answer caches the fallback; only a transport failure is retried).
- PHP-R1-7: the `EncryptCookies::$except` instruction is reworded (the real failure is one route inside
  `EncryptCookies` and one outside); the Laravel example and the Symfony and Laravel example READMEs list `scopes`.

Contract 1.68 (security audit 2026-11-14, Wave 2 and 3). `CONTRACT.md` (1.68), `openapi.json` and
`management-registry.json` are re-vendored byte for byte from `ilpanich/axiam`; `proto/` is unchanged. The §27
management layer is regenerated (`scripts/gen_management.py`; 265 files): the only surface change is the new optional
`AuditLogEntry::$organizationId` (below). `README.md` states conformance to contract 1.68.

**Behaviour changes for integrators (C7, C6, N15, N14, and the Laravel `axiam.access` fix) — read the migration
notes below before upgrading.** This is a minor release: no class, method or parameter was removed.

### Migration notes (since 1.3.1)

1. **Login glue (C7).** If you use the shipped Laravel/Symfony controllers: **Laravel** — add
   `__Host-axiam_oidc_bind` and `axiam_oidc_bind` to `EncryptCookies::$except`, or make sure the login and callback
   routes share the same cookie-encryption middleware (with both under `EncryptCookies` the cookie is encrypted and
   decrypted for you; the failure is one route inside it and one outside), and serve the callback over HTTPS (a `__Host-` cookie is not stored
   over plain HTTP; only `http://localhost`, `127.0.0.1` and `[::1]` use the fallback name). If you call `OidcLoginFlow`
   yourself: send `OidcLoginOutcome::$setCookie` on every response and pass the cookie named by `bindingCookieName()` as
   `bindingCookie:` to `complete()` — a call that passes none has every callback refused. A custom
   `OidcStateStoreInterface` must persist `OidcStateEntry::$bindingDigest` and return it unchanged. Sign-ins in flight
   across the upgrade fail once and restart. Two logins started concurrently in one browser: the later replaces the cookie
   and the earlier callback is refused (§12.8 rule 1 (g)).
2. **`return_to` (C6).** Only a same-origin relative path survives; a link to the login route carrying an absolute URL
   now ends on the JSON summary or your `$successRedirect`. If you redirect to other origins of your own, pass
   `allowReturnTo:` an allow-list predicate.
3. **`#[RequireRole]` (N15).** Request the `roles` scope (add it to the scope you pass to `oidcBegin`/`oidcPar`/
   `deviceAuthorize`/CIBA/`loginClientCredentials`, and have your administrator add `roles` to the client's registered
   scopes); **without it every `#[RequireRole]` is a 403**. The SDK never adds the scope itself. Use `#[RequireScope]`
   where you were relying on a scope name. The server must emit the `roles` claim (contract 1.68). Code that reads
   `request->attributes->get('axiam_user')['roles']` now gets `null` for a token with no `roles` claim (it used to get the
   scope strings) and can read `['scopes']`.
4. **Access-token `typ` (N14, D-7).** A guard now refuses an access token whose header `typ` is not `at+jwt`. AXIAM servers
   from contract 1.67 type their access tokens so; **a token minted by an older server carries `typ: JWT` and is refused
   by this guard**, so upgrade the server first, or accept that holders refresh (at most one access-token lifetime, 15
   minutes by default) — the server's `AXIAM__AUTH__REQUIRE_ACCESS_TOKEN_TYP=false` relaxes only the server's own check,
   not this one. A token from any other signer sharing the JWKS must now carry `at+jwt` or no `typ`.
5. **Laravel `axiam.access` attribute mode (ride-along).** A route whose action cannot be reflected now answers 403. Use the
   string-parameter form (`->middleware('axiam.access:read')`) on Closure routes.
6. **AMQP.** Nothing to do unless you adopt `AuthzRequester`, which requires an AXIAM server of 1.68 or later and has no
   unsigned-response opt-out; against an older server use REST or gRPC authorization.

## [1.3.1] - 2026-11-11
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.3.0.

## [1.3.0] - 2026-11-08
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

Contract 1.66 (post-1.2.0 sign-in hardening, §34.10). `CONTRACT.md` (1.66), `openapi.json` and
`management-registry.json` are re-vendored byte for byte from `ilpanich/axiam` `5f9d079`; `proto/` is unchanged.
**No API change**: the registry moves only its `spec_digest`, and `scripts/gen_management.py --check` reports the
§27 surface current.

- **§12.1 rule 12b confirmation test** (#837, `tests/Contract166/FederatedBindingCookieTest.php`): the
  `axiam_fed_bind` cookie an `ssoStart()` response sets is presented on the following `ssoComplete()` from the same
  `AxiamClient`, and absent from a second client's. It passes against the existing §4 `CookieJar`; no code changed.
  Start and complete one federated sign-in through the same client instance (one jar). The optional
  `reauthenticate` input (rule 12c) is not exposed.
- `README.md` states conformance to contract 1.66.

Contract 1.65 (the AXIAM 1.2.0 platform release, §34.9). `CONTRACT.md` (1.65), `openapi.json` (1.2.0) and
`management-registry.json` are re-vendored byte for byte from `ilpanich/axiam` `76d35d9`; `proto/` is
byte-identical at that commit. No release number is chosen here: it is the maintainer's.

### Added

- **Native sign-in with a provider ID token (§37).** `AxiamClient::loginWithProviderIdToken(string $provider,
  Sensitive|string $idToken, Sensitive|string $nonce, ?array $scopes = null, ?string $resource = null,
  ?string $tenantId = null, ?OidcConfiguration $configuration = null, bool $adoptAsCredential = false): OidcTokenSet`
  — one `POST /oauth2/token` with `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`. The raw nonce
  and the provider (a UUID or a slug) are sent verbatim; no scope is added (so no `openid`, and no `id_token`
  unless the caller asks for it); empty inputs and an over-long nonce are refused with `\InvalidArgumentException` (the type `idpHint` uses; never
  an `AuthError`) and a slug-only client with an `AuthError`, all before any request; the call is never retried and `invalid_grant` is never refined; a returned `id_token` is validated
  under §12.4 with the raw nonce; neither the provider token nor the nonce is logged, kept or put in an error.
  Adoption is the same opt-in as `loginClientCredentials()` (`$adoptAsCredential`, default `false`).
- **`AxiamClient::nativeNonce(): ProviderNonce`** (§37.4) — a network-free pair `{Sensitive $raw, string $hashed}`:
  32 CSPRNG bytes as unpadded base64url, and its SHA-256 as 64 lower-case hex characters. New class
  `Axiam\Sdk\Oidc\ProviderNonce`; new constant `OidcClient::PROVIDER_ID_TOKEN_GRANT_TYPE`.
- **`idp_hint` (§12.1, §26.2 rule 8).** `oidcBegin(…, ?string $idpHint = null)` emits `axiam_idp_hint` exactly once
  and only when set (an `axiam_idp_hint` in `$extraParams` is dropped then); `oidcPar(…, ?string $idpHint = null)`
  pushes it in the body and never on the redirect URL, defaulting to the hint the `AuthorizationRequest` was
  built with (new trailing `AuthorizationRequest::$idpHint`). An empty value or one over 256 bytes raises
  `\InvalidArgumentException` with no URL built or request sent; nothing else is validated. There is no `kc_idp_hint`.
- Tests: `tests/Contract165/` — the thirteen of §37.9 (under the contract's names), the five `idp_hint` tests of
  §12.1/§26.6, and the §9 refresh-reuse confirmation (`invalid_grant` on `oidcRefresh()`: one wire call, six
  concurrent callers receive that one `OAuthProtocolError`, the spent token never presented again).

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- **Regenerated §27 management layer** (`scripts/gen_management.py`; 202 operations in 29 namespaces, none new):
  `default_idp` on `CreateOAuth2ClientRequest`, `UpdateOAuth2ClientRequest` and `OAuth2ClientResponse`;
  `refresh_reuse_response` (`RefreshReuseResponse`, `revoke_session` | `refuse`) on `OAuth2Policy`, `SetOrgSettings`
  and `TenantSettingsOverride`, with `SecuritySettings::$oauth2`; `native_login` (`NativeLoginTrustRequest`,
  `NativeLoginTrustResponse`) on the federation config models. Because generated constructors list their members
  in the wire's alphabetical order, **a member added to a model is a new constructor parameter that breaks a
  positional call** (as in 1.1.0); name the arguments. `settings()->setOrg()` is the plain `replace` and this SDK
  has no composed read-modify-write form for settings: pass `refreshReuseResponse` from the `getOrg()` read when
  writing back, or an organization on `refuse` is set to the server default.
- **Behaviour of the server to know about (no SDK change): a replayed refresh token now ends the session.** With
  the platform default `oauth2.refresh_reuse_response = revoke_session`, presenting an already-rotated refresh token
  to `oidcRefresh()` is still `400 invalid_grant` and now also invalidates the session and revokes every refresh
  token under it, the successor included. Treat `invalid_grant` on `oidcRefresh()` as "the session is over";
  never retry it with the same token. The §9 single-flight guard keeps one burst to one rotation, but it is per
  client instance: refreshing the same token from two processes is a defect.
- **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`, `list_configs`,
  `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**: `FederationConfigResponse::$nativeLogin`
  is required from 1.2.0, and a response from an older server fails to decode (the usual "missing member" `NetworkError`); the one test fixture that played a server
  response (`tests/Contract160/FederationAndNotificationRulesTest.php`) now carries the block.
- `README.md` states conformance to contract 1.65 and §37.
- **No `/oauth2/*` `POST` follows a redirect** (§12.1 rule 3, §37.2 rule 12; C165-14). Guzzle's default would have re-sent the
  form (client credential, provider token, nonce) to a 307/308 target, cross-host included; `postForm` now sets
  `allow_redirects => false` and surfaces any `3xx` as a `NetworkError`. AXIAM never redirects these endpoints, so only an
  intermediary or a wrong base URL triggers it.
- **`oidcRefresh`, the device poll and the CIBA poll no longer follow a redirect either** (§12.1 rule 3, §37.2 rule 12;
  C165-22). These three `/oauth2/token` POSTs bypassed `postForm`, so a 307/308 would have re-sent the `refresh_token`,
  `device_code` or `auth_req_id` and the `client_secret` to the redirect target. Every `/oauth2/*` form POST now takes its
  options from one helper (`allow_redirects => false`), and a `3xx` is a `NetworkError` that names the status only (not
  the `Location`) and is not retried by §16.
- `CONTRACT.md` re-vendored at the amended 1.65 (sha256 `95ee87ba…9529`, `ilpanich/axiam` `d93976b`).

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Fixed

- Contract 1.65 review sweep 2 (C165-22)

- Contract 1.65 review findings (C165-04, C165-05, C165-14)

## [1.1.3] - 2026-10-29
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- **Runtime dependency floors raised to the releases CI resolves (dependency refresh, 2026-10).** `composer.json`
  now requires `guzzlehttp/guzzle` `^7.16 || ^8.3` (was `^7.13 || ^8.0`), `firebase/php-jwt` `^7.2` (was `^7.0`)
  and `php-amqplib/php-amqplib` `^3.7.5` (was `^3.7`). CI installs the newest compatible release and never the
  lowest, so the old floors were never executed; these are. `psr/log` stays `^3.0`. A consumer already on a
  current release of each sees no change; one pinned below a new floor has to update it alongside this SDK.
- **The Laravel bridge accepts Laravel 13.** `illuminate/support` and `illuminate/contracts` (require-dev, the
  bridge's test dependencies) allow `^13.0` beside `^11.0 || ^12.0`; the 8.5 CI leg resolves 13, the 8.2 leg
  stays on 12 because Laravel 13 needs PHP 8.3.
- **Dev tooling.** `phpstan/phpstan` `^2.3` (was `^2.2`).

- Raise dependency floors, allow Laravel 13, bump PHPStan

### Notes

- **PHP support is unchanged: floor 8.2, newest 8.5.** 8.2's security support ends 2026-12-31, two months
  out, so the floor stays and `tests/VersionPolicyTest.php` still moves it to 8.3 on that date. PHP 8.6 is at
  release-candidate stage (GA scheduled for 2026-11-19), so the newest CI leg stays 8.5 until 8.6 ships.
- PHPUnit stays on `^9.6`. PHPUnit 11 is the newest that runs on the 8.2 floor, and moving to it means
  converting the docblock annotations (`@dataProvider`, `@covers`, ...) to attributes and migrating
  `phpunit.xml.dist`; that is a separate change.

## [1.1.2] - Unreleased

Contract 1.64 (the AXIAM 1.1.2 release) on top of contract 1.63, with the 1.63 conformance follow-ups of
issue #86 and the findings of the 1.64 conformance review (C164-xx). `CONTRACT.md` is re-vendored byte for
byte from `ilpanich/axiam` `b3f8687` (contract 1.64 as amended by W7.1b and W7.1c: §14.2 rules 6 and 9, §14.6
including its in-attempt retry test, §34.2 P11, §34.8 (c)); `openapi.json` and `management-registry.json` are re-synced from `356a6da` (the merged 1.1.2 release: the
omitted `401`/`429` responses and the logout-URI bound on the administrator's client `PUT` are now declared; spec
digest `sha256:f5613aea…3f0d`; openapi `info.version` 1.1.2), and `proto/` is unchanged; the generator `--check` is clean and the registry
still holds 202 operations in 29 namespaces. **A patch release:** no signature changes and no operation is
added. The public additions are optional and backward compatible: trailing `retryAfterMs` and `httpStatus`
on `OAuthProtocolError`'s constructor, trailing `$now` and `$retrySleep` (milliseconds) on `deviceLogin()`, `unknownEnumValue()` on the
generated models that hold an open enum, and `NetworkError::parseRetryAfterMs()`, which became `public static`
and is marked `@internal` (it is shared with `ErrorMapper` and is not supported surface). The README states
conformance at contract 1.64.

### Fixed

- **A `429 rate_limit_exceeded` on a device-code poll is waited out (contract 1.64 (b), §14.2 rule 9).**
  `deviceLogin()` used to end on it. It now waits the response's `Retry-After` as a minimum (never less than
  the interval, capped at the `expires_in` deadline: past it, `expired_token` and nothing more is sent),
  counts that wait as the round's one interval, does **not** raise the interval for it, and polls again. A
  single `devicePoll()` still raises the `OAuthProtocolError`, which now carries the header as `retryAfterMs`.
  Tests: `tests/OidcDeviceFlowTest.php`.
- **The device poll is §16-retried inside the attempt on a `5xx` or a transport failure, never on a `429`
  (C164-25, §14.2 rule 6, §16.2).** It was sent once whatever `retryEnabled` said, so every `5xx` cost a whole
  interval. `devicePoll()` now goes through the §16 runner as `cibaPoll` does: at most three attempts in total,
  the `Retry-After` floor, `retryEnabled: false` makes one request. Two failures and a `200` are three requests
  in one interval; a third failure is surfaced and the loop takes its next interval. A `429` makes one request
  (rule 9: the wait is the loop's), and inside `deviceLogin()` a retry whose `Retry-After` would reach the
  grant's deadline is not taken. Tests: `tests/OidcDeviceFlowTest.php`.
- **A `429` on a CIBA poll is waited out (C164-52, §33.7 rule 5, §16.1).** AXIAM's own `429
  {"error":"rate_limit_exceeded"}` is an `OAuthProtocolError`, and `cibaAwait()` polled again at the plain interval,
  seven seconds before a `Retry-After: 12`. Any `429` now makes `Retry-After` the minimum of the next wait (never
  shortening the interval, never raising it), and a wait that would reach the deadline ends the flow with
  `expired_token`. Tests (`tests/Contract164/CibaDeadlineBoundTest.php`): `Retry-After: 12` gives waits `[5, 12]`;
  with `expires_in` 15 one request and `expired_token`.
- **The CIBA retry bound is counted in whole seconds (C164-54).** `CibaClock` serves a wait in whole seconds, so a
  retry admitted on a 0.2 s backoff ceiling with 0.5 s left would end at 30.5 s of a 30 s grant. The time left is
  now floored, and the new tests pin the interval floor of the carry, the strict `<` at the boundary and the
  whole-second case.
- **The CIBA poll's §16 retry never sends after the request's deadline either (C164-43, §34.2 P10, §33.7 rule
  5).** `cibaPoll()` as `cibaAwait()` calls it retried with no deadline and slept for real: with `expires_in` 30 and
  every poll answered `503` + `Retry-After: 20`, requests went out at 5, 25 and 45 s. It now takes the loop's time
  left and its `CibaClock` as the device poll does (longest wait against the time left, a guard in the attempt,
  waits served on the clock), and a failure whose `Retry-After` was not served becomes the floor of the loop's next
  wait. A bare `cibaPoll()` keeps the unbounded §16 behaviour. Tests: `tests/Contract164/CibaDeadlineBoundTest.php`
  (§33.8 test 7's P10 case; `Retry-After: 20`; a `500` returning just before the deadline).
- **An injected `$sleep` no longer skips the in-poll `Retry-After` floor (C164-47, §16.1).** Round 3 counted the
  in-poll waits and did not serve them when only `$sleep` was injected, so a real sleeper saw a `Retry-After: 20`
  retried at once and the grant given up early. They are now always served (through `$retrySleep` when given,
  else `usleep`) and counted. Test: a no-op `$sleep`, no clock, `503` + `Retry-After: 1`, then `200` — the retry is
  at least a second later.
- **The in-poll §16 retry never sends after the deadline (C164-36, §14.2 rule 4).** The check added only the
  `Retry-After` to the clock, not the jittered backoff the runner then waits, so a retry requested just before the
  deadline went out after it. It now takes the longest wait (the backoff ceiling, raised to `Retry-After`) against
  the time left, and the attempt itself refuses to send once the deadline has passed. A bare `devicePoll()` keeps
  the unbounded §16 behaviour. Tests (fake clock): every poll answered `503` + `Retry-After: 120` sends one request
  and ends with `expired_token`; a `500` returning at 29.999 s of a 30 s grant is not retried.
- **The in-poll waits obey the injected sleeper (C164-41).** They used `usleep` whatever `deviceLogin()`'s `$sleep`
  said, so a test spent real seconds (or hung on a regression). With an injected `$sleep` they are counted but
  not spent; `$retrySleep` records them. Tests assert `[]` and `[20000.0]` for a `Retry-After` past and inside
  the deadline.
- **A `5xx` on a device poll is retried whatever its body (C164-03, §14.2 rule 6).** AXIAM answers a datastore
  failure at `/oauth2/token` with `500 {"error":"server_error", …}`. The poll read the body before the status,
  raised a terminal `OAuthProtocolError` and lost a grant the user might already have approved. `devicePoll()`
  now reads the status first (as `cibaPoll` does): a `5xx` is a `NetworkError`, which is retried (above) and
  which `deviceLogin()` outlives.
  Tests: `500 {"error":"server_error"}` and `503 {"error":"temporarily_unavailable"}` mid-poll, then the tokens.
- **Any `429` on a device poll is the rule 9 wait; only a `400` raises the interval (C164-04, C164-17).** The
  loop dispatched on the body's `error`, so a `429 {"error":"slow_down"}` (a server before 1.1.2, or an
  intermediary) added five seconds for good, and a body-less or foreign-body `429` ignored its `Retry-After`.
  `OAuthProtocolError` now carries the `httpStatus` it arrived with, the loop decides on the status first, and a
  `NetworkError` that carries a `Retry-After` is honoured as a floor too.
- **A malformed `Retry-After` is ignored (C164-09).** `strtotime()` read `17.0` as a time of day about seven
  hours ahead, so the loop that now honours the header raised `expired_token` at once. Only the RFC 9110 forms
  are read: delta-seconds and an HTTP-date as IMF-fixdate, RFC 850 or asctime.
- **The device deadline counts the time a request takes (C164-05, §14.2 rule 4).** It was `expires_in` minus the
  seconds slept, so slow polls could run past the grant. It now runs from the moment the authorization returned,
  and the elapsed time is the larger of the clock and the seconds slept; `deviceLogin()` takes an optional
  `$now` clock for tests.
- **A root `/oauth2/` URL under a prefixed base URL is still stripped (C164-24).** Anchoring the match to the
  base path (C163-19) must not stop stripping `/oauth2/*` at the root of the host, which a discovery document
  or a prefix-stripping proxy may name.
- **The replay after a refresh uses the request's own cookie jar (C164-23).** It rebuilt `Cookie` from the
  session jar even for a request that had opted out (`cookies => false`) or brought another jar.
- **`/oauth2/` is matched under the base URL's path prefix (C163-19).** `AuthMiddleware` compared the path with
  a bare `/oauth2/`, so a base URL such as `https://gw.example/axiam` (which `JwksVerifier` accepts) sent the
  bearer token, the session cookie and `X-CSRF-Token` on `/axiam/oauth2/*`. Test:
  `tests/Contract164/BasePathPrefixOAuth2Test.php`.

- **A request retried after a refresh carries the fresh credentials (C163-18).** `HandlerStack` runs the
  *first* pushed middleware first, and `AxiamClient` pushed `AuthMiddleware` before `RefreshMiddleware`, so the
  replay after a `401` went through the handler inside the refresh middleware, which excludes the auth
  middleware: it re-sent the refused attempt's `Authorization`, `X-CSRF-Token` and `Cookie`. The order is
  swapped (refresh first, auth second) and the replay rebuilds `Cookie` from the jar, the cookie middleware
  being outside both. Tests: `tests/Contract164/RetriedRequestHeadersTest.php`, which also drives a real
  `AxiamClient` on a bare mock transport (C164-10, C164-33), so reverting the shipped order or the cookie
  rebuild fails it; a request sent with `cookies => false` is replayed without cookies (C164-23). The `AuthMiddleware` and
  `RefreshMiddleware` comments, which had the stack order backwards, now state it.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- **The refusal at `plan` quotes the value (C163-10, contract 1.64 (c), §27.6.2 item 4).** The generator
  (`scripts/gen_management.py`, regenerated; the models are not edited by hand) makes `fromArray()` record the
  raw string of an open-enum member that decoded to `Unknown`, read through `unknownEnumValue($wire)`; it is
  private, not a constructor parameter, and never rendered by `toArray()` or `jsonSerialize()`, so it cannot be
  sent back. The refusal for an unstated `termination_action` or `service_type` now names the member and the
  value (JSON-escaped and cut at 64 characters, C164-21), and says the value is unknown for a model built any
  other way.
- **`toArray()` on a response that holds `Unknown` throws (C163-18).** Since 1.1.1 `toArray()` is the request
  path and raises `ValidationError` for an open-enum member that decoded to `Unknown`; only `jsonSerialize()`
  renders it. That was not recorded in the 1.1.1 entry above: code that called `toArray()` on a model it had
  read, to log or copy it, must call `jsonSerialize()`.

### Tests

- The no-session-credentials test queues a fifth response and asserts that a `groups()->create` after the
  `/oauth2/` requests carries `Cookie` with `axiam_access=` and `X-CSRF-Token: csrf-from-login` (C163-08).
- The README documents `$now`, `$retrySleep` and the deadline bound of the in-poll retry, and its CIBA row no longer
  overstates the clock (C164-48).
- The CIBA `429` carry is pinned from three sides (C164-57): a `429` with `Retry-After` below the interval still waits
  the interval (`[5, 5]`), the carry is consumed once and the next wait is the interval again (`[5, 12, 5]`), and
  the status decides, not the body (`429 {"error":"slow_down"}` waits `[5, 5]`; a `400 slow_down` still gives
  `[5, 10]`). The `cibaAwait()` docblock now says the loop waits the interval or the failure's `Retry-After` if
  longer.
- The in-attempt retry tests run for a transport failure as for a `500` (two failures and a `200`, the exhausted
  cap, a single poll, retry off), and inside `deviceLogin()` (C164-38).
- The cap case of the §14.6 1.64 test records its sleeps, so an uncapped hour-long sleep fails it (C164-19).
- The open-enum `plan` tests run over both members, `termination_action` and `service_type`, for the refusal,
  `apply`, the stated member and `NoChange` (C163-09).

### Notes

- Items (a), (d) to (j) of §34.8 are informative and need no SDK change.
- Not changed, for the maintainer: Guzzle's cookie middleware sits outside `AuthMiddleware`, so a `Set-Cookie` on
  an `/oauth2/*` response is still stored in the jar; §6.1 rule 11 and §12.1 rule 3 bind what is *sent*, which
  holds.

## [1.1.1] - Unreleased

Contract 1.63 (the AXIAM 1.1.1 release) on top of contract 1.62, with the 1.62 conformance follow-ups of
issue #84. `CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored byte for byte from
`ilpanich/axiam` `d919ba0cc` (`proto/` and `opaque-test-vectors.json` are unchanged); the generator `--check`
is clean. **A patch release:** no signature changes and no operation is added (the only spec change that
reaches a model, the 1.63 comment wording of the `network` handle, is documentation). The README states
conformance at contract 1.63.

### Fixed

- **No session cookie and no `X-CSRF-Token` on any `/oauth2/*` request (§6.1 rule 11, §12.1 rule 3).**
  `AuthMiddleware` already withheld `Authorization` there; it now also drops the shared jar's `Cookie`
  header and the captured CSRF token, so a client holding a cookie session sends neither on a device
  authorization, a device poll or a token request. Test: `tests/Contract163/OAuth2NoSessionCredentialsTest.php`.
- **An unrecognised open-enum value is never sent (C162-04, §34.2 P12.2(a)).** `Unknown` has the wire
  spelling `""`, and a model read back from the server and sent again wrote it. Every generated open enum
  now has `toWire()`, which raises `ValidationError` for `Unknown`; the generated `toArray()` uses it, so the
  refusal is local, before any request. `jsonSerialize()` (a log line) still renders and never throws, and
  now renders nested models the same way. `ReadModifyWrite` builds its base from `jsonSerialize()`, so a
  change that replaces the unknown member still works. Tests: `tests/Contract163/OpenEnumRefusalTest.php`
  (every open enum; a request model; zero requests through `replaceProfile`).
- **`plan` refuses an unknown open-enum value on an unstated member (C162-07, §27.6.2 item 4).** A network
  profile read with a `termination_action` or `service_type` this SDK has no name for, and a manifest that
  changes another member without stating it, raises `ValidationError` at `plan` (`GET`s only), so `apply`
  never half-applies; a manifest that states the member resolves it, and an unchanged profile is `NoChange`.
  The message names the member; it cannot name the value, which `Unknown` does not keep.
- The generated round-trip tests no longer feed a depth-limited `null` to an enum member, and one fixture
  used a `deprovision` value the spec never listed.

### Notes

- Contract 1.63 item (c) (the AMQP audit producer refuses a reserved `tenants.`/`gdpr.` action locally) is
  not applicable: this SDK ships no helper that builds or signs an `AuditEventMessage` (§8): only an
  `axiam.audit.events` **consumer** (`Amqp\Consumer`, `Amqp\Hmac::verify`) and the reactor's reply publisher,
  so there is nothing to refuse before.
- `DeviceAuthorizationRequest.client_id` (now optional in the spec) is not modelled: the device endpoints
  are the OIDC client's, not the §27 surface.
- This SDK verifies DPoP proofs and generates none, so the §21.7.4 key-lifetime rule does not apply.

## [1.1.0] - 2026-10-16

Contract 1.62 (the AXIAM 1.1.0 release) on top of contract 1.61. **Release 1.0.1 was never
tagged**, so its changes ship in this one: the section that was `[1.0.1]` is merged below, under
"Contract 1.61", with every entry kept. `CONTRACT.md`, `openapi.json` and `management-registry.json`
are re-vendored byte for byte from `ilpanich/axiam` `d25413506` (`proto/` is unchanged); the §27
surface is regenerated (**202 operations across 29 namespaces**, from 190 across 28), and the README
states conformance at contract 1.62.

**Source-breaking, and why this is still a minor release.** A contract record may add a member or
widen a type with a minor bump; a removal waits for 2.0.0 (the README says so). Every generated PHP
model that gained a member gained a constructor parameter, placed among the optional ones in the
generator's alphabetical order, so **positional construction of those models breaks** — contract
1.61's `Certificate`, `GeneratedCertificate`, `CreateCertificateRequest`,
`SignCertificateCsrRequest` and `SsfStreamInput`, and nothing new in 1.62 beyond the new `network`
models. *Migration:* construct generated models with named arguments (the generated tests do). This is
contract 1.62 item (j): "wire-additive; source-breaking in Rust, Java, Kotlin and PHP, released as
1.1.0". The request `user_id` of contract 1.62 item (i) does **not** break here: it was already a plain
`?string`.

### Fixes after the 1.62 conformance review

- **Re-vendor of the 1.62 corrections, and an unseen SSF event-type URI is echoed (C162-03).**
  `CONTRACT.md`, `openapi.json` (`info.version` 1.1.0, digest `sha256:cf0fc71c…59a7`) and
  `management-registry.json` are re-vendored byte for byte from `ilpanich/axiam` `d25413506`
  (`proto/` is unchanged; the generator `--check` is clean apart from the change below). The
  event-type members of `SsfStream` (`eventsAllowed`, `eventsRequested`, `eventsDelivered`) and
  `SsfStreamInput` (`eventsAllowed`, `eventsRequested`) are now `list<SsfEventType|string>`: a known
  URI decodes to its `SsfEventType` case and **an unseen one to its own string**, and `toArray()`
  writes the case's value or the string as it is, so a stream holding a URI this SDK has never seen
  can be read, edited (`ReadModifyWrite::ssfStream()`, whose cut to a lowered ceiling keeps it while it
  is in the ceiling) and written back without it turning into `""`. This widens a type, which the
  README's SemVer sentence allows in a minor release; §34.2 P12.2(b) is now met.
  `SsfEventType::Unknown` stays for compatibility and is never produced by these models.
- **Re-vendor of the atomicity-race fixes** (`ilpanich/axiam` `e8722b668`, release PR #716):
  `openapi.json` and `management-registry.json` are re-vendored byte for byte; the spec documents the
  `409` responses (and `403`/`404` on the account-deletion cancel) the server gained, digest
  `sha256:7c3a5091d9d515b1aa3e157e74d342faf64a2c88e735f3c873b66951b3fac8a1`. `CONTRACT.md` and `proto/`
  are unchanged, the generated management surface is unchanged (`scripts/gen_management.py --check` is
  clean) and no source changed.

### Contract 1.62

#### Added

- **The `network` management namespace (§36, §34.6 (l)).** Twelve operations, 202 across 29 namespaces
  in all, on `$client->network()` and `$client->management()->network()` (`NetworkApi`):
  `listSegments`, `createSegment`, `getSegment`, `replaceSegment`, `deleteSegment`, `listProfiles`,
  `createProfile`, `getProfile`, `replaceProfile`, `deleteProfile`, `getPolicy` and `replacePolicy`,
  with their models (`NetworkSegmentResponse`, `NetworkReplyProfile`, `NetworkReplyProfileInput`,
  `NetworkPolicyResponse`, the create and replace requests, and the open enums `NetworkSegmentKind`,
  `RadiusTerminationAction` and `RadiusServiceType`). The three `PUT`s are `replace*` and full-body;
  every write carries the `version` the caller read (a profile two: its own and `segment_version`)
  and none is retried. `POST /api/v1/network/decide` is the FreeRADIUS recipe's and has no method.
- **`ConflictError::getReasonCode()` (§36.3 rule 2, §36.4).** The `409` body's `reason_code`, verbatim
  and open (`stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
  `duplicate_vlan`, `duplicate_rank`, `profile_exists`, `other`, or a value this SDK has never seen);
  `null` when the body has none. `ConflictError`'s constructor gained an optional second argument.
- **`network` is a manifest namespace (§27.6.2; §34.6 (n), (u), (v), (w)).**
  `ManifestBuilder::networkPolicy()`, `networkSegment()` and `networkProfile()`. A segment is keyed by
  site + kind + name with `kind` in the wire spelling (`access` or `quarantine`; anything else,
  `zones` included, is refused), a profile by its segment, the policy is a singleton; the order is
  policy, segments, profiles. `plan` issues `GET`s only (each list walked to exhaustion) and judges
  every stated member on the value **as read** — a clamped profile timeout included, so a stated value
  above the cap is an `Update` whose write the server refuses with `403`, which stops `apply`;
  `filterIds` compare as a **set** and a list that repeats a name is refused at build, plan and apply
  with zero requests; `JsonNull::Null` states a profile member as none. `apply` sends
  version-conditional `replace*` bodies built from the read, a profile with the segment version of the
  newest segment write of the same apply; a `409` is the action's failure
  (`ApplyReport::failureReasonCode()`). The manifest still never deletes anything, so the pruning
  opt-in of §27.6.2 item 6 is not offered, for any namespace.
- **The device grant authenticates its client (§14.1; §34.6 (m), (t)).** `deviceAuthorize()` and every
  `devicePoll()` send a configured `oidcClientSecret` as `client_secret` in the form body (never
  `Authorization: Basic`, whichever registration the client has) and a configured certificate on the
  connection; a public client sends `client_id` and nothing else and is not refused. This **replaces**
  the 1.60 rule that `deviceAuthorize()` never sends `client_secret`. A `401 invalid_client` from either
  is an `OAuthProtocolError`, one request, no refresh. Not implemented here: `private_key_jwt` for
  token requests and DPoP proof generation (§21.9).
- `examples/network_manifest.php`.

#### Changed

- **A management `403` and `409` append the server's `message` to their text** (`...: forbidden
  (HTTP 403): session_timeout_secs is above the tenant's cap of 3600`), as a `400` already did. The
  types, `getAction()` and `getResourceId()` are unchanged.
- `ReadModifyWrite::ssfStream($stream, $changes)` is documented as §32.2's **change-taking form**,
  and the plain converter's documentation names the caller's duty (cut `events_requested` to a lowered
  `events_allowed`; mind the three meanings of `events_requested` and the `409`). Its behaviour was
  already the contract's (§34.6 (e)) and is unchanged.
- `SsfApi::updateStream()`'s documentation states the three meanings of `events_requested`, the
  defaults of the omitted members and the raw-client rule at the call (§34.6 (h)); the three network
  `replace*` operations document their read-modify-write pattern (§27.4 rule 5).
- README: the SemVer promise says that a contract record may add a member or widen a type in a minor
  release and that a removal waits for 2.0.0; the install lines say `^1.1.0`.
- The docblock of `AxiamClient::deviceAuthorize()`/`devicePoll()` and the README no longer say that a
  device client sends no `client_secret`.

#### Already held (verified, with tests)

- **§34.6 (f)** an assigned `null` on `userId` (`CreateCertificateRequest`, `SignCertificateCsrRequest`)
  or `expectedUpdatedAt` (`SsfStreamInput`, `ScimTargetInput`) is "none": the key is omitted and `null`
  is never sent.
- **§34.6 (g)** `expected_updated_at` is the server's own string: `SsfStream::$updatedAt` is kept as
  received and every body built from a read sends it byte for byte.
- **§34.6 (i)** the request `user_id` is an untyped `?string`, so a malformed value reaches the server
  and its `400` is surfaced; the response `Certificate::$userId` is unchanged.
- **§34.6 (d)** `CibaPendingList` is not modelled; "SDK work: no".

#### Tests

- `tests/Contract162/NetworkManagementTest.php` (§36.8's five tests), `NetworkManifestTest.php` with
  `FakeNetworkServer.php` (§27.9's "Manifest, `network`" block), `RequestMembersAndSsfFormTest.php`
  (§32.8 test 7; §27.11 rule 5) and `DeviceGrantAuthenticationTest.php` (§14.6's contract-1.62 paragraph);
  the generated §27 tests cover the new operations and models, and the accessor test pins 29 namespaces.

### Contract 1.61

Contract 1.61 (accompanying the AXIAM 1.0.1 release), additive and clarifying: `CONTRACT.md`,
`openapi.json` and `management-registry.json` re-vendored byte for byte from `ilpanich/axiam`
`058d8e0` (branch `claude/release-1.0.1`; `proto/` is unchanged), the §27 surface regenerated
(190 operations across 28 namespaces), and the README states conformance at contract 1.61.

#### Added

- **`Certificate::$userId` (§27.11 rule 5).** On `Certificate` and `GeneratedCertificate`:
  `null` and an absent member both decode as "no account named" (a server before 1.1.0 omits
  it); it is never required, coalesced or synthesised from `metadata` or the subject.
  `CreateCertificateRequest::$userId` and `SignCertificateCsrRequest::$userId` are sent exactly
  as given and the key is left out, never `null`, when the caller names no account.
- **`SsfStreamInput::$expectedUpdatedAt` (§32.2, §32.3 rule 4).** The `updated_at` of the stream
  as read, sent on `updateStream` exactly as given and absent when unset; a `409` is a
  `ConflictError` and is not retried. An `events_requested` of `[]` is sent as `[]` and an unset
  one is absent (the three meanings of §32.2). `ReadModifyWrite::ssfStream()` now sends the
  `events_requested` and the `updated_at` it read, and cuts the requested list to the new
  ceiling when its `$changes` lower `events_allowed`. This answers ilpanich/axiam#631.
- `CibaPendingList::total_pending` / `truncated` (§33.3 rule 16) are not modelled: no registry
  operation returns the type and the generator emits only the models its operations carry.

#### Changed

- The generated `Certificate`, `GeneratedCertificate`, `CreateCertificateRequest`,
  `SignCertificateCsrRequest` and `SsfStreamInput` gain a constructor parameter (`$userId`;
  `$expectedUpdatedAt`), placed in the generator's alphabetical order among the optional ones —
  use named arguments, as the generated tests do. Docblocks follow the 1.61 `openapi.json`.

#### Tests

- `tests/Contract161/Contract161Test.php`: §27.11 rule 5's required test; §32.8 test 1's
  additions (`expected_updated_at` as given and absent, `[]` as `[]`), the `409`, and the
  read-modify-write helper.

## [1.0.0] - 2026-10-10

`axiam/axiam-sdk` 1.0.0 is the first stable release of the PHP SDK: from here it follows
semantic versioning, and a breaking change to its public API comes only with a new major
version. It talks to AXIAM over REST (Guzzle, the always-available transport), over gRPC for
low-latency authorization and token checks when `ext-grpc` is loaded, and over AMQP
(`php-amqplib`) for HMAC-verified messages and the §22 reactor runtime. It conforms to
**contract 1.60** — `CONTRACT.md` §1 – §13 and §12.7, §14, §15, §17, §19, §20, §21, §22, §23,
§24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32 and §33, with §32.7 and **§33.2 signed
(ES256, EdDSA)**, and the §34 clarifications — with `CONTRACT.md`, `openapi.json`,
`management-registry.json` and `proto/` vendored byte for byte from `ilpanich/axiam` `8df0e11`
(190 management operations across 28 namespaces). The README states the claim, and a test now
ties it to the vendored contract's version.

### Breaking changes

Since `v1.0.0-beta17`:

- **`ext-sodium` is required.** `composer.json` declares it, because the §32.7 SSF receiver
  verifies Ed25519 signatures with it. It is compiled into PHP by default; a build without it
  must enable it before `composer install`.
- **`UpdateFederationConfigRequest`'s ten clearable members are `string|JsonNull|null`**
  (§27.15 note 8): `metadataUrl`, `idpSigningCertPem`, `idpMetadataSigningCertPem`,
  `providerSlug`, `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint`, `appleTeamId`,
  `appleKeyId` and `buttonIcon`. `null` still leaves the member out — the stored value is kept
  — and `JsonNull::Null` now sends an explicit `null`, which clears it; `fromArray()` decodes a
  JSON `null` there to `JsonNull::Null`. *Migration:* code that reads these properties handles
  the `JsonNull` case; to clear one, pass `JsonNull::Null` (there was no way to before).
- **Federation and notification-rule models gained members, and positional arguments moved.**
  `FederationConfigResponse` has a new required `allowSha1Signatures` (its first parameter),
  `CreateFederationConfigRequest` and `UpdateFederationConfigRequest` a new optional
  `allowSha1Signatures` and `idpMetadataSigningCertPem`, and `NotificationRuleResponse` a new
  required `windowMinutes`. *Migration:* construct generated models with named arguments —
  their parameters follow the schema's member order and move whenever the server adds one.
- **`NotificationRuleResponse` requires `window_minutes`**, which every AXIAM 1.0.0 response
  carries; decoding a notification rule from a server before 1.0.0 raises. *Migration:* run
  the 1.0.0 server with the 1.0.0 SDK.

### Added

- **Contract 1.60 (§27.15, §31).** `ScimTargetInput::$expectedUpdatedAt` — the `updated_at`
  of the target as read, sent on `update` exactly as given (never re-formatted) and absent when
  unset; the server answers `409` (`ConflictError`) once another write has landed.
  `windowMinutes` on `CreateNotificationRuleRequest`, `UpdateNotificationRuleRequest` and
  `NotificationRuleResponse` (1 – 1440, the server's 15 when omitted), passed through and never
  clamped. `allowSha1Signatures` and `idpMetadataSigningCertPem` on the three federation
  configuration models, sent only when set; a response without `allow_sha1_signatures` decodes
  as `false`.
- **§19.1 `ssf_unjudged` — `Core\SsfUnjudgedEvent`.** A `poll()` that returns leaving SETs
  unjudged reports `ssf.poll`, how many, and the category (`key_fetch` or `replay_store`) to
  the telemetry hook — never a `jti` or a SET — so an outage that raises nothing is visible.
- **§21.5 discovery.** `OidcConfiguration` decodes `revocation_endpoint_auth_methods_supported`,
  `introspection_endpoint_auth_methods_supported` and the two `*_auth_signing_alg_values_supported`
  members of those endpoints; each is optional, so an older document and vector A still decode.
- **§28.12 — RFC 7592 client configuration.** `readClientRegistration`,
  `updateClientRegistration` and `deleteClientRegistration` on `AxiamClient`, and
  `Oidc\ClientRegistration` (unknown members kept in `$extra`; the registration token and the
  client secret `Sensitive`). The URI must be at the configured AXIAM origin (a local
  `ValidationError` otherwise); the requests carry only the registration bearer, on a
  session-free transport with no cookies and no redirects; update and delete are never
  retried, and a `401` never enters the §9 refresh. The replacement sends only the lists the
  read carried — `redirectUris`, `grantTypes` and `responseTypes` are `null` when the response
  lacked them — and a list of an unexpected shape goes back as read.
- **§29 – §32 — the `saml`, `directory`, `scim_targets` and `ssf` management namespaces**, with
  the contract's call-site rules in their docblocks; `Management\JsonNull`, the explicit-null
  marker (`UpdateDirectoryConfig::$groupBaseDn` / `$groupFilter`, `SamlIdpInfo`'s credential
  ids); `ParseSamlSpMetadata::fromUrl()` / `::fromXml()`, both-or-neither refused locally; and
  `Management\ReadModifyWrite` for the four replacement updates. An unknown SCIM `auth` or
  `scope` arm (`ScimTargetAuthUnknown`, `ScimTargetScopeUnknown`) decodes, keeps its `type`
  and nothing else, renders `{"type": …}` for a log line, and is refused locally on the request
  path. `ValidationError` gained `serverMessage`, the server's `message`.
- **§32.7 — the SSF receiver helper**, `$client->ssfReceiver(...)` → `Ssf\SsfReceiver`
  (`verifySet()`, `poll()`), with `SetVerificationError` / `SetFailureReason`, `SetErr`,
  `SsfPollOptions`, `SsfPollResult` (`events`, `refused`, and the `unjudged` `jti`s with their
  `unjudgedCause`), a pluggable `ReplayStore` (in-memory by default, seven-day window floor)
  and `SsfEventTypes`. `poll()` never keeps a `jti` it does not return (§34.2 P1): what was
  judged is returned, a SET a key fetch or a store failure left unjudged is unrecorded and
  listed, and the failure is raised instead only when no SET of the batch had been accepted.
- **§33 — CIBA.** `cibaInitiate`, `cibaPoll`, `cibaAwait` (an injectable `CibaClock`, the
  deadline anchored at the instant the initiate response arrived) and `cibaHandlePing` on
  `AxiamClient`; `CibaInitiateRequest`, `CibaInitiateResponse`, `CibaDeliveryMode`;
  `OAuthProtocolError::isAccessDenied()` / `isExpiredToken()`; the §33.2 signed form through
  `CibaRequestSigner::fromPem()` for `EdDSA` and `ES256`. A `5xx` on `cibaPoll()` is a
  `NetworkError` whatever its body (`500 {"error":"server_error"}` included), retried under §16
  and outlived by `cibaAwait`.
- **§21.3.1 (amended in 1.58)** — `MtlsEndpointAliases::$backchannel_authentication_endpoint`,
  the seventh alias, and the four CIBA members on `OidcConfiguration`.

- The four revocation/introspection discovery members, optional; refresh scope pinned

- expected_updated_at, window_minutes and the federation null rule tested; empty bodies sent as {}

- Contract 1.60 phase 1 - replayed SETs are acknowledged, store failure proven, actor token and AMQP docs

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and generator infra (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- **`ReadModifyWrite::scimTarget()` sends the version it read.** Its body carries the read's
  `updated_at` as `expected_updated_at` (§31.3 rule 4), so an edit another administrator made
  since answers `409` instead of being overwritten; reload and retry. Pass
  `expected_updated_at` in `$changes` to send another value.
- **A replay store that cannot answer surfaces as `NetworkError`** (§2, §34.2 P3, C-1), with
  the store's exception chained as its cause and no reason code — never `replayed`, never a
  verdict; an SDK error the store raises passes through unchanged. `ReplayStore`'s interface is
  unchanged (it already reports a failure by throwing).
- **After a store failure in a `poll()` batch, the store is asked nothing more** (§34.2 P1): a
  later SET is still verified and refused if it fails, and is otherwise left unjudged.

- Main is the 1.x line

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog

- re-vendor contract 1.60, the spec and the registry (axiam 3ed6547)

- re-vendor CONTRACT.md at contract 1.60

- Contract 1.59 conformance statement and changelog (F-59-06)

- Claim '§33.2 signed (ES256, EdDSA)', the subset this SDK signs (R-32, PHP-02)

- Pin §21.3.1 vector A as the vendored contract carries it, tenant_id queries included (R-31, PHP-08)

- The generated docs stop contradicting the types (R-28, PHP-06)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Contract 1.58 conformance statement, usage, changelog

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- re-vendor openapi.json + management-registry.json after utoipa 6

### Fixed

- **An empty sparse update is sent as `{}`.** A management update that names no member (for
  example `new UpdateNotificationRuleRequest()`) went out as the JSON array `[]`.
- **§34.2 P6 — a failed JWKS fetch counts toward the once-a-minute limit.** A failed fill of
  the empty key cache, or a failed refresh of an expired one, was retried on every SET; for a
  minute after a failed fetch no SET now triggers another, each getting a `NetworkError` (no
  verdict). A successful fill is not counted, so an unknown `kid` right after it is refetched
  once. The cache expires 300 s after the fetch that filled it, within the contract's ten
  minutes.
- **R-1 (§32.7 step 9, P1)** — a JWKS failure or an unanswering store on a later SET no longer
  makes `poll()` lose the events it had already recorded.
- **R-28 (§27.4 rule 5, §29.2)** — the generated documentation no longer contradicts the types:
  "left unchanged" is said only of the sparse update bodies, a replacement with optional
  members is not said to require every field, and no operation repeats its request line.
- **R-31 (§21.3.1)** — vector A is pinned as the vendored `CONTRACT.md` carries it, its
  `tenant_id` queries included.
- **R-32 (§33.2, P12.7)** — the conformance claim reads "§33.2 signed (ES256, EdDSA)": `PS256`
  is refused locally, so a bare "§33.2 signed" overclaimed.
- **R-33 (§32.7)** — on a PHP build without `ext-sodium`, `SsfReceiver::verifySet()` raises a
  typed `AxiamException` (no verdict on the SET) instead of "Call to undefined function".

- Failed key fetches count toward the minute, store failures are NetworkError, ssf_unjudged

- A 5xx on ciba_poll is transient whatever its body (§33.8 t8 amended, §34.2 P8)

- The RFC 7592 update sends only the lists the read carried, mistyped ones as read (R-23, PHP-07)

- An unknown auth/scope arm keeps its discriminator alone and renders for a log line (R-20, R-21, PHP-03)

- Guard the receiver's sodium use and declare ext-sodium (R-33, PHP-04)

- Poll returns or leaves unrecorded every SET of a batch a non-verdict failure interrupts (R-1, PHP-01)

- Keep the §16 status predicates PHPStan-clean (CONTRACT §28.12, §32.7)

### Security

- **The SSF receiver pins `alg` to `EdDSA` before any key is looked up** and takes keys only
  from the configured JWKS, never a `jwk` or `x5c` header; an unknown `kid` costs one forced
  refetch at most once a minute, and a JWKS outage no longer turns every SET into a fetch
  (P6 above).
- **The replay store fails closed** (§32.7 step 9, §34.2 P4): a store that cannot answer
  accepts nothing and never reads as "not seen"; the default in-memory store is unbounded in
  count, its entries expiring after the window — behind PHP-FPM, use a shared store.
- **An unknown SCIM union arm keeps nothing but its `type`** (R-20, §31.2, P12.1), instead of
  the server's whole object minus a list of secret-looking names; `jsonSerialize()` of a
  response carrying one no longer throws (R-21).
- **The RFC 7592 operations carry only the registration bearer** — no session cookie, no
  session token — and follow no redirect.

### Documentation

- **A7 (R-2, §32.7, §34.2 P2) — a `replayed` SET is acknowledged, not reported.** The
  `SsfReceiver::poll()` docblock, `RefusedSet`, `SetFailureReason::Replayed` and the README's
  poll example put a `replayed` refusal in the next call's `ack`, never in `setErrs`.
- **§15.2 rule 9 — the actor token is the exchanging client's own.** `tokenExchange()` and the
  README obtain `$actorToken` from the same client's `client_credentials` grant; any other is
  answered `400 invalid_request`, surfaced unchanged after exactly one request.
- **§8 — a broker confirm is not evidence that AXIAM saw a message.** A minimal-profile server
  (`AXIAM__AMQP__ENABLED=false`) reads no AMQP queue; use REST or gRPC against it.
- **§12.1 — a refresh's `scope` is authoritative.** `OidcTokenSet::$scope` is the refresh
  response's; it may be narrower than the grant's (and carry no ID token once `openid` is
  gone). Verified by a new test; no code change.
- The README states conformance at contract 1.60 with a table of what 1.60 changed, and drops
  the "not yet published" note on the Packagist package; the install snippets name `^1.0.0`.

### Not shipped

- **`PS256` for the §33.2 signed request.** `firebase/php-jwt` signs it only through
  phpseclib 3, which this SDK does not depend on; `CibaRequestSigner::fromPem()` refuses it
  locally with a `ValidationError`.

## [1.0.0-beta17] - 2026-09-25

### Added

- Resource-scoped role bindings and service accounts (CONTRACT §27.6.1)

- Validate_token / introspect_token (CONTRACT §1.1.1, §10.3, contract 1.51)

- AuthenticateDevice(), the mTLS device login (CONTRACT §6.1 rules 6-10)

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Contract 1.51.** `CONTRACT.md`, `openapi.json` and `management-registry.json`
  re-vendored from `ilpanich/axiam` `56fbe44` (`CONTRACT.md` sha256 starts
  `0ac7fd75f83c…`); `proto/` was already identical. The §27 surface regenerated to 195
  files (192 before).

- **§5.2 rule 1 — the acting tenant.** `new AxiamClient(..., actingTenant: $uuid)` at
  construction, and `$client->actingTenant($uuid)` / `$client->clearActingTenant()` on
  an existing client, send `X-Axiam-Tenant` on every `/api/v1` request while set — never
  on `X-Tenant-ID`'s behalf, and never on gRPC (the acting tenant is REST-only; the
  server's gRPC interceptor reads no such metadata). A non-UUID value is refused
  client-side (`NetworkError`), with zero wire calls. Gated on `organizationLevel`/
  `reachableTenantIds` once a login result reports them (login, verify-MFA, OPAQUE's
  finish, and the MFA/WebAuthn setup completions all set it; WebAuthn AUTHENTICATION,
  SSO/federation, `authenticateDevice()`, a client-credentials/device-grant credential
  adoption, **and `logout()`** reset it to unknown); a client holding no such result has
  nothing to gate on, and the server's `403` is the answer. The §17 decision memo key
  gained a fifth component, the acting
  tenant, so a memoized decision for one tenant can never answer a check against
  another. **Design difference from the reference implementation, recorded (C-12):**
  mutates the client and returns it (`self`) rather than returning a new handle over a
  shared session — PHP's request lifecycle has no concurrent tasks sharing one client
  the way a long-lived Rust/Go/Python process does.

- **§6.1 rules 6-10 — `authenticateDevice()`.** `POST /api/v1/auth/device`, no request
  body, reachable only on a client built with `clientCert`/`clientKey` (`AuthError`,
  zero wire calls, otherwise). Returns `Auth\DeviceToken { accessToken: Sensitive,
  tokenType, expiresIn }` and adopts it as this client's credential on a successful
  `200`; the request is sent with the shared cookie jar withheld per-request (Guzzle's
  `cookies => false`, see Fixed below), so a cookie left from an earlier
  `login()`/`verifyMfa()` session on the same client object cannot silently outrank the
  device's own credential. Every refusal is `401` → `AuthError`; a `429` is
  `NetworkError`, never `AuthError`, and the call is never retried. Never enters the §9
  single-flight refresh guard — there is no refresh token to spend. See
  `examples/device_mtls_provisioning.php`.

- **§1.1.1/§10.3 — `validateToken()`/`introspectToken()`.** gRPC wrappers over
  `axiam.v1.TokenService/ValidateToken` and `/IntrospectToken` — the operations §10.3
  has required an SDK validating over gRPC to read `cnf` from since contract 1.17, and
  no PHP method wrapped until now. Return `Auth\TokenValidation`/`Auth\TokenIntrospection`,
  each with `status(): TokenStatus` (`Inactive`/`Bearer`/`SenderConstrained`/
  `Unverifiable`) and `verifyPossession(PresentedProofs)`, which apply §10.1 rule 9
  through the SAME `JwksVerifier::verifyTokenBinding()` primitive local verification
  uses — the two transports cannot disagree about whether a token is a bearer token.
  gRPC-only; no REST substitution (`POST /oauth2/introspect` is a different operation).
  `AxiamException|null` gRPC-only guard, zero-wire-call precondition with no caller
  token, and the §9 refresh-retry-once, all mirror `getUserInfo()` exactly.

- **§13 row 17 — the manifest reconciles role permission grants and group role
  bindings.** `apply()` now grants every permission a role's manifest declaration names
  and does not already have, and assigns every role a group's manifest declaration
  names and does not already carry — additively (never revoking/unassigning something
  the manifest simply does not mention), for every role/group the manifest declares at
  least one grant/role for, whether or not that role/group's own fields needed a
  `Create`/`Update`.

- **§13 row 17 — the manifest sends a nested resource's `parent_id`.**
  `resource($key, $name, $type, parentKey: '…')` now resolves the parent to its real
  server id and sends it on `Create`. Previously the manifest ordered a child after its
  parent but never told the server about the relationship, so a nested manifest was
  created flat.

- **§27.6.1 addition 2 — resource-scoped role bindings.** `RoleBinding::at($role,
  $resource)` / `::atOnly($role, $resource)` join the plain role-key shape in a group's
  or service account's `roleKeys`. `inherit` reaches the wire only as `false`. A
  binding's natural key is `(subject, role)`: a server assignment with a different
  resource or `inherit` is an `Update`, performed as unassign-then-assign, carrying the
  server assignment's `tenant_scope` across unchanged; a failed re-assignment restores
  the previous binding and the failure is `BindingRebindFailed { restored, restoreError
  }` on `ApplyReport::$failure` (**C-12 question 7**: PHP's answer matches the
  reference — the previous binding is put back, and BOTH outcomes are reported, never
  just the first). A subject binding one role twice — plain and scoped alike — or a
  *global* role bound with `inherit: false`, is refused while the manifest is *built*,
  before a client exists to send anything (**C-12 question 6**: PHP refuses, matching
  the reference; §27.6.1 only lets an SDK do so, it does not require it). Previously
  declined; the decision is reversed — see `claude_dev/dogfooding-findings-fix-plan.md`
  §13 row 17 and the orchestrator's C-6 review.

- **§27.6.1 addition 3 — `service_accounts` in the manifest.**
  `->serviceAccount($key, $name, description: …, roleKeys: […])`, reconciled by `name`
  — which the server does not keep unique, so `plan()`/`apply()` refuse, before any
  write, when more than one existing account matches. `description` is the only field
  an `Update` reconciles. A `Create`'s one-time `client_secret` lands on
  `ApplyReport::createdServiceAccounts()`, kept even when a *later* step of the same
  `apply()` fails; `apply()` never calls `rotateSecret()`. Service accounts and their
  bindings are reconciled last (§27.6 rule 5). Previously declined; the decision is
  reversed — see above.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- README/CHANGELOG for the C-12 fixes and the review's remaining findings

- Remove the two 1.51 manifest declines, answer C-12 questions 6-7

- README conformance at contract 1.51, CHANGELOG, the device example

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#75) already implement. The README's conformance line
  moves to 1.52.

### Fixed

- Logout() clears a stale adopted device/client-credentials token

- Compare reachableTenantIds as UUIDs, not strings

- Expressible {} metadata, order-independent drift, kind-aware refs

- Plan() reports a pending grant or role binding as Update

- Never refresh a device or adopted client-credentials token

- Withhold bearer and CSRF token too, not just the cookie

- A refused device login no longer destroys the prior session

- Send a resource's parent_id on Create (§13 row 17, defect b)

- Reconcile role permission grants and group role bindings (§13 row 17, defect a)

- JwksVerifier::verify() enforces §10.1 rule 9 (contract 1.51)

- **`authenticateDevice()` no longer destroys a working session when the device login
  is refused (CONTRACT.md §6.1 rules 6-10, §5.2 rule 1, §17).** It used to clear the
  §17 decision memo, reset the §5.2 acting-tenant gate, and clear the shared cookie jar
  BEFORE sending `POST /api/v1/auth/device` — so a `401` (untrusted/expired/revoked/
  unbound certificate, or a `Server`-type certificate), a `429`, or a malformed `200`
  body threw away a caller's working prior session for nothing, even though the call
  itself failed. The wire request now withholds the prior session's cookie
  per-request (`['cookies' => false]`) rather than by clearing the jar, and the memo
  clear / gate reset / jar clear happen only after a `200` with a well-formed body,
  immediately before `adoptBearerCredential()`. A refused or malformed device login
  now leaves the jar, the gate and the memo exactly as they were — matching how a
  refused SSO completion elsewhere in this port already changes nothing.

  **Follow-up (same fix): the device POST also carried a stale `Authorization: Bearer`
  and `X-CSRF-Token`.** `AuthMiddleware` decorates every same-origin request with
  `Authorization` from `Session::accessToken()` (cookie-sourced OR previously-adopted)
  and, on `POST`, `X-CSRF-Token` from `Session::csrfToken()` — regardless of the
  `Cookie` header, so withholding the cookie alone left a prior cookie session's
  access token, or an earlier SUCCESSFUL device login's own adopted token, riding this
  call as a bearer credential, plus a stale CSRF token (the same defect independently
  found and fixed in the C# port, `ilpanich/axiam-csharp-sdk#96`). The request now
  also carries `AuthMiddleware::NO_SESSION_CREDENTIALS_OPTION => true` (the same
  option `postWithoutSessionCredentials()` uses for the §24.1 `setup/register/*`
  pair), which suppresses `Authorization`/`X-CSRF-Token` without touching
  `X-Tenant-ID`/`X-Axiam-Tenant` — CONTRACT.md §5.2 rule 1/§5.2.2 rule 4 require both
  on every `/api/v1` request regardless of session credentials. See
  `tests/Contract151DeviceAuthTest.php`.

- **§27.6 declarative manifest, two pre-existing defects (§13 row 17).** `applyRole()`'s
  docblock claimed it "reconciles its permission grants"; it never granted anything, and
  `applyGroup()` had the identical gap for group role bindings — a `apply()` of a role
  with grants reported success and granted nothing. A resource declared with a
  `parentKey` was created flat: `CreateResourceRequest.parentId` has always existed and
  was never sent. Both fixed; see Added above.

- **`scripts/gen_management.py` — two generator defects the contract 1.51 re-vendor
  exposed**, the same pair independently found and fixed in `ilpanich/axiam-rust-sdk`
  (C-1): `SubjectAltName` is an externally tagged `oneOf`
  (`{"dns": "…"}` / `{"ip": "…"}`); the generator recognised neither that shape nor any
  `oneOf` without a discriminant field, and fell through to an empty class serializing
  as `[]` (PHP's `json_encode([])`, not `{}`) — a request the server refuses. A required
  `inherit` on the three role-side assignment listings, decoded with `ModelDecode::need()`,
  would throw against a server older than contract 1.51 that never sends the field,
  failing the whole listing — including the one `roles.list_groups`/`list_users`/
  `list_service_accounts` a manifest reads to plan every binding. Both fixed in the
  generator (`externally_tagged()`/`emit_external_union()`;
  `DEFAULT_TRUE_WHEN_ABSENT`), pinned in `tests/Management/Contract151ModelsTest.php`.
  `CertificateType` already decoded an unrecognised value (including the new `"Server"`)
  without failing the response — no change needed, only a test.

- **`actingTenant()` now compares `reachableTenantIds` as UUIDs, not strings
  (CONTRACT.md §5.2 rule 1, C-12 N5.6).** `\in_array($tenantId, $reachable, true)` was a
  strict string comparison; the server's `reachable_tenant_ids` is always lower-case,
  but `actingTenant()`'s own UUID check accepts either case. A caller who spelled a
  genuinely reachable tenant's UUID with different letter case than the server sent it
  in was refused with an `AuthzError` for a tenant they actually reach. Now compared
  with `strcasecmp()`. See `tests/Contract151ActingTenantTest.php`.

- **`plan()` now reports a pending grant or role binding as an `Update` (CONTRACT.md
  §27.6.1, C-12 N6.4).** It stripped `grants`/`roles` out of drift entirely and never
  checked whether they were actually granted/bound, so a role or group whose OWN
  fields already matched the manifest reported `Unchanged` even when `apply()` against
  the identical tenant state would still send a grant or binding for it. `plan()` now
  makes the same read `apply()`'s reconciliation already made (never writing anything,
  and never touched by `apply()`'s own call path, so `apply()`'s wire sequence is
  unaffected) and reports the entity as `Update` with `$drift['grants']`/
  `$drift['roles']` naming exactly the pending subset when one exists. See
  `tests/Management/Contract151ManifestGrantsAndBindingsTest.php`.

- **`ManifestEntity::drift()` no longer depends on key order (CONTRACT.md §27.6.1, C-12
  N6.5).** It compared with a strict `!==`, which for PHP arrays depends on insertion
  order — a server echoing the SAME `metadata` object back with its keys reordered read
  as drift, and every `apply()` would re-send it forever. Drift is now JSON value
  equality: a PHP list array is a JSON array (element order significant), every other
  array is a JSON object (key order is not), recursively. See
  `tests/Management/Contract152ManifestC12Test.php`.

- **References in a manifest now resolve by kind (CONTRACT.md §27.6.1, C-12 N6.6).**
  `ManifestValidation`'s dangling-reference check matched a `depends` entry (a
  resource's `parent`, a binding's `role`/`resource`) against ANY entity of ANY kind
  sharing that key — but manifest keys are unique only WITHIN their own kind, so a Role
  and a Group can legally share one, and a role binding naming that key (intending the
  Role) silently resolved against the Group instead, failing only later, mid-`apply()`,
  with no rollback (§27.7). `ManifestEntity` gained `$expectedKinds`, populated by
  `ManifestBuilder`, so each reference is now checked against the kind it actually
  names. See `tests/Management/Contract152ManifestC12Test.php`.

### Breaking

- **§10.1 rule 9 — `JwksVerifier::verify()` / `AxiamClient::verifyLocally()` now refuse
  a sender-constrained token they have no evidence for**, instead of admitting it as an
  ordinary bearer credential. `verifyLocally()` is the ONLY verification entry point the
  Laravel/Symfony framework bridges (and every downstream request guard) call, and it
  has no transport to ask for a peer certificate or a verified DPoP proof — so before
  this fix, a certificate- or DPoP-bound token (every device token from §6.1, or any
  DPoP-bound token) reached it with its `cnf` claim intact and unchecked, and was
  admitted as though it carried no confirmation at all. This is the same defect found
  independently in the Rust, TypeScript, Go, Python and C# ports. An application whose
  request guard was unknowingly accepting bound tokens as bearer tokens will now see
  those callers rejected (`verifyLocally()` returns `null`) until it switches to the new
  `AxiamClient::verifyWithProofs($token, $tenant, PresentedProofs)` / `JwksVerifier::
  verifyWithProofs()` and supplies the evidence its OWN connection established (never a
  request header — §10.1 rule 9 detail 2). An unbound token is unaffected.

- **A device or adopted client-credentials token is never refreshed (CONTRACT.md §6.1
  rule 11, C-12 N4.5), on either transport.** Neither credential has a refresh token
  behind it — §6.1 rule 6 issues none for a device login, and RFC 6749 §4.4.3 issues
  none for `client_credentials` — but both transports ignored which kind of credential
  was active. REST: `RefreshMiddleware` triggered `Session::refreshIfNeeded()` on ANY
  `401`, and once a device/adopted credential is active (no cookie), a real
  `POST /api/v1/auth/refresh` went out using ITS claims. gRPC:
  `AuthzDispatcher::validateToken()`/`introspectToken()`/`getUserInfo()` called their
  shared `$refreshAccessor` unconditionally on any gRPC `UNAUTHENTICATED`. `Session::
  canRefresh()` (true only for a cookie-sourced session) now gates both: REST returns
  the untouched `401` instead of entering the guard, and gRPC skips `$refreshAccessor`
  and rethrows the original `AuthError`. An application whose device or
  client-credentials-adopted client was relying on a `401`/`UNAUTHENTICATED` being
  transparently survived by a refresh it was never entitled to now sees it surfaced
  directly. See `tests/SessionRefreshEdgeTest.php`,
  `tests/Contract151DeviceAuthTest.php`, `tests/OidcTokenOpsTest.php`,
  `tests/AuthzDispatcherTokenGrpcTest.php`.

- **`logout()` now clears a stale device or adopted client-credentials token (CONTRACT.md
  §6.1 rule 11, C-12 N4.4).** `Session::accessToken()` always prefers a cookie-sourced
  token, so a device/adopted token from EARLIER in a client's life — merely SHADOWED,
  never cleared, by a subsequent `login()`'s fresh cookie session — silently resurfaced
  once `logout()` cleared that cookie again: a client that believed `logout()` had
  ended its session was still authenticated as the stale device/service credential. The
  new `Session::clearBearerCredential()` is now called alongside the cookie-jar clear,
  after a successful server-side logout. See `tests/Contract151DeviceAuthTest.php`.

- **A stated `metadata: []` is now sent and drift-checked, distinct from an unstated
  field (CONTRACT.md §27.6.1, C-12 N6.5).** `ManifestBuilder::resource()`/`group()`
  defaulted `$metadata` to `[]` and only sent it when `!== []`, so a caller who
  explicitly asked for an empty metadata object was indistinguishable from a caller who
  never mentioned metadata at all — both silently dropped the field. `$metadata` is now
  `?array`, defaulting to `null` ("unstated"); `[]` is a stated empty object, sent on
  `Create` and drift-checked on `Update`. The two `#[Managed*]` attributes
  (`ManagedResource`, `ManagedGroup`) got the identical change. An application relying
  on `metadata: []` being silently ignored now has that value actually sent. See
  `tests/Management/Contract152ManifestC12Test.php`.

## [1.0.0-beta16] - 2026-09-19

### Added

- MCP resource-server helpers (CONTRACT.md §28, contract 1.48)

- MCP resource-server helpers — RFC 9728 protected-resource metadata and the RFC 6750
  bearer challenge (CONTRACT.md §28, contract 1.48)

- **The resource-server half of the Model Context Protocol authorization handshake, on
  both framework surfaces.** `Axiam\Sdk\Mcp\Mcp::protectedResourceMetadata()` and
  `::bearerChallenge()`, plus a `resourceMetadataUrl` constructor option on
  `Laravel\AxiamMiddleware`, `Symfony\AxiamAuthSubscriber` and `AccessEnforcer`. AXIAM
  is the authorization server and implements none of this; your MCP server is the
  resource server, and this is its side.

  ```php
  $metadata = Mcp::protectedResourceMetadata(
      resource: 'https://mcp.example.com/mcp',
      authorizationServers: ['https://axiam.example.com'],
      scopesSupported: ['mcp:read', 'mcp:tools'],
  );
  $client = new AxiamClient($baseUrl, $tenant, expectedAudience: $metadata->document['resource']);
  $middleware = new AxiamMiddleware($client, $tenant, $metadata->metadataUrl);
  Route::serveProtectedResourceMetadata($metadata, $middleware);
  ```

  Laravel gets a `Route::serveProtectedResourceMetadata()` macro (registered by
  `AxiamServiceProvider`, alongside the existing `Route::axiamOidcLogin()` one); Symfony
  gets an invokable `Symfony\ProtectedResourceMetadataController` the integrator wires
  into their own routing configuration, since Symfony's routing table is declarative
  config this SDK cannot hook at runtime.

  **No operation performs network I/O**, so §16's retry policy and §9's single-flight
  refresh do not apply and nothing here touches the shared `AxiamClient`'s own session —
  both are pure local computation, like `UmaChallenge::parse()`. The *client* half of
  the handshake is deliberately not shipped: a helper that read a 401 and acted on it
  would send a credential to whatever host the 401 asked it to.

- **Opt-in and off by default, and the regression proves it.** With
  `resourceMetadataUrl` unset every guard behaves byte-for-byte as it did before: no
  `WWW-Authenticate` on any response, no status changed, no body changed, and no path
  exempted. The two framework test files (`tests/Mcp/McpLaravelTest.php`,
  `tests/Mcp/McpSymfonyTest.php`) assert the header's *absence* explicitly rather than
  asserting the status, because a 401 that grew a header is still a 401 — an
  implementation that emitted a bare challenge unconditionally would pass every other
  test in the suite.

- **`expectedAudience` is now mandatory when `resourceMetadataUrl` is set**, and
  `AxiamMiddleware`, `AxiamAuthSubscriber` and `AccessEnforcer` each refuse the
  configuration at construction, naming both options (a `ValidationError`, §2's
  taxonomy — §28 adds no new type). A resource server that publishes "tokens for me
  carry this `aud`" and then does not check `aud` has published a claim it does not
  honour, and a token minted for a *different* MCP server opens it. That is the
  confusion RFC 8707 exists to prevent, so it is impossible to configure rather than
  merely discouraged. `AxiamClient` gains a public `expectedAudience()` accessor so a
  guard can read back its own §10.1 row 6 configuration without a second,
  independently-set option for §28.

  This changes nothing for an existing deployment: `resourceMetadataUrl` is new, so
  there is no configuration that was valid before and is refused now.

- **The document's path is derived from the resource, not chosen**, and exactly one
  route is registered per call — RFC 9728 §3.1's insertion between the authority and
  the path, with a trailing slash carried through rather than trimmed. It is served
  `200 application/json` with `Cache-Control: public, max-age=3600` and
  `Access-Control-Allow-Origin: *` (never `Access-Control-Allow-Credentials`), and
  **without authentication**: `AxiamMiddleware`/`AxiamAuthSubscriber` exempt that one
  path themselves, from the `resourceMetadataUrl` they were configured with, checked
  before either guard ever tries to extract a credential.

- **One class of 403 gains a header, and only one.** `AccessEnforcer::enforceAccess()`
  now reaches the server through the transport-agnostic `AxiamClient::checkAccessDecision()`
  / `AuthzDispatcher::checkAccessDecision()` (REST and gRPC both — new, additive; the
  existing bare-`bool` `checkAccess()` is unchanged and delegates to it) so a `#[RequireAccess]`
  call that named a `scope` whose decision came back `allowed: false` with
  `reasonCode: "no_grant"` now carries `error="insufficient_scope", scope="…"`. The
  JSON body does not change — it is still `authorization_denied`, and
  `insufficient_scope` appears only in the header. A `denied_by_rule` decision, an
  absent or unrecognised `reasonCode`, a denial with no `scope` argument, a
  `require_role` failure and a CSRF refusal all carry no header: `no_grant` means *ask
  for more*, which is what a challenge invites a client to do, and `denied_by_rule`
  means *an administrator has already decided*. Where a route also carries a §20.3 UMA
  challenge (a `UmaChallenger` configured on the same `AccessEnforcer`), the UMA
  challenge wins and exactly one `WWW-Authenticate` value is ever emitted.

- **The challenge never says why.** Expired, not yet valid, wrong tenant, wrong
  audience, bad signature, a revoked `sid` — all of them are `invalid_token`,
  indistinguishably, and the guard adds no `error_description`, no header and no body
  field that tells them apart. A request that carried *no* credential gets a challenge
  with no `error` parameter at all, which is a different answer and deliberately so.
  `Mcp::bearerChallenge()` **refuses rather than escapes** any value outside RFC 6750's
  character sets, raising `ValidationError` rather than emitting `\"`.

- **Validation refuses; it never repairs.** `Mcp::protectedResourceMetadata()` applies
  every §28.2 rule at construction — absolute URI with no query and no fragment,
  `https` except on `127.0.0.1`/`[::1]`/`localhost`, at least one issuer with no
  duplicates and no query, `NQCHAR` scope tokens in the caller's order,
  `bearer_methods_supported` exactly `["header"]` — and raises `ValidationError` (§2's
  taxonomy, unchanged; §28 adds no error type) rather than normalising, trimming,
  lowercasing or re-encoding anything to make it pass. An empty `scopesSupported` and
  an absent `resourceDocumentation` omit their members rather than emitting `null`.
  Nothing in the document may come from a request, and there is no option that would
  let it.

- **gRPC and AMQP: no transport-appropriate equivalent exists on this SDK.**
  CONTRACT.md §28.5 rule 8 makes exposing `bearerChallenge` to a gRPC resource-server
  guard's error mapping optional and forbids an AMQP equivalent outright. This SDK's
  `Axiam\Sdk\Grpc` namespace is a **client** for AXIAM's own gRPC services
  (`checkAccess`, `getUserInfo`) — the opposite direction from §28 — and
  `Axiam\Sdk\Amqp` is §8's HMAC-signed message bus, not a bearer-token guard. Neither
  is the §10 guard §28 extends, so neither gains this option; §10 (and therefore all of
  §28) stays a REST-only surface on this SDK. Recorded here rather than silently
  skipped.

- **Tests**: §28.9's five required tests, on the fixture §28.9 names, across three
  files — `tests/Mcp/McpContractTest.php` for the two framework-independent ones
  (document shape and validation negatives; challenge quoting and its refusals) and
  `tests/Mcp/McpLaravelTest.php` / `tests/Mcp/McpSymfonyTest.php` for the three that
  need a guard (401 with the challenge; 403 `insufficient_scope`; a token whose `aud`
  is not the resource), plus the off-by-default regression on each surface — driving
  a real `AxiamClient` through its `transportHandler` test seam, never a mock (the
  class is `final`), the same idiom every other REST test in this suite uses.

- **Contract**: the vendored `CONTRACT.md`, `openapi.json` and `management-registry.json`
  are re-synced to **1.48** (§28, plus the RFC 8707 `openapi.json` additions T21.3
  recorded unnumbered for this task to fold in, and 1.47's `token_endpoint_auth_methods_supported`
  `none` addition — documentation/spec only, no SDK operation changes). `proto/` is
  byte-identical to the previously-vendored copy. The re-synced `openapi.json`/
  `management-registry.json` moved the §27 management surface's own digest, so
  `scripts/gen_management.py` was re-run and its generated output re-committed
  alongside — mechanical, no §27 behaviour change. **Superseded in part by F-28-01
  below**: re-syncing from a phase branch is what contract 1.49 now forbids, and
  the artefacts are re-synced once, from `main`, after Phase 21 lands.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Record F-28-01 and the D-02 adjudication (T21.9 T9d)

- **F-28-01 — the vendored contract artefacts are re-synced from a merged `main`
  (contract 1.49).** This repository's copies had been re-synced above from a
  **phase branch**, which kept moving afterwards (CONTRACT.md §28.11 row R-1). They
  are now re-synced once, from **`ilpanich/axiam` `main` @ `e4c62180e`**, as contract
  1.49 requires:

  | Artefact | Blob |
  |---|---|
  | `CONTRACT.md` (1.49) | `2493348c3285` |
  | `openapi.json` | `b75e30eaa359` |
  | `management-registry.json` | `4619f441aac0` |

  `proto/` already matched and is unchanged. The §27 management surface is
  regenerated in the same commit (`python3 scripts/gen_management.py`). The operation
  set does not move — it was already 162 operations across 24 namespaces, including
  `oauth2Clients` `createRegistrationToken` / `listRegistrationTokens`, from the
  phase-branch registry — and only the registry's recorded spec digest changes. What
  does change is one model: the new `CimdPolicy` (T21.5 client ID metadata
  documents), carried as an optional `cimd` member on `OidcPolicy`,
  `SetOrgSettings` and `TenantSettingsOverride`, with `fromArray`/`toArray`
  round-tripping it. `ManagementSurfaceGeneratedTest` and
  `ManagementModelRoundTripGeneratedTest` are regenerated with it. No hand-written
  operation changes signature or behaviour. The README's conformance statement now
  names contract 1.49.

- **Two findings the T21.9 T9d review recorded about this port rather than
  changed.** **D-02 stands
  as conformant.** `AccessEnforcer::enforceAuth()` receives the identity a §10 guard
  already resolved, never the request, so it cannot tell "no credential" from
  "credential presented and rejected" and its standalone `#[RequireAuth]` 401 carries
  no challenge. Contract 1.49's §28.5 rule 4 now provides for exactly this shape — the
  C++ port's bare `require_auth()` is in the same position — and notes that the 401 is
  reachable only where the §10 guard did not run, whose own 401 already carried the
  correct vector. **And `checkAccessDecision()` was verified not to add a second
  network call**: the bare-bool `checkAccess()` delegates to it, `AccessEnforcer`
  calls it once, and a caller using only `checkAccess()` sees exactly the behaviour it
  saw before (CONTRACT.md §28.11 row R-11).

- **Breaking, security fix — `CreateRegistrationTokenResponse::$initialAccessToken` is now
  `\Axiam\Sdk\Core\Sensitive`, was `string`** (CONTRACT.md §27.5, contract 1.50,
  ilpanich/axiam#480). The RFC 7591 §1.2 initial access token is returned exactly once and
  is never retrievable afterwards, but it was missing from the registry's curated
  `(schema, field)` table, so the generator emitted a bare `string` and the credential
  appeared in every `print_r()`, `var_dump()` and log rendering of the model — the leak
  §7 rule 1 and §27.5 exist to prevent. `management-registry.json` now publishes
  `sensitive_response_fields: ["initial_access_token"]` for
  `oauth2_clients.create_registration_token`, making it the **fifteenth** §27.5 operation,
  and `scripts/gen_management.py` wraps the property like the fourteen before it.

  Migration — read the token through the explicit reveal, at the one point of use:

  ```php
  $created = $client->management()->oauth2Clients()->createRegistrationToken($body);
  // before: $token = $created->initialAccessToken;
  $token = $created->initialAccessToken->reveal();
  ```

  There is deliberately **no** plain-`string` accessor kept alongside it: the plain
  accessor is precisely the leak (contract 1.50). `Sensitive` implements
  `JsonSerializable`, so the wire form is unchanged — `openapi.json` and `proto/` did not
  move, only the SDK-side type.

  Re-synced from a merged `ilpanich/axiam` `main` @ `da94e1d04`: `CONTRACT.md`
  (blob `28c163e32d25`) and `management-registry.json` (blob `aab87fd79910`).

### Fixed

- 1.50 — initialAccessToken becomes Sensitive (#480)

## [1.0.0-beta15] - 2026-09-15

### Added

- Re-vendored `CONTRACT.md` (1.45), `openapi.json`, `management-registry.json`
  and `proto/` from `axiam` at `3d5b279`, and regenerated the §27 management
  surface (`scripts/gen_management.py`): **159 → 160 operations**.

- **`certificates.signCsr(SignCertificateCsrRequest)` — `POST
  /api/v1/certificates/sign-csr` (contract 1.45).** Issue a leaf certificate
  from a caller-supplied CSR instead of a server-generated key pair: the
  request carries `csrPem`, `issuerCaId`, `certType`, `validityDays` and
  optional `metadata`, and answers the **existing** `Certificate` model — never
  `GeneratedCertificate` — because a CSR the caller supplied the key of has no
  private key for AXIAM to return. `subject` and `keyAlgorithm` are read off
  the CSR server-side rather than accepted from the request, so the stored row
  and the issued certificate cannot disagree. A model round-trip test asserts
  `Certificate` carries no private-key field and no `Sensitive`-wrapped field
  at all, reflectively rather than by reading a docblock.

- **`webauthnSetupRegisterStart(Sensitive|string $setupToken)` /
  `webauthnSetupRegisterFinish($setupToken, $stateToken, $credentialName,
  $response)` — the WebAuthn twin of `mfaSetupEnroll`/`mfaSetupConfirm`
  (CONTRACT.md §24.1, §24.7, §25.1, §25.2, contract 1.45).** Enrol a passkey or
  security key as the **first** factor of a forced login enrolment — reached
  from `LoginResult::$mfaSetupRequired` exactly where the TOTP pair is — so a
  user of an MFA-enforcing tenant is no longer required to own a TOTP app to
  get in.

  This pair takes **no session, and none is ever attached**: unlike
  `webauthnRegisterStart`/`Finish`, calling it never requires being signed in,
  and — new machinery this adds to `AxiamClient` — the wire call carries
  neither the session's `Authorization` header nor any cookie the shared jar
  already holds, even when the client happens to be authenticated as someone
  else at the time. `Axiam\Sdk\Rest\AuthMiddleware` gained a
  `NO_SESSION_CREDENTIALS_OPTION` per-request flag for exactly this, and the
  request itself rides a scratch `CookieJar` so a `Set-Cookie` on `finish`'s
  `200` is still captured and merged into the client's own jar afterward —
  suppressing what is sent without losing what is meant to be adopted.

  `webauthnSetupRegisterFinish` adopts credentials **exactly as
  `mfaSetupConfirm` does** (§25.2 rule 2): both are the completion of the
  login `login()` interrupted, both answer `LoginSuccessResponse`, and both
  now share one `loginResultFromSuccessBody()` implementation (factored out of
  `handleLoginResponse`'s own `200` branch) rather than two call sites
  agreeing to parse the body the same way. A `403` surfaces the tenant's
  attestation-policy message verbatim (§24.4 rule 1, shared with
  `webauthnRegisterFinish` via a new `attestationPolicyError()` helper); a
  `503` from `start` is never retried, as this SDK's plain transport never
  retries anything on that path. `setup_token` is wrapped `Sensitive` (§25.3),
  `state_token` as everywhere else in §24 (§24.5).

  Nine new tests in `tests/WebauthnTest.php` cover the adoption, the
  no-session-credential guarantee (asserted on the transport, with a session
  deliberately configured first), the wire shape, the three status rows, and
  that `setup_token` is never parsed or rendered.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor CONTRACT.md at 1.46

- F-1 (PHP): certificates.signCsr and the WebAuthn setup/register pair (contract 1.45) (#68)

## [1.0.0-beta14] - 2026-09-13

### Added

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** The new `Axiam\Sdk\Auth\RevocationFeed`, passed as the sixth
  constructor argument to `JwksVerifier`, plus `RevocationFeed::entryFor()` and
  the three bounds the contract names (`MIN_POLL_INTERVAL_SECONDS`,
  `DEFAULT_POLL_INTERVAL_SECONDS`, `MAX_ENTRIES`).

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you pass one: the parameter is optional and defaults to
  `null`, so every existing call site keeps working unchanged. It never fetches
  on the request path after the first call — `verify()` reads a cached set. And
  it never fails closed: an unreachable feed, a non-`200`, an unparseable body
  or an unknown `alg` all behave exactly as no feed at all, and specifically
  **not** as an empty list, which would assert that nothing has been revoked. A
  token with no `sid` is never matched against it, and there is no fallback to
  `jti`.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried an eligible read and already honoured
  `Retry-After` as a floor, and a non-idempotent call already made exactly one
  attempt. Both halves are asserted through the public surface with a wire
  count, because a retry policy nobody exercises that way is the failure §16.7
  exists for.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor CONTRACT.md: fill this SDK's §10.4.1 and §21.10 rows

- R-6, R-8, R-4: §10.4 revocation feed, §21.3.1 vector C, T-262 retry tests

- **A malformed `mtls_endpoint_aliases` entry now throws instead of falling back
  to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract 1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias for
  an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `AuthError`, not a `NetworkError`: nothing failed in
  transport, and §16.3 retries `NetworkError` and only `NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. It is per endpoint, so one malformed alias
  leaves every other endpoint working, and a client built without `clientCert`
  never reads the member at all.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json` and
  `management-registry.json` from `axiam`, and regenerated the §27 management
  surface. The surface gains `SessionResponse`, whose T-254 replay fields were
  published server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Accept a caller-supplied dpop_jkt on pushed authorization requests

- Model the two contract 1.42 discovery capability lists

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **`dpop_jkt` on pushed authorization requests (SDK contract 1.42, RFC 9449
  §10.1).** `oidcPar()` takes an optional sixth argument, `dpopJkt` — the
  base64url JWK SHA-256 thumbprint of the key the client will prove possession
  of at the token endpoint — and emits it in the `POST /oauth2/par` form. It
  binds the authorization code to that key at issue time rather than only at
  redemption, closing the window in which a stolen code can be redeemed by a
  different key. Omitted from the form entirely when null or empty (§12.1
  forbids transmitting an absent optional field as an empty value).

  The **caller** computes the thumbprint: CONTRACT.md §21.9 records this SDK as
  verifying DPoP proofs but not generating them, so there is no client key here
  to derive one from, and no proof generator was added. The value is forwarded
  verbatim.

  `request_uri`, also added to the server's `PushedAuthorizationRequest` schema
  in 1.42, is deliberately **not** exposed. RFC 9126 §2.1 makes it the one
  authorization parameter a client MUST NOT push; upstream models it so the
  server can refuse it, and a client able to send it is a client able to chain
  one pushed request into another — the attack §26.2 rule 2 exists to prevent.

- **`code_challenge_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported` on `OidcConfiguration`
  (SDK contract 1.42, CONTRACT.md §21.5).** Both are read from the discovery
  document as `list<string>|null`, **optional even though `openapi.json` marks
  them required**. RFC 8414 §2 defines no default for either, so an absent
  `code_challenge_methods_supported` is not an implied `["S256"]`; modelling
  them required would reject every document from a non-AXIAM OP that this SDK
  parses today. `null` means absent, and an advertised `[]` survives as `[]`.

  The other three members contract 1.41 added to `OidcDiscoveryDocument` —
  `acr_values_supported`, `claims_parameter_supported`,
  `request_parameter_supported` — are **not** modelled, because this type
  models a curated subset and never modelled them (it does not model
  `dpop_signing_alg_values_supported` either). Widening it further would be new
  surface, not a re-sync.

  The new constructor parameters are optional with defaults, so existing
  `new OidcConfiguration(...)` call sites still work.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `mtls_endpoint_aliases`
  property (the new `Axiam\Sdk\Oidc\MtlsEndpointAliases`), and the §12 helpers
  now prefer an alias over the top-level entry of the same name on any call made
  over mutual TLS — that is, from a client built with `clientCert`. Six
  operations reach the token endpoint (`oidcExchange`, `oidcRefresh`,
  `loginClientCredentials`, `devicePoll`, `tokenExchange`,
  `umaExchangeTicket`), plus `introspect`, `revoke`, `deviceAuthorize` and
  `oidcPar`.

  A null property means "this deployment terminates mutual TLS on the issuer's
  own host", never "mTLS is unsupported": a client without it keeps using the
  conventional endpoints instead of failing. Every property of
  `MtlsEndpointAliases` is nullable, so an endpoint a partial object does not
  name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `issuer` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

  The new constructor parameter is optional with a default, so existing
  `new OidcConfiguration(...)` call sites still work.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Record the 1.40 -> 1.42 re-sync in CHANGELOG and README

- Pin replace-don't-append for a discovery-advertised tenant_id

- Re-vendor CONTRACT/openapi/registry at SDK contract 1.42

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at **SDK contract 1.42** — two revisions, 1.40 → 1.42, since
  the previously vendored copy was 1.40 and not 1.41. The registry goes from
  **155 to 158 operations across 24 namespaces**: three additions in the
  `privacy` namespace (`privacy.listConsents`, `privacy.grantScopeConsent`,
  `privacy.withdrawScopeConsent`, behind `/api/v1/account/consents` and
  `/api/v1/account/consents/oidc-scopes[/{client_id}]`). `openapi.json` also
  gained the `MtlsEndpointAliases` schema (1.40) and, in 1.41–1.42, the
  `Address`, `AuthnRequestParamsMode`, `ConsentView`, `GrantScopeConsent`,
  `OidcPolicy` and `UserInfoPostForm` schemas.

  Everything in the §27 surface is regenerated by `scripts/gen_management.py`,
  not hand-written: four new generated models (`AuthnRequestParamsMode`,
  `ConsentView`, `GrantScopeConsent`, `OidcPolicy`), `authnRequestParams` and
  `browserSso` on the three OAuth2-client models, `oidc` on `SecuritySettings`,
  `defaultLocale` and `sensitiveScopesEnabled` on `SetOrgSettings` and
  `TenantSettingsOverride`, and `client_secret_basic` on the
  `ClientAuthMethod` enum.

  `proto/` is byte-identical upstream, so the committed gRPC stubs are
  untouched. Additive throughout: no public API was removed or renamed.

- `scripts/gen_management.py` now interpolates the operation and namespace
  counts from the vendored registry into the doc-comments it emits, instead of
  carrying them as literals. Six prose strings still said "147" three
  re-vendors after the registry had reached 155 — a comment nobody could see
  was wrong without counting by hand. The corresponding sentence in the
  hand-written `ManagementSemanticsTest` no longer names a number at all.

- `README.md`: the stated contract version (1.38 → 1.42) and the management
  operation count (147 → 158), both stale.

### Fixed

- **Regression tests for contract 1.42's tenant-scoped discovery endpoints.**
  As of 1.42 the server appends `?tenant_id=<uuid>` to the token, revocation,
  introspection, device-authorization, PAR and end-session URLs it advertises
  in discovery, whenever the discovery request named a tenant or the deployment
  sets `oauth2_default_tenant_id`. An SDK that *appends* its own would now put
  `?tenant_id=A&tenant_id=B` on the wire.

  **This SDK was already correct and no behaviour changed**:
  `OidcClient::withQuery()` merges the resolved `tenant_id` over the endpoint's
  existing query rather than appending, so exactly one survives and the
  resolved value wins. Three tests now pin that down — on the token, revocation
  and PAR endpoints — asserting one `tenant_id`, the resolved value, and that
  an unrelated query parameter, the port and the path all survive (RFC 6749
  §3.1/§3.2 require a client to retain the endpoint's own query component).

## [1.0.0-beta12] - 2026-09-06
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it. This SDK's
  drift-check runs on pull requests only, so beta09 and beta10 both published a
  surface in which the new policy could be neither read nor set.
  `python3 scripts/gen_management.py --check` is green again.

## [1.0.0-beta10] - 2026-09-03
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- Contract 1.38 — the four public "Sign in with X" operations (#62)

- **Contract 1.38: the four public "Sign in with X" operations.** `ssoProviders`,
  `ssoStartOauth2`, `ssoCompleteOauth2` and `ssoCompleteHandoff`, under the exact
  CONTRACT.md §12.2 PHP names, on `OidcClient` with the delegating methods on
  `AxiamClient` the other nine already have. New classes `FederationProvider`
  (carrying the three `PROTOCOL_*` discriminants) and `FederationProviderList`
  (carrying the `HANDOFF_QUERY_PARAM`/`HANDOFF_CODE_TTL_SECONDS` constants),
  matching the §12.1 SDK-type table. Upstream: ilpanich/axiam#398.

  Four rules an implementation can satisfy by accident and break by accident, so
  each is stated in the code and carries a test:

  - **An empty provider list is a success** (§12.1 note 9). An unknown
    organization, a known one with nothing configured, and a request naming no
    workspace at all all answer `200 []`. `ssoProviders()` returns each as an
    ordinary result and never throws: the endpoint is shaped so it cannot
    enumerate organization or tenant slugs, and distinguishing the three
    client-side would rebuild that oracle. It is therefore also the one federation
    operation that does *not* throw when no workspace resolves — a client-side
    refusal would be that same two-valued answer by another route.
  - **`protocol` selects the start operation** (§12.1 note 10), never
    `providerKind`. It is the wire string rather than an enum, so a value added
    server-side cannot become a parse failure for the whole list.
  - **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). Nothing here
    computes a verifier or sends a challenge, and a test asserts the absence rather
    than leaving it to be noticed.
  - **A `400` from a start call is a configuration refusal** (§12.1 rule 12a, new
    at 1.38): the deployment rejecting a `$redirectUri` whose origin is neither its
    own issuer nor listed in `AXIAM__AUTH__SSO_SPA_ORIGINS`. It surfaces as
    `NetworkError` — §2's `400` row, the taxonomy's configuration/programming-error
    member, distinct from the `AuthError` a `401` gets — and is not retried.

  A handoff `401` is terminal: `ssoCompleteHandoff()` makes exactly one wire call,
  so it cannot become a retry by accident.

- `OidcLoginProvidersTest` — 20 tests. The wire-shape half reads the vendored
  `openapi.json` and asserts method, path, media type, the success schema names,
  that the `ssoProviders` identifiers are declared `in: query`, and that neither
  OAuth2 start schema carries PKCE material; the SDK half asserts what actually
  reaches the wire matches. The rule half covers note 9 (all three empty-list
  cases, plus that a workspace-less request is still *sent*), note 10 (all three
  dispatch branches, with a `Saml` fixture whose `provider_kind` is `google` so a
  kind-based dispatch fails the recorded-path assertion), note 12 (terminal `401`,
  exactly one request) and rule 12a (a `400` from either start operation is
  `NetworkError` and unretried; a `401` from the same endpoint stays `AuthError`).
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendored `CONTRACT.md` (1.29 → 1.38), `openapi.json` and
  `management-registry.json` byte-for-byte from `ilpanich/axiam@1c457f6`.
  `proto/axiam/v1/` and `opaque-test-vectors.json` did not change upstream and were
  re-verified as already identical rather than re-copied.
  `management-registry.json` moves only its `spec_digest`: `operation_count` stays
  at 155, so no §27 operation was added or removed.

- Regenerated the §27 management surface (`python3 scripts/gen_management.py`), as
  §27.8 requires whenever the vendored artifacts move. `openapi.json` gains ten
  fields on the federation-config schemas (`allow_tenant_inheritance`,
  `allowed_issuer_tenants`, the two Apple identifiers, the OAuth2 endpoint trio,
  `provider_kind`/`provider_slug`, `button_icon`, `scopes`/`effective_scopes`,
  `has_bundled_mark`, `mints_client_secret`, `pkce_required`), so the three
  federation-config models and the three generated tests move with it. The
  operation surface itself is unchanged.

- The README's contract-conformance statement names **contract 1.38** and §12's
  thirteen operations, and its §12 section documents the four new ones, the
  protocol-dispatch table, the faithful `FederationProvider` shape, and the
  rule-12a taxonomy mapping.

## [1.0.0-beta07] - 2026-08-30
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  `X-Tenant-ID` is set in one place, `Rest/AuthMiddleware.php`, unconditionally
  for every outgoing request; no endpoint is special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35 (carrying 1.34) — principal tenant, tenant_scope, service-account RBAC

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been fanned
  out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds 155
  operations across 24 namespaces — 1.35 changed only its `spec_digest` — so the
  eight §27 operations below arrived with 1.34 and are new here regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight generated
  operations across `RolesApi`, `GroupsApi` and `ServiceAccountsApi`, with the
  `RoleServiceAccountAssignment` and `AddServiceAccountMemberRequest` models they
  need. `RolesApi::unassignFromServiceAccount()` takes the same optional
  `$resourceId` query parameter as the user and group unassign calls: omitting it
  removes the *global* grant specifically, not every grant of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `LoginResult` gains `actingTenantId`, `principalTenantId`,
  `principalTenantSlug`, `orgId` and (from §5.2.3) `reachableTenantIds`. Absent
  means *equal* — a server older than 1.34 omits them and cannot switch the acting
  tenant either, so `principalTenantId` falls back to `actingTenantId` rather than
  to `null`. Read `orgId` from the session instead of resolving a slug through
  `GET /api/v1/organizations`, which is `super-admin`-only and returns only the
  caller's own organization.

  The pre-existing `LoginResult::$tenantId` is left alone: it carries the session's
  tenant *slug*, not an id, and renaming or repurposing it would be a breaking
  change unrelated to this contract.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `tenantScope` appears
  on the three assignment request bodies and on the assignment objects the read
  paths return. Omitted means unrestricted, which is what every assignment written
  before the field existed already meant.

  `reachableTenantIds` pairs with it on the login result: a narrowed
  organization-level principal still reports `organizationLevel = true`, so an
  application gating a tenant switcher on that flag alone offers tenants the server
  refuses at the header.

### Fixed

- Construct the refusal through NetworkError::fromMessage()

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the tenant
  the *account* lives in, not whichever tenant the client is currently pointed at,
  and a record sealed against the acting tenant is refused with "the OPAQUE session
  was issued for a different tenant".

  `AxiamClient::opaqueEnrollment()` had one behaviour for a method documented for
  three callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour; the new
  `AxiamClient::opaqueEnrollmentForSelf()` seals against the principal tenant
  captured at login (dropping the `tenant_slug` that would otherwise out-vote the id
  server-side) and is what a self-service password change must call. It throws a
  `NetworkError` before any login has completed, because there is nothing to seal
  against then and guessing the acting tenant is the bug itself.

  The two collapse to the same request for every ordinary principal, so this only
  bit an organization-level account that had switched tenant.

- **`tenant_scope: []` no longer reaches the wire** (§5.2.3 rule 1, refused with
  `400`). PHP's generated `toArray()` guards optional fields with `!== null`, which
  an empty array passes — and an empty array is exactly what building the field from
  a filtered collection produces for "no tenants named". `scripts/gen_management.py`
  now emits `!== null && !== []` for `tenantScope` specifically.

  The allowlist is one field wide on purpose: elsewhere `[]` is meaningful — a
  replacement body clearing a list — and `Contract135Test` pins that
  `UpdateWebhookRequest(events: [])` still sends `"events": []`.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but the
AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin UI,
and the `openapi.json` vendored alongside that contract. The server never reads
`X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly acts on
the principal's own tenant instead. The discrepancy has been reported upstream; this
SDK's existing `X-Tenant-ID` sends are left as they are, being out of scope for a
contract re-vendor.

## [1.0.0-beta04] - 2026-08-28
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor contract 1.33, record why Packagist needs no attestation

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from the
  AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug is
  `organization`, so this SDK reaches it through the ordinary constructor:

  ```php
  new AxiamClient($baseUrl, 'organization', orgSlug: 'globex')
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Reject a blank tenant or orgSlug instead of sending it as ""

- **The constructor now rejects a blank `$tenant` (whitespace included) and a blank
  `$orgSlug`** (CONTRACT.md §5, §5.1, §5.2.1 rule 2). `$tenant === ''` caught the
  empty string but not a slug of spaces, and `$orgSlug` was unchecked. A **null**
  `$orgSlug` stays accepted — that is the organization identifier being optional,
  not blank.

  An SDK MUST NOT send an empty-string slug. Nothing can carry one, so the server
  resolves nothing — and on `/auth/opaque/login/start` it fails on the workspace
  *before* the tenant's OPAQUE mode is read, so the `404` of §23.4 rule 10 never
  arrives, this SDK has no fallback to take, and sign-in fails even against a
  tenant with OPAQUE **disabled**.

## [1.0.0-beta02] - 2026-08-28

### Added

- Contract 1.31 — list search, the truthful resend, organization scope

- **CONTRACT.md contract 1.31 — list search, the truthful resend, and organization scope.**
  The vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are re-synced
  from `axiam@main`, and four behaviours follow from them.

  **`PageRequest` gained a third component, `search` (§27.4 rule 4).** All twenty
  paginated operations accept an optional free-text term, matched case-insensitively by
  the **server** against the identifying fields of whatever is being listed — a name or
  username, plus the record id, so a UUID pasted out of a log line finds its row.
  `Page::$total` then counts *matches*, not rows.

  It rides on the page request rather than becoming a third argument on twenty generated
  methods, and that is what makes `PageRequest::next()` — and so
  `ManagementTransport::walk()` — carry it across the whole walk. A per-method argument
  has nowhere to live between one request and the next, so a walk built on one would
  return the matches followed by the unfiltered tail, which reads as a server bug from
  the caller's side. `null`, `""` and `"   "` are the same request: no `search` parameter
  at all. The term is trimmed but never truncated — the server's length cap stays the
  server's, because a client-side truncation the server would not have made is a silently
  different query the caller cannot see.

- **`AxiamClient::resendOwnVerification()` (§25.1, §25.7).** `POST
  /api/v1/users/me/resend-verification`, session-authenticated, taking **no address** —
  the server reads it off the caller's own record, and the signature deliberately offers
  no way to name a different one.

  It does not replace `resendVerification()`, and neither is routed to the other. The
  unauthenticated one takes an address from an anonymous caller, so it must answer
  identically whether the address exists, is already verified, or is rate-limited:
  anything else is an oracle for which addresses have accounts. This one is asked by a
  caller already signed in to the account it is asking about, so it tells the truth — a
  `409` for "already verified" and a `429` for the daily limit both raise, and this SDK
  does **not** fall back to the public endpoint on either (§25.7 rule 2). That fallback
  would turn both failures back into a silent success and restore the exact bug this
  operation exists to fix, with an extra round trip. Returning normally means the mail was
  *enqueued*, not delivered.

- **`LoginResult::$organizationLevel` (§5.2).** A completed login now reports whether the
  account it signed in is an organization-level principal — one whose record lives in its
  organization's reserved tenant, so its global grants apply in every tenant there and it
  can act on a different one by sending a different `X-Tenant-ID`, with no re-login.

  An ordinary tenant principal is a principal of exactly one tenant; the same header
  change produces a `403` for it. The flag is what an admin UI checks *before* offering a
  tenant selector, rather than discovering the answer from a failed request. It is derived
  from the response and never asserted: not a constructor argument, never sent, and
  `false` when absent — which is what a server older than contract 1.31 answers, and the
  safe direction in every case. Added with a default rather than changing the shape of
  `LoginResult`, so every existing construction still compiles.

- **Three §27.11 model additions**, regenerated: `Tenant::$kind` (`TenantKind`, the new
  `standard` | `organization` enum), `MtlsTrustAnchorResponse::$trustedAnchors`
  (`?int` — `null` is *not* zero: "the listener trusts no CAs" and "there was no listener
  to ask" are different operational states), and `Certificate::$boundServiceAccountId`.

  That last one is a **projection**, not a property of the certificate: the server
  resolves it for a whole page in one query, so `certificates()->listItems()` populates it
  and `certificates()->get($id)` leaves it `null`, with no second request to fill it in
  (§27.11 rule 4). `scripts/gen_management.py` learned to read the registry's
  `response.projected_fields` and fold such a field onto its base model as optional — the
  server expresses a projection as an `allOf` of the named base and an anonymous object,
  and a generator that reads only for a `$ref` sees a response with no element name at
  all.

- **CONTRACT.md §27 — the management API.** `$client->management()` exposes 146
  administrative operations across 24 namespace handles, plus the §27.6 declarative
  manifest layer. The models and handles are generated by `scripts/gen_management.py`
  from the vendored `management-registry.json` and `openapi.json`; the output is
  committed, and a new CI job re-runs the generator with `--check` on every pull request
  so the committed surface cannot drift from the contract it implements.

  All 146 operations go through one `ManagementTransport` built on the SDK's existing
  request path, so §3 CSRF, the §4 cookie jar, the §5 tenant header, §6 TLS, §16 retry
  and §19 telemetry apply by construction rather than per operation (§27.8).

  The declarative layer has two faces: `ManagementManifest::builder()` and the
  `#[ManagedResource]` / `#[ManagedPermission]` / `#[ManagedRole]` / `#[ManagedGroup]`
  attributes, matching what this SDK already does for §11. `plan()` writes nothing;
  `apply()` stops at the first failure and does not roll back, returning a report that
  names what landed, what failed, and what was never attempted.

- `AxiamClient::resolvedOrgId()` and `AxiamClient::resolvedTenantId()`. §27 has routes
  where `{org_id}`/`{tenant_id}` name the entity being administered rather than the
  calling context — the tenant signing CAs — and those take the identifier as an ordinary
  argument. Without these accessors a caller had no way to pass the same one the implicit
  routes use. `resolvedTenantId()` returns the tenant **UUID**, never the `$tenant` slug
  §5's header takes; the two are not interchangeable in a path segment.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#57)

- Re-vendor the contract artifacts, and drop committed Python bytecode (#55)

- Put the §27 namespace handles directly on the client, per §27.2/§27.3

- Add §27 examples, CI drift-check, docs, and ratchet the coverage floor

- Cover the §27 surface: model round-trips, core edges, manifest branches

- Add the §27.6 declarative layer and the §27.9 required tests

- Add the CONTRACT.md §27 management surface: generator, core, models

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated enums are now open (§27.11 rule 1).** `fromWire()` maps a value this SDK's
  copy of the spec does not list to that enum's new `Unknown` case instead of throwing an
  `AxiamException`.

  Throwing failed the **whole** response, so one field of one record on a page took down
  every record on it — including the ones the caller did ask for. That is the failure
  §27.11 rule 1 exists to prevent, and it is why this is a fix rather than a loosening.

  It still never reads an unrecognised value as one of the **known** cases: reading a new
  `"suspended"` as whichever case was declared first turns a new server state into a wrong
  one, and on this surface these values gate access. `Unknown` is a case of its own, and
  its wire spelling is the empty string — which no server value is, so carrying an
  unrecognised value back into an update is refused by the server rather than written as a
  spelling it never used. **A `match` over one of these enums now needs an `Unknown` arm**;
  an exhaustive `match` without one raises `\UnhandledMatchError` on a value only a newer
  server can send.

- **The §27 namespace handles now sit directly on the client** — `$client->roles()`,
  `$client->serviceAccounts()->rotateSecret($id)` — which is the form §27.3's PHP row
  specifies. `$client->management()` still reaches the same 24 handles behind one accessor;
  §27.2 rule 4 makes that the *additional* form ("SHOULD **additionally** be reachable
  behind one accessor"), so shipping only it had the two the wrong way round: the optional
  form present and the one the naming map specifies absent.

  Each direct accessor forwards to `management()`, so rule 4's "where an SDK offers both,
  the two MUST return equivalent handles" holds structurally rather than by two code paths
  agreeing to stay in step. `ManagementClientAccessorsTest` asserts it by comparing the
  method, path and query each form actually puts on the wire — a forwarding accessor that
  built its own handle with a default scope would return the right type and address the
  wrong organization, which is the failure the rule exists to prevent.

- `AuthzError` and `NetworkError` are no longer `final`, and `NetworkError`'s constructor
  is `protected` rather than `private`, so §27.4 rule 7 can classify three statuses
  *inside* the §2 taxonomy: `NotFoundError` (404) and `ConflictError` (409) extend
  `AuthzError`; `ValidationError` (400/422) extends `NetworkError`. A `catch (AuthzError)`
  written before §27 existed still catches the first two, which is the property the rule
  asks for. **The redact-before-wrap invariant is untouched**: the constructor a subclass
  can reach takes a string and a `Throwable`, never a `ResponseInterface`, so
  `NetworkError::fromResponse()` remains the only path from a response into the type.

- `RetryPolicy::execute()` accepts an optional `retryable` predicate. It defaults to the
  previous behaviour. §27 uses it for two reasons: §27.4 rule 8 retries only `GET`, and
  `ValidationError` sitting under `NetworkError` would otherwise let a body the server has
  already rejected be re-sent three times.

- The coverage floor moves 94% → 95%. The comment beside it claimed 96.92% had been
  achieved, which had gone stale as the repository grew; measured on the commit itself,
  the real figure before this change was 94.45%. §27 raises it to 95.93%.

## [1.0.0-alpha44] - 2026-08-25
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Raise the PHP floor to 8.2 and run the newest release (#50)

- **PHP 8.5 is now a CI-run runtime.** The gating matrix runs `composer install`
  and the full PHPUnit suite on the floor **and** on the newest release, rather
  than on a single version.

- **`Axiam\Sdk\SupportedVersions`** — `MIN_PHP` and `NEWEST_TESTED_PHP` as
  readable constants. Composer enforces the lower bound at install time, but
  only at install time: `--ignore-platform-reqs`, a `config.platform` override,
  or a `vendor/` tree built on one runtime and deployed onto another all get
  past it, and the mismatch then surfaces as a parse error on the first
  request. Nothing exposed the upper end at all.

- **`tests/VersionPolicyTest.php`** — a conformance test for the support policy.
  It binds `composer.json`'s `require.php`, the CI matrix and both
  `SupportedVersions` constants together, and checks the declared floor against
  a table of PHP end-of-life dates, so a floor going out of support fails the
  build on the date it happens rather than whenever somebody next looks.

- **`examples/version_compatibility.php`** — a runnable preflight reporting the
  running runtime against the declared range, and the presence of the optional
  `ext-ffi` and `ext-grpc` extensions alongside it.

- **A "Supported PHP versions" section in the README.**
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- **BREAKING (declared support): `require.php` raised `>=8.1` → `>=8.2`.**

  The old floor was **untestable by construction**, and CI said so in a comment
  rather than in a failure: the require-dev framework bridges
  (`illuminate/support` ^11, `symfony/*` ^7) require PHP ^8.2 themselves, so
  `composer install` was unsatisfiable on 8.1 and the job died before running a
  single test. The package advertised 8.1 to every Packagist consumer and had
  never once executed it.

  PHP 8.1 reached end of life on 2025-12-31, so this drops nothing anybody
  should still be running. All four runtime dependencies (guzzle, php-amqplib,
  php-jwt, psr/log) resolved on 8.1 and no source change was needed — this
  corrects a declaration, not an implementation.

- **The gating CI matrix is floor + newest (`8.2`, `8.5`)** rather than a single
  pinned runtime. Source-level gates that cannot depend on the runtime —
  `composer validate`, `composer audit`, PHPStan, the docblock-coverage gate and
  the TLS-bypass grep — run once, on the floor leg.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Honour login/start `mode` on a failed KE2 (§23.4 rule 7)
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)
- Re-vendor CONTRACT.md at 1.29 and openapi.json at alpha40

## [1.0.0-alpha40] - 2026-08-23
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Claim §17 and §19, both shipped since contract 1.8
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor CONTRACT.md at 1.28
- Add WebAuthn, account lifecycle and PAR (CONTRACT §24–§26)

## [1.0.0-alpha37] - 2026-08-21
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha34.

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807), CONTRACT §23

- CONTRACT.md §24 — WebAuthn / passkeys relying-party layer (`Axiam\Sdk\Webauthn`):
  the six wire operations, the two distinct authentication ceremonies, and
  §24.6a's JSON bridge. `WebauthnChallenge::requestJson()` is the string a PHP
  relying party sends down to the browser, and the browser's response JSON goes
  straight back into the matching `*Finish` — spliced into the request body as
  text so the authenticator's signed bytes reach the wire unmodified.
  `WebauthnFailure::classify()` maps a relayed `DOMException` name to the five
  §24.6b rule 5 outcomes.

  §24.6b's linked-API helper is deliberately absent: PHP runs on a server, which
  has no authenticator, and rule 2 forbids emulating one in software.

- CONTRACT.md §25 — account lifecycle and MFA enrolment (`Axiam\Sdk\Account`):
  voluntary and forced TOTP enrolment, email verification, and the
  password-reset triple including the `reset/context` call a tenant with §23
  enabled requires before a new password can be built.

- CONTRACT.md §26 — Pushed Authorization Requests, RFC 9126 (`oidcPar`,
  `PushedAuthorizationRequest`). Required for a FAPI 2.0 client, which cannot
  authorize any other way (§21.1).

- `examples/webauthn_passkeys.php`, `examples/account_lifecycle.php` and
  `examples/par_login.php`.

- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `loginOpaque()`,
  `opaqueEnrollment()` and `opaqueAvailable()` on `AxiamClient`, plus the new
  `Axiam\Sdk\Opaque` namespace.

- `examples/opaque_login.php`.

- `ext-ffi` in `suggest`. It binds `libaxiam_opaque_ffi`; a consumer whose tenant
  does not use OPAQUE needs neither.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#43)

- Give every new public member a docblock

- Give the fake login response the user.id a 200 requires

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- **§23.4 rule 7, contract 1.29 — a failed `KE2` is no longer always final.**
  `login/start` now answers with an optional `mode` field carrying the tenant's
  `opaque_mode` (`"optional"` or `"required"`; a disabled tenant still answers
  `404`), and it is the only thing that decides what `loginOpaque()` does when
  the envelope does not open. `KE3` is still never sent. Under `"optional"` the
  call now retries over `login()` with the same credentials and returns that
  call's outcome — its success, or its error. Under `"required"`, and for a
  response carrying no `mode` at all (a server older than the field), the
  failure is an `AuthError` with no retry, exactly as before. An unrecognised
  value fails closed.

  Without the `optional` branch, enabling `optional` was indistinguishable from
  enabling `required` with nobody enrolled: every account has no registration
  record the moment an operator turns OPAQUE on and acquires one only when its
  password is next set, so treating the failed exchange as final locked out
  every user of a tenant mid-migration.

  `mode` is **not** downgrade protection and the new `Axiam\Sdk\Opaque\OpaqueMode`
  says so — a hostile server that wanted the plaintext could answer `404` and
  get the fallback whatever it put here. `required` is what closes that,
  server-side, by refusing `/auth/login` before examining any credential.

- Re-vendored `CONTRACT.md` at contract **1.29** and `openapi.json` at
  **1.0.0-alpha40**.

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- **Conformance statement now names §17 and §19.** The opt-in decision memo
  (`decisionMemoTtlMs`) and the telemetry hooks (`telemetryHook`) both landed with
  contract 1.8, are exercised by the D5 conformance suite, and ship a worked
  `examples/telemetry_hook.php`; the headline statement had never been widened to
  say so.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- `LoginResult` gained `$mfaSetupRequired` and `$setupToken` for §25.2 rule 1's
  third login outcome. Both default, so every existing construction still works
  and reads `false`. Callers that branch only on `$mfaRequired` should still add
  the new branch — a tenant that turns on required MFA will start returning it,
  and ignoring it reports a successful login that has no session.

- `login()` now reads the response body before mapping a non-2xx status, so the
  §25.2 rule 1 discriminant is reachable. An ordinary `403` still maps through
  `ErrorMapper` exactly as before.

- `OidcConfiguration` gained `$pushed_authorization_request_endpoint`, defaulted
  to `null` and parsed from discovery.

- Re-vendored `CONTRACT.md` and `openapi.json` at contract 1.28.

- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so the client half is an FFI binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam release page rather than as a
  Composer package. Put it on the system library path or set
  `AXIAM_OPAQUE_LIBRARY`.

- **PHP is now conditional on one thing rather than two, and the one that went
  away was the bad one.** The SRP client needed a bignum extension *and* a tenant
  configured for `pbkdf2_sha256`, because no PHP runtime offers Argon2id with a
  caller-supplied 32-byte salt — AXIAM's default KDF was, for PHP, unreachable,
  and the advice was to weaken the tenant's configuration for PHP's benefit. The
  key stretching now happens inside the shared library, so a `true` from
  `opaqueAvailable()` means every tenant works, default included.

- **BREAKING** — `opaqueEnrollment()` performs I/O, where `srpEnrollment()` did
  not: OPAQUE's envelope is sealed under the server's oblivious PRF, so there is
  no offline computation that produces a valid record. It also drops the
  `$identity`, `$group` and `$params` arguments — a record binds to a credential
  identifier the server chooses, and the key-stretching parameters are the
  server's. As a consequence, **renaming a user no longer invalidates their
  credential**.

- Failure taxonomy for the OPAQUE path: a tenant with OPAQUE disabled, an absent
  `ext-ffi` or library, and a key-stretching function this build cannot perform
  are all `NetworkError` (a caller can fall back, or an operator can act);
  everything else is `AuthError` (§23.4 rule 7 — see the contract 1.29 entry
  above for the one `mode` under which the SDK itself retries over `login()`).

- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

### Removed

- **BREAKING** — SRP-6a. `loginSrp()`, `srpEnrollment()`, `srpAvailable()`, the
  whole `Axiam\Sdk\Srp` namespace (both bignum backends), `srp-test-vectors.json`
  and `examples/srp_login.php` are all gone. AXIAM's server-side SRP endpoints are
  removed in the same release, so keeping the client would leave methods that only
  ever return 404.

- `ext-gmp` and `ext-bcmath` from `suggest`. They were there for SRP's modular
  exponentiation and nothing else in this SDK uses them.

### Fixed

- Let the PHPStan ignore match axiam_opaque_ksf_argon2id

- Make PHPStan level 6 pass on the FFI binding

## [1.0.0-alpha31] - 2026-08-20
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client, conditional on a bignum extension (CONTRACT §23) (#41)

## [1.0.0-alpha28] - 2026-08-19
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#40)

## [1.0.0-alpha27] - 2026-08-17

### Added

- §22.14 declarative reactor handler binding — ReactorHandlers
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor openapi.json for the SCIM provisioning-token endpoints
- Re-vendor CONTRACT.md 1.22 from the server repo

## [1.0.0-alpha25] - 2026-08-16

### Added

- Ship the §22 reactor runtime — reactorServe (R2.5)
- Extend §10.1 rule 9 for DPoP and implement §21.7.2 (#33)
- SubjectTokenType is required, and moves second (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §20.3 — emit a UMA challenge from the §11 enforcer (#27)
- §20 UMA 2.0 — Protection API and ticket grant (#26)
- §16 retry, §17 memo, §18 close(), §19 telemetry + config_clamped (D5) (#24)
- Device grant, token exchange, logout helpers; contract re-sync (D6) (#23)
- **CONTRACT.md §22 — Reactors, the AMQP extension actors (contract 1.18/1.19; remediation
  R2.5).**

  New `Axiam\Sdk\Reactor\ReactorServer::reactorServe()` — §22.10's `reactor_serve`, spelled
  `reactorServe` by that subsection's per-language table. It consumes the **server-declared**
  queue, verifies every delivery, dispatches to a handler, signs and publishes the reply, and
  returns cleanly on shutdown.

  §8's HMAC now runs in **both directions** on one exchange — the server signs the event, the
  reactor signs the reply with the same tenant subkey — with one canonicalization difference
  that costs a day if it is not stated: `hmac_signature` is serialized as **`null`** inside a
  reactor body rather than omitted as it is in §8's own two message types. The §22.13 vectors
  ship beside the §8 vectors under the same master key, tenant and derived subkey;
  `tests/Fixtures/reactor_v2_reference_vectors.json` is vendored and both directions are
  asserted byte-for-byte against `canonical_signed_json`, including the omission of
  `reason`/`patch` when absent and of `require_mfa` when false.

  Three PHP-specific canonicalization traps are handled once, in `ReactorProtocol`, and
  tested rather than commented: `json_encode()` escapes slashes and non-ASCII where
  `serde_json` escapes neither; a body decoded into an associative array turns an empty
  `payload` object into `[]`, so reactor bodies are decoded into `stdClass`; and a patch is
  key-sorted with `SORT_STRING` and written through an object, because the server's
  `BTreeMap` emits byte-ordered keys while a PHP array emits insertion order and would
  serialize numeric-looking keys as a JSON array.

  Three rules are structural rather than documented. `ReactorAnswer::allow()` and
  `allowWithStepUp()` take no patch, so `allow` + `patch` cannot be spelled. `ReactorTransport`
  has no declare or bind method, so §22.1's "actors consume, they never declare topology" has
  no seam to leak through — a reactor that could bind could bind itself to another tenant's
  routing key. And a handler that throws publishes **nothing**: no synthesized `allow`,
  because that would override the operator's `fail_closed` from inside the library.

  A mutation is sent **unfiltered** (§22.4 rule 1) — one forbidden key rejects the whole patch
  server-side, and dropping the offender would leave the author believing a field was set when
  it was dropped.

  §22.7's hot-path exclusion is enforced with a test rather than a comment: the three hot-path
  decision operations appear in no constant, no list and no doc example under `src/Reactor/`
  or `examples/reactor/`, asserted by a source scan.

  Also new: `ReactorEvents::all()` and `ReactorEvents::defaultFailurePolicy()` (the §22.5
  registry and §22.8's strictest-wins composition, which an SDK MUST NOT reduce to "take the
  first event's default"), `ReactorEvents::queueName()`/`routingKey()`,
  `AmqpLibReactorTransport::connect()` (§8b: `amqps://` only, optional CA bundle, no
  verification-skip switch), and a `ReactorTelemetryEvent` (§19) whose fields are all fixed
  readonly scalars so no variant can carry a secret. The tenant AMQP subkey is typed
  `Sensitive` at the constructor rather than by convention (§22.12). New example:
  `examples/reactor/reactor.php`.

  **One documented deviation from the Go/Java runtimes, and it is pre-existing SDK policy
  rather than a §22 decision:** there is no in-process reconnect loop. `php-amqplib` has no
  built-in reconnection, so as with this SDK's §8 consumer the serve loop returns when the
  broker session ends and a process supervisor restarts the worker. §22.10's four normative
  rules on the helper are all implemented; reconnect appears only in that subsection's
  descriptive prose.

  Not breaking: nothing existing moved, and `Axiam\Sdk\Amqp\Consumer` is untouched.
- **CONTRACT.md §10.1 rule 9 extended for DPoP, and §21.7.2 proof verification
  implemented (contract 1.16/1.17).**

  `JwksVerifier::verifyTokenBinding()` applies the full ten-row rule against a
  certificate thumbprint, a verified DPoP key thumbprint, or **both**. A `cnf`
  naming both methods is a **conjunction** — satisfying only the more convenient
  one is not compliance — and a `cnf` naming nothing this SDK can check (including
  an *empty* one, which is how proto3 delivers an empty `CnfClaim`) is refused
  rather than read as unbound. `verifyCertificateBinding()` remains for
  certificate-only transports and now **refuses** a DPoP-bound or both-bound token
  rather than ignoring the half it cannot check.

  New `DpopVerifier` implements all ten §21.7.2 checks and returns the proof key's
  RFC 7638 thumbprint, so a value passed to `PresentedProofs` could only have come
  from a proof that verified. `InMemoryJtiStore` covers check 8; the `JtiStore`
  argument is required, not optional, because there is no safe default that skips
  replay tracking. **On PHP-FPM the in-memory store prevents no replay at all** —
  it does not survive the response — so its docblock points at Redis or a unique
  index instead.

  PS256 arrives via `firebase/php-jwt` delegating to `phpseclib`, since PHP's own
  `openssl_verify()` has no PSS padding; phpseclib is already in the dependency
  graph, and a PS256 proof fails closed if it is ever absent.

  Not a breaking change: an unbound token is still accepted with no certificate and
  no proof, asserted directly by the first test in the new group.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `JwksVerifier::verifyCertificateBinding(array $claims, ?string $presentedThumbprint): bool`
    — the rule. Returns `bool` rather than throwing, matching `verify()`: this class never
    throws on attacker input.
  - `JwksVerifier::certificateThumbprintS256(string $der): string` — RFC 8705 §3.1
    `x5t#S256`: base64url, **unpadded**, SHA-256 over the DER certificate.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate.

  `verify()` deliberately does **not** apply rule 9: it has no transport to ask for a peer
  certificate. Under PHP-FPM behind an mTLS terminator the thumbprint typically comes from
  `$_SERVER['SSL_CLIENT_CERT']` — and only where that variable is set by a proxy **you**
  control, never from a caller-settable request header.

  A `cnf` naming an unimplemented method is **rejected**, never read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `tokenExchange()` can now exchange a token minted
  by a trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token scoped to
  what the resolved AXIAM user may actually do. No new operation: the same method, plus a
  `$subjectTokenType` parameter and the new `OidcClient::JWT_TOKEN_TYPE` constant alongside the
  existing `ACCESS_TOKEN_TYPE`.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and
  a wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted
  by a test. (This shipped optional and last in the signature; contract 1.13 made it required
  and moved it second — see *Changed* above.)

  Also asserted: an `$actorToken` alongside an external subject token surfaces
  `invalid_request` with no retry and no request rewriting; a refused refresh or ID token type
  is never retried as a different type; the one normative description — `the subject token's
  issuer is not configured for token exchange`, meaning *fix the AXIAM trust config* rather than
  *fix your token* — reaches the caller intact; and nothing re-exchanges an exchanged token,
  which both server paths refuse because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.10 → 1.12
  plus §15.7), which also brings contract 1.11's lifted §12.6 deferral, contract 1.12's
  `/oauth2/*` error rows dispatching on the `error` field at any status, and the
  `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§20.3 challenge emission from the §11 enforcer.** `AccessEnforcer`'s new third
  constructor argument takes a `UmaChallenger` (realm, `as_uri`, PAT, client); with one, a
  `#[RequireAccess]` denial mints a permission ticket for the action that was refused and
  returns it as `WWW-Authenticate: UMA` alongside the unchanged 403 body. Because both
  framework bridges delegate every §11 decision to that one enforcer, configuring it once
  covers Laravel and Symfony alike.

  It is **opt-in** because emitting a challenge means minting a credential: an enforcer that
  did it by default would turn every unauthorized request into a Protection API call, which
  is a denial-of-service amplifier pointed at your own authorization server. An allow mints
  nothing. And a **minting failure is not an escalation** — an expired PAT or an unreachable
  Protection API still yields the plain 403, never a 503 and never an allow. Both are
  asserted by counting Protection API requests. The requested scope is the AXIAM *action*,
  so the ticket asks for exactly the authority just refused and the engine's deny rules keep
  applying to whatever RPT comes back.

  Paired with the new `examples/uma_resource_server.php` and `examples/uma_client.php`,
  which run both halves — including the trust decision §20.3 keeps in the caller's hands
  rather than auto-exchanging against whatever host a 403 named.

- **§20 UMA 2.0 — Protection API and ticket grant.** Nine methods on `AxiamClient`:
  `umaRegisterResource`, `umaReadResource`, `umaUpdateResource`, `umaDeleteResource`,
  `umaListResources`, `umaRequestTicket`, `umaExchangeTicket`, and the two local
  challenge helpers `umaParseChallenge` / `umaChallengeHeader`. New value objects
  `ResourceSet`, `RequestedPermission`, `RptPermission`, `RequestingPartyToken` and
  `UmaChallenge` under `Axiam\Sdk\Oidc`.

  The load-bearing rules, all asserted in `tests/OidcUmaTest.php`:

  - **`umaExchangeTicket` is never retried** (§20.2 rule 6) — not on `5xx`, not on a
    timeout, not on `invalid_grant`. This is the one documented exception to §16, and a
    security rule rather than a performance one: the ticket is consumed *before* the
    exchange is evaluated, so a retry is a second redemption — the concurrency case whose
    measured residual `ilpanich/axiam#302` records.
  - **`umaParseChallenge` performs no exchange** (§20.3). The `as_uri` names an
    authorization server the caller has not chosen to trust.
  - **The RPT is never adopted** as this client's credentials (§20.2 rule 4), and carries
    no refresh token (rule 5) — `RequestingPartyToken` has nowhere to put one.
  - **`umaUpdateResource` replaces the scope list rather than merging it** (§20.2 rule 8);
    there is no read-modify-write, so omitting a scope removes it.

- **§16 bounded read-only retry policy** (`src/Core/RetryPolicy.php`), wired into
  `checkAccessDecision`: 3 attempts, 200 ms base, 5 s cap, **full jitter** over `[0, backoff]`,
  `Retry-After` honored as a floor. This SDK had no §16 policy before — `OidcClient`'s
  `for ($attempt...)` loop coordinates concurrent refreshes and is a different mechanism — so
  §11.2 rule 5's requirement had gone unmet since it was written.
- **§18 `AxiamClient::close()`** — idempotent, clears the memo, and use-after-close throws
  `NetworkError` rather than silently reconnecting. It does **not** log out and never reaches
  the network: the server-side session outlives the client object.
- **§19 telemetry hooks** — `telemetryHook:` on the constructor, plus the closed event
  hierarchy (`RequestStartEvent`, `RequestEndEvent`, `RetryEvent`, `RefreshEvent`,
  `ConfigClampedEvent`). A throwing hook cannot fail the operation that fired it, and no event
  payload can carry a token. One request pair per *attempt*.
- **§17 decision memo — opt-in, off by default** — `decisionMemoTtlMs:`, clamped to 5 s.
  Allows and denies memoized identically, failures never memoized, cleared on any credential
  change. **Reads-your-own-writes is not guaranteed.**
- **§19.2 rule 6 `ConfigClampedEvent`** — the clamped memo TTL is now reported at construction
  rather than applied silently. Nothing is emitted for a value already within its limit.
- `retryEnabled:` (§16.6), default `true`.
- `NetworkError::$retryAfterMs`, a parsed duration rather than the raw header text, so the
  sanitization discipline that class enforces is untouched. Both RFC 7231 forms parse.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Add a codegen drift gate for the committed gRPC stubs (D-03)
- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#35)
- R5.7 — §9 refresh-result sharing under concurrency (F-06), AuthError parameter order (F-18), §12.3 rule 3 invariant (F-14) (#34)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#32)
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **`AuthError::__construct()` parameter order corrected — `$reason` moves from second to
  last (conformance-review F-18, remediation R5.7).**

  New signature: `__construct(string $message, ?\Throwable $previous = null, ?string
  $reason = null)`. Previously `$reason` sat second, ahead of `$previous`.

  **This is a source-level break, and calling it non-breaking would be wrong.** Any code
  that wrote `new AuthError($message, 'token_expired')` positionally must now write
  `new AuthError($message, reason: 'token_expired')`; from `1.0.0-alpha19` up to this
  release that positional form was the documented one. It is being changed rather than
  kept because the alternative is worse and permanent: before §12, `AuthError` had no
  constructor of its own and inherited `RuntimeException`'s, so second-position meant the
  cause for the class's whole prior life, and `new AuthError($msg, $previous)` — the shape
  this SDK's own `NetworkError` still uses — silently became a `TypeError`. Fixing the
  order now, at `1.0.0-alpha*`, costs one mechanical edit per call site; leaving it costs
  a permanently surprising constructor. Six call sites inside this SDK were updated
  (`JwksVerifier`, `IdTokenValidator`); `AuthErrorParameterOrderTest` locks the order so a
  future additive parameter is appended rather than inserted.

  `getReason()`, `getPrevious()`, `getMessage()`, the class hierarchy, and
  `OAuthProtocolError` are all unchanged, so every `catch (AuthError $e)` block and every
  reader of these accessors is unaffected.

- **The §12.3 rule 3 invariant is now named at the transport seam** (conformance-review
  F-14, remediation R5.7). A 401 from `/oauth2/*` stays out of the §9 refresh guard
  because no 401→refresh interceptor sits on the transport §12 uses — an invariant kept
  by *absence*, which nothing in the type system re-checks. `AxiamClient`'s OIDC seam now
  spells out the two edits that would silently break it (pushing `RefreshMiddleware` onto
  `$plainStack`; handing `OidcEngine` the `$authzHttp` client) and points at the two
  regression tests that guard it. Those tests previously inferred "no refresh happened"
  from a `MockHandler` "queue is empty" error; they now assert zero
  `/api/v1/auth/refresh` calls against the transaction log directly. No behaviour change.
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `tokenExchange`'s `$subjectTokenType` is now required, and moves
  from last to second** in the signature.

  It shipped optional and last — last precisely so existing positional callers were unaffected.
  That satisfied §15.7's "never inspect the subject token" while leaving the rule it serves
  unenforced: an optional parameter with a default *is* a default the SDK applies whenever the
  caller says nothing. §15.1 now makes it required.

  **Making it required breaks positional callers anyway, so it may as well sit where the
  contract puts it** — second, next to the `$subjectToken` it describes, matching the other ten
  SDKs. The reason for the old placement expired with the default.

  PHP refuses a call that omits it (`ArgumentCountError`, before any SDK code runs). The case
  the signature cannot catch is a **blank** string — the shape a config-driven caller produces
  — so that is refused client-side with no wire call, naming both constants. Both are asserted.

  **Migration** — pass it second, or by name:

  ```php
  $exchanged = $client->tokenExchange(
      subjectToken: $userToken,
      subjectTokenType: OidcClient::ACCESS_TOKEN_TYPE, // <- add this
      scopes: ['orders:read'],
  );
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only
  legal value when X4 landed.
- Re-vendored `CONTRACT.md` at **1.10** and `openapi.json` (the server's `/uma2/*` surface).
- `login`, `verifyMfa`, `refresh` and `logout` clear the decision memo (§17.1 rule 9) and
  reject after close (§18.1 rule 4).
- `AuthMiddleware` gained `CREDENTIAL_OVERRIDE_OPTION`, a per-request Guzzle option naming a
  bearer credential that is not the session's. The middleware overwrites `Authorization`
  unconditionally — it has to, so a request retried after a single-flight refresh is
  re-decorated with the fresh token — which left no way for a caller to say "use *this*
  credential". The Protection API needs exactly that, because §20.2 rule 1 forbids falling
  back to the session token when a PAT was asked for.

### Fixed

- §15.7 — Sensitive exposes via reveal(), not expose()
- Route checkAccess/can/batchCheck through the instrumented path (F3) (#25)
- **`oidcRefresh()`: a waiting caller no longer destroys the in-flight refresh it is
  waiting for (CONTRACT.md §9 rules 1/2, conformance-review F-06, remediation R5.7).**

  1.0.0-alpha19 taught `Session::refreshGuard()` to tell same-operation contention apart
  from cross-operation contention, so a second concurrent `oidcRefresh` stopped issuing
  its own token request. It then awaited the leader's outcome with
  `PromiseInterface::wait()` — which is not a wait at all. Guzzle's `wait()` *drives* a
  promise: it takes the underlying wait function, nulls it, and runs it. The leader had
  already consumed it, so the waiter's `wait()` found a pending promise with no wait
  function and **rejected the leader's promise** ("Cannot wait on a promise that has no
  internal wait function"). Every caller in the burst failed, and because the rejection
  ran the guard's clear-on-both-paths bookkeeping, the slot was freed while the leader's
  request was still on the wire — so the next caller started a second
  `POST /oauth2/token` with a refresh token the leader had already spent. Single-use
  rotation makes that a replay, not a retry.

  Waiters now use the new `RefreshGuard::join()`, which *observes* the shared promise
  (register a callback, drain Guzzle's task queue, yield to the scheduler) instead of
  driving it, and re-raises the leader's failure as `AuthError` for every waiter. Only
  the leader — the `ran === true` caller — calls `wait()`. Bounded per §9 rule 5:
  exhausting the wait raises `AuthError` rather than returning a stale token set.

  Reachable only on a concurrent runtime (Fibers, Swoole, RoadRunner); vanilla
  synchronous PHP has no second caller. Additive and non-breaking — no public signature
  changed.

- **§9's per-operation burst test now exists for `oidcRefresh`** (`OidcRefreshBurstTest`):
  five concurrent callers, each in its own `Fiber`, against a transport that suspends the
  caller mid-request, asserting exactly **one** `/oauth2/token` wire call and that all
  five receive that one call's access token — plus the failure half of rule 2 (one failed
  call, five `AuthError`s, still one wire call). It fails against the previous release.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Add AxiamWebhooks::verify signature verifier (CONTRACT §13, T-145)
- Add the `axiam.expected_issuer` / `AXIAM_EXPECTED_ISSUER` and
  `axiam.expected_audience` / `AXIAM_EXPECTED_AUDIENCE` configuration (plus the
  corresponding `AxiamClient` and `JwksVerifier` constructor parameters) — the
  CONTRACT.md §10.1 rule 5/rule 6 checks. Both are **conditional and default to unset**:
  with no expectation configured no check is performed at all, and once configured a
  mismatching — or absent — claim is rejected. No issuer or audience is hardcoded
  anywhere in this SDK; an app guarding a user-facing resource server should generally
  expect `axiam:user`. `aud` honours both RFC 7519 shapes (single string, array).
- Add `JwksVerifier::CLOCK_SKEW_LEEWAY_SECONDS` — the named, bounded 60-second
  clock-skew constant applied to the `exp`/`nbf` checks (§10.1 rule 7). It is a class
  constant and is deliberately not operator-configurable.
- Add the complete §10.1 required negative-test set
  (`tests/Contract101LocalVerificationTest.php`): expired; no `exp`; non-numeric `exp`;
  numeric-*string* `exp`; null `exp`; future `nbf`; different tenant; no `tenant_id`; no
  configured tenant; `alg: none`; a real HS256-signed token bearing an EdDSA key id;
  issuer and audience mismatch and absent-claim cases; and a case proving a global
  `JWT::$leeway` cannot widen this SDK's window.
- **Webhook signature verification (CONTRACT §13, T-145).** New
  `Axiam\Sdk\Webhook\AxiamWebhooks::verify()` validates the `X-Axiam-Signature` header
  AXIAM attaches to every webhook delivery: HMAC-SHA256 over `<timestamp>.<raw_body>`,
  compared in constant time (`hash_equals`) on the decoded bytes, with a two-sided
  freshness window defaulting to 300 seconds and an injectable clock for testing.
  Multiple `v1` values are accepted so secret rotation does not drop deliveries; a header
  carrying no `v1` is always a failure rather than a silent pass. Returns a
  `WebhookEvent`, or throws `WebhookVerificationException` whose message never contains
  the secret or the expected signature. Callers MUST pass the raw request body — see the
  README for the re-serialization caveat.
- `CONTRACT.md` §13 vendored; conformance statement updated to §1–§13.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Device (mTLS) tokens now carry aud=axiam:m2m (#22)
- Service accounts can use login_client_credentials (#21)
- Bump coverallsapp/github-action from 2.3.6 to 2.3.8
- Re-sync the vendored `CONTRACT.md` with the new normative §10.1.

### Fixed

- SEC-085 — request guards must not substitute the client's own session (#20)
- Enforce the full CONTRACT §10.1 local-verification set
- **Slug-vs-UUID tenant comparand now diagnoses itself.** AXIAM access tokens carry the
  tenant **UUID** in `tenant_id`, but this SDK's client is configured with a tenant
  **slug**. A guard handed that slug rejects 100% of traffic — fail-closed and safe, but
  it presents as "every token is invalid" with nothing pointing at the cause.
  `JwksVerifier` now emits a single `E_USER_WARNING` naming the real problem. It fires
  **once per process**, only when the configured value is not UUID-shaped while the claim
  is, and strictly *after* the rejection is decided — so it cannot be used as a log-flood
  lever and does not alter the verification outcome in any way. A genuine cross-tenant
  rejection (UUID vs UUID) stays silent.

- **BREAKING (acceptance tightened).** Align local token verification with the new
  normative CONTRACT.md §10.1 "minimum local-verification set". Three defects:
  - **`exp` is now REQUIRED.** `JwksVerifier::verify()` delegated expiry entirely to
    `firebase/php-jwt`, whose gate is `isset($payload->exp) && (…)` — so a token
    carrying **no** `exp` at all sailed straight through and was accepted as a
    *permanent credential*. That is the `SEC-080` defect verbatim: "the claim was
    missing so there was nothing to check". A quoted numeric `exp` (`"1700000000"`) was
    also accepted, because the library's guard is `is_numeric()`, which passes numeric
    strings; a JSON string is not an RFC 7519 NumericDate and is now rejected rather
    than coerced.
  - **The `X-Tenant-ID` request header could OVERRIDE the configured tenant.** Both the
    Laravel middleware and the Symfony subscriber computed
    `$tenantId = $request->headers->get('X-Tenant-ID') ?: $this->tenant` and verified
    the token against *that*. Because the header is attacker-controlled, presenting a
    token for tenant B alongside `X-Tenant-ID: B` compared the token against itself —
    a vacuous check that admitted any tenant's token to an app configured for a
    different one. §10.1 rule 4 requires the assertion be made against the **configured**
    tenant. The header now only *narrows*: when present it must agree with the verified
    claim, and it can never select which tenant is expected.
  - **Clock skew was not bounded.** `firebase/php-jwt`'s `JWT::$leeway` is a public
    mutable static any code in the process can set to an unbounded value, which §10.1
    rule 7 forbids. Verification now pins it to this SDK's own named constant for the
    duration of every decode, and applies that same constant in its own `exp`/`nbf`
    checks.

  Tokens minted by the AXIAM server are unaffected — they always carry `exp` and never
  a future `nbf`. A guard fed tokens from **another signer sharing the organization-wide
  JWKS**, or an application relying on `X-Tenant-ID` to serve multiple tenants from one
  configured client, may start rejecting what it previously accepted. That is the intent.

### Security

- **BREAKING (authentication bypass fixed) — `SEC-085`.** The Laravel middleware and the
  Symfony subscriber verified the inbound request with
  `AxiamClient::verifyLocallyOrFallback()`. That method is a *client-side* helper: when
  the supplied token fails verification it refreshes **this application's own session**
  and verifies **that** token instead, returning its claims. As a request guard it meant
  a caller presenting an **expired, foreign-tenant, unsigned or outright garbage** token
  was not rejected — it was admitted and authenticated as the application's own AXIAM
  principal, typically a **service account** more privileged than the end user whose
  request it replaced. Every downstream authorization decision then ran under that
  identity.

  Both guards now call the new `AxiamClient::verifyLocally()`, which applies the full
  §10.1 set to the caller's token and has **no fallback**. `verifyLocallyOrFallback()`
  remains for the SDK's own outbound calls, where refreshing the client's own token is
  the intended recovery, and now documents that it must never be used as a guard.

  This is codified upstream as **CONTRACT.md §10.1 rule 8** ("subject of the decision"):
  a guard decides on the caller's credential and no other. Requests that were previously
  admitted under the application's identity will now correctly receive `401`.

## [1.0.0-alpha23] - 2026-08-02
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- Add OIDC/SSO relying-party helpers (CONTRACT §12, contract 1.4)
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6
- Add regression coverage for CSRF-capture-after-login fix (1ee9776)
- Re-sync vendored CONTRACT.md to contract 1.5

### Fixed

- Capture the CSRF token after login/verifyMfa (H8 SDK bench)
- Share oidcRefresh's outcome across same-kind guard contention

## [1.0.0-alpha19] - 2026-07-27

### Fixed

- `oidcRefresh()`: a concurrent caller that finds the §9 single-flight guard already
  busy with ANOTHER `oidcRefresh` call now shares that leader's outcome instead of
  re-acquiring the guard and issuing its own token-endpoint request. AXIAM refresh
  tokens are single-use with rotation, so the previous behavior could replay an
  already-consumed refresh token and fail `invalid_grant` under Fiber/event-loop
  concurrency (cross-SDK conformance review F-06). `Session::refreshGuard()` gains an
  optional `kind` parameter (`Session::REFRESH_KIND_SESSION` /
  `Session::REFRESH_KIND_OIDC`) to tell same-operation contention (share the result)
  apart from cross-operation contention (wait and retry, unchanged). Additive,
  non-breaking.

### Added

- OIDC / SSO relying-party helpers (CONTRACT §12, contract 1.4): `oidcDiscover`,
  `oidcBegin`, `oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `introspect`,
  `revoke`, `ssoStart`, `ssoComplete` directly on `AxiamClient`.
  - New `Axiam\Sdk\Oidc\*` namespace: `OidcClient` (internal engine),
    `OidcConfiguration`, `AuthorizationRequest`, `OidcTokenSet`, `IntrospectionResult`,
    `SsoStartResult`, `SsoCompleteResult`, `Pkce` (RFC 7636 S256-only PKCE),
    `IdTokenValidator` (§12.4 issuer/audience/time/nonce checks),
    `OidcStateStoreInterface` + `MemoryOidcStateStore` (single-use, 10-minute TTL),
    `OidcLoginFlow` (the shared framework-agnostic "Login with AXIAM" begin/complete
    core).
  - `Axiam\Sdk\Core\OAuthProtocolError`: a new `AuthError` sub-type for RFC 6749
    `OAuth2ErrorResponse` bodies from `/oauth2/*` — existing `catch (AuthError $e)`
    blocks keep working unchanged.
  - `Axiam\Sdk\Auth\JwksVerifier::verifyIdTokenSignature()`: extends the existing §10
    JWKS verifier (never forked) with §12.4 rules 1–2 (algorithm pin + Ed25519
    signature, single re-fetch on an unknown `kid`) for ID tokens.
  - Laravel: `Route::axiamOidcLogin()` route macro + `OidcLoginController`/
    `OidcCallbackController` (optional, off by default).
  - Symfony: `OidcLoginController`/`OidcCallbackController` (optional, manually
    registered, off by default).
  - `AxiamClient` gains three new optional constructor parameters: `oidcClientId`,
    `oidcClientSecret`, `oidcTenantId`.

## [1.0.0-alpha18] - 2026-07-24
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Update guzzlehttp/guzzle requirement from ^7.13 to ^7.13 || ^8.0 (#10)
- Bump actions/checkout from 7.0.0 to 7.0.1 (#9)
- PHP SDK 88.3% → ~96.9% + add coverage gate (Phase B) (#12)

## [1.0.0-alpha16] - 2026-07-22

### Added

- Add gRPC-only getUserInfo operation (CONTRACT §1.1, contract 1.3)
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Import TestCase in the userinfo test's second namespace block
- Vendor CONTRACT 1.3 + userinfo.proto and regenerate gRPC message stubs

## [1.0.0-alpha15] - 2026-07-21
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Fixed

- Supply organization context for login/refresh (CONTRACT §5.1) (#8)

## [1.0.0-alpha11] - 2026-07-18
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- gRPC-only `getUserInfo()` operation (CONTRACT.md §1.1, adopting contract 1.3):
  `AxiamClient::getUserInfo()` invokes `axiam.v1.UserInfoService/GetUserInfo` — the
  low-latency counterpart of the server's REST `GET /oauth2/userinfo` — over the SDK's
  existing gRPC channel (via the `AuthzDispatcher`), carrying the same
  `authorization: Bearer` + `x-tenant-id` metadata as the gRPC `checkAccess` path. It
  returns a typed `Axiam\Sdk\Auth\UserInfo` value object (`sub`, `tenantId`, `orgId`, and
  the scope-gated optionals `?email` / `?preferredUsername`, present only when the token
  carries the `email` / `profile` scope). Unlike `checkAccess`/`can`/`batchCheck` it is
  **gRPC-only with no REST fallback** (§1.1.6): on a runtime without the `grpc` extension
  (or with `restOnly: true`) it raises `NetworkError`. It requires a prior successful
  `login()` — calling it with no token raises `AuthError` before any wire call (§1.1.3) —
  and a gRPC `UNAUTHENTICATED` response drives the shared single-flight refresh (§9) and
  retries the RPC once (§1.1.4). The new `proto/axiam/v1/userinfo.proto` message stubs are
  committed under `src/Grpc/Gen/`; the `UserInfoService` client
  (`src/Grpc/UserInfoGrpcClient.php`) is hand-written against `\Grpc\BaseStub`, mirroring
  `AuthzGrpcClient` (no `grpc_php_plugin` required).
- Client-certificate / mutual-TLS (mTLS) support (CONTRACT.md §6.1): two new optional
  `AxiamClient` constructor parameters, `clientCert` and `clientKey` (both PEM strings — the
  certificate chain and its private key). When supplied together the client presents that
  X.509 identity for mutual TLS on **both** transports — the REST Guzzle clients (`cert`/
  `ssl_key`) and any gRPC channel (`\Grpc\ChannelCredentials::createSsl(rootCerts, privateKey,
  certChain)`). The feature is opt-in and strictly additive: server verification is never
  relaxed (the strict-TLS `verify` policy is untouched). The two parameters are all-or-nothing
  and PEM-only — supplying exactly one, or a non-PEM value, throws `InvalidArgumentException`
  at construction. The private key is treated as secret material (§7): held behind `Sensitive`,
  materialized only into a `0600` temp file (removed when the client is destroyed), and never
  logged, displayed, or exposed via a getter. Conformance statement updated to note §6.1.
- The reactor runtime checks an event's MAC over the received bytes instead of serializing the
  decoded event again, so a genuine event holding, for example, U+2028, `1.0` or `1e-7` is no
  longer refused. It refuses a body over 1 MiB or nested more than 128 levels before parsing it,
  and settles a delivery whose processing throws instead of letting the exception leave the loop
  (CONTRACT §22.2, §22.3). The sample reactor denies an unknown `grantee_kind` (§22.5).
- The revocation feed (opt-in): its fetch has a 5 s timeout and follows no redirect, the held
  set ages out after the document's `ttl`, no second fetch starts while one runs, and three
  failures in a row are reported once to an optional logger (new fourth constructor argument)
  (CONTRACT §10.4 rule 2).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha9.

## [1.0.0-alpha2] - 2026-07-16

### Added

- Declarative per-endpoint authorization helpers (CONTRACT.md §11): `#[RequireAuth]`,
  `#[RequireAccess(action: ..., resourceParam: ...)]`, and `#[RequireRole(...)]` PHP 8
  attributes in `Axiam\Sdk\Attributes`, enforced by a shared `Axiam\Sdk\AccessEnforcer`
  used by both framework bridges — `Axiam\Sdk\Symfony\AxiamAccessAttributeListener`
  (a `kernel.controller` listener) and `Axiam\Sdk\Laravel\AxiamAccessMiddleware` (the
  `axiam.access` route-middleware alias, supporting both the attribute style and a
  string-param style, e.g. `->middleware('axiam.access:read')`). The resource UUID is
  resolved from a static literal, a route parameter, or a resolver callback; the check
  is always made for the request's authenticated user (`subject_id`), never the shared
  `AxiamClient`'s own session; a transport failure fails closed with `503`. Conformance
  statement updated to CONTRACT.md §1–§11.
- `AxiamClient::checkAccess()` (and the underlying `AuthzDispatcher`/`AuthzRestClient`)
  gained an additive, optional `subjectId` parameter so a caller can evaluate a check
  on behalf of a specific subject rather than the client's own session identity —
  existing call sites are unaffected (the parameter defaults to `null`, preserving prior
  behavior exactly).

## [1.0.0-alpha] - 2026-07-15

First alpha release of the official PHP client SDK for AXIAM. This is an early,
pre-production preview published to Packagist for evaluation and feedback — the
public API may still change before the beta and stable releases.

### Added

- REST client covering the AXIAM API surface (authentication, authorization
  checks, tenant/user/role/resource management).
- Strict TLS by default with no certificate-verification bypass surface.
- PSR-compliant, PHPStan level 6 clean, with a 100%-documented public API.
- Usage examples for the common authentication and authorization flows.

[1.0.0-alpha]: https://github.com/ilpanich/axiam-php-sdk/releases/tag/v1.0.0-alpha
