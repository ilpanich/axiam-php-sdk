<?php

declare(strict_types=1);

namespace Axiam\Sdk;

use Axiam\Sdk\Auth\DetachedSession;
use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Auth\RefreshGuard;
use Axiam\Sdk\Auth\SignIn;
use Axiam\Sdk\Auth\LoginResult;
use Axiam\Sdk\Auth\UserInfo;
use Axiam\Sdk\Account\MfaEnrollment;
use Axiam\Sdk\Account\PasswordResetConfirmation;
use Axiam\Sdk\Account\PasswordResetContext;
use Axiam\Sdk\Account\PasswordResetRequest;
use Axiam\Sdk\Account\FactorProof;
use Axiam\Sdk\Account\LinkProof;
use Axiam\Sdk\Account\MyProviderLinks;
use Axiam\Sdk\Account\ProviderLinkOffer;
use Axiam\Sdk\Account\ProviderLinkStepUp;
use Axiam\Sdk\Account\ProviderLinkResult;
use Axiam\Sdk\Account\ProviderLinkStart;
use Axiam\Sdk\Webauthn\WebauthnChallenge;
use Axiam\Sdk\Webauthn\WebauthnCredential;
use Axiam\Sdk\Webauthn\WebauthnLoginResult;
use Axiam\Sdk\Webauthn\WebauthnWorkspace;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\AxiamException;
use Axiam\Sdk\Core\ErrorMapper;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Oidc\AuthorizationRequest;
use Axiam\Sdk\Oidc\IntrospectionResult;
use Axiam\Sdk\Oidc\DeviceAuthorization;
use Axiam\Sdk\Oidc\ExchangedToken;
use Axiam\Sdk\Oidc\OidcClient as OidcEngine;
use Axiam\Sdk\Oidc\VerifiedLogoutToken;
use Axiam\Sdk\Oidc\OidcConfiguration;
use Axiam\Sdk\Oidc\OidcTokenSet;
use Axiam\Sdk\Oidc\ProviderNonce;
use Axiam\Sdk\Oidc\PushedAuthorizationRequest;
use Axiam\Sdk\Oidc\RequestedPermission;
use Axiam\Sdk\Oidc\RequestingPartyToken;
use Axiam\Sdk\Oidc\ResourceSet;
use Axiam\Sdk\Oidc\FederationProviderList;
use Axiam\Sdk\Oidc\SsoCompleteResult;
use Axiam\Sdk\Oidc\SsoStartResult;
use Axiam\Sdk\Oidc\UmaChallenge;
use Axiam\Sdk\Rest\AccessDecision;
use Axiam\Sdk\Rest\AuthMiddleware;
use Axiam\Sdk\Rest\AuthzRestClient;
use Axiam\Sdk\Rest\RefreshMiddleware;
use Axiam\Sdk\Rest\SessionBindingMiddleware;
use Axiam\Sdk\Rest\SingleDeliveryMiddleware;
use Axiam\Sdk\Opaque\KsfParams;
use Axiam\Sdk\Opaque\Opaque;
use Axiam\Sdk\Opaque\OpaqueEnrollment;
use Axiam\Sdk\Opaque\OpaqueMode;
use Axiam\Sdk\Tls\PostQuantumKex;
use Axiam\Sdk\Tls\PostQuantumKexAvailability;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\HandlerStack;
use Psr\Http\Message\ResponseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;

/**
 * The AXIAM PHP SDK's public REST entry point (CONTRACT.md §1–§9, SC#1).
 *
 * `tenant` is a REQUIRED, non-nullable-defaulted constructor parameter (D-13, §5) — there
 * is no overload or default that lets a caller omit it; AXIAM is multi-tenant and there is
 * no default tenant. `login($email, $password)` returns a typed {@see LoginResult}, never a
 * raw array/stdClass (D-09); a two-phase MFA flow is completed via {@see self::verifyMfa()}.
 * `checkAccess`/`can`/`batchCheck` delegate to {@see AuthzDispatcher} — this class never
 * hand-rolls REST/gRPC transport selection (D-03). {@see self::verifyLocallyOrFallback()} is
 * the seam the Laravel/Symfony framework bridges (a later plan) call: local {@see JwksVerifier}
 * verification first, falling back to the reactive single-flight refresh path (D-02, D-06).
 *
 * Composition, not reimplementation: this class wires together the already-built wave-2/3
 * pieces — {@see Session} (CookieJar + CSRF + single-flight refresh promise, D-06),
 * {@see AuthMiddleware}/{@see RefreshMiddleware} (the `HandlerStack` auth/refresh mechanism),
 * {@see JwksVerifier} (local JWKS verification), and {@see AuthzDispatcher}
 * (REST-default, gRPC-when-available authz, D-03) — it does not reimplement any of their
 * internal mechanisms.
 *
 * Two Guzzle clients share ONE {@see CookieJar} (§4):
 *  - `$plainHttp` carries ONLY {@see AuthMiddleware} (tenant/auth/CSRF header injection, no
 *    401-triggered refresh-and-retry). This is the client handed to {@see Session}'s own
 *    constructor for its internal `/api/v1/auth/refresh` POST (per {@see Session}'s own doc
 *    comment: the refresh call itself must never be able to recursively re-enter the
 *    single-flight guard), and is also used for `login()`/`verifyMfa()`/`logout()` — a failed
 *    login/logout attempt (401/403) must surface as its own clear error, not trigger an
 *    unrelated token-refresh attempt first.
 *  - `$authzHttp` carries BOTH {@see AuthMiddleware} and {@see RefreshMiddleware} — the full
 *    production stack — and is the client {@see AuthzRestClient} (and therefore
 *    {@see AuthzDispatcher}'s REST path) sends every authz request through, so a 401 on an
 *    authz call transparently triggers the shared single-flight refresh-and-retry-once (D-06).
 *
 * §6/D-12: the Guzzle `verify` option is ALWAYS `true` (strict TLS, system trust roots) unless
 * `$customCa` (a CA bundle FILE PATH) is supplied, in which case `verify` is set to that path —
 * the ONLY escape hatch. There is no code path in this class that sets `verify` to `false` or
 * any other TLS-bypass value.
 *
 * §6.1 (mTLS): supplying `$clientCert` + `$clientKey` (both PEM strings) makes this client
 * present an X.509 client identity for mutual TLS on BOTH transports — the REST Guzzle clients
 * (via `cert`/`ssl_key`) and any gRPC channel (via
 * `\Grpc\ChannelCredentials::createSsl(rootCerts, privateKey, certChain)`). This is strictly
 * ADDITIVE to §6: presenting a client certificate NEVER relaxes server verification — `verify`
 * is untouched by this code path (contract rule §6.1.2). The private key is secret (§7): it is
 * held behind {@see Sensitive}, written only to a `0600` temp file consumed by cURL, and never
 * appears in any debug/log/exception output. Both PEM strings must be supplied together;
 * supplying exactly one is a construction-time {@see \InvalidArgumentException}.
 *
 * §6.2 (post-quantum key exchange, contract 1.70): where libcurl's TLS backend is OpenSSL 3.5
 * or later, this client's own Guzzle clients carry `CURLOPT_SSL_EC_CURVES` so that every REST
 * handshake offers `X25519MLKEM768` first, with X25519, P-256 and P-384 behind it. Nothing
 * process-global is changed, and nothing fails where the group cannot be offered; see
 * {@see self::postQuantumKexAvailable()} and {@see PostQuantumKex}.
 *
 * §6.3 (TLS 1.3 minimum, contract 1.73): this client's own Guzzle clients carry Guzzle's
 * `crypto_method` option set to `STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT`, so a peer that offers
 * only TLS 1.2 or older fails the handshake (surfaced as {@see NetworkError}). There is no
 * option that lowers the floor. A caller-supplied `transportHandler` that is neither Guzzle's
 * cURL nor its stream handler owns its own TLS: the caller then answers for certificate and host
 * name verification and for the TLS 1.3 floor.
 */
final class AxiamClient
{
    /** RFC 4122 UUID, case-insensitive — CONTRACT.md §5.2 rule 1's client-side check. */
    private const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iD';

    /** CONTRACT.md §6.1 rules 6-10: the mTLS device login. */
    private const DEVICE_AUTH_PATH = '/api/v1/auth/device';

    private const LOGIN_PATH = '/api/v1/auth/login';
    private const MFA_VERIFY_PATH = '/api/v1/auth/mfa/verify';
    private const OPAQUE_REGISTER_START_PATH = '/api/v1/auth/opaque/register/start';
    private const OPAQUE_LOGIN_START_PATH = '/api/v1/auth/opaque/login/start';
    private const OPAQUE_LOGIN_FINISH_PATH = '/api/v1/auth/opaque/login/finish';

    private const REFRESH_PATH = '/api/v1/auth/refresh';
    private const LOGOUT_PATH = '/api/v1/auth/logout';

    private const WEBAUTHN_STEP_UP_START_PATH = '/api/v1/auth/webauthn/step-up/start';
    private const WEBAUTHN_REGISTER_START_PATH = '/api/v1/auth/webauthn/register/start';
    private const WEBAUTHN_REGISTER_FINISH_PATH = '/api/v1/auth/webauthn/register/finish';
    private const WEBAUTHN_AUTH_START_PATH = '/api/v1/auth/webauthn/authenticate/start';
    private const WEBAUTHN_AUTH_FINISH_PATH = '/api/v1/auth/webauthn/authenticate/finish';
    private const WEBAUTHN_DISCOVERABLE_START_PATH = '/api/v1/auth/webauthn/authenticate/discoverable/start';
    private const WEBAUTHN_DISCOVERABLE_FINISH_PATH = '/api/v1/auth/webauthn/authenticate/discoverable/finish';
    private const WEBAUTHN_SETUP_REGISTER_START_PATH = '/api/v1/auth/webauthn/setup/register/start';
    private const WEBAUTHN_SETUP_REGISTER_FINISH_PATH = '/api/v1/auth/webauthn/setup/register/finish';

    private const MFA_ENROLL_PATH = '/api/v1/auth/mfa/enroll';
    private const MFA_CONFIRM_PATH = '/api/v1/auth/mfa/confirm';
    private const FEDERATION_LINKS_PATH = '/api/v1/users/me/federation-links';
    private const LINK_OFFER_PATH = '/api/v1/auth/federation/link-offer';
    private const MFA_SETUP_ENROLL_PATH = '/api/v1/auth/mfa/setup/enroll';
    private const MFA_SETUP_CONFIRM_PATH = '/api/v1/auth/mfa/setup/confirm';
    private const VERIFY_EMAIL_PATH = '/api/v1/auth/verify-email';
    private const RESEND_VERIFICATION_PATH = '/api/v1/auth/resend-verification';
    private const RESEND_OWN_VERIFICATION_PATH = '/api/v1/users/me/resend-verification';
    private const RESET_PATH = '/api/v1/auth/reset';
    private const RESET_CONTEXT_PATH = '/api/v1/auth/reset/context';
    private const RESET_CONFIRM_PATH = '/api/v1/auth/reset/confirm';

    /** §17 decision memo. Disabled unless a TTL was configured. */
    private readonly \Axiam\Sdk\Core\DecisionMemo $decisionMemo;

    /** §19 telemetry dispatcher. Inert unless a hook was installed. */
    private readonly \Axiam\Sdk\Core\TelemetryDispatcher $telemetry;

    /** §18 shutdown flag, read on every operation. */
    private bool $closed = false;

    private readonly string $tenant;


    private readonly ?string $orgSlug;

    private readonly ?string $orgId;

    /**
     * The tenant UUID (`$oidcTenantId`), kept because `$tenant` above is a SLUG.
     * CONTRACT.md §27 routes substitute `{tenant_id}`, which is the UUID form — a slug
     * in that position is a 404 the caller cannot diagnose.
     */
    private readonly ?string $tenantUuid;

    /** §16.1 retry switch, forwarded to the §27 management transport. */
    private readonly bool $retryEnabled;

    /**
     * A transport that carries NOTHING of the session (CONTRACT.md §28.12.2 rule 3,
     * §32.7): no cookie jar, no {@see AuthMiddleware}, no {@see RefreshMiddleware}, and
     * redirects off. Same §6 TLS policy and §6.1 client identity as the other two. Used by
     * the RFC 7592 client-configuration operations and the SSF receiver, whose requests
     * carry their own bearer and must never carry this client's.
     */
    private readonly Client $bareHttp;

    /** CONTRACT.md §28.12 engine, built on {@see self::$bareHttp}. */
    private readonly \Axiam\Sdk\Oidc\ClientRegistrationClient $registrations;

    /** The configured AXIAM base URL, as given. */
    private readonly string $baseUrl;

    /** §27 management surface. Built on first use; see {@see self::management()}. */
    private ?\Axiam\Sdk\Management\ManagementApi $management = null;

    private readonly LoggerInterface $logger;

    private readonly Session $session;

    /** AuthMiddleware only — login/verifyMfa/logout, and Session's own internal refresh POST. */
    private readonly Client $plainHttp;

    /** AuthMiddleware + RefreshMiddleware — the full production stack; authz traffic. */
    private readonly Client $authzHttp;

    private readonly JwksVerifier $jwksVerifier;

    private readonly AuthzDispatcher $authzDispatcher;

    /** CONTRACT.md §12 OIDC/SSO relying-party engine — see {@see OidcEngine}'s own docblock. */
    private readonly OidcEngine $oidc;

    /**
     * §6.1: absolute path to the `0600` temp file holding the client-certificate chain PEM
     * that BOTH Guzzle clients present as `cert`, or `null` when mTLS is not configured.
     */
    private readonly ?string $clientCertFile;

    /**
     * §6.1/§7: absolute path to the `0600` temp file holding the client PRIVATE KEY PEM that
     * BOTH Guzzle clients present as `ssl_key`, or `null` when mTLS is not configured. The key
     * lives on disk only in this short-lived, owner-only-readable file (deleted in
     * {@see self::__destruct()}); it is never retained as a plaintext property.
     */
    private readonly ?string $clientKeyFile;

    /**
     * §6.2: whether this client's REST transport offers `X25519MLKEM768` — decided once, at
     * construction, from the cURL handler in use and its TLS backend.
     */
    private readonly bool $restOffersPostQuantumKex;

    /**
     * @param string $baseUrl The AXIAM server's base URL (e.g. `https://api.axiam.example`).
     * @param string $tenant The tenant slug — REQUIRED, no nullable default anywhere on this
     *        signature (D-13, §5). There is no default tenant; constructing this client
     *        without one is a compile-time (missing required argument) error, and an empty
     *        string is rejected at runtime as a backstop.
     * @param string|null $orgSlug Organization slug — mutually exclusive with `$orgId`. The
     *        real login/refresh handlers require an org identifier beyond CONTRACT.md §5's
     *        tenant-only minimum (mirrors the Python/C# sibling SDKs' `org_slug`/`org_id`
     *        constructor options).
     * @param string|null $orgId Organization UUID — mutually exclusive with `$orgSlug`.
     * @param string|null $customCa A CA bundle FILE PATH (PEM-encoded) — the ONLY TLS escape
     *        hatch (§6/D-12). Never pass a value here to disable TLS verification; there is no
     *        such option on this class.
     * @param string|null $clientCert §6.1 (mTLS): the client's X.509 identity certificate
     *        CHAIN as a PEM STRING (not a path). When supplied together with `$clientKey`, this
     *        client presents that certificate for mutual TLS on both the REST and gRPC
     *        transports. Purely additive — server verification is never relaxed (§6.1.2). Must
     *        be a PEM value; a non-PEM string is rejected at construction. `null` (default)
     *        leaves the default bearer-cookie behavior unchanged (§6.1.5).
     * @param string|null $clientKey §6.1/§7 (mTLS): the PEM STRING of the private key matching
     *        `$clientCert` (PKCS#8 or PKCS#1). Secret material — it is held behind
     *        {@see Sensitive} and never logged, displayed, or exposed via a getter. `$clientCert`
     *        and `$clientKey` are all-or-nothing: supplying exactly one throws
     *        {@see \InvalidArgumentException}.
     * @param LoggerInterface|null $logger Injectable logger (D-15: diagnostic-only — status
     *        codes and operation names, NEVER a token/credential value). Defaults to a silent
     *        {@see NullLogger}.
     * @param bool|null $restOnly Force REST-only authz transport. `null` (default) resolves to
     *        `true` when `$grpcTarget` is not supplied (there would be nothing to connect the
     *        gRPC transport to) and `false` otherwise — an explicit `true`/`false` always wins.
     *        REST authz ALWAYS works regardless of this setting (D-03).
     * @param int|null $cacheTtlSeconds {@see JwksVerifier}'s local JWKS TTL cache lifetime; when set it wins over an advertised `Cache-Control: max-age` and is clamped to 300 s. `null` (the default) means 300 s, or the response's `max-age` when it is smaller.
     * @param string|null $grpcTarget gRPC target host:port (e.g. `api.axiam.example:9443`),
     *        required only to actually use the gRPC authz transport.
     * @param callable|null $transportHandler Test-only seam (NOT part of the public API
     *        contract, trailing/optional so it never affects SC#1's "tenant is required"
     *        reflection check): a raw Guzzle handler (e.g. `GuzzleHttp\Handler\MockHandler`)
     *        used as the base handler for both internal `HandlerStack`s instead of Guzzle's
     *        default cURL/stream handler. Mirrors the C# sibling SDK's `CreateForTesting`
     *        internal seam, adapted to Guzzle's own documented
     *        `HandlerStack::create($mockHandler)` testing idiom
     *        (docs.guzzlephp.org/en/stable/testing.html) — never used by production code.
     * @param string|null $oidcClientId CONTRACT.md §12: the relying party's OAuth2
     *        `client_id`, used by every `oidc*`/`introspect`/`revoke` operation and
     *        matched against an ID token's `aud`/`azp` (§12.4 rule 4). Required only by
     *        callers that use the §12 OIDC/SSO helpers — omitting it leaves the §1–§11
     *        surface completely unaffected, and a §12 call without one raises
     *        {@see AuthError} before any wire call.
     * @param Sensitive|string|null $oidcClientSecret CONTRACT.md §12: the confidential
     *        client's `client_secret`, held behind {@see Sensitive} (§12.5). Omit for a
     *        public client — `introspect`/`loginClientCredentials` REQUIRE it
     *        (§12.1 note 4) and raise {@see AuthError} when it is absent; `oidcExchange`/
     *        `oidcRefresh` omit it from the form body entirely when absent, per §12.1's
     *        "MUST omit rather than send empty/null" rule.
     * @param string|null $oidcTenantId CONTRACT.md §12.3 rule 4: the tenant UUID used as
     *        the default `?tenant_id=` query parameter on `/oauth2/*` calls when a call
     *        does not supply one explicitly. `$tenant` above is a SLUG (§5's
     *        `X-Tenant-ID` header value) and is never accepted where the wire contract
     *        requires a UUID — a §12 call with neither this nor a per-call `tenantId`
     *        raises {@see AuthError} client-side, with no wire call.
     * @param string|null $expectedIssuer CONTRACT.md §10.1 rule 5: the `iss` value local
     *        token verification requires. CONDITIONAL and unset by default — `null` means
     *        no issuer check is performed at all; once supplied, a token whose `iss`
     *        differs (or which carries no `iss`) is rejected. There is no default value
     *        and no hardcoded AXIAM issuer anywhere in this SDK.
     * @param string|list<string>|null $expectedAudience CONTRACT.md §10.1 rule 6: the `aud`
     *        value, or values, local token verification accepts; blank values and empty lists
     *        count as not stated. No default (`axiam:user` suits signed-in users, `axiam:m2m`
     *        services). Contract 1.75: the framework guards refuse to be built, and the
     *        `verifyLocally*` calls refuse with {@see \Axiam\Sdk\Management\ValidationError},
     *        unless this or `$acceptAnyTenantAudience` is set, and not both. A client used
     *        without a guard needs neither.
     * @param string|null $actingTenant CONTRACT.md §5.2 rule 1 (contract 1.51): the
     *        construction-time form of the acting-tenant switch — the tenant UUID this
     *        client acts on from its very first request, sent as `X-Axiam-Tenant` on
     *        every `/api/v1` request while set. Meaningful only for an
     *        **organization-level** principal (§5.2); nothing is gated here — construction
     *        precedes the login that would reveal whether the principal really is one, and
     *        a service account never receives a login result at all — only the value's
     *        shape (a UUID) is checked. `null` (the default) sends no such header, byte-
     *        for-byte what every client sent before 1.51. Distinct from `$tenant` above
     *        (§5 rule 2's `X-Tenant-ID`, sent unconditionally and never read by the server
     *        as a tenant switch). See {@see self::actingTenant()} for the on-client form
     *        and its gating.
     * @param bool $acceptAnyTenantAudience Accept a token with any audience of this tenant
     *        (contract 1.75). Cannot be combined with `$expectedAudience`.
     * @param bool $acceptPermissionTokens Accept a UMA permission token (RPT) on the guards
     *        and `verifyLocally*` (CONTRACT.md §10.1 rule 14). Off by default.
     */
    public function __construct(
        string $baseUrl,
        string $tenant,
        ?string $orgSlug = null,
        ?string $orgId = null,
        ?string $customCa = null,
        ?string $clientCert = null,
        ?string $clientKey = null,
        ?LoggerInterface $logger = null,
        ?bool $restOnly = null,
        ?int $cacheTtlSeconds = null,
        ?string $grpcTarget = null,
        ?callable $transportHandler = null,
        ?string $oidcClientId = null,
        Sensitive|string|null $oidcClientSecret = null,
        ?string $oidcTenantId = null,
        ?string $expectedIssuer = null,
        string|array|null $expectedAudience = null,
        bool $retryEnabled = true,
        float $decisionMemoTtlMs = 0.0,
        ?callable $telemetryHook = null,
        ?string $actingTenant = null,
        bool $acceptAnyTenantAudience = false,
        bool $acceptPermissionTokens = false,
    ) {
        // §17.1 rule 1: off unless the caller asked for it. §19: inert unless a hook
        // was installed.
        $this->telemetry = new \Axiam\Sdk\Core\TelemetryDispatcher($telemetryHook);
        $this->decisionMemo = new \Axiam\Sdk\Core\DecisionMemo($decisionMemoTtlMs);
        // §19.2 rule 6: a clamped setting is reported, not swallowed. Emitted once,
        // here, because construction is the only moment an operator can act on it.
        $this->decisionMemo->reportClamp($decisionMemoTtlMs, $this->telemetry);

        if (trim($tenant) === '') {
            // D-13/§5 runtime backstop: PHP's type system alone cannot forbid an empty
            // string, only a missing argument. AXIAM is multi-tenant — there is no default
            // tenant, so a blank one is rejected exactly like an omitted one would be.
            //
            // §5.2.1 rule 2 widens that to whitespace: a slug of spaces is exactly as much
            // of a tenant, and reaches the wire the same way. Nothing can carry a blank
            // slug, so the server resolves nothing — and on /auth/opaque/login/start it
            // fails on the workspace *before* the tenant's OPAQUE mode is read, so the 404
            // that means "OPAQUE is not offered here" never arrives and this SDK has no
            // fallback to take. Sign-in then fails even against a tenant with OPAQUE
            // disabled, answered as "invalid credentials".
            throw new \InvalidArgumentException(
                'tenant is required and must not be blank — AXIAM is multi-tenant and there is no '
                . 'default tenant; to sign in an organization-level principal, name the '
                . 'organization\'s reserved tenant, whose slug is "organization" (CONTRACT.md §5, §5.2.1)'
            );
        }
        if ($orgSlug !== null && $orgId !== null) {
            throw new \InvalidArgumentException('orgSlug and orgId are mutually exclusive — supply at most one');
        }
        // §5.2.1 rule 2, the other slug. `null` stays fine — that is the organization
        // identifier being optional (§5.1), not blank.
        if ($orgSlug !== null && trim($orgSlug) === '') {
            throw new \InvalidArgumentException(
                'orgSlug must not be blank — omit it entirely, or name the organization (CONTRACT.md §5.1, §5.2.1)'
            );
        }
        // §5.2 rule 1: the server silently ignores an X-Axiam-Tenant value that does not
        // parse as a UUID and answers for the caller's OWN tenant instead — reporting
        // success about the wrong one. Refused client-side, with no wire call, before
        // anything else can go out. Nothing is gated here (construction precedes login);
        // see self::actingTenant() for the organization-level/reachable_tenant_ids gate.
        if ($actingTenant !== null) {
            self::assertUuidActingTenant($actingTenant);
        }
        // §6.1.1: PEM cert + PEM key are all-or-nothing. Presenting a half-configured client
        // identity is never valid, so reject exactly one at construction (clear, early error).
        if (($clientCert === null) !== ($clientKey === null)) {
            throw new \InvalidArgumentException(
                'clientCert and clientKey must be supplied together — mTLS needs both the certificate chain and its private key (CONTRACT.md §6.1)'
            );
        }

        // §6 (contract 1.77): https only, checked before anything is built or sent.
        \Axiam\Sdk\Core\UrlPolicy::requireConfigured($baseUrl, 'baseUrl');
        // A gRPC target is `host:port` (or `dns:///host:port`) and is always opened with TLS.
        // One written as a URL is held to the same rule, and reduced to its authority.
        if ($grpcTarget !== null && !str_starts_with($grpcTarget, 'dns:///')
            && ($grpcTarget === '' || str_contains($grpcTarget, '://') || str_starts_with($grpcTarget, '//'))
        ) {
            \Axiam\Sdk\Core\UrlPolicy::requireConfigured($grpcTarget, 'grpcTarget');
            $target = (array) parse_url($grpcTarget);
            $defaultPort = strcasecmp((string) ($target['scheme'] ?? ''), 'http') === 0 ? 80 : 443;
            $grpcTarget = ($target['host'] ?? '') . ':' . ($target['port'] ?? $defaultPort);
        }

        $this->tenant = $tenant;
        $this->orgSlug = $orgSlug;
        $this->orgId = $orgId;
        $this->tenantUuid = $oidcTenantId;
        $this->retryEnabled = $retryEnabled;
        $this->logger = $logger ?? new NullLogger();

        // §6.1/§7: hold the private key behind Sensitive so it can never leak via debug/log
        // output; the certificate chain is public material and needs no wrapping.
        $clientKeySensitive = $clientKey !== null ? new Sensitive($clientKey) : null;

        // §6.1.1: reject a non-PEM cert/key BEFORE any temp file is written, so a bad key can
        // never leave an orphaned cert temp file behind (a throwing constructor never runs
        // __destruct). §6.1: Guzzle/cURL consumes the client identity as FILES, so the
        // validated PEM strings are then materialized into short-lived `0600` temp files held
        // for this client's lifetime.
        if ($clientCert !== null && $clientKeySensitive !== null) {
            self::assertPem($clientCert, 'cert');
            self::assertPem($clientKeySensitive->reveal(), 'key');
            $this->clientCertFile = self::writeClientPemFile($clientCert);
            $this->clientKeyFile = self::writeClientPemFile($clientKeySensitive->reveal());
        } else {
            $this->clientCertFile = null;
            $this->clientKeyFile = null;
        }

        $cookieJar = new CookieJar();
        // §6/D-12: verify is ALWAYS true unless a customCa bundle PATH is supplied — never a
        // TLS-disable value. There is no other branch that can set `verify` to `false`.
        $verify = $customCa ?? true;

        $commonConfig = [
            'base_uri' => $baseUrl,
            'cookies' => $cookieJar, // §4: the ONE cookie jar every REST-facing client shares
            'verify' => $verify,
            // §6.3: TLS 1.3 is the floor on every handle THIS client creates — Guzzle maps it
            // to `CURLOPT_SSLVERSION` = `CURL_SSLVERSION_TLSv1_3` on cURL and to the stream
            // context's crypto method on its stream handler. Per client, never global, and
            // no constructor parameter lowers it.
            'crypto_method' => \STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
        ];
        // §6.1.4: apply the client identity to BOTH Guzzle clients alongside (never in place
        // of) `verify` — mutual TLS is additive to strict server verification (§6.1.2).
        if ($this->clientCertFile !== null && $this->clientKeyFile !== null) {
            $commonConfig['cert'] = $this->clientCertFile;
            $commonConfig['ssl_key'] = $this->clientKeyFile;
        }
        // §6.2 rules 1 and 3: offer X25519MLKEM768 first on the handles THIS client creates —
        // a per-request cURL option, never a global setting. Set only where the backend is
        // known to accept the group list (OpenSSL >= 3.5), so it can never fail a handshake;
        // elsewhere libcurl's default (classical) groups apply.
        $postQuantumCurl = self::handlerIsCurl($transportHandler) ? PostQuantumKex::curlOptions() : [];
        if ($postQuantumCurl !== []) {
            $commonConfig['curl'] = $postQuantumCurl;
        }
        $this->restOffersPostQuantumKex = $postQuantumCurl !== [];

        // $plainHttp: AuthMiddleware only, no RefreshMiddleware — handed to Session below for
        // its own refresh POST (so a 401 on the refresh call itself can never recursively
        // re-enter the single-flight guard) and used directly for login/verifyMfa/logout,
        // which must never trigger an unrelated token-refresh attempt on their own failures.
        $singleDelivery = new SingleDeliveryMiddleware(self::handlerIsCurl($transportHandler));
        $plainStack = HandlerStack::create($transportHandler);
        $plainStack->unshift($singleDelivery, 'axiam_single_delivery');
        $this->plainHttp = new Client($commonConfig + ['handler' => $plainStack]);

        // CONTRACT.md §28.12.2 rule 3 / §32.7: the session-free transport. Built from the
        // same TLS settings but WITHOUT the shared cookie jar, without any middleware, and
        // with redirects off, so a bearer handed to it can neither pick up the session's
        // credentials nor be carried to another host by a 3xx.
        $bareConfig = $commonConfig;
        unset($bareConfig['cookies']);
        $bareStack = HandlerStack::create($transportHandler);
        $bareStack->unshift($singleDelivery, 'axiam_single_delivery');
        $this->bareHttp = new Client($bareConfig + [
            'handler' => $bareStack,
            'cookies' => false,
            'allow_redirects' => false,
        ]);
        $this->baseUrl = $baseUrl;
        $this->registrations = new \Axiam\Sdk\Oidc\ClientRegistrationClient(
            $this->bareHttp,
            $baseUrl,
            $retryEnabled,
            $this->telemetry,
        );

        $this->session = new Session($baseUrl, $tenant, $this->plainHttp, $cookieJar);
        // §5.2 rule 1: the construction-time form. Already validated as a UUID above.
        $this->session->setActingTenant($actingTenant);

        // AuthMiddleware needs the Session instance it decorates requests for; pushed after
        // Session exists but before any request is actually sent (HandlerStack::resolve() is
        // lazy and cached on first send, so this ordering is safe).
        $plainStack->push(new AuthMiddleware($this->session), 'axiam_auth');
        $plainStack->unshift(new SessionBindingMiddleware($this->session), 'axiam_session');
        $this->session->onCredentialsChanged(function (): void {
            $this->onCredentialChange();
        });

        // $authzHttp: the full production stack (AuthMiddleware + RefreshMiddleware) — every
        // authz call transparently benefits from the shared single-flight refresh-on-401
        // (D-06), matching the plan's own prescribed push order.
        $authzStack = HandlerStack::create($transportHandler);
        //
        // ORDER (C163-18): `HandlerStack` runs the FIRST pushed middleware first on a request,
        // so Refresh is pushed first and Auth second. The replay Refresh issues after a 401
        // goes through the handler it wraps, which must include Auth, or it would re-send the
        // stale Authorization / X-CSRF-Token of the attempt that was just refused.
        $authzStack->push(new RefreshMiddleware($this->session), 'axiam_refresh');
        $authzStack->push(new AuthMiddleware($this->session), 'axiam_auth');
        $authzStack->unshift(new SessionBindingMiddleware($this->session), 'axiam_session');
        $authzStack->unshift($singleDelivery, 'axiam_single_delivery');
        $this->authzHttp = new Client($commonConfig + ['handler' => $authzStack]);

        $this->jwksVerifier = new JwksVerifier(
            $this->plainHttp,
            $baseUrl,
            $cacheTtlSeconds,
            // §10.1 rules 5/6 are CONDITIONAL — normalize '' to null so an empty config
            // value can never be mistaken for "expect the empty string".
            ($expectedIssuer ?? '') !== '' ? $expectedIssuer : null,
            $expectedAudience,
            telemetry: $this->telemetry,
            acceptAnyTenantAudience: $acceptAnyTenantAudience,
            acceptPermissionTokens: $acceptPermissionTokens,
            logger: $this->logger,
        );

        $resolvedRestOnly = $restOnly ?? ($grpcTarget === null);

        $this->authzDispatcher = new AuthzDispatcher(
            restClient: new AuthzRestClient(
                $this->authzHttp,
                $this->decisionMemo,
                $this->telemetry,
                $retryEnabled,
                actingTenantAccessor: fn (): ?string => $this->session->actingTenant(),
                sessionCheck: function (): \Closure {
                    $generation = $this->session->requestGeneration();

                    return fn () => $this->session->assertSameRequestGeneration($generation);
                },
            ),
            restOnly: $resolvedRestOnly,
            grpcTarget: $grpcTarget,
            tenantId: $tenant,
            tokenAccessor: fn (): ?string => $this->session->accessToken(),
            subjectIdAccessor: fn (): string => $this->currentSubjectId(),
            customCaPem: self::grpcRootCerts($customCa),
            clientCertPem: $clientCert,
            clientKey: $clientKeySensitive,
            // §1.1.4: getUserInfo's gRPC UNAUTHENTICATED retry drives the SAME single-flight
            // refresh guard (§9, D-06) the REST 401 path uses — never a second mechanism.
            refreshAccessor: function (): void {
                $this->session->refreshNow();
            },
            // CONTRACT.md §6.1 rule 11 / C-12 N4.5: never refreshed, on either transport —
            // the SAME check RefreshMiddleware makes for REST, so a device or adopted
            // client-credentials token's gRPC UNAUTHENTICATED never drives a refresh either.
            canRefreshAccessor: fn (): bool => $this->session->canRefresh(),
            sessionEpochAccessor: fn (): int => $this->session->credentialEpoch(),
        );

        // CONTRACT.md §12: built on $plainHttp (AuthMiddleware only, NEVER
        // RefreshMiddleware) so a 401 from /oauth2/introspect or /oauth2/revoke can
        // never reach the §9 single-flight refresh guard — there is structurally no
        // guard on this transport for it to enter (§12.3 rule 3/rule 4). Shares
        // $this->jwksVerifier (the SAME verifier the §10 middleware uses for AXIAM's
        // own access tokens) for ID-token signature verification, since AXIAM's OIDC
        // provider and its own auth server are the same origin with one JWKS to trust.
        //
        // ---------------------------------------------------------------------------
        // INVARIANT (name it, because nothing enforces it): §12.3 rule 3 holds here by
        // the ABSENCE of a 401→refresh interceptor on this transport, not by any check
        // anywhere that inspects the URL and opts /oauth2/* out. Nothing in OidcEngine,
        // AuthMiddleware or RefreshMiddleware would object if that absence ended.
        //
        // Two edits silently violate the rule, and neither fails to compile:
        //   1. pushing RefreshMiddleware (or any other retry-on-401 middleware) onto
        //      $plainStack — it is the SAME stack $this->plainHttp and Session's own
        //      refresh POST run on; or
        //   2. handing OidcEngine $this->authzHttp, or any future client built on
        //      $authzStack, instead of $plainHttp.
        // Either one turns an ordinary `invalid_client` from /oauth2/introspect into a
        // cookie-session refresh attempt — spending a single-use rotating refresh token
        // to "fix" a 401 that was never about the cookie session at all.
        //
        // Conformance-review F-14: five SDKs rely on this same structural invariant.
        // What guards it here is not the type system but two regression tests —
        // OidcTokenOpsTest::test401From{Introspect,Revoke}SurfacesAsOAuthProtocolError
        // AndNeverEntersRefreshGuard — which assert zero /api/v1/auth/refresh calls on
        // that path. If you deliberately change this wiring, expect them to fail, and
        // treat that failure as the contract speaking rather than as a stale test.
        // ---------------------------------------------------------------------------
        $this->oidc = new OidcEngine(
            http: $this->plainHttp,
            baseUrl: $baseUrl,
            session: $this->session,
            jwksVerifier: $this->jwksVerifier,
            clientId: $oidcClientId,
            clientSecret: $oidcClientSecret !== null && !($oidcClientSecret instanceof Sensitive)
                ? new Sensitive($oidcClientSecret)
                : $oidcClientSecret,
            // §12.3 rule 4: a tenant configured by UUID is the `tenant_id` of `/oauth2/*`
            // too, so a code exchange needs no second setting.
            tenantId: ($oidcTenantId ?? '') !== ''
                ? $oidcTenantId
                : (preg_match(self::UUID_RE, $tenant) === 1 ? $tenant : null),
            orgId: $orgId,
            orgSlug: $orgSlug,
            tenantSlugForSso: $tenant,
            // §6.1 is all-or-nothing: the guard above has already refused a
            // half-configured pair, so either half implies both.
            presentsClientCertificate: $clientCert !== null,
            retryEnabled: $retryEnabled,
            telemetry: $this->telemetry,
            expectedIssuer: ($expectedIssuer ?? '') !== '' ? $expectedIssuer : null,
        );
    }

    // ------------------------------------------------------------------
    // Acting tenant (CONTRACT.md §5.2 rule 1, contract 1.51)
    // ------------------------------------------------------------------

    /**
     * Switches this client to act on `$tenantId` — CONTRACT.md §5.2 rule 1 (contract
     * 1.51). Every subsequent `/api/v1` request this client makes carries
     * `X-Axiam-Tenant: $tenantId`, until {@see self::clearActingTenant()} is called or
     * another `actingTenant()` replaces it.
     *
     * Meaningful only for an **organization-level** principal; see the `$actingTenant`
     * constructor parameter for what the header does and does not reach (not
     * `X-Tenant-ID`, not a `{tenant_id}` management path, not gRPC — REST-only, §5.2
     * rule 1's own text).
     *
     * **Mutates this client and returns it** (`self`), unlike the reference
     * implementation's per-handle isolation (a new object sharing the session, leaving
     * the original untouched). §5.2 rule 1 requires only that the header be sendable
     * and clearable — it does not require handle isolation — and PHP's request
     * lifecycle has no concurrent tasks sharing one client the way a long-lived
     * process does, so the simpler, shared-state form is what this port ships. Two
     * concurrent PHP requests never share one `AxiamClient` instance in the first
     * place. Recorded here, in the README and in the CHANGELOG as a deliberate,
     * documented difference (C-12).
     *
     * @throws \Axiam\Sdk\Core\NetworkError if `$tenantId` is not a UUID. The server
     *         silently ignores an `X-Axiam-Tenant` value that does not parse and
     *         answers for the caller's own tenant instead — reporting success about
     *         the wrong tenant — so this is refused client-side, with no wire call.
     * @throws \Axiam\Sdk\Core\AuthzError when this client holds a login result (§5.2.2)
     *         that reported `organizationLevel: false` (an ordinary tenant principal is
     *         a principal of exactly one tenant, and the server answers `403` to
     *         anything else), or that reported `reachableTenantIds` not containing
     *         `$tenantId` (§5.2.3 rule 4). A client holding no such result — a service
     *         account from client credentials or the device login, an injected token,
     *         a session completed without a user object — has nothing to gate on: the
     *         header is sent as asked, and the server's `403` is the answer. An
     *         **organization-level service account** is a supported design, and the
     *         server honours the header for one on the same terms as for a user.
     */
    public function actingTenant(string $tenantId): self
    {
        self::assertUuidActingTenant($tenantId);
        $this->assertActingTenantReachable($tenantId);
        $this->session->setActingTenant($tenantId);

        return $this;
    }

    /**
     * Stops acting on another tenant: no further request sends `X-Axiam-Tenant`, and
     * this client acts on its own tenant again (CONTRACT.md §5.2 rule 1's "a way to
     * clear it").
     */
    public function clearActingTenant(): self
    {
        $this->session->setActingTenant(null);

        return $this;
    }

    /**
     * The tenant this client currently acts on, or `null` when it acts on its own
     * tenant.
     */
    public function actingTenantId(): ?string
    {
        return $this->session->actingTenant();
    }

    /**
     * CONTRACT.md §5.2 rule 1: refuses a non-UUID acting tenant client-side, with NO
     * wire call, at both the construction-time and on-client forms.
     */
    private static function assertUuidActingTenant(string $tenantId): void
    {
        if (preg_match(self::UUID_RE, $tenantId) !== 1) {
            throw NetworkError::fromMessage(sprintf(
                'actingTenant: "%s" is not a UUID. The server silently ignores an X-Axiam-Tenant '
                . 'value that does not parse and answers for the caller\'s own tenant instead, '
                . 'reporting success about the wrong tenant — so this is refused client-side, '
                . 'with no wire call (CONTRACT.md §5.2 rule 1).',
                $tenantId,
            ));
        }
    }

    /**
     * §5.2 rule 1's gate: when this client holds a login result that reported the
     * principal's reach, refuse client-side rather than offer what the server would
     * refuse. A client holding none has nothing to gate on.
     */
    private function assertActingTenantReachable(string $tenantId): void
    {
        $scope = $this->session->principalScope();
        if ($scope === null) {
            return;
        }
        if ($scope['organizationLevel'] !== true) {
            throw new \Axiam\Sdk\Core\AuthzError(
                'actingTenant: the signed-in principal is not organization-level, so it cannot '
                . 'act on another tenant — the server would answer 403 (CONTRACT.md §5.2 rule 1)',
                resourceId: $tenantId,
            );
        }
        $reachable = $scope['reachableTenantIds'];
        if ($reachable !== null && !self::reachableTenantIdsContain($reachable, $tenantId)) {
            throw new \Axiam\Sdk\Core\AuthzError(
                'actingTenant: the signed-in principal\'s roles do not reach this tenant — it is '
                . 'not in reachableTenantIds, and the server refuses the header with 403 '
                . '(CONTRACT.md §5.2.3 rule 4)',
                resourceId: $tenantId,
            );
        }
    }

    /**
     * Whether `$tenantId` is one of `$reachable` — compared as UUIDs, never as strings
     * (CONTRACT.md §5.2 rule 1 / C-12 N5.6): case and formatting MUST NOT decide reach.
     * A plain `\in_array(..., true)` would refuse a caller who spells a reachable
     * tenant's UUID with different letter case than the server happened to send it in
     * `reachable_tenant_ids` — the exact same tenant, described differently.
     *
     * @param list<string> $reachable
     */
    private static function reachableTenantIdsContain(array $reachable, string $tenantId): bool
    {
        foreach ($reachable as $candidate) {
            if (strcasecmp($candidate, $tenantId) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Releases this client's local resources (CONTRACT.md §18).
     *
     * Idempotent — calling it twice is not an error. Cleanup runs from error paths,
     * and an error path that itself throws hides the original failure.
     *
     * **This does not log out.** §18.1 rule 5: shutting down a client releases
     * *local* resources and never reaches the network. The server-side session
     * deliberately outlives the client object, which is what lets a process restart
     * and resume; a `close()` that logged out would silently end every user's
     * session on each deploy. Call {@see AxiamClient::logout()} first if ending the
     * session is what you want.
     *
     * After this returns, every operation on this client throws a
     * {@see \Axiam\Sdk\Core\NetworkError} rather than silently reconnecting.
     */
    public function close(): void
    {
        $this->closed = true;
        $this->session->signOut();
        $this->decisionMemo->clear();
    }

    /**
     * The CONTRACT.md §27 management surface: 190 operations across 28 namespaces.
     *
     * `$client->management()->users()->listItems()`. Built on the same Guzzle client that
     * carries {@see \Axiam\Sdk\Rest\AuthMiddleware} and
     * {@see \Axiam\Sdk\Rest\RefreshMiddleware}, so §27.8's "the generated layer sits on
     * the SDK's existing request path" holds by construction rather than by convention.
     *
     * Memoised: the returned object holds only the transport and the client's default
     * scope, and handing back a new one per call would make `management() !==
     * management()` for no benefit. This is not a §27.4 rule 10 violation — that rule
     * forbids caching RESPONSES, and nothing here caches one.
     */
    public function management(): \Axiam\Sdk\Management\ManagementApi
    {
        $this->ensureOpen();

        return $this->management ??= new \Axiam\Sdk\Management\ManagementApi(
            new \Axiam\Sdk\Management\ManagementTransport(
                $this->authzHttp,
                $this->session,
                $this->telemetry,
                $this->retryEnabled,
            ),
            $this->orgId,
            $this->tenantUuid,
        );
    }

    // ---- CONTRACT.md §27.2/§27.3: the namespace handles, on the client ----
    //
    // `$client->roles()`, `$client->serviceAccounts()->rotateSecret($id)` -- the form
    // §27.3's PHP row shows. `management()` above reaches the same handles behind one
    // accessor, which §27.2 rule 4 makes the ADDITIONAL one ("SHOULD additionally be
    // reachable behind one accessor"); shipping only that had the two the wrong way
    // round, with the optional form present and the one the naming map specifies absent.
    //
    // Each forwards to management(), so rule 4's "where an SDK offers both, the two MUST
    // return equivalent handles" holds structurally rather than by two code paths
    // agreeing to stay in step.

    /**
     * Organizations an SDK client may read and configure. Creation and deletion are outside
     * the SDK boundary (§27.0).
     */
    public function organizations(): \Axiam\Sdk\Management\OrganizationsApi
    {
        return $this->management()->organizations();
    }

    /**
     * Tenants within an organization -- the isolation boundary every other namespace is scoped
     * to.
     */
    public function tenants(): \Axiam\Sdk\Management\TenantsApi
    {
        return $this->management()->tenants();
    }

    /**
     * Users within the client's tenant, and the administrative side of their second factor and
     * lockout state.
     */
    public function users(): \Axiam\Sdk\Management\UsersApi
    {
        return $this->management()->users();
    }

    /**
     * Named collections of users. Roles assigned to a group are inherited by every member.
     */
    public function groups(): \Axiam\Sdk\Management\GroupsApi
    {
        return $this->management()->groups();
    }

    /**
     * Roles, their permission sets, and their assignment to users and groups.
     */
    public function roles(): \Axiam\Sdk\Management\RolesApi
    {
        return $this->management()->roles();
    }

    /**
     * Permissions -- an action on a resource, optionally narrowed by a scope.
     */
    public function permissions(): \Axiam\Sdk\Management\PermissionsApi
    {
        return $this->management()->permissions();
    }

    /**
     * The resource hierarchy role assignments cascade down.
     */
    public function resources(): \Axiam\Sdk\Management\ResourcesApi
    {
        return $this->management()->resources();
    }

    /**
     * Sub-resource granularity, always addressed under their resource.
     */
    public function scopes(): \Axiam\Sdk\Management\ScopesApi
    {
        return $this->management()->scopes();
    }

    /**
     * Machine identities, their secrets, and the certificate a device-bound one authenticates
     * with.
     */
    public function serviceAccounts(): \Axiam\Sdk\Management\ServiceAccountsApi
    {
        return $this->management()->serviceAccounts();
    }

    /**
     * End-entity X.509 certificates -- the ones issued to users, services and IoT devices.
     */
    public function certificates(): \Axiam\Sdk\Management\CertificatesApi
    {
        return $this->management()->certificates();
    }

    /**
     * Organization CAs and the per-tenant signing CAs chained beneath them.
     */
    public function caCertificates(): \Axiam\Sdk\Management\CaCertificatesApi
    {
        return $this->management()->caCertificates();
    }

    /**
     * OpenPGP keys used for audit signing and encrypted data export.
     */
    public function pgpKeys(): \Axiam\Sdk\Management\PgpKeysApi
    {
        return $this->management()->pgpKeys();
    }

    /**
     * Outbound event notifications. Delivery signatures are verified with the §13 helper,
     * which this namespace configures.
     */
    public function webhooks(): \Axiam\Sdk\Management\WebhooksApi
    {
        return $this->management()->webhooks();
    }

    /**
     * Registered OAuth2/OIDC clients -- the registration half of what §12, §21 and §26 then
     * speak to.
     */
    public function oauth2Clients(): \Axiam\Sdk\Management\Oauth2ClientsApi
    {
        return $this->management()->oauth2Clients();
    }

    /**
     * Upstream IdP configuration and the per-user links it produces.
     */
    public function federation(): \Axiam\Sdk\Management\FederationApi
    {
        return $this->management()->federation();
    }

    /**
     * Which events raise a notification, and to whom.
     */
    public function notificationRules(): \Axiam\Sdk\Management\NotificationRulesApi
    {
        return $this->management()->notificationRules();
    }

    /**
     * The texts of AXIAM's mails, at organization level or per tenant (AXIAM 1.9.0 or later).
     */
    public function emailTemplates(): \Axiam\Sdk\Management\EmailTemplatesApi
    {
        return $this->management()->emailTemplates();
    }

    /**
     * Transactional-mail transport, configurable at organization level and overridable per
     * tenant.
     */
    public function emailConfig(): \Axiam\Sdk\Management\EmailConfigApi
    {
        return $this->management()->emailConfig();
    }

    /**
     * A tenant's LDAP / Active Directory identity source (CONTRACT §30): its configuration,
     * account linking, and the sync job's status.
     */
    public function directory(): \Axiam\Sdk\Management\DirectoryApi
    {
        return $this->management()->directory();
    }

    /**
     * A tenant's SAML 2.0 identity provider (CONTRACT §29): service providers, SP-metadata
     * import, and the IdP signing-credential lifecycle.
     */
    public function saml(): \Axiam\Sdk\Management\SamlApi
    {
        return $this->management()->saml();
    }

    /**
     * A tenant's Shared Signals Framework streams (CONTRACT §32): which receiver gets which
     * CAEP and RISC security events.
     */
    public function ssf(): \Axiam\Sdk\Management\SsfApi
    {
        return $this->management()->ssf();
    }

    /**
     * A tenant's outbound SCIM targets (CONTRACT §31): the downstream SCIM 2.0 service
     * providers AXIAM pushes users and groups to.
     */
    public function scimTargets(): \Axiam\Sdk\Management\ScimTargetsApi
    {
        return $this->management()->scimTargets();
    }

    /**
     * A tenant's network segments and the RADIUS reply profile each owns, and the tenant's
     * `Session-Timeout` cap (CONTRACT §36, contract 1.62). Every write is conditional on the
     * `version` the caller read; the decision route FreeRADIUS calls is not SDK surface.
     */
    public function network(): \Axiam\Sdk\Management\NetworkApi
    {
        return $this->management()->network();
    }

    /**
     * Effective settings, and the organization/tenant layers they resolve from.
     */
    public function settings(): \Axiam\Sdk\Management\SettingsApi
    {
        return $this->management()->settings();
    }

    /**
     * Bearer tokens for the SCIM 2.0 provisioning endpoint.
     */
    public function scimTokens(): \Axiam\Sdk\Management\ScimTokensApi
    {
        return $this->management()->scimTokens();
    }

    /**
     * Registration of §22 AMQP extension actors -- the admin surface §22.9 describes, which no
     * SDK could previously reach.
     */
    public function reactors(): \Axiam\Sdk\Management\ReactorsApi
    {
        return $this->management()->reactors();
    }

    /**
     * Per-tenant attestation policy governing the §24 ceremonies, and the compliance report
     * over it.
     */
    public function webauthnPolicy(): \Axiam\Sdk\Management\WebauthnPolicyApi
    {
        return $this->management()->webauthnPolicy();
    }

    /**
     * Append-only audit log, read-only by construction.
     */
    public function audit(): \Axiam\Sdk\Management\AuditApi
    {
        return $this->management()->audit();
    }

    /**
     * GDPR self-service: the authenticated account's own export and erasure. Scoped to the
     * caller, never to another user.
     */
    public function privacy(): \Axiam\Sdk\Management\PrivacyApi
    {
        return $this->management()->privacy();
    }

    /**
     * Deployment-level probes and FIDO metadata state. Unauthenticated where the server leaves
     * them so.
     */
    public function platform(): \Axiam\Sdk\Management\PlatformApi
    {
        return $this->management()->platform();
    }

    /**
     * The organization UUID §27 routes substitute for `{org_id}`, or `null` when the
     * client was constructed without one (§27.4 rule 3).
     *
     * Public because §27 has routes where `{org_id}` names the entity being ADMINISTERED
     * rather than the calling context — the signing CAs under `caCertificates` — and
     * those take it as an ordinary argument. Without this accessor a caller had no way to
     * pass the same identifier the implicit routes use.
     */
    public function resolvedOrgId(): ?string
    {
        return $this->orgId;
    }

    /**
     * The tenant UUID §27 routes substitute for `{tenant_id}`, or `null` when the client
     * was constructed without one (§27.4 rule 3).
     *
     * This is the UUID, never the `$tenant` SLUG the client is constructed with: §5's
     * `X-Tenant-ID` header takes the slug, but a `{tenant_id}` path segment takes the
     * UUID, and the two are not interchangeable.
     */
    public function resolvedTenantId(): ?string
    {
        return $this->tenantUuid;
    }

    /**
     * Refuses a client whose audience configuration cannot guard anything.
     *
     * @internal Called by the framework guards at construction.
     */
    public function assertGuardConfigured(): void
    {
        $this->jwksVerifier->assertGuardConfigured();
    }

    /** Whether this client's guards accept UMA permission tokens (§10.1 rule 14). */
    public function acceptsPermissionTokens(): bool
    {
        return $this->jwksVerifier->acceptsPermissionTokens();
    }

    /**
     * Every audience local verification accepts; empty when none is configured.
     *
     * @return list<string>
     */
    public function expectedAudiences(): array
    {
        return $this->jwksVerifier->expectedAudiences();
    }

    /**
     * The single `$expectedAudience` this client was constructed with (CONTRACT.md §10.1 rule
     * 6), or `null` when none, or more than one, is configured.
     *
     * Public so a §10 guard built around this client can read back its own audience
     * configuration without a second, independently-configured copy —
     * {@see \Axiam\Sdk\Mcp\McpGuardOptions::build()} (CONTRACT.md §28.5 rule 2) is the
     * caller.
     */
    public function expectedAudience(): ?string
    {
        return $this->jwksVerifier->expectedAudience();
    }

    /**
     * Throws if {@see AxiamClient::close()} has been called (§18.1 rule 4).
     *
     * Use-after-close is an error, not a silent reconnect: a client that quietly
     * rebuilt its transport would make `close()` meaningless and hide the lifecycle
     * bug that caused the call.
     */
    private function ensureOpen(): void
    {
        if ($this->closed) {
            throw \Axiam\Sdk\Core\NetworkError::fromMessage(
                'client is closed: this AxiamClient was shut down with close()',
            );
        }
    }

    /**
     * Drops memoized decisions (§17.1 rule 9).
     *
     * Entries are keyed by subject rather than session, so a re-authentication as a
     * *different* principal would otherwise inherit the previous one's decisions.
     */
    private function onCredentialChange(): void
    {
        $this->decisionMemo->clear();
    }

    /**
     * §6.1: cleans up the `0600` temp files backing the client-certificate identity when this
     * client is destroyed, so no PEM material (least of all the private key) outlives the
     * object on disk. A no-op when mTLS was not configured.
     */
    public function __destruct()
    {
        foreach ([$this->clientCertFile, $this->clientKeyFile] as $file) {
            if ($file !== null && is_file($file)) {
                @unlink($file);
            }
        }
    }

    /**
     * The roots for the gRPC channel when a `customCa` is given: the system bundle, where PHP
     * knows one, followed by the custom certificates. gRPC takes PEM text, not a path, and
     * uses only what it is given (§6: a custom CA adds to the system roots).
     */
    private static function grpcRootCerts(?string $customCaFile): ?string
    {
        if ($customCaFile === null) {
            return null;
        }
        $custom = is_file($customCaFile) ? (string) file_get_contents($customCaFile) : '';
        $systemFile = openssl_get_cert_locations()['default_cert_file'];
        $system = is_file($systemFile) && is_readable($systemFile) ? (string) file_get_contents($systemFile) : '';

        // An unreadable customCa must not quietly become "system roots only".
        return $custom === '' ? '' : ltrim($system . "\n" . $custom);
    }

    /**
     * §6.1.1: asserts that `$pem` looks like a PEM value (has a `-----BEGIN ...` block),
     * throwing an {@see \InvalidArgumentException} at construction time otherwise — consistent
     * with §6's PEM-only rule. `$kind` (`cert`|`key`) only shapes the error wording; the raw
     * private-key PEM is never placed in any message (§7).
     */
    private static function assertPem(string $pem, string $kind): void
    {
        if (!str_contains($pem, '-----BEGIN ')) {
            throw new \InvalidArgumentException(sprintf(
                'client %s must be a PEM string (expected a "-----BEGIN ..." block) — a non-PEM value is rejected (CONTRACT.md §6.1.1)',
                $kind === 'key' ? 'private key' : 'certificate',
            ));
        }
    }

    /**
     * §6.1/§7: writes an already-validated PEM string to a fresh owner-only (`0600`) temp file,
     * returning the absolute path cURL reads the client identity from. The file is chmod-ed to
     * `0600` BEFORE the (possibly secret) bytes are written, and is removed in
     * {@see self::__destruct()}.
     */
    private static function writeClientPemFile(string $pem): string
    {
        $path = tempnam(sys_get_temp_dir(), 'axiam-mtls-');
        if ($path === false) {
            throw new \RuntimeException('unable to create a temp file for the mTLS client identity');
        }
        // Restrict to owner read/write BEFORE writing the (possibly secret) bytes.
        @chmod($path, 0600);
        if (file_put_contents($path, $pem) === false) {
            @unlink($path);
            throw new \RuntimeException('unable to write the mTLS client identity to its temp file');
        }

        return $path;
    }

    // ------------------------------------------------------------------
    // Post-quantum key exchange (CONTRACT.md §6.2, contract 1.70)
    // ------------------------------------------------------------------

    /**
     * CONTRACT.md §6.2 rule 4: whether each TLS transport this SDK ships will offer the hybrid
     * group `X25519MLKEM768` in this runtime, as this client is configured. Derived from the
     * stack actually loaded — libcurl and its TLS backend for REST, the OpenSSL behind
     * `ext-openssl` for AMQP — and performs no network I/O.
     *
     * - `rest`: `true` when libcurl ≥ 7.73.0 runs on OpenSSL ≥ 3.5.0 and this client's Guzzle
     *   clients use Guzzle's cURL handler. A `transportHandler` that is not a cURL handler, or a
     *   process-wide Guzzle default-handler factory installed by the application, is not this
     *   SDK's to configure and reports `false`.
     * - `grpc`: always `false` — `ext-grpc` exposes no key-exchange group setting.
     * - `amqp`: `true` when `ext-openssl` runs on OpenSSL ≥ 3.5.0, whose default group list
     *   offers the hybrid group first; covers the `amqps://` connection the SDK opens for the
     *   §22 reactor, not a channel the caller opened and handed in.
     *
     * `false` never means failure: that transport negotiates classical key exchange. The
     * negotiated group itself is not reported — neither cURL nor PHP's stream layer exposes it.
     */
    public function postQuantumKexAvailable(): PostQuantumKexAvailability
    {
        return new PostQuantumKexAvailability(
            rest: $this->restOffersPostQuantumKex,
            grpc: PostQuantumKex::grpcOffersHybrid(),
            amqp: PostQuantumKex::streamsOfferHybrid(),
        );
    }

    /**
     * Whether the Guzzle handler this client's stacks are built on is cURL — the only one the
     * §6.2 group list can be applied to. `null` is Guzzle's own default, which is cURL whenever
     * the cURL functions exist, unless the application installed a process-wide default
     * handler factory (Guzzle 8), in which case the choice is not this SDK's to know.
     */
    private static function handlerIsCurl(?callable $transportHandler): bool
    {
        if ($transportHandler !== null) {
            return $transportHandler instanceof \GuzzleHttp\Handler\CurlHandler
                || $transportHandler instanceof \GuzzleHttp\Handler\CurlMultiHandler;
        }
        if (!\function_exists('curl_exec') && !\function_exists('curl_multi_exec')) {
            return false;
        }
        if (property_exists(\GuzzleHttp\Utils::class, 'defaultHandlerFactory')) {
            $factory = new \ReflectionProperty(\GuzzleHttp\Utils::class, 'defaultHandlerFactory');
            if ($factory->isStatic() && $factory->getValue() !== null) {
                return false;
            }
        }

        return true;
    }

    /**
     * Test-only seam (not part of the public API contract, mirroring {@see self::debugVerifyOption()}):
     * the cURL options configured on this client's Guzzle transports — `[]`, or the §6.2
     * `CURLOPT_SSL_EC_CURVES` group list.
     *
     * @return array<int, mixed>
     */
    public function debugCurlOptions(): array
    {
        $curl = $this->authzHttp->getConfig('curl');

        return \is_array($curl) ? $curl : [];
    }

    // ------------------------------------------------------------------
    // Test-only seam (not part of the public API contract) — lets
    // ClientConstructionTest assert the TLS `verify` option actually configured
    // on this client's Guzzle transport without reaching into private state via
    // Reflection.
    // ------------------------------------------------------------------

    /** @return string|bool The Guzzle `verify` option: `true`, or a CA bundle path (never `false`). */
    public function debugVerifyOption(): string|bool
    {
        return $this->authzHttp->getConfig('verify');
    }

    /**
     * Test-only seam (not part of the public API contract, mirroring {@see self::debugVerifyOption()}):
     * exposes the §6.1 client-identity options (`cert` = certificate-chain file, `ssl_key` =
     * private-key file) actually configured on this client's authz Guzzle transport, so tests
     * can assert the mTLS wiring without performing a live TLS handshake. Both entries are
     * `null` when mTLS was not configured. The values are FILE PATHS, never the PEM bytes —
     * this seam never surfaces the private key itself.
     *
     * @return array{cert: string|null, ssl_key: string|null}
     */
    public function debugClientCertOptions(): array
    {
        $cert = $this->authzHttp->getConfig('cert');
        $sslKey = $this->authzHttp->getConfig('ssl_key');

        return [
            'cert' => is_string($cert) ? $cert : null,
            'ssl_key' => is_string($sslKey) ? $sslKey : null,
        ];
    }

    // ------------------------------------------------------------------
    // Auth flow (CONTRACT.md §1): login / verifyMfa / refresh / logout
    // ------------------------------------------------------------------

    /**
     * `POST /api/v1/auth/login` (CONTRACT.md §1). Returns a typed {@see LoginResult} — an MFA
     * challenge (HTTP 202) is an expected outcome, not an exception: callers MUST check
     * {@see LoginResult::$mfaRequired} before assuming a session was established (SC#1).
     */
    public function login(string $email, string $password): LoginResult
    {
        $this->ensureOpen();

        return $this->session->signIn(fn (SignIn $signIn): LoginResult => $this->loginAs($signIn, $email, $password));
    }

    /** The password login as part of `$signIn`: {@see self::login()}'s own, or an OPAQUE one's. */
    private function loginAs(SignIn $signIn, string $email, string $password): LoginResult
    {
        // postAllowingErrorStatus, not post(): §25.2 rule 1 gives 403 a specific,
        // non-error meaning here, and Guzzle's default http_errors would turn it into the
        // same exception shape as every other failure before the body could be read.
        $response = $this->postAllowingErrorStatus(self::LOGIN_PATH, $this->loginBody($email, $password), $signIn->options());

        return $this->handleLoginResponse($response, $signIn);
    }

    /**
     * `POST /api/v1/auth/mfa/verify` (CONTRACT.md §1) — completes the two-phase flow started by
     * {@see self::login()} when {@see LoginResult::$mfaRequired} was `true`. `$challengeToken`
     * is the `Sensitive`-wrapped value from that `LoginResult` (D-11: never a raw string on the
     * public surface).
     */
    public function verifyMfa(Sensitive $challengeToken, string $totpCode): LoginResult
    {
        $this->ensureOpen();

        return $this->session->signIn(function (SignIn $signIn) use ($challengeToken, $totpCode): LoginResult {
            $response = $this->post($this->plainHttp, self::MFA_VERIFY_PATH, [
                'challenge_token' => $challengeToken->reveal(),
                'totp_code' => $totpCode,
            ], $signIn->options());

            return $this->handleLoginResponse($response, $signIn);
        });
    }

    /**
     * `POST /api/v1/auth/refresh` (CONTRACT.md §1), routed through {@see Session}'s
     * single-flight guard (§9, D-06) — the SAME mechanism {@see RefreshMiddleware} triggers
     * reactively on a `401`. A failure surfaces as {@see AuthError} with no retry (§9.3).
     */
    public function refresh(): void
    {
        $this->ensureOpen();
        $this->onCredentialChange();
        $this->logger->debug('axiam_sdk: token refresh triggered');
        $this->session->refreshNow();
    }

    /**
     * `POST /api/v1/auth/logout` (CONTRACT.md §1) and clears local session state: the shared
     * cookie jar (§4) and the captured CSRF token (§3). The session id comes from the current
     * access token's `jti` claim (unverified decode — an operational hint only, never an
     * authorization decision, mirroring the Python/C# sibling SDKs).
     *
     * A logout ends only a session this client's own sign-in created. An adopted native sign-in
     * token is sent. A device-certificate, client-credentials or device-grant token is dropped
     * here and nothing is sent: it names no session the server could end.
     *
     * Only a `204` is success. After an exception, do not tell the person that they are signed
     * out: the session may still be live at the server.
     *
     * @throws AxiamException when the sign-out could not be confirmed
     */
    public function logout(): void
    {
        $this->ensureOpen();
        // §9 rules 8 and 9: the client holds nothing from here on, whatever the server answers,
        // and nothing below writes to it (another sign-in may be running by then).
        $this->sendLogout($this->session->detach());
    }

    /**
     * Ends the detached session at the server. A logout needs a usable access token: without
     * one, or when it is refused, ONE refresh with the detached credentials gets one, and the
     * logout is sent once more. Only a `204` is success; a refused refresh is a failure.
     */
    private function sendLogout(DetachedSession $held): void
    {
        if ($held->nothingToEnd) {
            return;
        }

        $refreshed = false;
        if ($held->inFlight !== null) {
            // The refresh token is single-use: take the answer of the refresh already sent.
            $refreshed = true;
            try {
                $this->applyDetachedRefresh($held, RefreshGuard::join($held->inFlight->wire));
            } catch (AxiamException $failure) {
                // Refused, a 5xx or no answer: the token held may still be good, so try it once.
                $this->logoutAfterFailedRefresh($held, $failure);

                return;
            }
        }
        if (!$refreshed && !$held->usable && $held->canRefresh()) {
            $refreshed = true;
            $this->refreshDetached($held);
        }

        $response = $this->postLogout($held);
        if ($response->getStatusCode() === 401 && !$refreshed && $held->canRefresh()) {
            $this->refreshDetached($held);
            $response = $this->postLogout($held);
        }
        if ($response->getStatusCode() !== 204) {
            throw ErrorMapper::fromResponse($response, 'logout failed');
        }
    }

    /**
     * @throws AxiamException `$failure`, unless the logout with the held token succeeds.
     */
    private function logoutAfterFailedRefresh(DetachedSession $held, AxiamException $failure): void
    {
        try {
            $response = $this->postLogout($held);
        } catch (AxiamException) {
            throw $failure;
        }
        if ($response->getStatusCode() !== 204) {
            throw $failure;
        }
    }

    private function postLogout(DetachedSession $held): ResponseInterface
    {
        $claims = $held->accessToken === null ? null : self::unverifiedClaims($held->accessToken);
        $jti = $claims['jti'] ?? null;
        if (!is_string($jti) || $jti === '') {
            throw new AuthError('no active session to log out');
        }

        return $this->postDetached($held, self::LOGOUT_PATH, ['session_id' => $jti]);
    }

    /** @param array<string,string> $body */
    private function postDetached(DetachedSession $held, string $path, array $body): ResponseInterface
    {
        $headers = [];
        if ($held->accessToken !== null && $path === self::LOGOUT_PATH) {
            $headers['Authorization'] = 'Bearer ' . $held->accessToken;
        }
        if ($held->csrfToken !== null) {
            $headers['X-CSRF-Token'] = $held->csrfToken;
        }
        try {
            return $this->plainHttp->post($path, [
                'json' => $body,
                'headers' => $headers,
                'cookies' => $held->cookies,
                'http_errors' => false,
                'timeout' => Session::AUTH_TIMEOUT_SECONDS,
                AuthMiddleware::NO_SESSION_CREDENTIALS_OPTION => true,
            ]);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $path . ' failed');
        }
    }

    private function refreshDetached(DetachedSession $held): void
    {
        $body = $this->session->refreshBody($held->accessToken);

        $this->applyDetachedRefresh($held, $this->postDetached($held, self::REFRESH_PATH, $body));
    }

    /**
     * Takes the answer of a refresh into the detached credentials, for this logout only.
     *
     * @param mixed $outcome the refresh response, or what made it fail
     *
     * @throws AxiamException when it failed, a `401` included
     */
    private function applyDetachedRefresh(DetachedSession $held, mixed $outcome): void
    {
        if (!$outcome instanceof ResponseInterface) {
            throw $outcome instanceof \Throwable
                ? NetworkError::fromException($outcome, 'logout failed: the session could not be refreshed')
                : NetworkError::fromMessage('logout failed: the session could not be refreshed');
        }
        if ($outcome->getStatusCode() >= 300) {
            throw ErrorMapper::fromResponse($outcome, 'logout failed: the session could not be refreshed');
        }

        $held->cookies->extractCookies(
            new \GuzzleHttp\Psr7\Request('POST', rtrim($this->baseUrl, '/') . self::REFRESH_PATH),
            $outcome,
        );
        foreach ($held->cookies as $cookie) {
            if ($cookie->getName() === 'axiam_access') {
                $held->accessToken = $cookie->getValue();
            }
        }
        $csrf = $outcome->getHeaderLine('X-CSRF-Token');
        $held->csrfToken = $csrf === '' ? $held->csrfToken : $csrf;
    }

    /**
     * `authenticateDevice` — `POST /api/v1/auth/device` (CONTRACT.md §6.1 rules 6-10,
     * contract 1.51): the mTLS device login. The client presents the X.509 identity
     * certificate configured via `$clientCert`/`$clientKey`, and the server authenticates
     * it, no request body, no tenant/credential needed beforehand.
     *
     * **Reachable only when this client was built with a client certificate** (§6.1
     * rule 7). On a client built without one, this raises {@see AuthError} client-side,
     * with ZERO wire calls — without a certificate the server would answer `401`
     * anyway, so going to the wire gains nothing and turns a configuration mistake into
     * an authentication failure.
     *
     * **The request carries no credential from an earlier session.** `$plainHttp`
     * shares this client's ONE cookie jar (§4) with every other REST call, and
     * {@see AuthMiddleware} decorates EVERY same-origin request with
     * `Authorization: Bearer` from {@see \Axiam\Sdk\Session::accessToken()} (which
     * itself prefers a cookie-sourced token) and, on this `POST`, `X-CSRF-Token` — so
     * withholding the `Cookie` header alone is not enough: a cookie left from an
     * earlier `login()`/`verifyMfa()` session would still ride this call as a stale
     * `Authorization: Bearer` (the same defect independently found and fixed in the
     * C# port, `ilpanich/axiam-csharp-sdk#96`). The request is therefore sent with
     * BOTH Guzzle's per-request `cookies => false` override AND
     * {@see AuthMiddleware::NO_SESSION_CREDENTIALS_OPTION} (the same option
     * {@see self::postWithoutSessionCredentials()} uses for §24.1's `setup/register/*`
     * pair) rather than by clearing the jar: neither the cookie, the stale bearer nor
     * a stale `X-CSRF-Token` reaches this endpoint, while `X-Tenant-ID` and (when set)
     * `X-Axiam-Tenant` still do — CONTRACT.md §5.2 rule 1/§5.2.2 rule 4 require both on
     * every `/api/v1` request regardless of session credentials, and
     * `NO_SESSION_CREDENTIALS_OPTION` does not touch either. The prior session must
     * otherwise survive a refusal intact (see below).
     *
     * **Session state changes ONLY after a `200` with a well-formed body** — immediately
     * before adopting the token via {@see \Axiam\Sdk\Session::adoptBearerCredential()}.
     * Only then: the shared cookie jar is cleared ({@see \Axiam\Sdk\Session::accessToken()}
     * prefers a cookie-sourced token over an adopted one, §12.1's
     * `login_client_credentials`-as-credential-source precedent, so a leftover cookie
     * would otherwise silently outrank the device token and every subsequent call would
     * run as that earlier session's principal — the exact theft-adjacent scenario §6.1
     * rule 9 exists to close); the decision memo is cleared (§17.1 rule 9: the subject
     * changed); and the §5.2 acting-tenant gate is reset to unknown (a device holds no
     * `LoginUserInfo`). A REFUSED or malformed device login leaves the jar, the gate and
     * the memo exactly as they were — a caller who was mid-session when this call was
     * refused keeps a working session, matching how a refused SSO completion elsewhere
     * in this port changes nothing.
     *
     * **Every refusal is `401`** (§6.1 rule 8: an unknown, untrusted, expired, revoked
     * or unbound certificate, and a `Server`-type certificate, all answer `401`
     * `authentication_failed`), mapped to {@see AuthError} with the server's message.
     * This *is* the login: a later `401` on this credential is returned to the caller
     * as-is, never sent through the §9 refresh guard — there is no refresh token to
     * spend (§6.1 rule 6), and the guard would fail before the wire anyway. A `429`
     * (the route's per-client-IP rate limit, server default 60/min) is a
     * {@see \Axiam\Sdk\Core\NetworkError}, not an {@see AuthError} — §16's ordinary
     * mapping — and this call is attempted exactly once, like every login.
     *
     * **The token is certificate-bound** (§6.1 rule 9, `cnf.x5t#S256`) when AXIAM
     * itself terminated the handshake. A REST request without the same certificate is
     * `401`; a gRPC call is `UNAUTHENTICATED` on a listener that requests client
     * certificates, and refused on every call on one that does not (the server default).
     * §6.1 rule 4 already applies this client's certificate to BOTH transports, which is
     * what makes that hold.
     */
    public function authenticateDevice(): \Axiam\Sdk\Auth\DeviceToken
    {
        $this->ensureOpen();
        // §6.1 rule 7: client-side, zero wire calls, without a configured certificate.
        if ($this->clientCertFile === null || $this->clientKeyFile === null) {
            throw new AuthError(
                'authenticateDevice: this client was built without a client certificate '
                . '(clientCert/clientKey) — the server would answer 401 in any case, so this is '
                . 'refused client-side, with no wire call (CONTRACT.md §6.1 rule 7)'
            );
        }

        // Nothing changes until a token is adopted: a refused device login leaves the session,
        // and a refresh of it, as they were.
        return $this->sendDeviceLogin($this->session->beginSignIn());
    }

    private function sendDeviceLogin(SignIn $signIn): \Axiam\Sdk\Auth\DeviceToken
    {
        try {
            // See this method's own docblock: the prior session's cookie, bearer and
            // CSRF token must not reach this endpoint, withheld per-request — the jar
            // itself is NOT touched here, so a refusal below leaves a working prior
            // session intact. X-Tenant-ID/X-Axiam-Tenant are unaffected by
            // NO_SESSION_CREDENTIALS_OPTION and are still sent (§5.2 rule 1/§5.2.2 rule 4).
            $response = $this->plainHttp->post(self::DEVICE_AUTH_PATH, [
                'cookies' => false,
                'timeout' => Session::AUTH_TIMEOUT_SECONDS,
                AuthMiddleware::NO_SESSION_CREDENTIALS_OPTION => true,
            ]);
        } catch (RequestException $e) {
            $errorResponse = $e instanceof BadResponseException ? $e->getResponse() : null;
            if ($errorResponse !== null) {
                throw $this->mapDeviceAuthError($errorResponse);
            }

            throw NetworkError::fromException($e, 'authenticateDevice request failed');
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, 'authenticateDevice request failed');
        }

        if ($response->getStatusCode() !== 200) {
            throw $this->mapDeviceAuthError($response);
        }

        $wire = json_decode((string) $response->getBody(), true);
        $accessToken = is_array($wire) ? ($wire['access_token'] ?? null) : null;
        $tokenType = is_array($wire) ? ($wire['token_type'] ?? null) : null;
        if (!is_string($accessToken) || $accessToken === '' || !is_string($tokenType) || $tokenType === '') {
            throw NetworkError::fromResponse($response, 'authenticateDevice: malformed response body');
        }

        $sensitive = new Sensitive($accessToken);

        // Only now — a 200 with a well-formed body — does this call change session state
        // (see this method's own docblock). §5.2 rule 1: a device holds no LoginUserInfo.
        $signIn->adoptBearer($sensitive, dropCookies: true);

        return new \Axiam\Sdk\Auth\DeviceToken(
            accessToken: $sensitive,
            tokenType: $tokenType,
            expiresIn: (int) (is_array($wire) ? ($wire['expires_in'] ?? 0) : 0),
        );
    }

    /**
     * §6.1 rule 8: every refusal is `401` -> {@see AuthError}, verbatim from the
     * server. `429` (the route's rate limit) and everything else fall through to the
     * ordinary §2 mapping — never {@see AuthError}, never the §9 refresh guard.
     */
    private function mapDeviceAuthError(ResponseInterface $response): \Axiam\Sdk\Core\AxiamException
    {
        if ($response->getStatusCode() === 401) {
            $wire = json_decode((string) $response->getBody(), true);
            $message = is_array($wire) && is_string($wire['message'] ?? null)
                ? $wire['message']
                : 'authenticateDevice: authentication failed';

            return new AuthError($message);
        }

        return ErrorMapper::fromResponse($response, 'authenticateDevice failed');
    }

    // ------------------------------------------------------------------
    // Authz (CONTRACT.md §1, FND-04, D-03) — transparent REST/gRPC delegation
    // ------------------------------------------------------------------

    /**
     * `checkAccess` — delegates to {@see AuthzDispatcher} (REST default, gRPC when available).
     *
     * @param string|null $subjectId Additive, optional (CONTRACT.md §11.2.2 —
     *        declarative authorization helpers): when given, the check is evaluated
     *        for THIS subject (a UUID) rather than whichever identity this client's
     *        own session represents. This matters for a framework bridge sharing ONE
     *        `AxiamClient` instance (typically authenticated as a service account, or
     *        not authenticated at all) to authorize each inbound HTTP request's OWN
     *        end user: passing `subjectId: $endUserId` here checks the end user's
     *        permissions, never the shared client's. `null` (the default) preserves
     *        this method's pre-§11 behavior exactly.
     */
    public function checkAccess(string $action, string $resourceId, ?string $scope = null, ?string $subjectId = null): bool
    {
        $this->ensureOpen();
        return $this->authzDispatcher->checkAccess($action, $resourceId, $scope, $subjectId);
    }

    /**
     * `checkAccess`, returning the **full** decision including CONTRACT.md §11 rule 9's
     * `reason_code` — see {@see \Axiam\Sdk\Rest\AccessDecision}'s own docblock for why
     * that distinction matters. Delegates to {@see AuthzDispatcher} on whichever
     * transport {@see self::checkAccess()} itself would use (REST default, gRPC when
     * available), so the two never disagree about which transport ran.
     *
     * @param string|null $subjectId See {@see self::checkAccess()}'s own docblock.
     */
    public function checkAccessDecision(string $action, string $resourceId, ?string $scope = null, ?string $subjectId = null): AccessDecision
    {
        $this->ensureOpen();
        return $this->authzDispatcher->checkAccessDecision($action, $resourceId, $scope, $subjectId);
    }

    /**
     * `can` — the browser/UI-scenario alias for {@see self::checkAccess()} (CONTRACT.md §1
     * note). Argument order is `(action, resource)` — matching {@see self::checkAccess()}
     * and every other AXIAM SDK's `can`/`Can` (D-09/SDK-Q09; this was previously reversed
     * relative to the rest of the SDK family).
     */
    public function can(string $action, string $resource): bool
    {
        $this->ensureOpen();

        return $this->authzDispatcher->can($resource, $action);
    }

    /**
     * `batchCheck` — results preserve input order (CONTRACT.md §1).
     *
     * @param list<array{action: string, resourceId: string, scope?: string|null}> $checks
     * @return list<bool>
     */
    public function batchCheck(array $checks): array
    {
        $this->ensureOpen();
        return $this->authzDispatcher->batchCheck($checks);
    }

    /**
     * `getUserInfo` — the gRPC-ONLY OIDC-style userinfo operation (CONTRACT.md §1.1,
     * contract 1.3): returns the authenticated caller's identity claims from
     * `axiam.v1.UserInfoService/GetUserInfo`, the low-latency counterpart of the server's
     * REST `GET /oauth2/userinfo`. Delegates to {@see AuthzDispatcher} — this class never
     * hand-rolls the gRPC transport (D-03).
     *
     * Identity is derived server-side from the current bearer token; the request is empty.
     * `sub`/`tenantId`/`orgId` are always populated on the returned {@see UserInfo};
     * `email` is present only with the "email" token scope and `preferredUsername` only with
     * "profile" (the server gates them exactly as the REST endpoint does). Requires a prior
     * successful {@see self::login()} — calling it with no token raises {@see AuthError}
     * before any wire call (§1.1.3) — and, being gRPC-only (§1.1.6), requires the `grpc` PECL
     * extension plus a configured `grpcTarget`; there is NO REST fallback, so on a REST-only
     * runtime it raises {@see NetworkError} rather than degrading. A gRPC `UNAUTHENTICATED`
     * response drives the shared single-flight refresh (§9) and retries once (§1.1.4).
     */
    public function getUserInfo(): UserInfo
    {
        $this->ensureOpen();

        return $this->authzDispatcher->getUserInfo();
    }

    /**
     * `validateToken` — `axiam.v1.TokenService/ValidateToken` (CONTRACT.md §1.1.1/§10.3,
     * contract 1.51). Signature + expiry, plus the confirmation (`cnf`) a resource server
     * validating over gRPC needs in order not to accept a sender-constrained token as a
     * bearer token (§10.1 rule 9).
     *
     * `$inspectedAccessToken` is the token being asked about — a DIFFERENT credential
     * from this client's OWN session token, which authenticates the RPC itself. The two
     * are never confused: there is no default that falls one back to the other
     * (§1.1.1 rule 1). `$inspectedAccessToken` is secret material and SHOULD be passed
     * as {@see Sensitive}.
     *
     * `$result->valid` is NOT permission to proceed — read `$result->status()`, or call
     * `$result->verifyPossession($proofs)` with the proofs YOUR connection established.
     * Requires a prior successful {@see self::login()} on THIS client (the caller's own
     * credential) — with none, raises {@see AuthError} before any wire call — and,
     * being gRPC-only, requires the `grpc` PECL extension plus a configured
     * `grpcTarget`; there is NO REST substitution (§1.1.1 rule 7; `POST /oauth2/introspect`
     * is a different operation, RFC 7662 §2.1 client authentication, not this one). A
     * gRPC `UNAUTHENTICATED` on the caller's own credential drives the shared
     * single-flight refresh (§9) and retries once.
     */
    public function validateToken(Sensitive|string $inspectedAccessToken): \Axiam\Sdk\Auth\TokenValidation
    {
        $this->ensureOpen();

        return $this->authzDispatcher->validateToken($inspectedAccessToken);
    }

    /**
     * `introspectToken` — `axiam.v1.TokenService/IntrospectToken` (CONTRACT.md
     * §1.1.1/§10.3, contract 1.51). The RFC 7662 set, plus the confirmation. See
     * {@see self::validateToken()} for the shared rules this method follows exactly; the
     * only difference is the richer RFC-7662-shaped return value.
     */
    public function introspectToken(Sensitive|string $inspectedAccessToken): \Axiam\Sdk\Auth\TokenIntrospection
    {
        $this->ensureOpen();

        return $this->authzDispatcher->introspectToken($inspectedAccessToken);
    }

    // ------------------------------------------------------------------
    // OIDC / SSO relying-party helpers (CONTRACT.md §12, contract 1.4)
    //
    // The nine canonical §12 operations, exactly the §12.2 PHP names, delegating to
    // {@see OidcEngine} — this class's OWN internal composed collaborator, exactly as
    // `checkAccess`/`can`/`batchCheck`/`getUserInfo` above delegate to
    // {@see AuthzDispatcher}. Building an RP flow requires `oidcClientId` (and, for
    // `introspect`/`revoke`/`loginClientCredentials`, `oidcClientSecret`) at
    // construction — see this class's constructor docblock.
    // ------------------------------------------------------------------

    /**
     * `GET /.well-known/openid-configuration` (CONTRACT.md §12.1) — fetch the OIDC
     * discovery document, cached per origin with a ≥5-minute TTL and single-flight
     * de-duplication of concurrent callers (§12.3 rule 6). The document's own `issuer`
     * is authoritative for ID-token validation (§12.4 rule 3) and may legitimately
     * differ from `$baseUrl` behind a proxy — never treated as an error (§12.3 rule 6).
     */
    public function oidcDiscover(): OidcConfiguration
    {
        $this->ensureOpen();

        return $this->oidc->oidcDiscover();
    }

    /**
     * Build an authorization request (CONTRACT.md §12.1) — **pure local computation, no
     * network I/O**. Generates a `state`/`nonce` (CSPRNG, ≥128 bits) and a fresh PKCE
     * verifier/challenge pair (**S256 only**), and builds `$configuration`'s
     * `authorization_endpoint` into a redirect URL with exactly the eight SDK-owned
     * query parameters plus any `$extraParams` supplied.
     *
     * **Nothing is stored** (§12.3 rule 1): persist the returned `state`, `nonce` and
     * `codeVerifier` yourself (e.g. in your own HTTP session, or via
     * {@see \Axiam\Sdk\Oidc\MemoryOidcStateStore}) and pass `nonce`/`codeVerifier` back
     * into {@see self::oidcExchange()} when the authorization code arrives.
     *
     * @param string|list<string>|null $scope `openid` is added automatically when
     *        absent (§12.1 rule 4). Defaults to `openid`.
     * @param array<string,string> $extraParams Extra authorization-request parameters
     *        (e.g. `prompt`, `login_hint`). Throws {@see \InvalidArgumentException} if
     *        one tries to override an SDK-owned parameter (§12.1 rule 5).
     * @param string|null $idpHint Contract 1.65 (§12.1 `idp_hint`): the provider to start
     *        the sign-in with — a UUID, a `provider_slug` or a branded kind name such as
     *        `google` — emitted once as `axiam_idp_hint`. Only emptiness and length (256
     *        bytes) are checked, by {@see \InvalidArgumentException}; the value is never
     *        trimmed, folded or looked up, and an unresolvable hint is ignored by the server.
     *        An `axiam_idp_hint` in `$extraParams` is dropped when this is set.
     */
    public function oidcBegin(
        OidcConfiguration $configuration,
        string $redirectUri,
        string|array|null $scope = null,
        array $extraParams = [],
        ?string $idpHint = null,
    ): AuthorizationRequest {
        $this->ensureOpen();

        return $this->oidc->oidcBegin($configuration, $redirectUri, $scope, $extraParams, $idpHint);
    }

    /**
     * `POST /oauth2/par` (CONTRACT.md §26.1) — push the authorization request over the
     * back channel and get an opaque handle to redirect with.
     *
     * PAR moves the authorization request off the browser: instead of putting `scope`,
     * `redirect_uri`, `state` and the PKCE challenge into a URL the user agent carries,
     * the client POSTs them straight to AXIAM and puts an opaque `request_uri` in the
     * redirect, so what travels through the browser is a random string that cannot be
     * edited into meaning something else.
     *
     * **Required for a FAPI 2.0 client** (§21.1). Not retried, being a POST that creates
     * server state (§26.2 rule 4).
     *
     * @param string|list<string>|null $scope
     * @param string|null $dpopJkt RFC 9449 §10.1 `dpop_jkt` — the caller-computed JWK
     *        SHA-256 thumbprint of the DPoP key, pushed so the authorization code is bound
     *        to that key at issue time. Omitted from the form when null. This SDK verifies
     *        DPoP proofs but does not generate them (CONTRACT.md §21.9), so the thumbprint
     *        comes from the application, not from here.
     * @param string|null $idpHint Contract 1.65 (§26.2 rule 8): pushed in the body as
     *        `axiam_idp_hint`, never on the redirect URL. Defaults to the hint `$request`
     *        was built with by {@see self::oidcBegin()}.
     */
    public function oidcPar(
        AuthorizationRequest $request,
        string $redirectUri,
        ?OidcConfiguration $configuration = null,
        string|array|null $scope = null,
        ?string $tenantId = null,
        ?string $dpopJkt = null,
        ?string $idpHint = null,
    ): PushedAuthorizationRequest {
        $this->ensureOpen();

        return $this->oidc->oidcPar($request, $redirectUri, $configuration, $scope, $tenantId, $dpopJkt, $idpHint);
    }

    /**
     * `POST /oauth2/token` with `grant_type=authorization_code` (CONTRACT.md §12.1) —
     * exchange an authorization code for a token set, validating the returned ID token
     * in full (§12.4) before returning. `$nonce` is MANDATORY: this grant always
     * requests `openid`, so §12.4 rule 6 always applies. On ANY §12.4 failure the whole
     * token set is discarded and {@see AuthError} is raised with the matching reason
     * code (§12.4 rule 7) — `getReason()` returns one of `invalid_alg`, `unknown_kid`,
     * `invalid_signature`, `invalid_issuer`, `invalid_audience`, `token_expired`,
     * `nonce_mismatch`.
     *
     * @param Sensitive|string $codeVerifier The verifier from the matching
     *        {@see AuthorizationRequest} — accepts the wrapped or bare form.
     * @param string|null $tenantId Tenant UUID for the required `?tenant_id=` query
     *        parameter (§12.3 rule 4). Falls back to the client's `oidcTenantId`.
     * @param OidcConfiguration|null $configuration A pre-fetched discovery document, to
     *        avoid re-reading the (cached) one. Fetched via {@see self::oidcDiscover()}
     *        when omitted.
     */
    public function oidcExchange(
        string $code,
        Sensitive|string $codeVerifier,
        string $redirectUri,
        string $nonce,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->oidcExchange($code, $codeVerifier, $redirectUri, $nonce, $tenantId, $configuration);
    }

    /**
     * `POST /oauth2/token` with `grant_type=refresh_token` (CONTRACT.md §12.1) —
     * refresh an {@see OidcTokenSet} under the SAME §9 single-flight guard
     * {@see self::refresh()} uses. A **distinct operation** from {@see self::refresh()}
     * (the cookie/opaque-token session path) — the two are never merged, aliased, or
     * fall back to one another, but they share ONE guard slot: a concurrent
     * `oidcRefresh()` call finding the guard busy with a cookie-session refresh retries
     * (bounded) rather than returning a stale token set.
     *
     * Any `id_token` in the response is validated against §12.4 rules 1–5 and 7; rule 6
     * (nonce) is skipped (OIDC Core §12.2 does not require a nonce on a refresh-issued
     * ID token).
     *
     * @param Sensitive|string $refreshToken The refresh token to redeem — accepts the
     *        wrapped or bare form.
     */
    public function oidcRefresh(
        Sensitive|string $refreshToken,
        ?string $scope = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->oidcRefresh($refreshToken, $scope, $tenantId, $configuration);
    }

    /**
     * `POST /oauth2/token` with `grant_type=client_credentials` (CONTRACT.md §12.1) —
     * service-account machine-to-machine login. Requests no `openid` scope, so the
     * response carries no `id_token`. Pass `$adoptAsCredential: true` to additionally
     * adopt the returned access token as this client's bearer credential for
     * subsequent same-origin REST calls (§12.1, an opt-in MAY) — the token is held
     * behind {@see Sensitive} inside {@see Session} and is NEVER sent to `/oauth2/*`.
     *
     * @throws AuthError when no `oidcClientSecret` was configured — this grant cannot
     *                    be performed by a public client (§12.1 note 4).
     */
    public function loginClientCredentials(
        ?string $scope = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        bool $adoptAsCredential = false,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->loginClientCredentials($scope, $tenantId, $configuration, $adoptAsCredential);
    }

    /**
     * `POST /oauth2/token` with the native sign-in grant (CONTRACT.md §37, contract 1.65) —
     * sign a user in with the ID token a Google, Apple or Facebook native SDK produced, and
     * get this client's ordinary {@see OidcTokenSet}. **Not** token exchange: {@see self::tokenExchange()}
     * refuses ID tokens, and neither is a fallback for the other.
     *
     * `$nonce` is the **raw** nonce, sent byte for byte; the provider's SDK was given its
     * SHA-256 hex, which {@see self::nativeNonce()} produces as `->hashed`. `$provider` is
     * the provider's UUID or `provider_slug`, verbatim — not a kind name unless the operator
     * made it the slug. No scope is added (so no `id_token` unless `openid` is passed in
     * `$scopes`), nothing is retried, `invalid_grant` is never refined, and neither the ID
     * token nor the nonce is logged or kept. A public client (no secret) is the normal case.
     * Hold the raw nonce only for the length of the attempt; after any failure start over with
     * a FRESH provider token and a FRESH nonce.
     *
     * Raises `\InvalidArgumentException` client-side (no request) for an empty `$provider`,
     * `$idToken` or `$nonce` or a `$nonce` over 512 bytes (never an {@see AuthError}), and
     * {@see AuthError} for a client with no tenant UUID; {@see \Axiam\Sdk\Core\OAuthProtocolError}
     * for every well-formed server refusal; {@see \Axiam\Sdk\Core\NetworkError} for a transport
     * failure or a body-less `5xx`. `$adoptAsCredential` is the same opt-in as
     * {@see self::loginClientCredentials()}.
     *
     * @param Sensitive|string $idToken The provider's ID token — accepts the wrapped or bare form.
     * @param Sensitive|string $nonce The raw nonce — accepts the wrapped or bare form.
     * @param list<string>|null $scopes Space-joined into `scope`; omitted when `null` or empty.
     * @param string|null $resource RFC 8707 `resource`; omitted when `null`.
     */
    public function loginWithProviderIdToken(
        string $provider,
        Sensitive|string $idToken,
        Sensitive|string $nonce,
        ?array $scopes = null,
        ?string $resource = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        bool $adoptAsCredential = false,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->loginWithProviderIdToken(
            $provider,
            $idToken,
            $nonce,
            $scopes,
            $resource,
            $tenantId,
            $configuration,
            $adoptAsCredential,
        );
    }

    /**
     * The nonce pair for {@see self::loginWithProviderIdToken()} (CONTRACT.md §37.4) —
     * **pure local computation, no network I/O**; a fresh pair on every call, stored nowhere.
     *
     * Give `->hashed` (64 lower-case hex characters) to the provider's SDK as its nonce and
     * pass `->raw` (a {@see Sensitive}, 32 CSPRNG bytes as unpadded base64url) to the sign-in.
     */
    public function nativeNonce(): ProviderNonce
    {
        return $this->oidc->nativeNonce();
    }

    /**
     * `POST /oauth2/device_authorization` (CONTRACT.md §14.1) — start the device grant
     * and obtain the code pair.
     *
     * **The client authenticates the way it is configured to (contract 1.62, §14.1 rule 2).**
     * A client built with an `oidcClientSecret` sends it as `client_secret` in the form body —
     * never `Authorization: Basic`, whatever it is registered for (§12.1 rule 3) — and a client
     * with a §6.1 certificate presents it on the connection. A public client (the usual
     * device, which cannot hold a secret) is built with neither, sends `client_id` and no
     * credential, and is never refused here; the server refuses a public client that sends one.
     * A failed client authentication is `401 invalid_client`, an {@see \Axiam\Sdk\Core\OAuthProtocolError}.
     *
     * @throws AuthError when the discovery document advertises no
     *                   `device_authorization_endpoint`.
     */
    public function deviceAuthorize(
        ?string $scope = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): DeviceAuthorization {
        $this->ensureOpen();

        return $this->oidc->deviceAuthorize($scope, $tenantId, $configuration);
    }

    /**
     * `POST /oauth2/token` with the device-code grant (CONTRACT.md §14.1) — **one** poll
     * attempt, for an application driving its own loop. Most callers want
     * {@see self::deviceLogin()}.
     *
     * Every poll sends `client_id` and authenticates the client as {@see self::deviceAuthorize()}
     * does (contract 1.62): the configured `client_secret` in the body, or the certificate on the
     * connection, or nothing for a public client. A `401 invalid_client` is an {@see
     * \Axiam\Sdk\Core\OAuthProtocolError}, terminal and never retried. This SDK does not generate DPoP proofs
     * (§21.9), so a client registered for DPoP is refused that way.
     */
    public function devicePoll(
        Sensitive|string $deviceCode,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->devicePoll($deviceCode, $tenantId, $configuration);
    }

    /**
     * The composed §14.3 helper: start the grant, hand the caller the user code (before
     * the first poll), poll to completion.
     *
     * Returns the token set; `$adoptAsCredential` is the same opt-in flag
     * {@see self::loginClientCredentials()} uses (§14.3 rule 4, contract 1.7).
     *
     * @param callable(DeviceAuthorization):void $onUserCode Invoked before the first poll.
     * @param (callable(int):void)|null $sleep Injectable sleeper, for tests.
     * @param (callable():float)|null $now Injectable clock in seconds, for tests.
     * @param (callable(float):void)|null $retrySleep Injectable sleeper (milliseconds) for the §16 waits inside a poll.
     */
    public function deviceLogin(
        callable $onUserCode,
        ?string $scope = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        bool $adoptAsCredential = false,
        ?callable $sleep = null,
        ?callable $now = null,
        ?callable $retrySleep = null,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->deviceLogin($onUserCode, $scope, $tenantId, $configuration, $adoptAsCredential, $sleep, $now, $retrySleep);
    }

    /**
     * `POST /oauth2/token` with the RFC 8693 grant (CONTRACT.md §15.1) — exchange a token
     * for a **narrower** one.
     *
     * Requires confidential-client credentials. Never defaults `$actorToken`, never
     * auto-narrows after `invalid_scope`, never adopts the result.
     *
     * An `$actorToken` (delegation) must have been issued to this same client (§15.2 rule 9,
     * contract 1.60): obtain it from the client's own `client_credentials` grant, for example
     * `$client->loginClientCredentials()->accessToken` kept apart from the client's session
     * (`adoptAsCredential` left `false`), and pass it. Any other actor token is answered
     * `400 invalid_request` (`actor_token was not issued to the exchanging client`), which
     * surfaces unchanged: no retry, no rewrite into an impersonation.
     *
     * @param list<string>|null $scopes
     * @param string $subjectTokenType What kind of token `$subjectToken` is. Required (§15.1):
     *        {@see OidcClient::ACCESS_TOKEN_TYPE} for an AXIAM access token, or
     *        {@see OidcClient::JWT_TOKEN_TYPE} for a trusted external issuer's JWT (§15.7).
     *        Never inferred from the token.
     * @param string|null $clientIp The end user's address as your backend saw it (§15.2 rule
     *        11): a statement, not evidence, sent as given and never logged.
     * @throws AuthError when no `oidcClientSecret` was configured.
     */
    public function tokenExchange(
        Sensitive|string $subjectToken,
        string $subjectTokenType,
        Sensitive|string|null $actorToken = null,
        ?array $scopes = null,
        ?string $audience = null,
        ?string $resource = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        ?string $clientIp = null,
    ): ExchangedToken {
        $this->ensureOpen();

        return $this->oidc->tokenExchange(
            $subjectToken,
            $subjectTokenType,
            $actorToken,
            $scopes,
            $audience,
            $resource,
            $tenantId,
            $configuration,
            $clientIp,
        );
    }

    // ------------------------------------------------------------------
    // RFC 7592 client configuration (CONTRACT.md §28.12, contract 1.53)
    // ------------------------------------------------------------------

    /**
     * `GET registration_client_uri` (RFC 7592 §2.1, CONTRACT.md §28.12) — read this
     * client's own registration, as a client that registered itself through
     * `POST /oauth2/register` (RFC 7591).
     *
     * The result carries neither the token nor the client secret (the server never returns
     * them on a read), but it does carry every member an update needs — so the usual update
     * is "read, change a field, update".
     *
     * `$registrationClientUri` is used **verbatim**, query included, and only when its
     * scheme, host and port are this client's base URL's (and `https`, unless the base URL
     * is `http` on a loopback host); any other URI is refused locally, before any request.
     * The token travels as `Authorization: Bearer` and nothing of this client's session goes
     * with it. Retried per §16 on a transport failure, a `5xx`, `408` or `429` — never on
     * another `4xx`.
     *
     * @throws \Axiam\Sdk\Management\ValidationError for a URI at another origin — local,
     *         with no request sent.
     * @throws \Axiam\Sdk\Core\OAuthProtocolError for an answer carrying `error`, at any
     *         status: `401 invalid_token` is an unknown client, a wrong or rotated-away token,
     *         another tenant's client or a client with no token — the server never says
     *         which — and it never refreshes this client's session (§28.12.2 rule 3).
     */
    public function readClientRegistration(
        string $registrationClientUri,
        Sensitive $registrationAccessToken,
    ): \Axiam\Sdk\Oidc\ClientRegistration {
        $this->ensureOpen();

        return $this->registrations->read($registrationClientUri, $registrationAccessToken);
    }

    /**
     * `PUT registration_client_uri` (RFC 7592 §2.2, CONTRACT.md §28.12) — **replace** this
     * client's registration, and receive a **rotated** registration access token.
     *
     * `$metadata` is the **whole** registration: a member it omits is a member the server
     * deletes. Start from {@see self::readClientRegistration()}'s result, which carries every
     * member (`jwks` / `jwks_uri` and any member this SDK does not model included), and
     * change what you mean to change. The SDK sets `client_id` to `$metadata->clientId` and
     * never sends `registration_access_token`, `registration_client_uri`,
     * `client_secret_expires_at`, `client_id_issued_at` or `client_secret`.
     *
     * **Persist the returned `registrationAccessToken` before doing anything else.** From
     * the moment the server answers it is the only valid token: the one you presented is
     * dead for every operation.
     *
     * **Never retried** — not on a transport error, not on a `5xx`. An update that reached
     * the server and lost its response has already rotated the token, and repeating it with
     * the old one is a `401` that locks you out of your own registration. On a lost answer,
     * read the registration with the token you hold: a `401` means the update landed.
     *
     * @throws \Axiam\Sdk\Management\ValidationError for a URI at another origin (local).
     * @throws \Axiam\Sdk\Core\OAuthProtocolError for `invalid_client_metadata`,
     *         `invalid_redirect_uri`, `invalid_request` or `invalid_token`; a refusal does not
     *         rotate the token.
     */
    public function updateClientRegistration(
        string $registrationClientUri,
        Sensitive $registrationAccessToken,
        \Axiam\Sdk\Oidc\ClientRegistration $metadata,
    ): \Axiam\Sdk\Oidc\ClientRegistration {
        $this->ensureOpen();

        return $this->registrations->update($registrationClientUri, $registrationAccessToken, $metadata);
    }

    /**
     * `DELETE registration_client_uri` (RFC 7592 §2.3, CONTRACT.md §28.12) — delete this
     * client's registration. A `204` returns normally.
     *
     * **Never retried**: a retry after a lost `204` would read `401` and report a successful
     * deletion as a failure.
     *
     * @throws \Axiam\Sdk\Management\ValidationError for a URI at another origin (local).
     * @throws \Axiam\Sdk\Core\OAuthProtocolError for an answer carrying `error`.
     */
    public function deleteClientRegistration(
        string $registrationClientUri,
        Sensitive $registrationAccessToken,
    ): void {
        $this->ensureOpen();
        $this->registrations->delete($registrationClientUri, $registrationAccessToken);
    }

    // ------------------------------------------------------------------
    // CIBA (CONTRACT.md §33, contract 1.58)
    // ------------------------------------------------------------------

    /**
     * `POST /oauth2/bc-authorize` (CONTRACT.md §33.1) — ask AXIAM to authenticate a user on
     * another device. **Never retried**, and a success proves nothing about the user; see
     * {@see OidcEngine::cibaInitiate()}.
     *
     * The client authenticates with its `oidcClientSecret`, or — a `tls_client_auth` client —
     * with its §6.1 certificate alone; a client with neither is refused locally.
     *
     * @param \Axiam\Sdk\Oidc\CibaClock|null $clock Stamps the response's `receivedAt` (tests).
     * @throws AuthError locally, for a client with no credential or a server without CIBA.
     * @throws \Axiam\Sdk\Core\OAuthProtocolError for the server's refusals.
     */
    public function cibaInitiate(
        \Axiam\Sdk\Oidc\CibaInitiateRequest $request,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        ?\Axiam\Sdk\Oidc\CibaClock $clock = null,
    ): \Axiam\Sdk\Oidc\CibaInitiateResponse {
        $this->ensureOpen();

        return $this->oidc->cibaInitiate($request, $tenantId, $configuration, $clock);
    }

    /**
     * One CIBA token request (CONTRACT.md §33.1). `access_denied` and `expired_token` are
     * {@see \Axiam\Sdk\Core\OAuthProtocolError}s told apart by `isAccessDenied()` /
     * `isExpiredToken()`. **Store the tokens first**: a request is redeemed once. See
     * {@see OidcEngine::cibaPoll()}.
     */
    public function cibaPoll(
        Sensitive $authReqId,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->cibaPoll($authReqId, $tenantId, $configuration);
    }

    /**
     * Poll for a CIBA request's outcome until it is decided or expires, honouring `interval`
     * and `slow_down` (CONTRACT.md §33.7). Returns the token set without adopting it. See
     * {@see OidcEngine::cibaAwait()}, including the ping-mode fallback.
     *
     * @param \Axiam\Sdk\Oidc\CibaClock|null $clock The clock to wait on (tests).
     */
    public function cibaAwait(
        \Axiam\Sdk\Oidc\CibaInitiateResponse $initiated,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        ?\Axiam\Sdk\Oidc\CibaClock $clock = null,
    ): OidcTokenSet {
        $this->ensureOpen();

        return $this->oidc->cibaAwait($initiated, $tenantId, $configuration, $clock);
    }

    /**
     * Verify a CIBA ping's bearer and return the `auth_req_id` it names (CONTRACT.md §33.1) —
     * pure, no I/O. Answer the ping, then {@see self::cibaPoll()}. See
     * {@see OidcEngine::cibaHandlePing()}.
     *
     * @param array<string|int, string|list<string>> $headers The ping request's headers.
     * @throws AuthError when the `Authorization` header is not exactly the expected bearer.
     * @throws \Axiam\Sdk\Management\ValidationError when the body is not a ping body.
     */
    public function cibaHandlePing(array $headers, string $body, Sensitive $expectedToken): Sensitive
    {
        return OidcEngine::cibaHandlePing($headers, $body, $expectedToken);
    }

    // ------------------------------------------------------------------
    // SSF receiver helper (CONTRACT.md §32.7, contract 1.56)
    // ------------------------------------------------------------------

    /**
     * An SSF receiver — the helper a relying party uses to verify the Security Event Tokens
     * AXIAM pushes to it and to poll a poll stream (CONTRACT.md §32.7). See
     * {@see \Axiam\Sdk\Ssf\SsfReceiver::verifySet()} and
     * {@see \Axiam\Sdk\Ssf\SsfReceiver::poll()}.
     *
     * The receiver fetches the JWKS and polls over this client's session-free transport: this
     * client's §6 TLS policy and §6.1 identity, but no cookies, no session token and no
     * redirects. `poll()` calls `{base URL}/ssf/v1/poll/{stream_id}`.
     *
     * @param string $issuer The transmitter's issuer — the tenant's issuer, e.g.
     *        `https://iam.example/t/{tenant_id}` — compared with `iss` exactly.
     * @param string $audience This receiver's audience: the stream's `audience`.
     * @param string|null $jwksUri The JWKS (AXIAM: `{issuer}/oauth2/jwks`); exactly one of this
     *        and `$discoveryUrl`.
     * @param string|null $discoveryUrl The SSF configuration document; its `jwks_uri` is used and
     *        its `issuer` must be `$issuer`.
     * @param (callable(): (Sensitive|string))|null $accessTokenProvider The bearer `poll()`
     *        presents: a client-credentials token carrying `ssf.manage`. `null` for push only.
     * @param int $replayWindowSeconds At least, and by default, seven days.
     * @param \Axiam\Sdk\Ssf\ReplayStore|null $replayStore Shared store for several processes;
     *        in-memory when omitted.
     *
     * @throws \Axiam\Sdk\Management\ValidationError locally, for a replay window under seven
     *         days, an empty issuer or audience, or not exactly one key source.
     */
    public function ssfReceiver(
        string $issuer,
        string $audience,
        ?string $jwksUri = null,
        ?string $discoveryUrl = null,
        ?callable $accessTokenProvider = null,
        int $replayWindowSeconds = \Axiam\Sdk\Ssf\SsfReceiver::MIN_REPLAY_WINDOW_SECONDS,
        ?\Axiam\Sdk\Ssf\ReplayStore $replayStore = null,
    ): \Axiam\Sdk\Ssf\SsfReceiver {
        $this->ensureOpen();

        return new \Axiam\Sdk\Ssf\SsfReceiver(
            http: $this->bareHttp,
            baseUrl: $this->baseUrl,
            issuer: $issuer,
            audience: $audience,
            jwksUri: $jwksUri,
            discoveryUrl: $discoveryUrl,
            accessTokenProvider: $accessTokenProvider,
            replayWindowSeconds: $replayWindowSeconds,
            replayStore: $replayStore,
            retryEnabled: $this->retryEnabled,
            telemetry: $this->telemetry,
        );
    }

    /**
     * `POST /uma2/rreg/resource_set` (CONTRACT.md §20.1) — register a UMA resource set.
     *
     * The returned id **is** the AXIAM resource id, usable directly as a
     * {@see RequestedPermission}'s `$resourceId`.
     *
     * @param Sensitive|string $pat A client-credentials token carrying `uma_protection`
     *        (§20.2 rule 1) — never this client's session token.
     * @param list<string> $resourceScopes
     */
    public function umaRegisterResource(
        Sensitive|string $pat,
        string $name,
        ?string $type = null,
        array $resourceScopes = [],
    ): ResourceSet {
        $this->ensureOpen();

        return $this->oidc->umaRegisterResource($pat, $name, $type, $resourceScopes);
    }

    /** `GET /uma2/rreg/resource_set/{id}` (CONTRACT.md §20.1). */
    public function umaReadResource(Sensitive|string $pat, string $id): ResourceSet
    {
        $this->ensureOpen();

        return $this->oidc->umaReadResource($pat, $id);
    }

    /**
     * `PUT /uma2/rreg/resource_set/{id}` (CONTRACT.md §20.1) — replace a resource set.
     *
     * `$resourceScopes` **replaces** the declared list rather than merging with it
     * (§20.2 rule 8), so omitting a scope removes it.
     *
     * @param list<string> $resourceScopes
     */
    public function umaUpdateResource(
        Sensitive|string $pat,
        string $id,
        string $name,
        ?string $type = null,
        array $resourceScopes = [],
    ): ResourceSet {
        $this->ensureOpen();

        return $this->oidc->umaUpdateResource($pat, $id, $name, $type, $resourceScopes);
    }

    /** `DELETE /uma2/rreg/resource_set/{id}` (CONTRACT.md §20.1). */
    public function umaDeleteResource(Sensitive|string $pat, string $id): void
    {
        $this->ensureOpen();

        $this->oidc->umaDeleteResource($pat, $id);
    }

    /**
     * `GET /uma2/rreg/resource_set` (CONTRACT.md §20.1) — the ids this client registered.
     *
     * @return list<string>
     */
    public function umaListResources(Sensitive|string $pat): array
    {
        $this->ensureOpen();

        return $this->oidc->umaListResources($pat);
    }

    /**
     * `POST /uma2/perm` (CONTRACT.md §20.1) — mint a permission ticket.
     *
     * @param list<RequestedPermission> $permissions
     */
    public function umaRequestTicket(Sensitive|string $pat, array $permissions): Sensitive
    {
        $this->ensureOpen();

        return $this->oidc->umaRequestTicket($pat, $permissions);
    }

    /**
     * The UMA ticket grant (CONTRACT.md §20.1) — redeem a permission ticket for an RPT.
     *
     * **Never retried** (§20.2 rule 6, the one documented exception to §16): a ticket is
     * spent whether or not the exchange succeeded, so a retry is a second redemption. A
     * failure surfaces; request a *new* ticket. The result is never adopted as this
     * client's credentials and carries no refresh token.
     *
     * @throws AuthError when no `oidcClientSecret` was configured.
     */
    public function umaExchangeTicket(
        Sensitive|string $ticket,
        Sensitive|string $claimToken,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): RequestingPartyToken {
        $this->ensureOpen();

        return $this->oidc->umaExchangeTicket($ticket, $claimToken, $tenantId, $configuration);
    }

    /**
     * Parse a `WWW-Authenticate: UMA …` header (CONTRACT.md §20.3) — local computation,
     * and deliberately **no** exchange of the ticket it finds.
     */
    public function umaParseChallenge(string $header): ?UmaChallenge
    {
        return $this->oidc->umaParseChallenge($header);
    }

    /** Format a `WWW-Authenticate: UMA` header (CONTRACT.md §20.3, emit half). */
    public function umaChallengeHeader(string $realm, string $asUri, Sensitive|string $ticket): string
    {
        return $this->oidc->umaChallengeHeader($realm, $asUri, $ticket);
    }

    /**
     * Build the RP-initiated logout URL to redirect the user agent to (CONTRACT.md
     * §12.7.2). Does **not** clear this client's own session.
     *
     * @throws AuthError when the discovery document advertises no `end_session_endpoint`.
     */
    public function logoutUrl(
        Sensitive|string $idToken,
        ?string $postLogoutRedirectUri = null,
        ?string $state = null,
        ?OidcConfiguration $configuration = null,
    ): string {
        $this->ensureOpen();

        return $this->oidc->logoutUrl($idToken, $postLogoutRedirectUri, $state, $configuration);
    }

    /**
     * Verify a back-channel logout token the OP pushed to this application's
     * `backchannel_logout_uri` (CONTRACT.md §12.7.3).
     *
     * Returns the `sid`/`sub`/`jti` the token names — never a bare `bool`, because the RP
     * has to know *which* session to end. **Dedup on `jti` yourself**: delivery is
     * at-least-once.
     *
     * @throws AuthError on any failed check.
     */
    public function verifyLogoutToken(
        string $logoutToken,
        ?OidcConfiguration $configuration = null,
    ): VerifiedLogoutToken {
        $this->ensureOpen();

        return $this->oidc->verifyLogoutToken($logoutToken, $configuration);
    }

    /**
     * `POST /oauth2/introspect` (RFC 7662, CONTRACT.md §12.1) — ask the server whether
     * a token is active and, if so, for its metadata. Requires confidential-client
     * credentials (§12.1 note 4). A `401` here is a client-credential failure surfaced
     * as {@see \Axiam\Sdk\Core\OAuthProtocolError} and NEVER enters the §9 refresh guard
     * (§12.3 rule 3).
     *
     * @param Sensitive|string $token The token to introspect — accepts the wrapped or
     *        bare form.
     *
     * @throws AuthError when no `oidcClientSecret` was configured.
     */
    public function introspect(
        Sensitive|string $token,
        ?string $tokenTypeHint = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): IntrospectionResult {
        $this->ensureOpen();

        return $this->oidc->introspect($token, $tokenTypeHint, $tenantId, $configuration);
    }

    /**
     * `POST /oauth2/revoke` (RFC 7009, CONTRACT.md §12.1) — revoke an access or refresh
     * token. Returns nothing. Per RFC 7009 the server answers `200` for an unknown,
     * expired, or already-revoked token too, so this call is **idempotent**: only a
     * `401` (client authentication failed) is an error, surfaced as
     * {@see \Axiam\Sdk\Core\OAuthProtocolError} (§12.1 note 5). A `5xx` still raises
     * {@see NetworkError}.
     *
     * @param Sensitive|string $token The token to revoke — accepts the wrapped or bare
     *        form.
     *
     * A public client revokes too: without an `oidcClientSecret`, `client_id` is sent alone.
     */
    public function revoke(
        Sensitive|string $token,
        ?string $tokenTypeHint = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): void {
        $this->ensureOpen();

        $this->oidc->revoke($token, $tokenTypeHint, $tenantId, $configuration);
    }

    /**
     * `POST /api/v1/auth/federation/oidc/start` (CONTRACT.md §12.1) — step 1 of
     * first-time SSO against an **upstream** IdP. No JWT required. One tenant form
     * (`$tenantId`/`$tenantSlug`) and one org form (`$orgId`/`$orgSlug`) must be
     * resolvable, from the arguments or from this client's construction options
     * (§5.1) — an unresolvable one raises {@see AuthError} client-side, with no wire
     * call. Redirect the browser to the returned `authorizeUrl` and round-trip `state`
     * back into {@see self::ssoComplete()} unmodified; the server keeps the nonce to
     * itself (§12.1 note 7).
     */
    public function ssoStart(
        string $federationConfigId,
        string $redirectUri,
        ?string $tenantId = null,
        ?string $tenantSlug = null,
        ?string $orgId = null,
        ?string $orgSlug = null,
    ): SsoStartResult {
        $this->ensureOpen();

        return $this->oidc->ssoStart($federationConfigId, $redirectUri, $tenantId, $tenantSlug, $orgId, $orgSlug);
    }

    /**
     * `POST /api/v1/auth/federation/oidc/callback` (CONTRACT.md §12.1) — step 2 of
     * upstream SSO: consumes the single-use `$state`, provisions or links the user, and
     * establishes the session. The session arrives as `Set-Cookie` — not in the
     * response body (§12.1 note 6) — so it is captured automatically via this client's
     * shared §4 cookie jar; the freshly-issued §3 CSRF token is captured too, exactly
     * as {@see self::login()} does. §12.4 does not apply here: no ID token ever reaches
     * the SDK on the federation path.
     */
    public function ssoComplete(
        string $state,
        string $code,
        ?string $callbackConfigId = null,
        ?string $iss = null,
    ): SsoCompleteResult
    {
        $this->ensureOpen();

        return $this->oidc->ssoComplete($state, $code, $callbackConfigId, $iss);
    }

    /**
     * `GET /api/v1/auth/federation/providers` (CONTRACT.md §12.1, contract 1.38) —
     * which "Sign in with X" buttons to render for a workspace. The identifiers
     * travel as **query** parameters; this is a `GET` and sends no body.
     *
     * **An empty list is a success.** An unknown organization, a known one with
     * nothing configured, and a request naming no workspace at all all answer `200`
     * with an empty array (§12.1 note 9), precisely so the endpoint cannot be used to
     * enumerate organization or tenant slugs. For the same reason this is the one
     * federation operation that does **not** throw client-side when no workspace
     * resolves.
     */
    public function ssoProviders(
        ?string $orgId = null,
        ?string $orgSlug = null,
        ?string $tenantId = null,
        ?string $tenantSlug = null,
    ): FederationProviderList {
        $this->ensureOpen();

        return $this->oidc->ssoProviders($orgId, $orgSlug, $tenantId, $tenantSlug);
    }

    /**
     * `POST /api/v1/auth/federation/oauth2/start` (CONTRACT.md §12.1, contract 1.38)
     * — step 1 of a login through a **plain-OAuth2** upstream (GitHub, Facebook,
     * `generic_oauth2`). Call this, rather than {@see self::ssoStart()}, exactly when
     * the provider's `protocol` is `OAuth2` (§12.1 note 10).
     *
     * PKCE is mandatory on this path and is generated and held **server-side**
     * (§12.1 note 11). A `400` can mean the `$redirectUri` is not on an origin the
     * deployment accepts (§12.1 rule 12a) and surfaces as `NetworkError`; it is not
     * retried.
     */
    public function ssoStartOauth2(
        string $federationConfigId,
        string $redirectUri,
        ?string $tenantId = null,
        ?string $tenantSlug = null,
        ?string $orgId = null,
        ?string $orgSlug = null,
    ): SsoStartResult {
        $this->ensureOpen();

        return $this->oidc->ssoStartOauth2($federationConfigId, $redirectUri, $tenantId, $tenantSlug, $orgId, $orgSlug);
    }

    /**
     * `POST /api/v1/auth/federation/oauth2/callback` (CONTRACT.md §12.1, contract
     * 1.38) — step 2 of a plain-OAuth2 login. Same `Set-Cookie` session and same §3
     * CSRF capture as {@see self::ssoComplete()}. §12.4 does not apply: an `OAuth2`
     * provider issues no ID token at all (§12.1 note 11).
     */
    public function ssoCompleteOauth2(
        string $state,
        string $code,
        ?string $callbackConfigId = null,
        ?string $iss = null,
    ): SsoCompleteResult
    {
        $this->ensureOpen();

        return $this->oidc->ssoCompleteOauth2($state, $code, $callbackConfigId, $iss);
    }

    /**
     * `POST /api/v1/auth/federation/handoff` (CONTRACT.md §12.1, contract 1.38) —
     * redeem the single-use `axiam_handoff` code the SAML and Apple flows deliver.
     *
     * Valid 60 s and redeemable **once**. Redeem it from the same origin,
     * immediately, and never retry a failed redemption: a `401` is terminal, and this
     * makes exactly one wire call so that it cannot become a retry by accident
     * (§12.1 note 12).
     */
    public function ssoCompleteHandoff(string $code): SsoCompleteResult
    {
        $this->ensureOpen();

        return $this->oidc->ssoCompleteHandoff($code);
    }

    // ------------------------------------------------------------------
    // Verification seams: request guards (§10.1 rule 8) vs. outbound calls (D-02)
    // ------------------------------------------------------------------

    /**
     * Verify an INBOUND caller's token and nothing else — the seam every request guard
     * must use (CONTRACT.md §10.1 rule 8). Delegates straight to {@see JwksVerifier::verify()},
     * which applies the full §10.1 minimum local-verification set INCLUDING rule 9
     * (contract 1.51), and returns `null` on any failure with **no fallback to another
     * credential**.
     *
     * **Rule 9 (contract 1.51):** this method has no transport to ask for a peer
     * certificate or a verified DPoP proof, so a token carrying `cnf` is REFUSED here
     * unconditionally — accepting one without evidence would be exactly the
     * bound-to-bearer downgrade rule 9 exists to prevent. Before this, a certificate- or
     * DPoP-bound token reached this method with its `cnf` claim intact and unchecked, so
     * a device token lifted off a device (or a DPoP-bound token replayed without its
     * proof) was admitted here as an ordinary bearer credential — the same defect found
     * independently in the Rust, TypeScript, Go, Python and C# ports. A guard that DOES
     * have evidence to offer (an mTLS-terminating listener, a verified DPoP proof) calls
     * {@see self::verifyWithProofs()} instead.
     *
     * This is deliberately the *only* verification entry point offered to the framework
     * bridges. Its sibling {@see self::verifyLocallyOrFallback()} substitutes this client's
     * own session when verification fails, which is correct for the SDK's outbound calls
     * and an authentication bypass in a request guard — see SEC-085.
     *
     * @return array<string,mixed>|null Verified claims of the SUPPLIED token, or null.
     */
    public function verifyLocally(string $token, string $tenant): ?array
    {
        return $this->jwksVerifier->verify($token, $tenant);
    }

    /**
     * {@see self::verifyLocally()}, applying CONTRACT.md §10.1 rule 9 against
     * `$proofs` — evidence YOUR connection established for THIS request, never a value
     * taken from a caller-settable request header (§10.1 rule 9 detail 2: e.g.
     * `$_SERVER['SSL_CLIENT_CERT']`/the PSR-7 server params as set by the
     * TLS-terminating web server, or an already-verified DPoP proof's `jkt`). An unbound
     * token is accepted with or without proofs, exactly as {@see self::verifyLocally()}.
     *
     * The request guard to use when the deployment DOES have connection evidence to
     * offer — an mTLS-terminating listener fronting a resource server that must accept
     * device tokens, for instance. {@see self::verifyLocally()} stays the entry point
     * for everything else, and always evaluates as though no evidence were available.
     *
     * @return array<string,mixed>|null Verified claims, or null — including when a bound
     *                                   token's `cnf` is not satisfied by `$proofs`.
     */
    public function verifyWithProofs(string $token, string $tenant, \Axiam\Sdk\Auth\PresentedProofs $proofs): ?array
    {
        return $this->jwksVerifier->verifyWithProofs($token, $tenant, $proofs);
    }

    /**
     * Local-first JWT verification with a reactive-refresh fallback (D-02) — for the SDK's
     * own OUTBOUND calls, where the token being verified is this client's own and refreshing
     * it is the intended recovery. Tries {@see JwksVerifier::verify()} first (no network call
     * on the happy path); if that fails (expired/unknown-kid/invalid token), attempts the
     * shared single-flight refresh (§9, D-06) and re-verifies the FRESH access token. Returns
     * `null` — never unverified claims — on any failure.
     *
     * ⚠ **Never call this from a request guard.** The fallback re-verifies *a different
     * credential* — this client's own session, typically a service account — so a caller
     * presenting an expired, foreign-tenant or forged token would be admitted under the
     * application's own identity (SEC-085). Request guards must call
     * {@see self::verifyLocally()}, which decides on the caller's credential alone.
     *
     * @return array<string,mixed>|null Verified claims, or null.
     */
    public function verifyLocallyOrFallback(string $token, string $tenant): ?array
    {
        $claims = $this->jwksVerifier->verify($token, $tenant);
        if ($claims !== null) {
            return $claims;
        }

        try {
            $this->session->refreshNow();
        } catch (\Throwable) {
            return null;
        }

        $refreshedToken = $this->session->accessToken();
        if ($refreshedToken === null) {
            return null;
        }

        return $this->jwksVerifier->verify($refreshedToken, $tenant);
    }

    // ------------------------------------------------------------------
    // OPAQUE, RFC 9807 (CONTRACT.md §23)
    // ------------------------------------------------------------------

    /**
     * `POST /api/v1/auth/opaque/login/start` followed by `/finish` — OPAQUE login, RFC 9807
     * (CONTRACT.md §23).
     *
     * A sibling of {@see self::login()}, not a replacement. It takes the same arguments and
     * returns the same {@see LoginResult}, MFA branch included, so an application can switch a
     * tenant to OPAQUE without touching its own code.
     *
     * **What this does that `login` does not.** The password never leaves this process. What
     * crosses the wire is a blinded group element and a MAC, neither useful without the account's
     * registration record *and* the tenant's OPRF seed — so a TLS-terminating proxy, an
     * accidentally verbose request log, or a heap dump on the server cannot capture a plaintext
     * password, because the server never has one. It also means a stolen record database is not
     * offline-crackable on its own, which is the pre-computation resistance SRP could not offer.
     * It does **not** protect against a compromised AXIAM server.
     *
     * **PHP is no longer doubly conditional.** The SRP client this replaces needed a bignum
     * extension *and* a tenant on `pbkdf2_sha256`, because no PHP runtime offers Argon2id with a
     * caller-supplied salt — so the AXIAM default was, for PHP, unreachable. The key stretching
     * now happens inside `libaxiam_opaque_ffi`, so the only remaining condition is that the
     * library and `ext-ffi` are present, which {@see self::opaqueAvailable()} reports.
     *
     * **One round trip, and no server-proof step.** SRP had to guess a group before the server
     * named one and restart the exchange if it guessed wrong; `KE1` does not depend on the
     * key-stretching function. And where the old §23.3 rule 6 had to mandate an `M2` check in
     * capitals — because skipping it kept only half the protocol — RFC 9807's AKE authenticates
     * the server during the handshake, so opening `KE2` *is* the proof that it holds the record.
     *
     * **Zeroization.** PHP strings are immutable and the runtime copies them freely, so this SDK
     * cannot clear the password — §23.3 rule 8 requires saying so rather than implying a
     * guarantee it cannot keep.
     *
     * **A failed `KE2` is not always the end (§23.4 rule 7, contract 1.29).** Nothing is ever sent
     * to `login/finish` when the envelope does not open, but what happens next depends on the
     * `mode` the `login/start` response named, and on nothing else. Under `"optional"` this method
     * retries over {@see self::login()} with the same credentials and returns that call's outcome
     * — its success, or its error. Under `"required"`, and for a response that carried no `mode`
     * at all (a server older than the field), the failure is an {@see AuthError} and there is no
     * retry. `optional` is the state a tenant lives in for the whole of a migration: every account
     * has no registration record the moment OPAQUE is enabled and acquires one only when its
     * password is next set, so treating the failed exchange as final would lock out every user of
     * the tenant. See {@see OpaqueMode} for why `mode` is **not** downgrade protection.
     *
     * @throws NetworkError if the tenant has OPAQUE disabled (the endpoint answers `404` — a
     *                      property of the tenant, not of any user), if `ext-ffi` or
     *                      `libaxiam_opaque_ffi` is absent, or if the server names a
     *                      key-stretching function this SDK cannot ask for. Deliberately not
     *                      {@see AuthError}: reporting a configuration gap as a credential
     *                      failure would send a user off to reset a password that works, and
     *                      would stop a caller falling back to {@see self::login()}
     * @throws AuthError    for a wrong password, an account that does not exist, and a server
     *                      that does not hold the record — indistinguishable by design. **Nothing
     *                      is sent to `login/finish` in that case** (§23.4 rule 7). Raised under
     *                      `mode: "required"` and under a response with no `mode`; under
     *                      `"optional"` the exchange is retried over {@see self::login()} first
     *                      and this carries that call's failure instead
     */
    public function loginOpaque(string $usernameOrEmail, string $password): LoginResult
    {
        $this->ensureOpen();

        return $this->session->signIn(function (SignIn $signIn) use ($usernameOrEmail, $password): LoginResult {
            $exchange = Opaque::startLogin($password);

            try {
                $body = $this->opaqueWorkspaceBody();
                $body['username_or_email'] = $usernameOrEmail;
                $body['ke1'] = $exchange->ke1();

                $started = $this->opaqueStart(self::OPAQUE_LOGIN_START_PATH, $body, 'login/start', $signIn->options());
                // §9 rule 10: nothing more is sent for a sign-in that was overtaken.
                $signIn->assertCurrent();

                if (!\is_string($started['ke2'] ?? null)) {
                    throw NetworkError::fromMessage('OPAQUE: login/start returned no `ke2`');
                }

                $mode = OpaqueMode::fromWire($started);

                try {
                    $ke3 = $exchange->finish($password, $started['ke2'], KsfParams::fromWire($started));
                } catch (AuthError $credentialFailure) {
                    // §23.4 rule 7. The envelope failing to open is the whole of the
                    // client's authentication check, so KE3 is never sent -- but it is
                    // NOT always the end of the login. Under `optional` an account with
                    // no registration record is the ordinary case rather than an error:
                    // every account has none the moment an operator enables OPAQUE, and
                    // acquires one only as it next sets a password. Treating the failed
                    // exchange as final there locks out every user of a tenant
                    // mid-migration, which is the state `optional` exists to serve.
                    //
                    // `required` (and an absent `mode`, i.e. a server older than the
                    // field) fails closed: /auth/login answers 403 opaque_required for
                    // every principal in the tenant, so a retry would put a plaintext
                    // password on the wire only to be refused.
                    if (!$mode->allowsPasswordFallback()) {
                        throw $credentialFailure;
                    }

                    $ke3 = null;
                }
            } finally {
                // A no-op once finish() has spent the handle; the point is the paths
                // where it has not -- a refused KSF, a malformed response.
                $exchange->close();
            }

            if ($ke3 === null) {
                // The plaintext path, unmodified -- same body construction, same result
                // handling, same errors -- so the two logins cannot drift. Its outcome is
                // this call's outcome, success or failure. It stays this sign-in, started when
                // loginOpaque() was called (§9 rule 9).
                return $this->loginAs($signIn, $usernameOrEmail, $password);
            }

            $response = $this->postAllowingErrorStatus(self::OPAQUE_LOGIN_FINISH_PATH, [
                'opaque_session' => \is_string($started['opaque_session'] ?? null)
                    ? $started['opaque_session']
                    : '',
                'ke3' => $ke3,
            ], $signIn->options());

            $status = $response->getStatusCode();
            // §23.2: the same 200/202/403 union as `login`, the pending MFA setup included.
            if (!\in_array($status, [200, 202, 403], true)) {
                throw ErrorMapper::fromResponse($response, 'OPAQUE login/finish failed');
            }

            return $this->handleLoginResponse($response, $signIn);
        });
    }

    /**
     * Builds a registration record for `$password`, to send with any request that sets one:
     * `POST /api/v1/users`, `/auth/password/change`, `/auth/reset/confirm` and
     * `/admin/bootstrap`.
     *
     * The server cannot build this — it never sees the plaintext — so it has to arrive with the
     * request or not at all.
     *
     * Unlike the `srpEnrollment` it replaces this performs I/O: one `register/start` round trip.
     * OPAQUE's envelope is sealed under the server's oblivious PRF, so there is no offline
     * computation that produces a valid record.
     *
     * Note the parameters that are gone. There is no `$identity`: the SRP version required the
     * account's USERNAME, and an email there produced a verifier no login could ever satisfy,
     * whereas a record binds to a credential identifier the server chooses. And there is no
     * `$group` or `$params`, because those come from the `register/start` response — a caller
     * cannot pick a cost the server will not honour.
     *
     * @throws NetworkError if the tenant has OPAQUE disabled, if `ext-ffi` or
     *                      `libaxiam_opaque_ffi` is absent, or if the server names a
     *                      key-stretching function this SDK cannot ask for
     */
    public function opaqueEnrollment(string $password): OpaqueEnrollment
    {
        return $this->enroll($password, null);
    }

    /**
     * Builds a registration record for the **caller's own** new password, sealed against the
     * tenant the caller's account lives in.
     *
     * CONTRACT.md §5.2.2 rule 2. `POST /auth/password/change` and the record that accompanies
     * it are about the account, not about whatever tenant the client is currently pointed at,
     * and a record sealed against the acting tenant is refused with *"the OPAQUE session was
     * issued for a different tenant"*.
     *
     * The distinction only bites for an organization-level principal that has selected another
     * tenant to act on; for everyone else the two tenants are the same value and this behaves
     * identically to {@see self::opaqueEnrollment()}. It is still the method to call for a
     * self-service password change, because which principal is signed in is not something the
     * call site usually knows.
     *
     * @throws NetworkError when no login has completed on this client yet — the principal
     *     tenant is reported by the login response, so there is nothing to seal against before
     *     then — and on the same terms as {@see self::opaqueEnrollment()} otherwise.
     */
    public function opaqueEnrollmentForSelf(string $password): OpaqueEnrollment
    {
        $principalTenantId = $this->session->principalTenantId();
        if ($principalTenantId === null) {
            // fromMessage(), not `new`: the constructor is protected so that fromResponse()
            // stays the only path from a live response into this type.
            throw NetworkError::fromMessage(
                'OPAQUE: no principal tenant is known yet — sign in before building a '
                . 'registration record for your own password'
            );
        }

        return $this->enroll($password, $principalTenantId);
    }

    /**
     * The shared body of the two enrolment methods; they differ only in the tenant the record
     * is sealed against.
     */
    private function enroll(string $password, ?string $principalTenantId): OpaqueEnrollment
    {
        $this->ensureOpen();

        $exchange = Opaque::startRegistration($password);

        try {
            $body = $this->opaqueWorkspaceBody();
            if ($principalTenantId !== null) {
                // §5.2.2 rule 2: name the principal tenant by id and drop the slug. A slug
                // naming the acting tenant would out-vote the id server-side, which is the
                // exact confusion this override exists to avoid.
                unset($body['tenant_slug']);
                $body['tenant_id'] = $principalTenantId;
            }
            $body['registration_request'] = $exchange->request();

            $started = $this->opaqueStart(
                self::OPAQUE_REGISTER_START_PATH,
                $body,
                'register/start'
            );

            $record = $exchange->finish(
                $password,
                \is_string($started['registration_response'] ?? null)
                    ? $started['registration_response']
                    : '',
                KsfParams::fromWire($started),
            );
        } finally {
            $exchange->close();
        }

        return new OpaqueEnrollment(
            \is_string($started['opaque_session'] ?? null) ? $started['opaque_session'] : '',
            $record,
        );
    }

    /**
     * Whether this installation can perform OPAQUE (§23.2).
     *
     * PHP remains the AXIAM SDK language where this genuinely answers `false` — but for a
     * different and simpler reason than before. The SRP equivalent was `false` when neither
     * `ext-gmp` nor `ext-bcmath` was present, and even a `true` there did not promise every
     * tenant would work: an `argon2id` tenant was refused at login time, because no PHP runtime
     * offers Argon2id with a caller-supplied salt. That second condition is gone. The key
     * stretching happens inside `libaxiam_opaque_ffi`, so a `true` here means every tenant works.
     */
    public function opaqueAvailable(): bool
    {
        return Opaque::available();
    }

    /**
     * Sends one `/start` request and returns the decoded response.
     *
     * Shared by both OPAQUE paths so the meaning of a failure cannot drift between them. A `404`
     * is a property of the tenant ("OPAQUE is off here"), not of the user and not of the
     * credentials — so it is a {@see NetworkError} a caller can fall back on, never an
     * {@see AuthError} that would be shown as "invalid password".
     *
     * @param array<string,mixed> $body
     *
     * @return array<string,mixed>
     * @param array<string,mixed> $options
     */
    private function opaqueStart(string $path, array $body, string $what, array $options = []): array
    {
        $response = $this->postAllowingErrorStatus($path, $body, $options);

        if ($response->getStatusCode() === 404) {
            throw NetworkError::fromMessage(
                'OPAQUE: this tenant does not offer OPAQUE (opaque_mode is disabled); ' .
                'use login() instead'
            );
        }
        if ($response->getStatusCode() !== 200) {
            throw ErrorMapper::fromResponse($response, 'OPAQUE ' . $what . ' failed');
        }

        $wire = json_decode((string) $response->getBody(), true);
        if (!\is_array($wire)) {
            throw NetworkError::fromMessage(
                'OPAQUE: the ' . $what . ' response was not a JSON object'
            );
        }

        /** @var array<string,mixed> $wire */
        return $wire;
    }

    /**
     * The tenant/org fields every OPAQUE request carries.
     *
     * Reuses {@see self::loginBody()}'s resolution so the two login paths cannot drift, then
     * drops both the password and the username — the password because that absence is the entire
     * point of the exchange, and the username because `register/start` names no account at all.
     * The login path puts its own back.
     *
     * @return array<string,mixed>
     */
    private function opaqueWorkspaceBody(): array
    {
        $body = $this->loginBody('', '');
        unset($body['password'], $body['username_or_email']);

        return $body;
    }

    // ------------------------------------------------------------------
    // Wire-body construction + response handling
    // ------------------------------------------------------------------

    /**
     * The tenant the client was constructed with, under the member that fits it (CONTRACT.md
     * §5.1): a UUID is a `tenant_id`, anything else a `tenant_slug`.
     *
     * @return array<string,string>
     */
    private function configuredTenant(): array
    {
        return preg_match(self::UUID_RE, $this->tenant) === 1
            ? ['tenant_id' => $this->tenant]
            : ['tenant_slug' => $this->tenant];
    }

    /** @return array<string,string> */
    private function loginBody(string $email, string $password): array
    {
        $body = $this->configuredTenant() + [
            'username_or_email' => $email,
            'password' => $password,
        ];
        if ($this->orgId !== null) {
            $body['org_id'] = $this->orgId;
        } elseif ($this->orgSlug !== null) {
            $body['org_slug'] = $this->orgSlug;
        }

        return $body;
    }

    /**
     * Maps a `LoginSuccessResponse` (HTTP 200) or `MfaRequiredResponse` (HTTP 202) — the two
     * non-error outcomes of both `POST /api/v1/auth/login` and `POST /api/v1/auth/mfa/verify`
     * (openapi.json) — to a typed {@see LoginResult}. Any other status is a mapped error.
     */
    private function handleLoginResponse(ResponseInterface $response, SignIn $signIn): LoginResult
    {
        $signIn->assertCurrent();
        $status = $response->getStatusCode();
        $wire = json_decode((string) $response->getBody(), true);

        if ($status === 200) {
            return $this->loginResultFromSuccessBody($response, $wire, 'login', $signIn);
        }

        if ($status === 202) {
            $challengeToken = is_array($wire) ? ($wire['challenge_token'] ?? null) : null;
            if (!is_string($challengeToken) || $challengeToken === '') {
                throw NetworkError::fromResponse($response, 'login: MFA challenge response missing challenge_token');
            }

            return new LoginResult(mfaRequired: true, challengeToken: new Sensitive($challengeToken));
        }

        if ($status === 403) {
            // CONTRACT.md §25.2 rule 1: a 403 carrying mfa_setup_required is an OUTCOME,
            // not a refusal. The tenant requires MFA, this account has none, and the
            // server handed back the token to finish with.
            //
            // Matched on the body's own discriminant rather than the status alone: a
            // genuine authorization refusal is also a 403, and only one of the two
            // carries a setup_token. The body was decoded once above, so a non-matching
            // 403 still falls through to ErrorMapper with the response untouched.
            $setupToken = is_array($wire) ? ($wire['setup_token'] ?? null) : null;
            $flagged = is_array($wire) && ($wire['mfa_setup_required'] ?? false) === true;
            if ($flagged && is_string($setupToken) && $setupToken !== '') {
                return new LoginResult(
                    mfaRequired: false,
                    mfaSetupRequired: true,
                    setupToken: new Sensitive($setupToken),
                );
            }
        }

        $this->logger->warning('axiam_sdk: login/verify_mfa failed: status={status}', ['status' => $status]);

        throw ErrorMapper::fromResponse($response, 'login/verifyMfa failed');
    }

    /**
     * Builds the `LoginResult` a `200` login-shaped body describes, and adopts it exactly as
     * `login()` does: captures the session's `X-CSRF-Token` (§3), and remembers where the
     * principal lives (§5.2.2/§5.2.3) for a later `opaqueEnrollmentForSelf`.
     *
     * Shared by {@see self::handleLoginResponse()}'s own `200` branch and by
     * {@see self::webauthnSetupRegisterFinish()} — CONTRACT.md §25.2 rule 2 requires the two
     * completions of a forced first-login enrolment (`mfa_setup_confirm` and
     * `webauthn_setup_register_finish`) to adopt credentials identically, and this is the one
     * implementation that makes that true by construction rather than by two call sites
     * agreeing.
     *
     * @param mixed $wire The already-decoded response body (may be anything `json_decode`
     *     returns — validated here, not by the caller).
     */
    private function loginResultFromSuccessBody(
        ResponseInterface $response,
        mixed $wire,
        string $operation,
        SignIn $signIn,
    ): LoginResult
    {
        $userId = is_array($wire) ? ($wire['user']['id'] ?? null) : null;
        if (!is_string($userId) || $userId === '') {
            throw NetworkError::fromResponse($response, $operation . ': malformed response body');
        }

        // The cookies, the §3 CSRF token and the memo change together (§9 rule 10).
        $signIn->adopt($response);

        // §5.2: derived from the server's own answer, never asserted by the caller and
        // never sent. Absent means `false`, which is what a server older than contract
        // 1.31 answers and is the safe direction in both cases — the application then
        // offers no cross-tenant action rather than one that would 403.
        $organizationLevel = is_array($wire) && ($wire['user']['organization_level'] ?? false) === true;

        // §5.2.2/§5.2.3: where this principal lives and how far it reaches. Read here
        // rather than by the caller because the fallback is the whole point and is easy
        // to lose — an absent `principal_tenant_id` means EQUAL to the acting tenant,
        // not unknown.
        $user = is_array($wire) && is_array($wire['user'] ?? null) ? $wire['user'] : [];
        $actingTenantId = is_string($user['tenant_id'] ?? null) ? $user['tenant_id'] : null;
        $principalTenantId = is_string($user['principal_tenant_id'] ?? null)
            ? $user['principal_tenant_id']
            : $actingTenantId;
        $reachable = null;
        if (is_array($user['reachable_tenant_ids'] ?? null) && $user['reachable_tenant_ids'] !== []) {
            // A present-but-empty list stays `null`: it would read as "reaches nothing",
            // the opposite of what an omitted field means here.
            $reachable = array_values(array_filter(
                $user['reachable_tenant_ids'],
                static fn (mixed $id): bool => is_string($id),
            ));
        }
        // Remember where this principal lives, so a later `opaqueEnrollmentForSelf`
        // seals against the account's own tenant without a second round trip.
        $this->session->recordPrincipalTenantId($principalTenantId);
        // §5.2 rule 1: this client now holds a login result, so actingTenant() gates on
        // what it reported. Shared by login/verifyMfa (via handleLoginResponse's 200
        // branch), OPAQUE's finish (loginOpaque falls through to handleLoginResponse
        // too) and the MFA/WebAuthn setup completions — every one of which the server
        // answers with the same user object this method already requires.
        $this->session->recordPrincipalScope($organizationLevel, $reachable);

        return new LoginResult(
            mfaRequired: false,
            userId: $userId,
            tenantId: $this->tenant,
            organizationLevel: $organizationLevel,
            actingTenantId: $actingTenantId,
            principalTenantId: $principalTenantId,
            principalTenantSlug: is_string($user['principal_tenant_slug'] ?? null)
                ? $user['principal_tenant_slug']
                : null,
            orgId: is_string($user['org_id'] ?? null) ? $user['org_id'] : null,
            reachableTenantIds: $reachable,
        );
    }

    /**
     * POSTs `$body` as JSON to `$path` via `$http`, mapping any non-2xx response (thrown by
     * Guzzle as a {@see RequestException} by default) through {@see ErrorMapper} (CONTRACT.md
     * §2, D-10) — the single translation point every transport in this SDK uses.
     *
     * @param array<string,mixed> $body
     * @param array<string,mixed> $options
     */
    private function post(Client $http, string $path, array $body, array $options = []): ResponseInterface
    {
        try {
            return $http->post($path, ['json' => $body] + $options);
        } catch (RequestException $e) {
            // Guzzle 8 moved getResponse() to BadResponseException; a bare
            // RequestException/ConnectException carries no response (works on ^7.13 and ^8.0).
            $response = $e instanceof BadResponseException ? $e->getResponse() : null;
            if ($response !== null) {
                throw ErrorMapper::fromResponse($response, $path . ' failed');
            }

            throw NetworkError::fromException($e, $path . ' failed');
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $path . ' failed');
        }
    }

    /**
     * `POST` that returns the response whatever its status, instead of throwing on 4xx/5xx.
     *
     * Guzzle's default `http_errors` turns every error status into the same exception shape, which
     * is fine everywhere the status does not change the meaning. It does here: §23 gives `404` a
     * specific, non-error meaning on the OPAQUE `/start` endpoints ("this tenant has OPAQUE
     * disabled"), and that has to be told apart from a genuine transport failure.
     *
     * @param array<string,mixed> $body
     * @param array<string,mixed> $options
     */
    private function postAllowingErrorStatus(string $path, array $body, array $options = []): ResponseInterface
    {
        try {
            return $this->plainHttp->post($path, ['json' => $body, 'http_errors' => false] + $options);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $path . ' failed');
        }
    }


    /**
     * A `POST` of an account operation that needs the session and spends nothing: a `401` is
     * answered with one refresh and one replay (§9). Never for a request that carries a password
     * or a single-use proof.
     */
    private function postRefreshing(string $path, string $json): ResponseInterface
    {
        try {
            return $this->authzHttp->post($path, [
                'body' => $json,
                'headers' => ['Content-Type' => 'application/json'],
                'http_errors' => false,
            ]);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $path . ' failed');
        }
    }

    // ------------------------------------------------------------------
    // §25 Account lifecycle and MFA enrolment
    // ------------------------------------------------------------------

    /**
     * `POST /api/v1/auth/mfa/enroll` (CONTRACT.md §25.1) — start voluntary TOTP enrolment for
     * the signed-in user.
     *
     * Changes nothing about the current session. In particular it does **not** clear the §17
     * decision memo: the subject has not changed, and discarding a warm memo on an unrelated
     * profile action costs a round trip on every check that follows (§25.2 rule 3).
     */
    public function mfaEnroll(): MfaEnrollment
    {
        $this->ensureOpen();
        $this->requireNotSignedOut('mfaEnroll');

        return $this->readMfaEnrollment(
            $this->postRefreshing(self::MFA_ENROLL_PATH, '[]'),
            'mfaEnroll',
        );
    }

    /**
     * `POST /api/v1/auth/mfa/confirm` (CONTRACT.md §25.1) — activate the factor
     * {@see self::mfaEnroll()} offered. Returns whether MFA is now enabled.
     *
     * `$currentPassword` (CONTRACT.md §5.2 rule 4) is the caller's own password, sent as
     * `current_password` only when given. The server requires it once the account already has a
     * confirmed factor (`400 validation_error` without it, `401` when wrong — and a wrong one
     * counts toward lockout). This request is never re-sent after that `401`.
     */
    public function mfaConfirm(
        string $totpCode,
        #[\SensitiveParameter] Sensitive|string|null $currentPassword = null,
        #[\SensitiveParameter] Sensitive|string|null $stepUpToken = null,
        ?FactorProof $factorProof = null,
    ): bool {
        $this->ensureOpen();
        $this->requireNotSignedOut('mfaConfirm');
        $body = ['totp_code' => $totpCode];
        if ($currentPassword !== null) {
            $body['current_password'] = $this->reveal($currentPassword);
        }
        $body += $this->secondProofMembers($stepUpToken, $factorProof);
        $http = $this->postAllowingErrorStatus(self::MFA_CONFIRM_PATH, $body);
        if ($http->getStatusCode() !== 200) {
            throw ErrorMapper::fromResponse($http, 'mfaConfirm failed');
        }

        $wire = json_decode((string) $http->getBody(), true);

        return is_array($wire) && ($wire['mfa_enabled'] ?? false) === true;
    }

    // ------------------------------------------------------------------
    // §38 Linking a sign-in provider to an existing account
    // ------------------------------------------------------------------

    /**
     * `GET /api/v1/users/me/federation-links` (CONTRACT.md §38) — the providers linked to the
     * signed-in caller and the providers still available to link.
     *
     * Every §38 operation needs the token of a **console sign-in** ({@see self::login()} and the
     * other first-party sign-ins). A token minted for an OAuth2 client — from the §12, §14, §33
     * or §37 flows, a native sign-in's included — is refused `403` ({@see AuthzError}); this
     * SDK does not try another credential it holds. An app that signed its user in with §37
     * cannot link a second provider here: it sends the user to the AXIAM console (§38.1 rule 9).
     *
     * @throws AuthError no session (raised with no wire call), or `401`
     * @throws \Axiam\Sdk\Core\AuthzError `403`
     */
    public function listMyProviderLinks(): MyProviderLinks
    {
        $this->ensureOpen();
        $this->requireLinkSession('listMyProviderLinks');

        return MyProviderLinks::fromWire(
            $this->federationLinkCall('GET', self::FEDERATION_LINKS_PATH, null, 'listMyProviderLinks'),
        );
    }

    /**
     * `POST /api/v1/users/me/federation-links/start` (CONTRACT.md §38.1 rule 1, 2, 10, 11) —
     * begin linking `$federationConfigId` to the signed-in caller.
     *
     * The application sends the browser to the returned `authorizeUrl`; the SDK neither opens it,
     * follows a redirect, nor generates PKCE or a nonce. `$redirectUri` must be on the
     * deployment's SPA origin list and is passed verbatim, unvalidated. `$currentPassword` is the
     * caller's own password (a directory account's is verified by the server against its
     * directory); `$invitationToken` is the token from an administrator's invitation.
     *
     * The response sets the `__Host-axiam_fed_bind` cookie in THIS client's cookie jar and
     * {@see self::completeProviderLink()} is refused `401` without it: start and complete one link
     * through the same `AxiamClient`. The request is not retried and not re-sent by the §9 guard
     * (it does not pass through it). Console sign-in only, see {@see self::listMyProviderLinks()}.
     *
     * @throws NetworkError `400` (a {@see \Axiam\Sdk\Management\ValidationError}) or `429`
     * @throws AuthError `401` (wrong password)
     * @throws \Axiam\Sdk\Core\AuthzError `403`; `404` is a {@see \Axiam\Sdk\Management\NotFoundError}
     */
    public function startProviderLink(
        string $federationConfigId,
        string $redirectUri,
        Sensitive|string $currentPassword,
        Sensitive|string|null $invitationToken = null,
        ?FactorProof $factorProof = null,
    ): ProviderLinkStart {
        $this->ensureOpen();
        $this->requireLinkSession('startProviderLink');

        $body = [
            'federation_config_id' => $federationConfigId,
            'redirect_uri' => $redirectUri,
            'current_password' => $this->reveal($currentPassword),
        ];
        if ($invitationToken !== null) {
            $body['invitation_token'] = $this->reveal($invitationToken);
        }
        $body += $this->secondProofMembers(null, $factorProof);

        return ProviderLinkStart::fromWire(
            $this->federationLinkCall('POST', self::FEDERATION_LINKS_PATH . '/start', $body, 'startProviderLink'),
        );
    }

    /**
     * `POST /api/v1/users/me/federation-links/complete` (CONTRACT.md §38.1) — finish a link at
     * the `redirect_uri` callback, with the `state` {@see self::startProviderLink()} returned and
     * the provider's `code`.
     *
     * Must run on the client that started the link: the binding cookie is in its jar (rule 10).
     * `already_linked: true` is a success; the result's `link->externalAccount` is what the
     * person should be shown (rule 13). A `409` (the identity belongs to another account) is not
     * turned into an unlink and re-link.
     *
     * @throws AuthError `401`, including a missing binding cookie, a spent, foreign or expired state
     * @throws \Axiam\Sdk\Core\AuthzError `403` or `409` ({@see \Axiam\Sdk\Management\ConflictError})
     */
    public function completeProviderLink(
        string $state,
        Sensitive|string $code,
        ?string $callbackConfigId = null,
        ?string $iss = null,
    ): ProviderLinkResult
    {
        $this->ensureOpen();
        $this->requireLinkSession('completeProviderLink');

        return ProviderLinkResult::fromWire($this->federationLinkCall(
            'POST',
            self::FEDERATION_LINKS_PATH . '/complete',
            ['state' => $state, 'code' => $this->reveal($code)] + OidcEngine::callbackMembers($callbackConfigId, $iss),
            'completeProviderLink',
        ));
    }

    /**
     * `DELETE /api/v1/users/me/federation-links/{link_id}` (CONTRACT.md §38) — remove one of the
     * caller's own provider links. The body `{"current_password": …}` rides on the `DELETE`.
     *
     * A `409` means the unlink would remove the account's last way in. Never retried.
     *
     * @throws NetworkError `400`
     * @throws AuthError `401` (wrong password)
     * @throws \Axiam\Sdk\Core\AuthzError `403` or `409`; `404` is a {@see \Axiam\Sdk\Management\NotFoundError}
     */
    public function unlinkProvider(
        string $linkId,
        Sensitive|string $currentPassword,
        ?FactorProof $factorProof = null,
    ): void {
        $this->ensureOpen();
        $this->requireLinkSession('unlinkProvider');
        if (preg_match(self::UUID_RE, $linkId) !== 1) {
            throw NetworkError::fromMessage('unlinkProvider: the link id is not a UUID');
        }

        $this->federationLinkCall(
            'DELETE',
            self::FEDERATION_LINKS_PATH . '/' . $linkId,
            ['current_password' => $this->reveal($currentPassword)] + $this->secondProofMembers(null, $factorProof),
            'unlinkProvider',
        );
    }

    /**
     * `POST /api/v1/users/me/federation-links/step-up/start` (contract 1.75) — a new sign-in at a
     * provider that is already linked, to confirm a change without a password.
     *
     * Send the browser to `authorizeUrl` and finish with
     * {@see self::completeProviderLinkStepUp()} on this same client: the start sets the
     * browser-binding cookie. Sent once.
     *
     * @throws \Axiam\Sdk\Core\AuthzError `403`; `step_up_unavailable` says why in `getReasonCode()`
     */
    public function startProviderLinkStepUp(string $linkId, string $redirectUri): ProviderLinkStart
    {
        $this->ensureOpen();
        $this->requireLinkSession('startProviderLinkStepUp');

        return ProviderLinkStart::fromWire($this->federationLinkCall(
            'POST',
            self::FEDERATION_LINKS_PATH . '/step-up/start',
            ['link_id' => $linkId, 'redirect_uri' => $redirectUri],
            'startProviderLinkStepUp',
        ));
    }

    /**
     * `POST /api/v1/users/me/federation-links/step-up/complete` (contract 1.75). Returns the token
     * to pass, as {@see LinkProof::stepUpToken()}, to one start, unlink or accept. Sent once.
     */
    public function completeProviderLinkStepUp(
        string $state,
        #[\SensitiveParameter] Sensitive|string $code,
        ?string $callbackConfigId = null,
        ?string $iss = null,
    ): ProviderLinkStepUp
    {
        $this->ensureOpen();
        $this->requireLinkSession('completeProviderLinkStepUp');

        return ProviderLinkStepUp::fromWire($this->federationLinkCall(
            'POST',
            self::FEDERATION_LINKS_PATH . '/step-up/complete',
            ['state' => $state, 'code' => $this->reveal($code)] + OidcEngine::callbackMembers($callbackConfigId, $iss),
            'completeProviderLinkStepUp',
        ));
    }

    /**
     * {@see self::startProviderLink()} with a {@see LinkProof} in place of the password
     * (contract 1.75). Sent once.
     */
    public function startProviderLinkWithProof(
        string $federationConfigId,
        string $redirectUri,
        LinkProof $proof,
        #[\SensitiveParameter] Sensitive|string|null $invitationToken = null,
        ?FactorProof $factorProof = null,
    ): ProviderLinkStart {
        $this->ensureOpen();
        $this->requireLinkSession('startProviderLinkWithProof');

        $body = ['federation_config_id' => $federationConfigId, 'redirect_uri' => $redirectUri]
            + $proof->toBody() + $this->secondProofMembers(null, $factorProof);
        if ($invitationToken !== null) {
            $body['invitation_token'] = $this->reveal($invitationToken);
        }

        return ProviderLinkStart::fromWire($this->federationLinkCall(
            'POST',
            self::FEDERATION_LINKS_PATH . '/start',
            $body,
            'startProviderLinkWithProof',
        ));
    }

    /**
     * {@see self::unlinkProvider()} with a {@see LinkProof} in place of the password
     * (contract 1.75). Sent once.
     */
    public function unlinkProviderWithProof(string $linkId, LinkProof $proof, ?FactorProof $factorProof = null): void
    {
        $this->ensureOpen();
        $this->requireLinkSession('unlinkProviderWithProof');
        if (preg_match(self::UUID_RE, $linkId) !== 1) {
            throw NetworkError::fromMessage('unlinkProviderWithProof: the link id is not a UUID');
        }

        $this->federationLinkCall(
            'DELETE',
            self::FEDERATION_LINKS_PATH . '/' . $linkId,
            $proof->toBody() + $this->secondProofMembers(null, $factorProof),
            'unlinkProviderWithProof',
        );
    }

    /**
     * `POST /api/v1/auth/federation/link-offer` (contract 1.75, §38.3) — who the offer of a
     * refused sign-in would link. No session is needed, but the offer works only on the client
     * (cookie jar) of that sign-in.
     *
     * @throws AuthError `401`; `getReasonCode()` `link_offer_invalid` when the offer is gone
     */
    public function getProviderLinkOffer(#[\SensitiveParameter] Sensitive|string $offer): ProviderLinkOffer
    {
        $this->ensureOpen();

        return ProviderLinkOffer::fromWire($this->federationLinkCall(
            'POST',
            self::LINK_OFFER_PATH,
            ['offer' => $this->reveal($offer)],
            'getProviderLinkOffer',
        ));
    }

    /**
     * `POST /api/v1/auth/federation/link-offer/decline` (contract 1.75) — drop the offer. Succeeds
     * too when it is already gone. No session is needed.
     */
    public function declineProviderLinkOffer(#[\SensitiveParameter] Sensitive|string $offer): void
    {
        $this->ensureOpen();

        $this->federationLinkCall(
            'POST',
            self::LINK_OFFER_PATH . '/decline',
            ['offer' => $this->reveal($offer)],
            'declineProviderLinkOffer',
        );
    }

    /**
     * `POST /api/v1/users/me/federation-links/offer/complete` (contract 1.75) — link the offered
     * identity to the signed-in account.
     *
     * Call it after an ordinary sign-in (MFA included) on the client of the refused sign-in. Pass
     * `$proof` when a `403` asks for it (`getReasonCode()` `current_password`, or
     * `getErrorCode()` `step_up_required`). A `409` with `signed_in_to_another_account` leaves
     * the offer usable. Sent once; show the person `link->externalAccount`.
     */
    public function acceptProviderLinkOffer(
        #[\SensitiveParameter] Sensitive|string $offer,
        ?LinkProof $proof = null,
        ?FactorProof $factorProof = null,
    ): ProviderLinkResult {
        $this->ensureOpen();
        $this->requireLinkSession('acceptProviderLinkOffer');

        return ProviderLinkResult::fromWire($this->federationLinkCall(
            'POST',
            self::FEDERATION_LINKS_PATH . '/offer/complete',
            ['offer' => $this->reveal($offer)] + ($proof?->toBody() ?? [])
                + $this->secondProofMembers(null, $factorProof),
            'acceptProviderLinkOffer',
        ));
    }

    /**
     * The one request path of the §38 operations: the shared cookie-jar client (so the binding
     * cookie is stored on start and sent on complete) and every non-2xx mapped once through the
     * §27 mapper (§38.2). The read is refreshed and replayed once on a `401` (§9); the three
     * writes are sent exactly once. The context string names the
     * operation only — never a request field.
     *
     * @param array<string,mixed>|null $body
     * @return array<string,mixed>
     */
    private function federationLinkCall(string $method, string $path, ?array $body, string $operation): array
    {
        $options = ['http_errors' => false];
        if ($body !== null) {
            $options['json'] = $body;
        }

        try {
            $client = $method === 'GET' ? $this->authzHttp : $this->plainHttp;
            $http = $client->request($method, $path, $options);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $operation . ' failed');
        }

        $status = $http->getStatusCode();
        if ($status < 200 || $status >= 300) {
            throw \Axiam\Sdk\Management\ManagementErrorMapper::fromResponse($http, $operation . ' failed');
        }

        $wire = json_decode((string) $http->getBody(), true);

        return is_array($wire) ? $wire : [];
    }

    /**
     * `step_up_token` and `factor_proof` of a change to the caller's own factors or links, each
     * sent only when given (§5.2 rule 4, §38.1 rule 20).
     *
     * @return array<string,mixed>
     */
    private function secondProofMembers(
        #[\SensitiveParameter] Sensitive|string|null $stepUpToken,
        ?FactorProof $factorProof,
    ): array {
        $members = [];
        if ($stepUpToken !== null) {
            $members['step_up_token'] = $this->reveal($stepUpToken);
        }
        if ($factorProof !== null) {
            $members['factor_proof'] = $factorProof->toWire();
        }

        return $members;
    }

    /** §38: every operation needs a signed-in caller; refused client-side, with no wire call, without one. */
    /** §9 rule 9: after a logout an authenticated call fails without being sent. */
    private function requireNotSignedOut(string $operation): void
    {
        if ($this->session->isSignedOut()) {
            throw new AuthError($operation . ': logged out, sign in again before this call');
        }
    }

    private function requireLinkSession(string $operation): void
    {
        if ($this->session->accessToken() === null) {
            throw new AuthError(sprintf(
                '%s requires a console sign-in (CONTRACT.md §38.1 rule 9): sign in with login() first.',
                $operation,
            ));
        }
    }

    /**
     * `POST /api/v1/auth/mfa/setup/enroll` (CONTRACT.md §25.1) — start the enrolment a
     * {@see self::login()} demanded.
     *
     * Reached when `login()` returns {@see LoginResult::$mfaSetupRequired}: the tenant requires
     * MFA and this account has none. There is no session yet — the setup token *is* the
     * credential.
     */
    public function mfaSetupEnroll(Sensitive|string $setupToken): MfaEnrollment
    {
        $this->ensureOpen();

        return $this->readMfaEnrollment(
            $this->postAllowingErrorStatus(self::MFA_SETUP_ENROLL_PATH, [
                'setup_token' => $this->reveal($setupToken),
            ]),
            'mfaSetupEnroll',
        );
    }

    /**
     * `POST /api/v1/auth/mfa/setup/confirm` (CONTRACT.md §25.1) — finish forced enrolment and,
     * with it, the login that was interrupted.
     *
     * Adopts credentials exactly as {@see self::login()} does, because it *is* the completion
     * of a login (§25.2 rule 2) — including capturing the session's first CSRF token.
     */
    public function mfaSetupConfirm(Sensitive|string $setupToken, string $totpCode): LoginResult
    {
        $this->ensureOpen();

        return $this->session->signIn(function (SignIn $signIn) use ($setupToken, $totpCode): LoginResult {
            $http = $this->postAllowingErrorStatus(self::MFA_SETUP_CONFIRM_PATH, [
                'setup_token' => $this->reveal($setupToken),
                'totp_code' => $totpCode,
            ], $signIn->options());

            return $this->handleLoginResponse($http, $signIn);
        });
    }

    /**
     * `POST /api/v1/auth/verify-email` (CONTRACT.md §25.1).
     *
     * Unauthenticated: a user whose address is unverified may have no session at all.
     * `$tenantId` is a **body** field here — this is not an `/oauth2` endpoint, so §12.1 rule 2's
     * query-parameter convention does not reach it.
     */
    public function verifyEmail(Sensitive|string $token, string $tenantId): void
    {
        $this->ensureOpen();
        $this->postExpectingNoContent(self::VERIFY_EMAIL_PATH, [
            'token' => $this->reveal($token),
            'tenant_id' => $tenantId,
        ], 'verifyEmail');
    }

    /**
     * `POST /api/v1/auth/resend-verification` (CONTRACT.md §25.1) — the **unauthenticated**
     * resend, for a caller with no session.
     *
     * **Returns normally whatever the outcome.** The address may not exist, may already be
     * verified, or may be over the daily limit, and the server answers identically in every
     * case because it takes an address from an anonymous caller: anything else is an oracle
     * for which addresses have accounts (§25.4).
     *
     * A caller that *is* signed in wants {@see self::resendOwnVerification()}, which says
     * what happened. §25.7 rule 2 forbids routing either of these to the other, and this SDK
     * does not.
     */
    public function resendVerification(string $email, string $tenantId): void
    {
        $this->ensureOpen();
        $this->postExpectingNoContent(self::RESEND_VERIFICATION_PATH, [
            'email' => $email,
            'tenant_id' => $tenantId,
        ], 'resendVerification');
    }

    /**
     * `POST /api/v1/users/me/resend-verification` (CONTRACT.md §25.1, §25.7) — resend the
     * **signed-in caller's own** verification mail, and say what happened.
     *
     * Takes no address. The server reads it off the caller's own record, and this signature
     * deliberately offers no way to name a different one: a parameter here would let an
     * authenticated session mail an arbitrary address.
     *
     * Unlike {@see self::resendVerification()} this reports the outcome, because the caller
     * is signed in to the account it is asking about and none of the outcomes tells it
     * anything it did not already bring with it:
     *
     * - returns — a token was minted and the mail **enqueued**. Delivery is asynchronous and
     *   can still fail at the provider; a queue that accepts everything in front of a
     *   provider that rejects it looks exactly like this succeeding (§25.7 rule 3).
     * - `409` — already verified, or the account is in a state that must not be sent a live
     *   token. Raised as the §2 mapping of `409`.
     * - `429` — the daily resend limit. Raised as the §2 mapping of `429`.
     *
     * §25.7 rule 2 forbids falling back to the unauthenticated endpoint on either failure,
     * and this SDK does not: that fallback turns both back into a silent success and
     * restores the bug this operation exists to fix, with an extra round trip.
     *
     * @throws AuthError  when there is no session — raised client-side, with no wire call.
     * @throws \Axiam\Sdk\Core\AuthzError   on the `409`: already verified, or an account
     *     state that must not be sent a live token.
     * @throws NetworkError on the `429`: the daily resend limit is reached.
     */
    public function resendOwnVerification(): void
    {
        $this->ensureOpen();
        if ($this->session->accessToken() === null) {
            throw new AuthError(
                'resendOwnVerification requires an authenticated session: it resends the mail '
                . 'for the account you are signed in to, and names no address (CONTRACT.md §25.7). '
                . 'Use resendVerification($email, $tenantId) when there is no session.',
            );
        }

        // The empty object, exactly as `mfaEnroll` sends: the server takes the address off
        // the caller's own record, and §25.6 asks for a request carrying NO address field.
        $http = $this->postRefreshing(self::RESEND_OWN_VERIFICATION_PATH, '[]');
        if ($http->getStatusCode() < 200 || $http->getStatusCode() >= 300) {
            throw ErrorMapper::fromResponse($http, 'resendOwnVerification failed');
        }
    }

    /**
     * `POST /api/v1/auth/reset` (CONTRACT.md §25.1) — ask for a reset mail.
     *
     * **Returns normally whether or not the address exists**, and this SDK exposes no way to
     * tell the two apart. That is not an omission to improve on: a client that surfaced a
     * "no such user" state — even one inferred from timing — would turn the endpoint into the
     * account-enumeration oracle its uniform response exists to prevent (§25.4).
     */
    public function requestPasswordReset(PasswordResetRequest $request): void
    {
        $this->ensureOpen();

        $body = ['email' => $request->email];
        $orgSlug = $request->orgSlug ?? $this->orgSlug;
        if ($orgSlug !== null) {
            $body['org_slug'] = $orgSlug;
        }
        if ($request->tenantId !== null) {
            $body['tenant_id'] = $request->tenantId;
        } else {
            $body += $request->tenantSlug !== null
                ? ['tenant_slug' => $request->tenantSlug]
                : $this->configuredTenant();
        }

        $this->postExpectingNoContent(self::RESET_PATH, $body, 'requestPasswordReset');
    }

    /**
     * `GET /api/v1/auth/reset/context` (CONTRACT.md §25.1) — the OPAQUE policy for the account
     * a reset token belongs to.
     *
     * Call this before {@see self::confirmPasswordReset()} on any tenant that might have §23
     * enabled: the client has to build a registration record, and building one needs parameters
     * it cannot know before it has a token to ask with. Sending a plaintext password to a
     * tenant in `opaque_mode: required` is refused, and refused late (§25.4 rule 1).
     *
     * A `404` means unknown, expired **or** already-consumed, deliberately without
     * distinguishing them; this SDK does not distinguish them either (§25.4 rule 3).
     */
    public function passwordResetContext(#[\SensitiveParameter] Sensitive|string $token): PasswordResetContext
    {
        $this->ensureOpen();

        try {
            // The token travels as a query PARAMETER, built through Guzzle's `query` option
            // rather than string concatenation: a token spliced onto "?token=" unescaped can
            // end the query early, and one escaped into the PATH 404s in a way that reads
            // exactly like an expired token.
            $http = $this->plainHttp->get(self::RESET_CONTEXT_PATH, [
                'query' => ['token' => $this->reveal($token)],
                'http_errors' => false,
            ]);
        } catch (\Throwable) {
            // The URL holds the token, and the library's error text and trace quote it.
            throw NetworkError::fromMessage(self::RESET_CONTEXT_PATH . ' failed: the transfer failed');
        }

        if ($http->getStatusCode() !== 200) {
            throw ErrorMapper::fromResponse($http, 'passwordResetContext failed');
        }

        $wire = json_decode((string) $http->getBody(), true);
        $opaque = is_array($wire) ? ($wire['opaque'] ?? null) : null;

        return new PasswordResetContext(is_array($opaque) ? $opaque : null);
    }

    /** `POST /api/v1/auth/reset/confirm` (CONTRACT.md §25.1) — set the new password. */
    public function confirmPasswordReset(PasswordResetConfirmation $confirmation): void
    {
        $this->ensureOpen();

        $body = [
            'token' => $this->reveal($confirmation->token),
            'new_password' => $this->reveal($confirmation->newPassword),
            'tenant_id' => $confirmation->tenantId,
        ];
        if ($confirmation->opaque !== null) {
            $body['opaque'] = $confirmation->opaque;
        }

        $this->postExpectingNoContent(self::RESET_CONFIRM_PATH, $body, 'confirmPasswordReset');
    }

    private function readMfaEnrollment(ResponseInterface $http, string $operation): MfaEnrollment
    {
        if ($http->getStatusCode() !== 200) {
            throw ErrorMapper::fromResponse($http, $operation . ' failed');
        }

        $wire = json_decode((string) $http->getBody(), true);
        if (!is_array($wire)) {
            throw NetworkError::fromResponse($http, $operation . ': response body is not a JSON object');
        }

        return new MfaEnrollment(
            secretBase32: new Sensitive((string) ($wire['secret_base32'] ?? '')),
            totpUri: new Sensitive((string) ($wire['totp_uri'] ?? '')),
        );
    }

    /** @param array<string,mixed> $body */
    private function postExpectingNoContent(string $path, array $body, string $operation): void
    {
        $http = $this->postAllowingErrorStatus($path, $body);
        $status = $http->getStatusCode();
        if ($status !== 200 && $status !== 202 && $status !== 204) {
            throw ErrorMapper::fromResponse($http, $operation . ' failed');
        }
    }


    // ------------------------------------------------------------------
    // §24 WebAuthn / passkeys — the relying-party layer
    //
    // PHP runs on a server, which has no authenticator, so §24.6b's linked-API
    // helper is deliberately absent: rule 2 forbids emulating one in software,
    // and a "credential" held in process memory is not a second factor. What is
    // here is the half that talks to AXIAM, plus §24.6a's JSON bridge — which is
    // what lets the browser half of a PHP relying party run the ceremony with
    // its own platform API and hand the response string straight back.
    // ------------------------------------------------------------------

    /**
     * `POST /api/v1/auth/webauthn/register/start` (CONTRACT.md §24.1) — begin enrolling a
     * passkey for the signed-in user.
     *
     * Requires a session, and refuses **client-side with no wire call** when there is none —
     * the shape §1.1 rule 3 requires of `getUserInfo`.
     *
     * The returned options are the server's, untouched (§24.0). A `503` here means the
     * tenant's attestation policy needs FIDO metadata the server cannot reach: a configuration
     * state, not a transient one, and §24.4 rule 2 deliberately does not retry it.
     */
    public function webauthnRegisterStart(): WebauthnChallenge
    {
        $this->ensureOpen();
        $this->requireWebauthnSession('webauthnRegisterStart');

        return $this->webauthnStart(self::WEBAUTHN_REGISTER_START_PATH, '{}');
    }

    /**
     * `POST /api/v1/auth/webauthn/step-up/start` (CONTRACT.md §24.1, contract 1.77) — a challenge
     * for a passkey or security key of the signed-in account. It proves a factor and signs nobody
     * in: pass the signed response, with this `stateToken`, to {@see FactorProof::webauthn()} for
     * the next change.
     *
     * @throws AuthError `401` (no session, or the account has no passkey or security key)
     * @throws \Axiam\Sdk\Core\AuthzError `403` for a token minted for an OAuth2 client
     */
    public function webauthnStepUpStart(): WebauthnChallenge
    {
        $this->ensureOpen();
        $this->requireWebauthnSession('webauthnStepUpStart');

        return $this->webauthnStart(self::WEBAUTHN_STEP_UP_START_PATH, '');
    }

    /**
     * `POST /api/v1/auth/webauthn/register/finish` (CONTRACT.md §24.1) — hand the
     * authenticator's answer back and store the credential.
     *
     * `$response` is the platform's own response JSON, **verbatim** (§24.6a rule 2):
     * `credential.toJSON()` from a browser, or `registrationResponseJson` from Android's
     * Credential Manager relayed by a mobile client. It reaches the wire byte for byte,
     * because re-encoding a signed buffer is three chances to corrupt it in service of
     * nothing.
     *
     * `$currentPassword` (CONTRACT.md §5.2 rule 4) is the caller's own password, sent as
     * `current_password` only when given. The server requires it when the account already has a
     * confirmed factor (`400 validation_error` without it, `401` when wrong, counted toward
     * lockout); this request is never re-sent after that `401`.
     */
    public function webauthnRegisterFinish(
        Sensitive|string $stateToken,
        string $credentialName,
        string $response,
        Sensitive|string|null $currentPassword = null,
        #[\SensitiveParameter] Sensitive|string|null $stepUpToken = null,
        ?FactorProof $factorProof = null,
    ): WebauthnCredential {
        $this->ensureOpen();
        $this->requireWebauthnSession('webauthnRegisterFinish');

        $extra = ['credential_name' => $credentialName];
        if ($currentPassword !== null) {
            $extra['current_password'] = $this->reveal($currentPassword);
        }
        $extra += $this->secondProofMembers($stepUpToken, $factorProof);
        $body = $this->webauthnFinishBody(
            $stateToken,
            $response,
            'webauthnRegisterFinish',
            $extra,
        );

        $http = $this->postRawJson(self::WEBAUTHN_REGISTER_FINISH_PATH, $body);
        $status = $http->getStatusCode();
        if ($status !== 200 && $status !== 201) {
            throw $this->registerFinishError($http);
        }

        $wire = $this->webauthnWire($http, 'webauthnRegisterFinish');
        $lastUsed = $wire['last_used_at'] ?? null;

        return new WebauthnCredential(
            id: (string) ($wire['id'] ?? ''),
            credentialId: (string) ($wire['credential_id'] ?? ''),
            name: (string) ($wire['name'] ?? ''),
            credentialType: (string) ($wire['credential_type'] ?? ''),
            createdAt: (string) ($wire['created_at'] ?? ''),
            lastUsedAt: is_string($lastUsed) && $lastUsed !== '' ? $lastUsed : null,
            algorithm: is_string($wire['algorithm'] ?? null) ? $wire['algorithm'] : null,
        );
    }

    /**
     * `POST /api/v1/auth/webauthn/authenticate/start` (CONTRACT.md §24.1) — begin the
     * **second-factor** ceremony.
     *
     * Continues a {@see self::login()} that answered `mfaRequired` with `"webauthn"` among its
     * available methods; `$challengeToken` is that login's token. A different flow from
     * {@see self::webauthnDiscoverableStart()}, not the same one with a flag (§24.2) — which
     * is why the token is required here and absent there.
     */
    public function webauthnAuthenticateStart(Sensitive|string $challengeToken): WebauthnChallenge
    {
        $this->ensureOpen();
        $body = json_encode(
            ['challenge_token' => $this->reveal($challengeToken)],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );

        return $this->webauthnStart(self::WEBAUTHN_AUTH_START_PATH, $body);
    }

    /**
     * `POST /api/v1/auth/webauthn/authenticate/finish` (CONTRACT.md §24.1).
     *
     * On success the client is signed in: the server sets the same cookie triple
     * `POST /api/v1/auth/login` sets, and the §17 decision memo is cleared because the subject
     * changed (§24.3).
     */
    public function webauthnAuthenticateFinish(Sensitive|string $stateToken, string $response): WebauthnLoginResult
    {
        return $this->webauthnFinish(
            self::WEBAUTHN_AUTH_FINISH_PATH,
            $stateToken,
            $response,
            'webauthnAuthenticateFinish',
        );
    }

    /**
     * `POST /api/v1/auth/webauthn/authenticate/discoverable/start` (CONTRACT.md §24.1) —
     * begin the usernameless ceremony.
     *
     * A **primary factor**: nothing precedes it, `allowCredentials` comes back empty, and the
     * assertion itself identifies the user. Pass `null` for `$workspace` to have it filled
     * from this client's own configured identity.
     *
     * Unlike `authenticate/finish`, `discoverable/finish` fires the `login.post_auth` reactor
     * hook (§22.5) — the former continues a login already gated at its password step, and this
     * one has no such step.
     */
    public function webauthnDiscoverableStart(?WebauthnWorkspace $workspace = null): WebauthnChallenge
    {
        $this->ensureOpen();

        return $this->webauthnStart(
            self::WEBAUTHN_DISCOVERABLE_START_PATH,
            json_encode($this->webauthnWorkspaceBody($workspace), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
        );
    }

    /**
     * `POST /api/v1/auth/webauthn/authenticate/discoverable/finish` (CONTRACT.md §24.1).
     * Adopts credentials exactly as {@see self::webauthnAuthenticateFinish()} does.
     */
    public function webauthnDiscoverableFinish(Sensitive|string $stateToken, string $response): WebauthnLoginResult
    {
        return $this->webauthnFinish(
            self::WEBAUTHN_DISCOVERABLE_FINISH_PATH,
            $stateToken,
            $response,
            'webauthnDiscoverableFinish',
        );
    }

    /**
     * `POST /api/v1/auth/webauthn/setup/register/start` (CONTRACT.md §24.1, contract 1.45) —
     * begin enrolling a passkey or security key as the FIRST factor of a forced login
     * enrolment.
     *
     * Reached exactly where {@see self::mfaSetupEnroll()} is: `login()` returned
     * {@see LoginResult::$mfaSetupRequired}, and `$setupToken` is that result's
     * `$setupToken`. There is no session — the setup token *is* the credential, and unlike
     * {@see self::webauthnRegisterStart()} this call takes **no** session and MUST NOT be
     * given one: an SDK that attached the caller's own session here would hand the server a
     * second credential §24.1 does not ask for and does not want.
     *
     * A `503` here means the tenant's attestation policy needs FIDO metadata the server
     * cannot reach — a configuration state, not a transient one, and (mirroring
     * {@see self::webauthnRegisterStart()}) this is never retried.
     */
    public function webauthnSetupRegisterStart(Sensitive|string $setupToken): WebauthnChallenge
    {
        $this->ensureOpen();

        $body = json_encode(
            ['setup_token' => $this->reveal($setupToken)],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES,
        );

        return $this->webauthnStart(self::WEBAUTHN_SETUP_REGISTER_START_PATH, $body, withoutSessionCredentials: true);
    }

    /**
     * `POST /api/v1/auth/webauthn/setup/register/finish` (CONTRACT.md §24.1, contract 1.45) —
     * finish enrolling the passkey or security key {@see self::webauthnSetupRegisterStart()}
     * offered, and with it the login that was interrupted.
     *
     * **Adopts credentials exactly as {@see self::mfaSetupConfirm()} does** (CONTRACT.md
     * §25.2 rule 2): both `mfa_setup_confirm` and `webauthn_setup_register_finish` *are* the
     * completion of a login, both answer `LoginSuccessResponse`, and §24.3's five adoption
     * rules apply to both — including capturing the session's first CSRF token and clearing
     * the §17 decision memo. A caller who chose a passkey over TOTP must end up in the exact
     * same signed-in state as one who did not.
     *
     * `$response` is the platform's own response JSON, **verbatim** (§24.6a rule 2), exactly
     * as {@see self::webauthnRegisterFinish()} treats it.
     *
     * Like {@see self::webauthnSetupRegisterStart()}, this takes no session and MUST NOT be
     * given one — the setup token is the only credential this pair accepts.
     */
    public function webauthnSetupRegisterFinish(
        Sensitive|string $setupToken,
        Sensitive|string $stateToken,
        string $credentialName,
        string $response,
    ): LoginResult {
        $this->ensureOpen();

        return $this->session->signIn(function (SignIn $signIn) use ($setupToken, $stateToken, $credentialName, $response): LoginResult {
            $body = $this->webauthnFinishBody(
                $stateToken,
                $response,
                'webauthnSetupRegisterFinish',
                [
                    'credential_name' => $credentialName,
                    'setup_token' => $this->reveal($setupToken),
                ],
            );

            $http = $this->postRawJson(
                self::WEBAUTHN_SETUP_REGISTER_FINISH_PATH,
                $body,
                // The setup token in the body is the only credential (§24.1).
                $signIn->options(sendCookies: false),
            );
            $signIn->assertCurrent();
            if ($http->getStatusCode() !== 200) {
                throw $this->setupRegisterFinishError($http);
            }

            $wire = json_decode((string) $http->getBody(), true);

            return $this->loginResultFromSuccessBody($http, $wire, 'webauthnSetupRegisterFinish', $signIn);
        });
    }

    private function webauthnStart(string $path, string $body, bool $withoutSessionCredentials = false): WebauthnChallenge
    {
        $http = $withoutSessionCredentials
            ? $this->postWithoutSessionCredentials($path, $body)
            : ($path === self::WEBAUTHN_REGISTER_START_PATH || $path === self::WEBAUTHN_STEP_UP_START_PATH
                ? $this->postRefreshing($path, $body)
                : $this->postRawJson($path, $body));
        if ($http->getStatusCode() !== 200) {
            throw ErrorMapper::fromResponse($http, 'webauthn start failed');
        }

        $wire = $this->webauthnWire($http, 'webauthn start');
        $challenge = $wire['challenge'] ?? [];
        $stateToken = $wire['state_token'] ?? '';

        return new WebauthnChallenge(
            challenge: is_array($challenge) ? $challenge : [],
            stateToken: new Sensitive(is_string($stateToken) ? $stateToken : ''),
        );
    }

    /** The shared tail of both authentication ceremonies. */
    private function webauthnFinish(
        string $path,
        Sensitive|string $stateToken,
        string $response,
        string $operation,
    ): WebauthnLoginResult {
        $this->ensureOpen();

        return $this->session->signIn(function (SignIn $signIn) use ($path, $stateToken, $response, $operation): WebauthnLoginResult {
            $http = $this->postRawJson(
                $path,
                $this->webauthnFinishBody($stateToken, $response, $operation),
                $signIn->options(),
            );
            $signIn->assertCurrent();
            if ($http->getStatusCode() !== 200) {
                throw ErrorMapper::fromResponse($http, $operation . ' failed');
            }

            $wire = $this->webauthnWire($http, $operation);
            // §17.1 rule 9 / §24.3 rule 4 / §5.2 rule 1: adoption clears the memo and what an
            // earlier login reported; a passkey sign-in reports no LoginUserInfo.
            $signIn->adopt($http);

            return new WebauthnLoginResult(
                accessToken: new Sensitive((string) ($wire['access_token'] ?? '')),
                refreshToken: new Sensitive((string) ($wire['refresh_token'] ?? '')),
                sessionId: (string) ($wire['session_id'] ?? ''),
                expiresIn: (int) ($wire['expires_in'] ?? 0),
            );
        });
    }

    /**
     * Builds a `*_finish` body **as text**, splicing the caller's response JSON in verbatim
     * (§24.0, §24.6a rule 2).
     *
     * Decoding the string and re-encoding it would reorder nothing predictably, round every
     * number through a float, and generally hand the server a byte sequence the authenticator
     * never signed. The one thing this does check is that the string IS a JSON object — the
     * SDK will not POST a body it already knows the server cannot verify.
     *
     * @param array<string,mixed> $extraFields
     */
    private function webauthnFinishBody(
        Sensitive|string $stateToken,
        string $response,
        string $operation,
        array $extraFields = [],
    ): string {
        $trimmed = trim($response);
        try {
            $parsed = json_decode($trimmed, true, flags: JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new AuthError(sprintf(
                '%s: the authenticator response string is not valid JSON. Pass the platform\'s '
                . 'response JSON verbatim (CONTRACT.md §24.6a). %s',
                $operation,
                $e->getMessage(),
            ));
        }

        if (!is_array($parsed) || array_is_list($parsed)) {
            throw new AuthError(sprintf(
                '%s: the authenticator response must be a JSON object (CONTRACT.md §24.6a).',
                $operation,
            ));
        }

        $fields = ['state_token' => $this->reveal($stateToken)] + $extraFields;
        $pairs = [];
        foreach ($fields as $key => $value) {
            $pairs[] = json_encode($key, JSON_THROW_ON_ERROR) . ':' . json_encode($value, JSON_THROW_ON_ERROR);
        }
        $pairs[] = '"response":' . $trimmed;

        return '{' . implode(',', $pairs) . '}';
    }

    /**
     * §24.1: `register/…` needs a session, and the refusal is raised client-side with **no
     * wire call**.
     *
     * The signal is the cached access token rather than a separate flag: this SDK has never
     * kept one, and a second source of truth for "am I signed in" is a second thing to get out
     * of step with the jar.
     */
    private function requireWebauthnSession(string $operation): void
    {
        if ($this->session->accessToken() === null) {
            throw new AuthError(sprintf(
                '%s requires an authenticated session: enrol a passkey while signed in '
                . '(CONTRACT.md §24.1).',
                $operation,
            ));
        }
    }

    /**
     * §24.4 rule 1: the `403` from `register/finish` is the one whose *body* matters.
     *
     * The generic §2 mapping would raise an authorization error reading
     * "webauthnRegisterFinish failed", which tells the person holding the key nothing they can
     * act on. The tenant's attestation policy rejected *this* authenticator, and the server's
     * message is the only place that says which one would be accepted.
     */
    private function registerFinishError(ResponseInterface $http): \Throwable
    {
        return $this->attestationPolicyError($http, 'webauthnRegisterFinish');
    }

    /**
     * §24.4 rule 1, applied to `setup/register/finish`'s own `403`: the tenant's attestation
     * policy rejected *this* authenticator, and the server's message is the only place that
     * says which one would be accepted. Shares {@see self::attestationPolicyError()} with
     * {@see self::registerFinishError()} rather than re-deciding, in its own words, which
     * field a `403` body's message lives in.
     */
    private function setupRegisterFinishError(ResponseInterface $http): \Throwable
    {
        return $this->attestationPolicyError($http, 'webauthnSetupRegisterFinish');
    }

    /**
     * §24.4 rule 1: the `403` from a `…/finish` call is the one whose *body* matters.
     *
     * The generic §2 mapping would raise an authorization error reading "`$operation` failed",
     * which tells the person holding the key nothing they can act on. The tenant's attestation
     * policy rejected *this* authenticator, and the server's message is the only place that
     * says which one would be accepted.
     */
    private function attestationPolicyError(ResponseInterface $http, string $operation): \Throwable
    {
        $context = $operation . ' failed';
        if ($http->getStatusCode() === 403) {
            $wire = json_decode((string) $http->getBody(), true);
            $message = is_array($wire) ? ($wire['message'] ?? null) : null;
            if (is_string($message) && $message !== '') {
                $context .= ': ' . $message;
            }
        }

        return ErrorMapper::fromResponse($http, $context);
    }

    /**
     * Fills the discoverable ceremony's workspace from this client's own configuration when
     * the caller passed none.
     *
     * Only fields that actually have a value are emitted: the server takes either form at
     * either level, and sending `null` for the ones it does not have is indistinguishable from
     * asking it to resolve nothing.
     *
     * @return array<string,string>
     */
    private function webauthnWorkspaceBody(?WebauthnWorkspace $workspace): array
    {
        $orgId = $workspace?->orgId;
        $orgSlug = $workspace?->orgSlug;
        if ($orgId === null && $orgSlug === null) {
            $orgId = $this->orgId;
            $orgSlug = $this->orgSlug;
        }

        if ($orgId !== null) {
            $body = ['org_id' => $orgId];
        } elseif ($orgSlug !== null) {
            $body = ['org_slug' => $orgSlug];
        } else {
            throw new AuthError(
                'webauthnDiscoverableStart needs an organization: construct the client with one, '
                . 'or pass it in the workspace argument (CONTRACT.md §24.1).',
            );
        }

        $tenantId = $workspace !== null ? $workspace->tenantId : null;
        $tenantSlug = $workspace !== null ? $workspace->tenantSlug : null;
        if ($tenantId !== null) {
            $body['tenant_id'] = $tenantId;
        } else {
            $body += $tenantSlug !== null ? ['tenant_slug' => $tenantSlug] : $this->configuredTenant();
        }

        return $body;
    }

    /**
     * Decodes a §24 response body, which is always a JSON object.
     *
     * @return array<string,mixed>
     */
    private function webauthnWire(ResponseInterface $http, string $operation): array
    {
        $wire = json_decode((string) $http->getBody(), true);
        if (!is_array($wire)) {
            throw NetworkError::fromResponse($http, $operation . ': response body is not a JSON object');
        }

        return $wire;
    }

    /**
     * POSTs a body that is already JSON **text**, so the caller's bytes reach the wire
     * unmodified (§24.0). Goes through the same Guzzle client every other REST call uses, so
     * §3 CSRF, §4 cookies, §5 tenant header and §6 TLS all apply.
     * @param array<string,mixed> $options
     */
    private function postRawJson(string $path, string $json, array $options = []): ResponseInterface
    {
        try {
            return $this->plainHttp->post($path, [
                'body' => $json,
                'headers' => ['Content-Type' => 'application/json'],
                'http_errors' => false,
            ] + $options);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $path . ' failed');
        }
    }

    /**
     * Like {@see self::postRawJson()}, except the session's `Authorization` header and
     * `X-CSRF-Token` are never attached, and neither is any cookie this client's shared jar
     * already holds — even when a session is configured (CONTRACT.md §24.1: `setup/register/*`
     * takes no session at all, and an SDK MUST NOT attach one).
     *
     * The request rides a fresh, empty {@see CookieJar} rather than `'cookies' => false`: a
     * `200` from `setup/register/finish` sets the SAME `axiam_access`/`axiam_refresh`/
     * `axiam_csrf` cookie triple `login()` does (§24.3 rule 2), and that has to be captured for
     * adoption to work at all. Guzzle's cookie middleware extracts `Set-Cookie` into whatever
     * jar the request carries; using a scratch jar gets the extraction for free while keeping
     * this request's OWN `Cookie` header empty, and the scratch jar's contents are copied into
     * the shared one afterward — never before, so nothing already in the shared jar is ever
     * read for this request.
     */
    private function postWithoutSessionCredentials(string $path, string $json): ResponseInterface
    {
        $scratchJar = new CookieJar();
        $epoch = $this->session->credentialEpoch();
        try {
            $response = $this->plainHttp->post($path, [
                'body' => $json,
                'headers' => ['Content-Type' => 'application/json'],
                'http_errors' => false,
                'cookies' => $scratchJar,
                AuthMiddleware::NO_SESSION_CREDENTIALS_OPTION => true,
            ]);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $path . ' failed');
        }

        // §9 rule 10: a late answer writes nothing.
        foreach ($epoch === $this->session->credentialEpoch() ? $scratchJar : [] as $cookie) {
            $this->session->cookieJar()->setCookie($cookie);
        }

        return $response;
    }

    /** Accepts a secret either wrapped or bare, like every other §12/§20 secret input. */
    private function reveal(Sensitive|string $value): string
    {
        return $value instanceof Sensitive ? $value->reveal() : $value;
    }

    /**
     * Unverified decode of the CURRENT access token's payload segment (base64url + JSON, NO
     * signature check) — used ONLY to resolve operational identifiers (`jti` for logout,
     * `sub` for the gRPC authz subject id), mirroring the Python/C# sibling SDKs'
     * `_decode_unverified_claims`/`DecodeUnverifiedClaims` helpers. NEVER used for an
     * authorization decision — that is exclusively {@see JwksVerifier::verify()}'s job
     * (SEC-003); this method deliberately does not check `tenant_id` or any signature.
     *
     * @return array<string,mixed>|null
     */
    private function currentClaimsOrNull(): ?array
    {
        $token = $this->session->accessToken();

        return $token === null ? null : self::unverifiedClaims($token);
    }

    /** @return array<string,mixed>|null the payload of `$token`, its signature unchecked */
    private static function unverifiedClaims(string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }

        $decoded = base64_decode(strtr($parts[1], '-_', '+/'), true);
        if ($decoded === false) {
            return null;
        }

        try {
            $claims = json_decode($decoded, true, flags: JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        return is_array($claims) ? $claims : null;
    }

    private function currentSubjectId(): string
    {
        $claims = $this->currentClaimsOrNull();
        $sub = is_array($claims) ? ($claims['sub'] ?? null) : null;

        return is_string($sub) ? $sub : '';
    }
}
