<?php

declare(strict_types=1);

namespace Axiam\Sdk\Oidc;

use Axiam\Sdk\Auth\IdentityClaims;
use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Auth\RefreshGuard;
use Axiam\Sdk\Auth\SignIn;
use Axiam\Sdk\Core\UrlPolicy;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\AuthzError;
use Axiam\Sdk\Core\ErrorMapper;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\OAuthProtocolError;
use Axiam\Sdk\Core\PathSegment;
use Axiam\Sdk\Core\RetryPolicy;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Core\TelemetryDispatcher;
use Axiam\Sdk\Rest\AuthMiddleware;
use Axiam\Sdk\Session;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The OIDC / SSO relying-party engine (CONTRACT.md §12) behind {@see
 * \Axiam\Sdk\AxiamClient}'s nine public `oidc*`/`introspect`/`revoke`/`sso*` methods.
 *
 * Per the T1 TypeScript reference's own judgment call 1 ("Host object"): unlike the
 * TypeScript SDK (whose CI forbids Node-only crypto from leaking into a browser
 * bundle, forcing a separate `OidcClient`), THIS SDK has no such constraint — the
 * canonical §12.2 method names live directly on {@see \Axiam\Sdk\AxiamClient}, exactly
 * as the plan's T8 item says. This class is the internal engine {@see
 * \Axiam\Sdk\AxiamClient} composes (mirroring how it already composes {@see
 * \Axiam\Sdk\AuthzDispatcher} for §1 authz) — never part of the public API surface
 * itself.
 *
 * Everything below is reuse, not reimplementation (§12 forbids forking):
 *   * transport, §4 cookie jar, §5 tenant header, §6 TLS   → the `$http` Guzzle client
 *     ({@see \Axiam\Sdk\AxiamClient}'s OWN `$plainHttp` — AuthMiddleware only, so a 401
 *     from `/oauth2/introspect`/`/oauth2/revoke` structurally can never reach
 *     {@see \Axiam\Sdk\Rest\RefreshMiddleware} and therefore never enters the §9 guard,
 *     §12.3 rule 3);
 *   * §9 single-flight refresh                             → {@see Session::refreshGuard()};
 *   * §12.4 rules 1–2 (alg/kid/signature)                  → {@see JwksVerifier::verifyIdTokenSignature()},
 *     the SAME verifier instance the §10 middleware already uses for AXIAM's own access
 *     tokens (AXIAM's OIDC provider and its own auth server are the SAME origin, so
 *     there is exactly one JWKS to trust — no separate per-`jwks_uri` verifier map is
 *     needed here, unlike a generic multi-issuer RP);
 *   * §12.4 rules 3–6 (issuer/audience/time/nonce)          → {@see IdTokenValidator};
 *   * §7/§12.5 redaction                                    → {@see Sensitive}.
 */
final class OidcClient
{
    public const DISCOVERY_PATH = '/.well-known/openid-configuration';
    public const SSO_START_PATH = '/api/v1/auth/federation/oidc/start';
    public const SSO_CALLBACK_PATH = '/api/v1/auth/federation/oidc/callback';

    /** Path of the public provider-listing endpoint (contract 1.38). */
    public const SSO_PROVIDERS_PATH = '/api/v1/auth/federation/providers';

    /** Path of the plain-OAuth2 federation step-1 endpoint (contract 1.38). */
    public const SSO_OAUTH2_START_PATH = '/api/v1/auth/federation/oauth2/start';

    /** Path of the plain-OAuth2 federation step-2 (callback) endpoint (contract 1.38). */
    public const SSO_OAUTH2_CALLBACK_PATH = '/api/v1/auth/federation/oauth2/callback';

    /** Path of the handoff-code redemption endpoint (contract 1.38). */
    public const SSO_HANDOFF_PATH = '/api/v1/auth/federation/handoff';

    /**
     * Minimum — and default — discovery-cache TTL, in seconds. CONTRACT.md §12.3 rule 6
     * sets a floor of 5 minutes; a smaller configured value is raised to it.
     */
    public const MIN_DISCOVERY_TTL_SECONDS = 300;

    /**
     * The eight query parameters `oidcBegin` owns (§12.1 rule 5). Caller-supplied
     * `$extraParams` may add to the authorization request but never override these.
     *
     * @var list<string>
     */
    private const RESERVED_AUTHORIZE_PARAMS = [
        'response_type', 'client_id', 'redirect_uri', 'scope',
        'state', 'nonce', 'code_challenge', 'code_challenge_method',
    ];

    /** The one spelling of the provider hint (contract 1.65, §12.1); there is no `kc_idp_hint`. */
    private const IDP_HINT_PARAM = 'axiam_idp_hint';

    /** §12.1 `idp_hint` rule 2: the longest hint, in bytes of UTF-8. */
    private const IDP_HINT_MAX_BYTES = 256;

    /** Shape of a UUID, used to reject a slug where §12.3 rule 4 requires a UUID. */
    private const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iD';

    /** @var array<string, array{document: OidcConfiguration, expiresAt: int}> */
    private array $discoveryCache = [];

    /** @var array<string, PromiseInterface> */
    private array $discoveryInFlight = [];

    private readonly int $discoveryTtlSeconds;

    private readonly int $clockSkewSec;

    /**
     * @param Client $http AuthMiddleware ONLY — never RefreshMiddleware (§12.3 rule 3/rule 4).
     * @param string $baseUrl The AXIAM server base URL this engine's client is bound to.
     * @param Session $session The shared session (cookie jar, CSRF, §9 refresh guard).
     * @param JwksVerifier $jwksVerifier The SAME verifier the §10 middleware uses for AXIAM's own access tokens.
     * @param string|null $clientId The relying party's OAuth2 `client_id`.
     * @param Sensitive|null $clientSecret The confidential client's `client_secret`, already Sensitive-wrapped.
     * @param string|null $tenantId Client-level `tenant_id` UUID fallback (§12.3 rule 4).
     * @param string|null $orgId Client-level organization UUID fallback for `ssoStart` (§5.1).
     * @param string|null $orgSlug Client-level organization slug fallback for `ssoStart` (§5.1).
     * @param string|null $tenantSlugForSso Client-level tenant slug fallback for `ssoStart` (§5.1).
     * @param int $discoveryTtlSeconds Discovery-cache TTL, floored to {@see self::MIN_DISCOVERY_TTL_SECONDS}.
     * @param int $clockSkewSec Permitted ID-token clock skew, clamped to {@see IdTokenValidator::MAX_CLOCK_SKEW_SEC}.
     */
    public function __construct(
        private readonly Client $http,
        private readonly string $baseUrl,
        private readonly Session $session,
        private readonly JwksVerifier $jwksVerifier,
        private readonly ?string $clientId = null,
        private readonly ?Sensitive $clientSecret = null,
        private readonly ?string $tenantId = null,
        private readonly ?string $orgId = null,
        private readonly ?string $orgSlug = null,
        private readonly ?string $tenantSlugForSso = null,
        int $discoveryTtlSeconds = self::MIN_DISCOVERY_TTL_SECONDS,
        int $clockSkewSec = IdTokenValidator::MAX_CLOCK_SKEW_SEC,
        /**
         * Whether the owning client was built with a §6.1 mTLS identity, and so whether
         * CONTRACT.md §21.3 rule 2 applies to the calls it makes.
         *
         * The identity is configured once and presented on every request, so "is this call
         * going over mutual TLS" has a whole-client answer here rather than a per-call one.
         */
        private readonly bool $presentsClientCertificate = false,
        /** §16.1's switch, for the calls this engine retries (`cibaPoll`). */
        private readonly bool $retryEnabled = true,
        /** §19, notified before a retry wait; inert when omitted. */
        private readonly ?TelemetryDispatcher $telemetry = null,
        /** The current time in seconds, for the logout token's time claims; `time()` when omitted. */
        private readonly ?\Closure $clock = null,
        /** §12.3 rule 6: the issuer the application configured; `null` to accept any. */
        private readonly ?string $expectedIssuer = null,
    ) {
        $this->discoveryTtlSeconds = max($discoveryTtlSeconds, self::MIN_DISCOVERY_TTL_SECONDS);
        $this->clockSkewSec = IdTokenValidator::resolveClockSkewSec($clockSkewSec);
    }

    // -------------------------------------------------------------------------
    // 1. oidcDiscover
    // -------------------------------------------------------------------------

    /**
     * `GET /.well-known/openid-configuration` (§12.1) — fetch the OIDC discovery
     * document, cached per origin with a ≥5-minute TTL and single-flight
     * de-duplication of concurrent callers (§12.3 rule 6).
     */
    public function oidcDiscover(): OidcConfiguration
    {
        return $this->oidcDiscoverAsync()->wait();
    }

    /**
     * Async entry point exercised directly by tests wanting to prove single-flight
     * de-duplication under Guzzle's async interface — mirrors
     * {@see JwksVerifier}'s own `ensureFreshAsync()`/`ensureFresh()` split.
     */
    public function oidcDiscoverAsync(): PromiseInterface
    {
        $originKey = self::normalizeOrigin($this->baseUrl);

        $cached = $this->discoveryCache[$originKey] ?? null;
        if ($cached !== null && $cached['expiresAt'] > time()) {
            return Create::promiseFor($cached['document']);
        }

        $pending = $this->discoveryInFlight[$originKey] ?? null;
        if ($pending !== null) {
            return $pending;
        }

        $fetch = $this->http->requestAsync('GET', self::DISCOVERY_PATH)
            ->then(function (ResponseInterface $response) use ($originKey): OidcConfiguration {
                $document = OidcConfiguration::fromWire($response);
                // §12.3 rule 6: refused before any endpoint is used, and never cached.
                if ($this->expectedIssuer !== null && $document->issuer !== $this->expectedIssuer) {
                    throw new AuthError('the discovery document names another issuer than the configured one');
                }
                $this->discoveryCache[$originKey] = ['document' => $document, 'expiresAt' => time() + $this->discoveryTtlSeconds];

                return $document;
            }, function (\Throwable $reason): never {
                throw $this->mapTransportFailure($reason, self::DISCOVERY_PATH, 'oidc discovery request failed');
            });

        $this->discoveryInFlight[$originKey] = $fetch->then(
            function (OidcConfiguration $document) use ($originKey): OidcConfiguration {
                unset($this->discoveryInFlight[$originKey]);

                return $document;
            },
            function (\Throwable $reason) use ($originKey): never {
                unset($this->discoveryInFlight[$originKey]);

                throw $reason;
            },
        );

        return $this->discoveryInFlight[$originKey];
    }

    /**
     * Normalize a URL to its cache key: lowercased scheme and host with the port always
     * explicit (§12.3 rule 6). `https://IAM.example.com/` and
     * `https://iam.example.com:443/x` therefore share one key, while
     * `http://iam.example.com` gets its own.
     */
    public static function normalizeOrigin(string $url): string
    {
        $parts = parse_url($url);
        $scheme = strtolower((string) ($parts['scheme'] ?? 'https'));
        $host = strtolower((string) ($parts['host'] ?? ''));
        $defaultPort = $scheme === 'https' ? 443 : ($scheme === 'http' ? 80 : 0);
        $port = $parts['port'] ?? $defaultPort;

        return sprintf('%s://%s:%d', $scheme, $host, $port);
    }

    // -------------------------------------------------------------------------
    // 2. oidcBegin
    // -------------------------------------------------------------------------

    /**
     * Build an authorization request (§12.1) — **pure local computation, no network
     * I/O**.
     *
     * Generates a 32-byte CSPRNG `state` and `nonce` (base64url, unpadded) and a fresh
     * PKCE verifier/challenge pair using **S256 only** — `plain` is not implemented
     * anywhere in this SDK. The URL is built from the discovery document's
     * `authorization_endpoint` with exactly the eight parameters §12.1 rule 5 mandates,
     * plus any `$extraParams` the caller adds.
     *
     * Nothing is stored: persist the returned `state`, `nonce` and `codeVerifier`
     * yourself (§12.3 rule 1).
     *
     * @param string|list<string> $scope
     * @param array<string,string> $extraParams
     * @param string|null $idpHint Contract 1.65 (§12.1, "`idp_hint` — choosing the provider"):
     *   a provider UUID, `provider_slug` or branded kind name, emitted as the ninth query
     *   parameter `axiam_idp_hint` **exactly once**, and only when set. Validated for
     *   emptiness and length (256 bytes) and nothing else: it is not trimmed, case-folded,
     *   parsed as a UUID or looked up. When set, an `axiam_idp_hint` in `$extraParams` is
     *   dropped. There is no `kc_idp_hint`.
     *
     * @throws \InvalidArgumentException when `$extraParams` tries to override one of the
     *                                    eight SDK-owned parameters, or `$idpHint` is empty
     *                                    or longer than 256 bytes — programming errors,
     *                                    caught at call time with no URL built.
     */
    public function oidcBegin(
        OidcConfiguration $configuration,
        string $redirectUri,
        string|array|null $scope = null,
        array $extraParams = [],
        ?string $idpHint = null,
    ): AuthorizationRequest {
        $clientId = $this->requireClientId('oidcBegin');
        self::assertIdpHint('oidcBegin', $idpHint);
        $state = Pkce::randomUrlSafeToken();
        $nonce = Pkce::randomUrlSafeToken();
        $codeVerifier = Pkce::generateCodeVerifier();
        $codeChallenge = Pkce::computeCodeChallenge($codeVerifier->reveal());
        $normalizedScope = self::normalizeScope($scope);

        $query = [];
        foreach ($extraParams as $key => $value) {
            if (in_array($key, self::RESERVED_AUTHORIZE_PARAMS, true)) {
                throw new \InvalidArgumentException(sprintf(
                    'oidcBegin: extraParams may not override the SDK-owned authorization parameter "%s" (CONTRACT.md §12.1 rule 5).',
                    $key,
                ));
            }
            // §12.1 `idp_hint` rule 3: the option is the single source of the hint, so a
            // caller-supplied copy of the same name is dropped rather than emitted twice.
            if ($idpHint !== null && $key === self::IDP_HINT_PARAM) {
                continue;
            }
            $query[$key] = $value;
        }

        $query['response_type'] = 'code';
        $query['client_id'] = $clientId;
        $query['redirect_uri'] = $redirectUri;
        $query['scope'] = $normalizedScope;
        $query['state'] = $state;
        $query['nonce'] = $nonce;
        $query['code_challenge'] = $codeChallenge;
        $query['code_challenge_method'] = Pkce::CODE_CHALLENGE_METHOD_S256;
        if ($idpHint !== null) {
            $query[self::IDP_HINT_PARAM] = $idpHint;
        }

        self::assertDiscoveredUrl($configuration->authorization_endpoint, 'authorization_endpoint');
        $url = self::withQuery($configuration->authorization_endpoint, $query);

        return new AuthorizationRequest($url, $state, $nonce, $codeVerifier, $idpHint);
    }

    /**
     * §12.1 `idp_hint` rule 2: refuse an empty value and one longer than 256 bytes (UTF-8)
     * client-side, and nothing else. The server would drop the second silently and a
     * developer is better told.
     */
    private static function assertIdpHint(string $operation, ?string $idpHint): void
    {
        if ($idpHint === null) {
            return;
        }
        if ($idpHint === '') {
            throw new \InvalidArgumentException(sprintf(
                '%s: idpHint must not be empty; pass null to send no hint (CONTRACT.md §12.1 idp_hint rule 2).',
                $operation,
            ));
        }
        if (strlen($idpHint) > self::IDP_HINT_MAX_BYTES) {
            throw new \InvalidArgumentException(sprintf(
                '%s: idpHint is longer than %d bytes (CONTRACT.md §12.1 idp_hint rule 2).',
                $operation,
                self::IDP_HINT_MAX_BYTES,
            ));
        }
    }

    /**
     * Normalize the requested scope to a space-separated string that always contains
     * `openid` (§12.1 rule 4 — the helper adds it when the caller omits it). Duplicate
     * entries are collapsed so `"openid openid profile"` cannot be produced.
     *
     * @param string|list<string>|null $scope
     */
    private static function normalizeScope(string|array|null $scope): string
    {
        $requested = is_array($scope) ? $scope : explode(' ', $scope ?? '');
        $values = array_values(array_filter(array_map('trim', $requested), static fn (string $v): bool => $v !== ''));
        if (!in_array('openid', $values, true)) {
            array_unshift($values, 'openid');
        }

        return implode(' ', array_values(array_unique($values)));
    }

    /**
     * Append `$query` to `$url`'s existing query string, RFC 3986-percent-encoding
     * every value (§12.1 rule 5) — notably encoding a space as `%20`, never PHP's
     * `http_build_query()` default `+` (port-brief addendum item 10).
     *
     * @param array<string,string> $query
     */
    private static function withQuery(string $url, array $query): string
    {
        $parts = parse_url($url);
        $existing = [];
        if (isset($parts['query']) && is_string($parts['query'])) {
            parse_str($parts['query'], $existing);
        }
        /** @var array<string,string> $merged */
        $merged = array_merge($existing, $query);

        $pairs = [];
        foreach ($merged as $key => $value) {
            $pairs[] = rawurlencode((string) $key) . '=' . rawurlencode((string) $value);
        }

        $rebuilt = ($parts['scheme'] ?? 'https') . '://' . ($parts['host'] ?? '');
        if (isset($parts['port'])) {
            $rebuilt .= ':' . $parts['port'];
        }
        $rebuilt .= $parts['path'] ?? '';
        if ($pairs !== []) {
            $rebuilt .= '?' . implode('&', $pairs);
        }
        if (isset($parts['fragment'])) {
            $rebuilt .= '#' . $parts['fragment'];
        }

        return $rebuilt;
    }


    // -------------------------------------------------------------------------
    // 2b. oidcPar — §26 Pushed Authorization Requests (RFC 9126)
    // -------------------------------------------------------------------------

    /**
     * `POST /oauth2/par` (CONTRACT.md §26.1) — push the authorization request over the
     * back channel and get an opaque handle to redirect with.
     *
     * PAR moves the authorization request off the browser. Instead of putting `scope`,
     * `redirect_uri`, `state` and the PKCE challenge into a URL the user agent carries,
     * the client POSTs them straight to AXIAM over an authenticated channel and puts an
     * opaque `request_uri` in the redirect. What travels through the browser is then a
     * random string that cannot be edited into meaning something else.
     *
     * **Required for a FAPI 2.0 client**: `profile: "fapi2"` refuses a registration that
     * does not set `require_par`, so such a client cannot authorize any other way (§21.1).
     *
     * Not retried on a `5xx` or a transport failure — it is a POST that creates server
     * state, so it falls outside §16.2's read-only eligibility exactly as
     * {@see self::oidcExchange()} does. The safe recovery is a fresh push, which costs one
     * round trip and cannot double-consume anything (§26.2 rule 4).
     *
     * @param string|list<string>|null $scope
     * @param string|null $dpopJkt RFC 9449 §10.1 `dpop_jkt` — the JWK SHA-256 thumbprint
     *   of the key the client will prove possession of at the token endpoint, pushed here
     *   so the authorization code is bound to that key from the moment it is issued rather
     *   than only at redemption. Sent only when non-null (§12.1 forbids transmitting an
     *   absent optional field as an empty value).
     *
     *   **The caller computes it.** CONTRACT.md §21.9 records this SDK as verifying DPoP
     *   proofs but not generating them, so there is no client key here to derive a
     *   thumbprint from; an application that holds one passes the base64url thumbprint it
     *   already computes for its own `DPoP` header. The value is forwarded verbatim.
     *
     * @param string|null $idpHint Contract 1.65 (§26.2 rule 8): pushed in the **body** as
     *   `axiam_idp_hint`, exactly once, and never added to the redirect URL (which stays
     *   exactly `client_id` and `request_uri`). Defaults to the hint `$request` was built
     *   with by {@see self::oidcBegin()}; validated as there (emptiness and length only).
     *
     * @throws \InvalidArgumentException when `$idpHint` is empty or longer than 256 bytes.
     * @throws AuthError client-side, with no wire call, when the discovery document
     *   advertises no PAR endpoint — §12.7.2 rule 1's discipline: never synthesise the URL
     *   from the issuer.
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
        $idpHint ??= $request->idpHint;
        self::assertIdpHint('oidcPar', $idpHint);
        $configuration ??= $this->oidcDiscover();
        $clientId = $this->requireClientId('oidcPar');

        $endpoint = $this->preferredEndpoint(
            $configuration,
            static fn (MtlsEndpointAliases $a): ?string => $a->pushed_authorization_request_endpoint,
            $configuration->pushed_authorization_request_endpoint,
            'pushed_authorization_request_endpoint',
        );
        if ($endpoint === null || $endpoint === '') {
            throw new AuthError(
                'the authorization server\'s discovery document advertises no '
                . 'pushed_authorization_request_endpoint: this server does not support RFC 9126 '
                . '(CONTRACT.md §26.1).',
            );
        }

        // §26.2 rule 1: everything below was computed by oidcBegin. There is no second
        // generator here, and there must not be — two sources for state or the PKCE pair
        // are two things that can disagree.
        $form = [
            'client_id' => $clientId,
            'response_type' => 'code',
            'redirect_uri' => $redirectUri,
            'scope' => self::normalizeScope($scope),
            'state' => $request->state,
            'nonce' => $request->nonce,
            'code_challenge' => Pkce::computeCodeChallenge($request->codeVerifier->reveal()),
            'code_challenge_method' => Pkce::CODE_CHALLENGE_METHOD_S256,
        ];
        // RFC 9449 §10.1: pushed only when the caller supplied one. An empty or absent
        // dpop_jkt is omitted from the form rather than sent blank — §12.1 forbids sending
        // an empty value for an absent optional field, and a server that reads `dpop_jkt=`
        // as a present-but-empty thumbprint would bind the code to nothing.
        if ($dpopJkt !== null && $dpopJkt !== '') {
            $form['dpop_jkt'] = $dpopJkt;
        }
        // §26.2 rule 8: the server reads the PUSHED hint, so it rides the body and never
        // the redirect. Absent (not blank) when unset.
        if ($idpHint !== null) {
            $form[self::IDP_HINT_PARAM] = $idpHint;
        }
        $this->appendClientSecret($form);

        // 201, not 200. RFC 9126 §2.2 specifies Created, and this is the one thing an
        // implementation of this section gets wrong: a success predicate written === 200
        // treats every successful push as a failure while passing every other assertion.
        // postForm() lets Guzzle's http_errors reject any non-2xx, which admits both.
        $response = $this->postForm(
            $this->endpointUrl($endpoint, $tenantId),
            $form,
            'pushed authorization request failed',
        );

        $wire = json_decode((string) $response->getBody(), true);
        $requestUri = is_array($wire) ? ($wire['request_uri'] ?? null) : null;
        if (!is_string($requestUri) || $requestUri === '') {
            throw NetworkError::fromResponse($response, 'pushed authorization response carried no request_uri');
        }

        // §26.2 rule 2: exactly two query parameters. The server REFUSES a request
        // carrying both a request_uri and any inline authorization parameter rather than
        // merging them: an attacker supplies the inline value they want and lets the
        // pushed copy satisfy whichever check reads the other one. Re-adding them "for
        // compatibility" restores the attack — which is why any query the discovered
        // endpoint already carried is dropped here rather than merged.
        self::assertDiscoveredUrl($configuration->authorization_endpoint, 'authorization_endpoint');
        $authorizationUrl = self::withQuery(
            self::stripQuery($configuration->authorization_endpoint),
            ['client_id' => $clientId, 'request_uri' => $requestUri],
        );

        $expiresIn = is_array($wire) ? ($wire['expires_in'] ?? 0) : 0;

        return new PushedAuthorizationRequest(
            url: $authorizationUrl,
            requestUri: new Sensitive($requestUri),
            expiresIn: is_numeric($expiresIn) ? (int) $expiresIn : 0,
            state: $request->state,
            nonce: $request->nonce,
            codeVerifier: $request->codeVerifier,
        );
    }

    /** Drops any existing query string from `$url`, keeping scheme/host/port/path. */
    private static function stripQuery(string $url): string
    {
        $parts = parse_url($url);
        $rebuilt = ($parts['scheme'] ?? 'https') . '://' . ($parts['host'] ?? '');
        if (isset($parts['port'])) {
            $rebuilt .= ':' . $parts['port'];
        }

        return $rebuilt . ($parts['path'] ?? '');
    }

    // -------------------------------------------------------------------------
    // 3. oidcExchange
    // -------------------------------------------------------------------------

    /**
     * `POST /oauth2/token` with `grant_type=authorization_code` (§12.1) — exchange an
     * authorization code for a token set, validating the returned ID token in full
     * before returning.
     *
     * The `$nonce` argument is mandatory: this grant always requests the `openid`
     * scope, so §12.4 rule 6 always applies. If **any** §12.4 rule fails, the whole
     * token set is discarded and {@see AuthError} is raised with the matching reason
     * code — the access and refresh tokens from the same response are never returned
     * (§12.4 rule 7).
     */
    public function oidcExchange(
        string $code,
        Sensitive|string $codeVerifier,
        string $redirectUri,
        string $nonce,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        $clientId = $this->requireClientId('oidcExchange');
        $configuration ??= $this->oidcDiscover();

        $form = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'code_verifier' => self::exposeSecret($codeVerifier),
            'redirect_uri' => $redirectUri,
            'client_id' => $clientId,
        ];
        $this->appendClientSecret($form);

        $wire = $this->postToken($configuration, $form, $tenantId);

        $tokens = $this->toTokenSet($wire, $configuration, $nonce);

        // This grant asked for `openid` and expects a nonce: without an `id_token` none of
        // §12.4 can be checked, so the whole answer is refused.
        if ($tokens->idToken === null) {
            throw new AuthError(
                'id_token validation failed (id_token_missing): the token response carries no id_token',
                reason: IdTokenValidator::REASON_ID_TOKEN_MISSING,
            );
        }

        return $tokens;
    }

    // -------------------------------------------------------------------------
    // 4. oidcRefresh
    // -------------------------------------------------------------------------

    /**
     * `POST /oauth2/token` with `grant_type=refresh_token` (§12.1) — refresh an
     * {@see OidcTokenSet}, governed by a §9-conformant single-flight refresh guard.
     *
     * This is a **distinct operation** from `AxiamClient::refresh()`, which drives the
     * cookie/opaque-token session path at `POST /api/v1/auth/refresh`. The two are
     * never merged or aliased and neither falls back to the other (§12.1). They go
     * through the same {@see Session::refreshGuard()} primitive, this one tagged with
     * {@see Session::REFRESH_KIND_OIDC}, so at most one refresh is ever in flight per
     * token:
     *
     *   - The single-flight is keyed per refresh token (SHA-256 digest of resolved tenant and
     *     token, see {@see self::refreshFlightKey()}). If the guard is busy with ANOTHER
     *     `oidcRefresh` call presenting the SAME token, this call does **not** issue its
     *     own wire call — it awaits and reuses that one leader's outcome (CONTRACT.md §9
     *     rule 2, F-06). Refresh tokens are single-use with rotation, so a second wire
     *     call here would replay an already-consumed token and fail `invalid_grant`.
     *   - A call presenting a DIFFERENT token never joins that flight and never receives
     *     its outcome: it has its own slot, its own wire call and its own result.
     *   - The §1 cookie-session refresh has its own slot and is unaffected.
     *
     * An `id_token` in the response is validated against §12.4 rules 1–5 and 7; rule 6
     * (nonce) is skipped, since OIDC Core §12.2 does not require a nonce in a
     * refresh-issued ID token.
     */
    public function oidcRefresh(
        Sensitive|string $refreshToken,
        ?string $scope = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        $clientId = $this->requireClientId('oidcRefresh');
        $configuration ??= $this->oidcDiscover();

        $form = [
            'grant_type' => 'refresh_token',
            'refresh_token' => self::exposeSecret($refreshToken),
            'client_id' => $clientId,
        ];
        $this->appendClientSecret($form);
        if ($scope !== null) {
            $form['scope'] = $scope;
        }

        // Resolve and normalise the tenant BEFORE the guard: an invalid or missing tenant
        // fails before any slot exists, and the key and the request use the one value.
        $tenant = strtolower($this->resolveTenantId($tenantId));

        $guarded = $this->session->refreshGuard(
            fn (): PromiseInterface => $this->postTokenAsync($configuration, $form, $tenant),
            kind: Session::REFRESH_KIND_OIDC,
            key: self::refreshFlightKey($refreshToken, $tenant),
        );

        if ($guarded['ran']) {
            // WE are the leader: this call owns the one wire call, and drives it.
            /** @var array<string,mixed>|NetworkError $wire */
            $wire = $guarded['promise']->wait();
        } else {
            // Another concurrent oidcRefresh with the SAME refresh token already started
            // the one wire call — JOIN it and use its outcome (CONTRACT.md §9 rule 2 /
            // rule 5, F-06). RefreshGuard::join(), never PromiseInterface::wait(): wait()
            // would seize a wait function the leader has already consumed, killing the
            // leader's in-flight refresh and freeing the slot mid-flight — after which the
            // next caller replays an already-spent single-use refresh token.
            /** @var array<string,mixed>|NetworkError $wire */
            $wire = RefreshGuard::join($guarded['promise']);
        }

        if ($wire instanceof NetworkError) {
            throw $wire;
        }

        return $this->toTokenSet($wire, $configuration, null);
    }

    /**
     * The §9 single-flight key of an `oidc_refresh` call: the lowercase hex SHA-256 of
     * the RESOLVED, lower-cased tenant UUID, a NUL separator and the refresh token. Callers
     * presenting the same token for the same effective tenant share a flight, however the
     * tenant was spelled or whether it was passed at all; the raw
     * token is never a map key, never logged and never in an error.
     *
     * @internal
     */
    public static function refreshFlightKey(Sensitive|string $refreshToken, string $tenantId): string
    {
        return hash('sha256', strtolower($tenantId) . "\0" . self::exposeSecret($refreshToken));
    }

    // -------------------------------------------------------------------------
    // 5. loginClientCredentials
    // -------------------------------------------------------------------------

    /**
     * `POST /oauth2/token` with `grant_type=client_credentials` (§12.1) —
     * service-account machine-to-machine login.
     *
     * Requests no `openid` scope, so the response carries no `id_token`. Pass
     * `$adoptAsCredential: true` to additionally use the returned access token as this
     * session's bearer credential for subsequent REST calls (§12.1, a MAY).
     *
     * @throws AuthError when no `clientSecret` is configured — this grant cannot be
     *                    performed by a public client.
     */
    public function loginClientCredentials(
        ?string $scope = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        bool $adoptAsCredential = false,
    ): OidcTokenSet {
        $clientId = $this->requireClientId('loginClientCredentials');
        // §9 rules 9 and 10: the sign-in starts here, before its first request. A logout, a close
        // or a later sign-in from here on stops it.
        $signIn = $adoptAsCredential ? $this->session->beginSignIn() : null;
        $configuration ??= $this->oidcDiscover();

        $form = [
            'grant_type' => 'client_credentials',
            'client_id' => $clientId,
            'client_secret' => $this->requireClientSecret('loginClientCredentials'),
        ];
        if ($scope !== null) {
            $form['scope'] = $scope;
        }

        $signIn?->assertCurrent();
        $wire = $this->postToken($configuration, $form, $tenantId);
        // No nonce: rule 6 does not apply to this grant (§12.4 rule 6).
        $tokenSet = $this->toTokenSet($wire, $configuration, null);
        $signIn?->adoptBearer($tokenSet->accessToken);

        return $tokenSet;
    }

    // -------------------------------------------------------------------------
    // §37 Native sign-in with a provider ID token (contract 1.65)
    // -------------------------------------------------------------------------

    /** `grant_type` of the native sign-in request (CONTRACT.md §37.1). Not token exchange (§15). */
    public const PROVIDER_ID_TOKEN_GRANT_TYPE = 'urn:axiam:params:oauth:grant-type:provider-id-token';

    /** §37.2 rule 4: the longest `nonce` the server accepts, in bytes. */
    public const NATIVE_NONCE_MAX_BYTES = 512;

    /**
     * `POST /oauth2/token` with `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`
     * (CONTRACT.md §37) — sign a user in with the ID token a Google, Apple or Facebook native SDK
     * produced, and get back this client's ordinary token set.
     *
     * Get the nonce pair from {@see self::nativeNonce()}: give the provider's SDK `->hashed`, and
     * pass `->raw` here. **`$nonce` is the raw value** and is sent byte for byte — never hashed,
     * never replaced by the token's own `nonce` claim, never generated here (§37.2 rule 3).
     *
     * `$provider` is the provider's UUID or its `provider_slug`, sent exactly as given (§37.2 rule 2).
     * A branded kind name such as `google` is accepted only if the operator also chose it as the
     * slug; it is not translated, and no lookup is made. This SDK never trims, folds or resolves it.
     *
     * **What it does not do.** It adds no scope: an omitted `$scopes` is the empty set, so the
     * response carries no `id_token` unless the caller passes `openid` (rule 7). It never retries on
     * any status or transport failure, because the provider's token is single-use across the whole
     * deployment and a `5xx` or a lost answer may already have spent it (rule 10), and it does not
     * refine `invalid_grant`, whose one generic answer covers every refusal of the token. It does
     * not fall back to `tokenExchange` or to a browser flow, and it keeps neither the provider
     * token nor the nonce after it returns (rule 12).
     *
     * A public client (`client_id` alone — the normal registration of a mobile app) is not refused
     * for holding no secret; a client built with an `oidcClientSecret` sends it in the body. This
     * SDK does not generate DPoP proofs (§21.9), so for a client registered for DPoP the server's
     * `401 invalid_client` surfaces as it does for any token request.
     *
     * When the response carries an `id_token` it is validated under §12.4 with the **raw**
     * `$nonce` as the expected nonce — it is AXIAM's token, which carries the request's nonce as
     * sent, not the provider's hash. `$adoptAsCredential` is the same opt-in as
     * {@see self::loginClientCredentials()} and {@see self::deviceLogin()}.
     *
     * @param string $provider The provider's UUID or `provider_slug`, verbatim.
     * @param Sensitive|string $idToken The provider's ID token (§37.6: accepted wrapped or bare).
     * @param Sensitive|string $nonce The RAW nonce (§37.6: accepted wrapped or bare).
     * @param list<string>|null $scopes Space-joined into `scope`; omitted from the body when `null` or empty. `openid` is never added.
     * @param string|null $resource RFC 8707 `resource`; omitted when `null`.
     * @param string|null $tenantId Tenant UUID for the `?tenant_id=` query parameter (§12.3 rule 4).
     *
     * @throws \InvalidArgumentException client-side, with no wire call, for an empty `$provider`, `$idToken`
     *   or `$nonce`, or a `$nonce` over 512 bytes (the same programming-error type as an invalid `$idpHint`;
     *   never an {@see AuthError}).
     * @throws AuthError client-side, with no wire call, for a client with no tenant UUID (§12.3 rule 4).
     * @throws OAuthProtocolError for every well-formed refusal: `invalid_grant` (the single generic
     *   answer; start over with a FRESH provider token and a FRESH nonce), `consent_required` (the
     *   token is spent), `unauthorized_client`, `invalid_client`, `invalid_scope`, `invalid_target`,
     *   `rate_limit_exceeded` (`retryAfterMs` set; nothing spent) and `server_error`.
     * @throws \Axiam\Sdk\Core\NetworkError for a transport failure or a `5xx` without a body.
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
        $clientId = $this->requireClientId('loginWithProviderIdToken');
        $rawIdToken = self::exposeSecret($idToken);
        $rawNonce = self::exposeSecret($nonce);

        // §37.2 rule 4: refused before ANY request — discovery included — and nothing about the
        // values themselves is ever put in the message.
        foreach (['provider' => $provider, 'idToken' => $rawIdToken, 'nonce' => $rawNonce] as $name => $value) {
            if ($value === '') {
                throw new \InvalidArgumentException(sprintf(
                    'loginWithProviderIdToken requires a non-empty $%s (CONTRACT.md §37.2 rule 4).',
                    $name,
                ));
            }
        }
        if (strlen($rawNonce) > self::NATIVE_NONCE_MAX_BYTES) {
            throw new \InvalidArgumentException(sprintf(
                'loginWithProviderIdToken: $nonce is longer than %d bytes (CONTRACT.md §37.2 rule 4).',
                self::NATIVE_NONCE_MAX_BYTES,
            ));
        }
        // §12.3 rule 4, still before any request: a slug-only client fails here, not after a discovery fetch.
        $resolvedTenantId = $this->resolveTenantId($tenantId);
        // As loginClientCredentials(): the sign-in starts before its first request.
        $signIn = $adoptAsCredential ? $this->session->beginSignIn() : null;
        $configuration ??= $this->oidcDiscover();

        // §37.1: exactly this field set, in this order — plus the client's credential when it has one.
        $form = [
            'grant_type' => self::PROVIDER_ID_TOKEN_GRANT_TYPE,
            'client_id' => $clientId,
            'provider' => $provider,
            'id_token' => $rawIdToken,
            'nonce' => $rawNonce,
        ];
        if ($scopes !== null && $scopes !== []) {
            $form['scope'] = implode(' ', $scopes);
        }
        if ($resource !== null) {
            $form['resource'] = $resource;
        }
        $this->appendClientSecret($form);

        // One attempt. postToken() is not wrapped in any retry (§37.2 rule 10, §16.2), and no
        // error built from the response embeds the request (rule 12).
        $signIn?->assertCurrent();
        $wire = $this->postToken($configuration, $form, $resolvedTenantId);
        $tokenSet = $this->toTokenSet($wire, $configuration, $rawNonce);
        $signIn?->adoptBearer($tokenSet->accessToken, namesSession: true);

        return $tokenSet;
    }

    /**
     * Generate the nonce pair a native sign-in needs (CONTRACT.md §37.4) — **pure local
     * computation, no network I/O**, and nothing is stored.
     *
     * Give `->hashed` to the provider's SDK and `->raw` to {@see self::loginWithProviderIdToken()}.
     */
    public function nativeNonce(): ProviderNonce
    {
        return ProviderNonce::generate();
    }

    // -------------------------------------------------------------------------
    // §14 Device Authorization Grant (RFC 8628)
    // -------------------------------------------------------------------------

    /** `grant_type` of the device access-token request (RFC 8628 §3.4). */
    public const DEVICE_CODE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';

    /**
     * Polling interval used when the authorization response omits `interval`
     * (RFC 8628 §3.2, §14.2 rule 2). An SDK MUST NOT hard-code a faster floor.
     */
    public const DEFAULT_POLL_INTERVAL_SECONDS = 5;

    /**
     * Seconds added to the polling interval on each `slow_down` (§14.2 rule 1). The
     * increase is permanent and cumulative.
     */
    public const SLOW_DOWN_INCREMENT_SECONDS = 5;

    /** `grant_type` of an RFC 8693 exchange. */
    public const TOKEN_EXCHANGE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

    /**
     * The `actor_token_type` this SDK sends, and the `subject_token_type` it sends when
     * the caller names none — an AXIAM-issued access token (§15.1).
     */
    public const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

    /**
     * A JWT from a trusted external issuer — the cross-domain exchange of §15.7.
     *
     * Pass it as `tokenExchange`'s `$subjectTokenType` to exchange a partner IdP's token.
     * AXIAM also accepts {@see ACCESS_TOKEN_TYPE} for an external issuer, and refuses
     * refresh and ID token types **by name**.
     */
    public const JWT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:jwt';

    /** `grant_type` of the UMA 2.0 ticket grant (CONTRACT.md §20.1). */
    public const UMA_TICKET_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:uma-ticket';

    /**
     * The only `claim_token_format` AXIAM implements. §20.2 rule 2 makes the
     * `claim_token` itself required rather than defaulted; the *format* has one value,
     * so the SDK supplies it.
     */
    public const UMA_CLAIM_TOKEN_FORMAT = 'urn:ietf:params:oauth:token-type:access_token';

    /** The scope a PAT must carry (§20.2 rule 1) — for callers minting one. */
    public const UMA_PROTECTION_SCOPE = 'uma_protection';

    /** FedAuthz §2.2 resource registration endpoint. */
    public const RREG_PATH = '/uma2/rreg/resource_set';

    /**
     * The `events` member that distinguishes a logout token from an ID token
     * (OIDC Back-Channel Logout 1.0 §2.4).
     */
    public const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * Maximum accepted age for a logout token's `iat`, in seconds. AXIAM issues them
     * with a 120 s lifetime; this bound is the same order and stops a token captured
     * from a mis-configured RP being replayed days later.
     */
    public const MAX_LOGOUT_TOKEN_AGE_SECONDS = 300;

    /**
     * `POST /oauth2/device_authorization` (§14.1) — start the device grant and obtain
     * the code pair.
     *
     * **The client authenticates the way it is configured to (contract 1.62, §14.1 rule 2).**
     * A client built with an `oidcClientSecret` sends it as `client_secret` **in the form body**
     * — whatever the client is registered for, `client_secret_basic` included: no SDK sends
     * `Authorization: Basic` to a `/oauth2/*` route (§12.1 rule 3; maintainer, 2026-10-16) — and
     * a client with a §6.1 certificate presents it on the connection, to the `mtls_endpoint_aliases`
     * endpoint when the discovery document has one (§21.3). A **public** client (a device that
     * cannot hold a secret) is built with neither, sends `client_id` and no credential, and is
     * not refused here; the server refuses a public client that sends one. This method never
     * borrows a secret from another configuration and never invents one. `private_key_jwt` is
     * not implemented by this SDK for any token request (§21.8 is optional), so there is no
     * assertion to send.
     *
     * @throws AuthError when the discovery document advertises no
     *   `device_authorization_endpoint`. The URL is never built by concatenation onto
     *   the issuer: that works against AXIAM and breaks against every other OP the same
     *   code is pointed at.
     * @throws \Axiam\Sdk\Core\OAuthProtocolError with `error` `invalid_client` (`401`) when the
     *   client is unknown, its credential failed or is missing, or a public client sent one — never
     *   retried, and never an entry into the §9 refresh guard; `unauthorized_client` (`400`) when
     *   the client does not hold the grant.
     */
    public function deviceAuthorize(
        ?string $scope = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): DeviceAuthorization {
        $clientId = $this->requireClientId('deviceAuthorize');
        $configuration ??= $this->oidcDiscover();

        $endpoint = $this->preferredEndpoint(
            $configuration,
            static fn (MtlsEndpointAliases $a): ?string => $a->device_authorization_endpoint,
            $configuration->device_authorization_endpoint,
            'device_authorization_endpoint',
        );
        if ($endpoint === null) {
            throw new AuthError(
                'the authorization server\'s discovery document advertises no '
                . 'device_authorization_endpoint: this server does not support the device '
                . 'grant (CONTRACT.md §14.1)'
            );
        }

        $form = ['client_id' => $clientId];
        // §14.1 rule 2: a client configured with a secret authenticates here as at /token — the
        // secret in the body, never an Authorization header. A public client appends nothing.
        $this->appendClientSecret($form);
        if ($scope !== null) {
            $form['scope'] = $scope;
        }

        $url = $this->endpointUrl($endpoint, $tenantId);
        $response = $this->postForm($url, $form, 'device authorization request failed');
        $wire = self::decodeJsonObject($response, 'device authorization: response body is not a JSON object');

        $deviceCode = $wire['device_code'] ?? null;
        $userCode = $wire['user_code'] ?? null;
        $verificationUri = $wire['verification_uri'] ?? null;
        $expiresIn = $wire['expires_in'] ?? null;
        if (!is_string($deviceCode) || $deviceCode === ''
            || !is_string($userCode) || $userCode === ''
            || !is_string($verificationUri) || $verificationUri === ''
            || !is_int($expiresIn)) {
            throw NetworkError::fromMessage(
                'device authorization: malformed DeviceAuthorizationResponse '
                . '(missing device_code/user_code/verification_uri/expires_in)'
            );
        }

        $interval = $wire['interval'] ?? null;

        return new DeviceAuthorization(
            deviceCode: new Sensitive($deviceCode),
            userCode: $userCode,
            verificationUri: $verificationUri,
            verificationUriComplete: is_string($wire['verification_uri_complete'] ?? null) && $wire['verification_uri_complete'] !== ''
                ? $wire['verification_uri_complete']
                : null,
            expiresIn: $expiresIn,
            // §14.2 rule 2: the interval comes from the response; only its absence falls
            // back to the RFC default. A server-sent 0 is treated as absent — polling
            // with no delay is never what the server meant.
            interval: is_int($interval) && $interval > 0 ? $interval : self::DEFAULT_POLL_INTERVAL_SECONDS,
        );
    }

    /**
     * `POST /oauth2/token` with the device-code grant (§14.1) — **one** poll attempt.
     *
     * The raw single call, so an application driving its own loop (a UI rendering a
     * countdown, say) can. All five RFC 8628 §3.5 answers surface as
     * {@see \Axiam\Sdk\Core\OAuthProtocolError} — `authorization_pending` and
     * `slow_down` included — so a hand-rolled loop sees exactly what {@see deviceLogin}
     * sees. Most callers want `deviceLogin`.
     *
     * **Every poll names its client and authenticates it as {@see deviceAuthorize} did
     * (contract 1.62, §14.1 rules 2 and 3):** `client_id` in the form body, plus the configured
     * `client_secret` in the body (never `Authorization: Basic`) or the §6.1 certificate on the
     * connection; a public client sends no credential. A failed client authentication is
     * `401 invalid_client`, an {@see \Axiam\Sdk\Core\OAuthProtocolError} with that `error`
     * (§14.2 rule 5): terminal, one request, never retried and never a §9 refresh. A client
     * registered for sender-constrained tokens needs its DPoP proof (or, for mTLS, its certificate)
     * on every poll (§14.2 rule 8); this SDK does not generate DPoP proofs (§21.7.3, §21.9), so a
     * DPoP-bound client's poll is refused `401 invalid_client` and surfaces as that error — an
     * mTLS-bound client presents its certificate and works. A response's `token_type` is read as
     * the server wrote it (`DPoP` is never assumed to be `Bearer`).
     *
     * A `5xx` or a transport failure is retried inside this call under §16 (§14.2 rule 6; at most
     * three attempts, `retryEnabled` switches it off) and then raised as a {@see NetworkError}; a
     * `429` is not retried here (rule 9: the loop waits it out).
     */
    public function devicePoll(
        Sensitive|string $deviceCode,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        return $this->devicePollWithin($deviceCode, $tenantId, $configuration, null);
    }

    /**
     * {@see devicePoll()}, with the §16 retry of the attempt bounded by a deadline.
     *
     * **A `5xx` or a transport failure is retried inside the poll** under §16 (CONTRACT.md §14.2
     * rule 6, §16.2: at most three attempts in total, backoff with the `Retry-After` floor), then
     * surfaced as a {@see NetworkError}; **a `429` or any other answer is not** — rule 9 makes the
     * `429` the polling loop's wait, and an OAuth answer is decisive. The status is read before
     * the body (§34.2 P8), so AXIAM's own `500 {"error":"server_error"}` is a transport failure.
     * With `$remaining` set (by {@see deviceLogin()}), a retry whose longest wait (the backoff
     * ceiling, raised to `Retry-After`) would reach the deadline is not taken: the poll surfaces
     * the failure and the loop applies rule 4 (§34.2 P10's analogue; nothing is sent after it).
     *
     * @param (callable():float)|null $remaining The seconds left until the grant's deadline.
     * @param (callable(float):void)|null $retrySleep The sleeper of the in-poll §16 waits, in
     *   milliseconds; `null` keeps {@see RetryPolicy}'s own.
     */
    private function devicePollWithin(
        Sensitive|string $deviceCode,
        ?string $tenantId,
        ?OidcConfiguration $configuration,
        ?callable $remaining,
        ?callable $retrySleep = null,
        ?\Closure $assertWanted = null,
    ): OidcTokenSet {
        $startedUnder = $this->session->requestGeneration();
        $assertWanted ??= fn () => $this->session->assertSameRequestGeneration($startedUnder);
        $clientId = $this->requireClientId('devicePoll');
        $configuration ??= $this->oidcDiscover();

        $form = [
            'grant_type' => self::DEVICE_CODE_GRANT_TYPE,
            'device_code' => self::exposeSecret($deviceCode),
            'client_id' => $clientId,
        ];
        // §14.1 rule 2, as deviceAuthorize(): the configured secret in the body on every poll.
        $this->appendClientSecret($form);

        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->token_endpoint,
                $configuration->token_endpoint,
                'token_endpoint',
            ),
            $tenantId,
        );

        // The attempt in flight, shared with the retry predicate: its 1-based number, its status
        // (`null`: a transport failure) and the failure to rethrow if a retry is refused.
        /** @var \ArrayObject<string, mixed> $attempt */
        $attempt = new \ArrayObject(['n' => 0, 'status' => null, 'last' => null]);
        $retryable = static function (NetworkError $e) use ($attempt, $remaining): bool {
            // A transport failure (no status) or a 5xx only: never the 429 or 408 that rule 9 leaves
            // to the loop.
            $status = $attempt['status'];
            if (\is_int($status) && $status < 500) {
                return false;
            }
            if ($remaining === null) {
                return true;
            }

            // §14.2 rule 4: nothing is sent after the deadline. The wait the runner will take is the
            // jittered backoff raised to `Retry-After`; the jitter is drawn later, so the longest it
            // can be is bounded here (C164-36).
            $n = $attempt['n'];
            $longestWaitMs = max($e->retryAfterMs ?? 0.0, RetryPolicy::backoffMs(\is_int($n) ? $n : 1));

            return $longestWaitMs / 1000.0 < $remaining();
        };
        $response = RetryPolicy::execute(
            'device_poll',
            $this->retryEnabled,
            $this->telemetry ?? new TelemetryDispatcher(null),
            function (int $n) use ($url, $form, $attempt, $remaining, $assertWanted): ResponseInterface {
                if ($n > 1) {
                    $assertWanted();
                }
                $previous = $attempt['last'];
                if ($n > 1 && $previous instanceof NetworkError && $remaining !== null && $remaining() <= 0.0) {
                    // The wait ran past the deadline after all: send nothing, surface the failure.
                    throw $previous;
                }
                $attempt['n'] = $n;
                $attempt['status'] = null;
                return $this->postTokenPoll($url, $form, 'token request failed', $attempt, static function (int $status) use ($attempt): void {
                    $attempt['status'] = $status;
                });
            },
            null,
            $retrySleep,
            $retryable,
        );

        $wire = self::decodeJsonObject($response, 'token request: response body is not a JSON object');

        // No nonce: the device grant has no authorization request to carry one.
        $tokenSet = $this->toTokenSet($wire, $configuration, null);
        // §16/§18.1: tokens that arrive after a session change are dropped.
        $assertWanted();

        return $tokenSet;
    }

    /**
     * The composed §14.3 helper: start the grant, hand the caller the user code, poll to
     * completion.
     *
     * `$onUserCode` is called with the {@see DeviceAuthorization} **before the first
     * poll** — §14.3 rule 2 requires the caller to have had the chance to display the
     * code before polling begins. The SDK never prints it: what the device does with it
     * (screen, QR code, e-ink panel) is the application's decision.
     *
     * Per §14.3 rule 4 (contract 1.7 errata) the token set is **returned**; whether it is
     * adopted is `$adoptAsCredential`, the same opt-in flag
     * {@see loginClientCredentials} uses in this SDK.
     *
     * Polling follows §14.2: the interval comes from the response; `slow_down` adds 5 s
     * **permanently**; `authorization_pending` loops; `access_denied` and `expired_token`
     * raise distinct errors; polling stops at `expiresIn` even if the server has not yet
     * said `expired_token`: the deadline runs from the moment the grant was issued, so the
     * time a poll's request takes counts. A 5xx or transport failure mid-poll is **not**
     * terminal (rule 6), whatever its body — AXIAM's own `500 {"error":"server_error"}`
     * included — because a server restart must not lose a grant the user has already
     * approved. Any `429` is not terminal either (contract 1.64, rule 9): the status decides,
     * not the body. The loop waits `Retry-After` as a minimum — in place of that round's
     * interval, capped at the `expiresIn` deadline — does **not** raise the interval for it
     * (not even for a `429` whose body says `slow_down`), and polls again.
     *
     * @param callable(DeviceAuthorization):void $onUserCode Invoked before the first poll.
     * @param (callable(int):void)|null $sleep Injectable sleeper, so tests can assert the
     *   §14.2 arithmetic without spending it in wall-clock time. Defaults to `sleep()`.
     * @param (callable():float)|null $now Injectable clock in seconds, for the `expires_in`
     *   deadline. Defaults to `microtime(true)`.
     * @param (callable(float):void)|null $retrySleep Injectable sleeper for the §16 waits inside a
     *   poll, in milliseconds. Without it they really wait (`usleep`), whatever `$sleep` is:
     *   `Retry-After` is a floor (§16.1). Either way they are counted against, and bounded by,
     *   the deadline.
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
        // §16/§18.1: the poll belongs to the session in effect now. A login, logout, close or
        // tenant switch abandons it, whether or not it would adopt its token.
        $signIn = $this->session->beginSignIn();
        $startedUnder = $this->session->requestGeneration();
        $assertWanted = function () use ($signIn, $startedUnder, $adoptAsCredential): void {
            $this->session->assertSameRequestGeneration($startedUnder);
            if ($adoptAsCredential) {
                $signIn->assertCurrent();
            }
        };
        $configuration ??= $this->oidcDiscover();
        $assertWanted();
        $sleep ??= static function (int $seconds): void {
            sleep($seconds);
        };
        $now ??= static fn (): float => microtime(true);

        $authorization = $this->deviceAuthorize($scope, $tenantId, $configuration);

        // §14.3 rule 2 — before any polling.
        $onUserCode($authorization);

        $intervalSeconds = $authorization->interval;
        // §14.2 rule 4 counts from the moment the server issued the grant, so the time a poll's
        // request takes counts too. The seconds slept are kept beside the clock and the larger of
        // the two is the elapsed time: with a real sleeper the clock is never behind, and with an
        // injected one that does not advance it the loop still counts what it slept.
        $startedAt = $now();
        $sleptSeconds = 0.0;
        // The in-poll §16 waits (milliseconds): through the caller's `$retrySleep` when given, else
        // really slept — `Retry-After` is a floor (§16.1) and an injected `$sleep` is not entitled to
        // skip it (C164-47). Either way they are counted as slept, so the deadline bound holds on a
        // fake clock too.
        $inPollSleep = static function (float $ms) use ($retrySleep, &$sleptSeconds): void {
            if ($retrySleep !== null) {
                $retrySleep($ms);
            } else {
                usleep((int) round($ms * 1000));
            }
            $sleptSeconds += $ms / 1000.0;
        };
        // The seconds left until the deadline, read live: by the loop before each sleep and by the
        // in-poll §16 retry before each wait.
        $remaining = static function () use (&$sleptSeconds, $startedAt, $now, $authorization): float {
            return $authorization->expiresIn - max($sleptSeconds, $now() - $startedAt);
        };
        // The wait of the next round when it is not the interval: a `429`'s `Retry-After`.
        $waitSeconds = null;

        while (true) {
            $roundSeconds = $waitSeconds ?? $intervalSeconds;
            $waitSeconds = null;
            // §14.2 rule 4: the deadline is authoritative. Checking before sleeping keeps
            // the SDK from issuing a request that can only be refused, and reports it
            // under the same `expired_token` code the server would have used — so a
            // caller's branch does not care which side noticed first.
            if ($roundSeconds >= $remaining()) {
                throw new OAuthProtocolError(
                    'expired_token',
                    'the device authorization expired before the user completed it '
                    . '(client-side deadline from expires_in; CONTRACT.md §14.2 rule 4)'
                );
            }
            $sleptSeconds += $roundSeconds;

            $sleep($roundSeconds);
            $assertWanted();

            try {
                $tokenSet = $this->devicePollWithin(
                    $authorization->deviceCode,
                    $tenantId,
                    $configuration,
                    $remaining,
                    $inPollSleep,
                    $assertWanted,
                );
                // The whole poll's mark, not only this request's.
                $assertWanted();
                if ($adoptAsCredential) {
                    $signIn->adoptBearer($tokenSet->accessToken);
                }

                return $tokenSet;
            } catch (OAuthProtocolError $e) {
                if ($e->httpStatus === 429 || $e->error === 'rate_limit_exceeded') {
                    // §14.2 rule 9 (contract 1.64, amended): the STATUS decides, not the body. Any
                    // 429 is the wait — `Retry-After` is a minimum and counts as this round's
                    // interval — and the interval is not raised for it, even when the body says
                    // `slow_down`. The deadline check above caps the wait.
                    $waitSeconds = self::retryAfterRound($intervalSeconds, $e->retryAfterMs);
                    continue;
                }
                if ($e->error === 'authorization_pending') {
                    continue;
                }
                if ($e->error === 'slow_down') {
                    // §14.2 rule 1: cumulative, never reset. Only the 400 raises it (rule 9).
                    $intervalSeconds += self::SLOW_DOWN_INCREMENT_SECONDS;
                    continue;
                }
                // expired_token / access_denied / invalid_grant — terminal.
                throw $e;
            } catch (NetworkError $e) {
                // §14.2 rule 6: transport and 5xx failures (whatever their body) are not among
                // the five protocol answers and are not terminal. A `Retry-After` on one, such as
                // a proxy's body-less 429, is still a floor for the next wait (§16.1).
                if ($e->retryAfterMs !== null) {
                    $waitSeconds = self::retryAfterRound($intervalSeconds, $e->retryAfterMs);
                }
                continue;
            }
        }
    }

    /**
     * The next round's wait after a `Retry-After`: the larger of the interval and the header,
     * which is rounded up to whole seconds.
     */
    private static function retryAfterRound(int $intervalSeconds, ?float $retryAfterMs): int
    {
        return max($intervalSeconds, (int) ceil(($retryAfterMs ?? 0.0) / 1000.0));
    }

    // -------------------------------------------------------------------------
    // §15 Token Exchange (RFC 8693)
    // -------------------------------------------------------------------------

    /**
     * `POST /oauth2/token` with the RFC 8693 grant (§15.1) — exchange a token for a
     * **narrower** one.
     *
     * The exchanging client authenticates (`client_secret_post`): unlike §14's device,
     * this is a confidential service, so a client with no secret fails here client-side,
     * with no wire call.
     *
     * What this method deliberately does **not** do:
     *
     * - **No default `$actorToken`** (§15.2 rule 1). Passing `null` asks for
     *   *impersonation*; the SDK will not quietly reuse the client's own session token as
     *   the actor and turn that into a delegation.
     * - **An `$actorToken` is the exchanging client's own** (rule 9, contract 1.60): obtain it
     *   with the same client's `client_credentials` grant
     *   ({@see \Axiam\Sdk\AxiamClient::loginClientCredentials()}) and pass it here; the
     *   SDK supplies none. A token issued to another client, a console sign-in or a service
     *   account is answered `400 invalid_request` (`actor_token was not issued to the
     *   exchanging client`), which surfaces unchanged — not retried, not rewritten into an
     *   impersonation, not repaired with a token of the SDK's own.
     * - **No retry or downgrade on `unauthorized_client`** (rule 2) — a registration fact
     *   an operator must fix.
     * - **No auto-narrowing on `invalid_scope`** (rule 3). The server refuses instead of
     *   silently narrowing precisely so the caller finds out here.
     * - **No adoption** (rule 5), and no flag to enable it — a MUST NOT, where
     *   {@see loginClientCredentials} adoption is a MAY.
     *
     * A cross-tenant subject token answers `invalid_grant`, identically to an expired
     * one. The SDK does not try to tell them apart (§15.3): the server collapses them
     * because distinguishing them is a tenant-enumeration signal.
     *
     * @param list<string>|null $scopes Omitted from the body when `null` or empty.
     * @param string $subjectTokenType What kind of token `$subjectToken` is. **Required**
     *        (§15.1), with no default — a default would be this SDK choosing which kind of
     *        credential you hold, which is what §15.7 forbids. Pass {@see ACCESS_TOKEN_TYPE}
     *        for the same-domain exchange, or {@see JWT_TOKEN_TYPE} for a trusted external
     *        issuer's JWT (§15.7). It sits **second**, matching §15.1's canonical order: it
     *        was last while it was optional, to spare positional callers, and making it
     *        required breaks them anyway — so it may as well be where the contract puts it.
     *        The SDK never reads `$subjectToken` to decide it: which kind of token you hold is
     *        something only you know, AXIAM refuses refresh and ID token types by name, and
     *        the SDK will not retry a refusal as a different type.
     * @param string|null $clientIp The end user's address as your backend saw it, one IPv4 or
     *        IPv6 address with no port and no list (§15.2 rule 11), sent as `axiam_client_ip`;
     *        `null` sends nothing. It is your statement, not evidence: the server records it as
     *        `client_ip_unverified` and decides nothing from it. The SDK sends it as given,
     *        never fills it from a request header and does not log it.
     * @throws AuthError when no `clientSecret` is configured.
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
        // §15.1: required, and PHP will already have refused a call that omitted
        // it. A blank string is the case the signature cannot catch — the shape
        // a config-driven caller produces — and it must not become an empty
        // field on the wire, so refuse client-side with no request.
        if (trim($subjectTokenType) === '') {
            throw new AuthError(
                'tokenExchange requires a non-empty $subjectTokenType (§15.1): pass '
                . 'OidcClient::ACCESS_TOKEN_TYPE for an AXIAM access token, or '
                . 'OidcClient::JWT_TOKEN_TYPE for a trusted external issuer\'s JWT'
            );
        }
        $clientId = $this->requireClientId('tokenExchange');
        $configuration ??= $this->oidcDiscover();

        $form = [
            'grant_type' => self::TOKEN_EXCHANGE_GRANT_TYPE,
            'subject_token' => self::exposeSecret($subjectToken),
            // Whatever the caller named, verbatim. The subject token is NEVER decoded to
            // pick this (§15.7): which kind of token the caller holds is the caller's to
            // know, and a guess here is the difference between a request that is refused
            // and one that is silently reinterpreted.
            'subject_token_type' => $subjectTokenType,
            'client_id' => $clientId,
            'client_secret' => $this->requireClientSecret('tokenExchange'),
        ];
        if ($actorToken !== null) {
            $form['actor_token'] = self::exposeSecret($actorToken);
            // Sent exactly when `actor_token` is: RFC 8693 §2.1 requires the pair, and the
            // type alone is a malformed request.
            $form['actor_token_type'] = self::ACCESS_TOKEN_TYPE;
        }
        if ($scopes !== null && $scopes !== []) {
            $form['scope'] = implode(' ', $scopes);
        }
        if ($audience !== null) {
            $form['audience'] = $audience;
        }
        if ($resource !== null) {
            $form['resource'] = $resource;
        }
        if ($clientIp !== null) {
            $form['axiam_client_ip'] = $clientIp;
        }

        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->token_endpoint,
                $configuration->token_endpoint,
                'token_endpoint',
            ),
            $tenantId,
        );
        $response = $this->postForm($url, $form, 'token exchange request failed');
        $wire = self::decodeJsonObject($response, 'token exchange: response body is not a JSON object');

        $accessToken = $wire['access_token'] ?? null;
        $issuedTokenType = $wire['issued_token_type'] ?? null;
        $tokenType = $wire['token_type'] ?? null;
        $expiresIn = $wire['expires_in'] ?? null;
        if (!is_string($accessToken) || $accessToken === ''
            || !is_string($issuedTokenType) || $issuedTokenType === ''
            || !is_string($tokenType)
            || !is_int($expiresIn)) {
            throw NetworkError::fromMessage(
                'token exchange: malformed TokenExchangeResponse '
                . '(missing access_token/issued_token_type/token_type/expires_in)'
            );
        }

        return new ExchangedToken(
            accessToken: new Sensitive($accessToken),
            issuedTokenType: $issuedTokenType,
            tokenType: $tokenType,
            expiresIn: $expiresIn,
            scope: is_string($wire['scope'] ?? null) ? $wire['scope'] : null,
        );
    }

    // -------------------------------------------------------------------------
    // §12.7 Logout helpers
    // -------------------------------------------------------------------------

    /**
     * Build the RP-initiated logout URL to redirect the user agent to (§12.7.2).
     *
     * Performs **no network I/O** beyond the discovery fetch the SDK caches anyway, and
     * does **not** clear this client's own session: whether the local session ends is the
     * application's decision — a backend holding a service-account session must not lose
     * it because a *user* logged out.
     *
     * `end_session_endpoint` is read from discovery and never synthesised from the issuer
     * (rule 1). `$postLogoutRedirectUri` is passed through **unvalidated against any local
     * list** (rule 3): the allow-list lives in the client's server-side registration, and
     * a client-side copy would drift and reject a URI an operator had just registered.
     *
     * @throws AuthError when the discovery document advertises no `end_session_endpoint`.
     */
    public function logoutUrl(
        Sensitive|string $idToken,
        ?string $postLogoutRedirectUri = null,
        ?string $state = null,
        ?OidcConfiguration $configuration = null,
    ): string {
        $configuration ??= $this->oidcDiscover();

        $endpoint = $configuration->end_session_endpoint;
        if ($endpoint === null) {
            throw new AuthError(
                'the authorization server\'s discovery document advertises no '
                . 'end_session_endpoint: this server does not support RP-initiated logout '
                . '(CONTRACT.md §12.7.2 rule 1)'
            );
        }
        self::assertDiscoveredUrl($endpoint, 'end_session_endpoint');

        $query = ['id_token_hint' => self::exposeSecret($idToken)];
        if ($postLogoutRedirectUri !== null) {
            $query['post_logout_redirect_uri'] = $postLogoutRedirectUri;
        }
        if ($state !== null) {
            $query['state'] = $state;
        }

        return self::withQuery($endpoint, $query);
    }

    /**
     * Verify a back-channel logout token the OP POSTed to this application's
     * `backchannel_logout_uri` (§12.7.3).
     *
     * Every check exists because skipping it has a name:
     *
     * 1. **Signature**, through the same §12.4 JWKS verifier the ID-token path uses — no
     *    second key-fetching path — which already pins the algorithm and requires a `kid`.
     * 2. **`iss`/`aud`**: a token minted for another RP is not accepted here.
     * 3. **`events` carries the back-channel-logout key.** This is what distinguishes a
     *    logout token from an ID token; skipping it means accepting a replayed ID token
     *    as a logout instruction.
     * 4. **`nonce` is absent.** Back-Channel Logout 1.0 §2.4 forbids it, and its presence
     *    is the documented signature of an ID token being replayed. Rejected, not ignored.
     * 5. **At least one of `sid`/`sub`** — a token naming neither identifies nothing.
     * 6. **`exp` in the future, `iat` recent.**
     *
     * @return VerifiedLogoutToken The `sid`/`sub`/`jti` the token names — never a bare
     *   `bool`, because the RP has to know *which* session to end. **Dedup on `jti`
     *   yourself**: delivery is at-least-once, and an SDK-side guard would have no durable
     *   store and would silently drop a real second logout after a restart.
     * @throws AuthError on any failed check.
     */
    public function verifyLogoutToken(
        string $logoutToken,
        ?OidcConfiguration $configuration = null,
    ): VerifiedLogoutToken {
        $clientId = $this->requireClientId('verifyLogoutToken');
        $configuration ??= $this->oidcDiscover();

        // Same JWKS path — and therefore the same algorithm pinning and kid discipline — as
        // §12.4. No second key-fetching route. The error it raises never embeds the
        // token: an unverifiable logout token is exactly the case a naive implementation
        // logs verbatim.
        $claims = $this->jwksVerifier->verifyIdTokenSignature($logoutToken);

        if (($claims['iss'] ?? null) !== $configuration->issuer) {
            throw new AuthError('logout token issuer does not match the discovery document');
        }
        if (!self::audienceContains($claims['aud'] ?? null, $clientId)) {
            throw new AuthError('logout token audience does not match this client_id');
        }

        // Without this check the whole method is an elaborate way to accept an ID token.
        if (!self::carriesBackchannelLogoutEvent($claims['events'] ?? null)) {
            throw new AuthError(
                'not a logout token: the events claim does not carry ' . self::BACKCHANNEL_LOGOUT_EVENT
            );
        }

        if (array_key_exists('nonce', $claims)) {
            throw new AuthError(
                'logout token carries a nonce, which Back-Channel Logout 1.0 §2.4 forbids: '
                . 'this is an ID token being replayed as a logout token'
            );
        }

        // §12.7.3 rule 5: each of the two that is present names something.
        foreach (['sid', 'sub'] as $name) {
            if (array_key_exists($name, $claims) && (!is_string($claims[$name]) || $claims[$name] === '')) {
                throw new AuthError("logout token {$name} is not a non-empty string");
            }
        }
        $sid = $claims['sid'] ?? null;
        $sub = $claims['sub'] ?? null;
        if ($sid === null && $sub === null) {
            throw new AuthError('logout token names neither sid nor sub, so it identifies no session');
        }

        $now = $this->clock !== null ? ($this->clock)() : time();
        // Non-nullable and already clamped by resolveClockSkewSec() in the constructor,
        // so there is nothing to coalesce — the same allowance §12.4 rule 5 applies.
        $skew = $this->clockSkewSec;
        $exp = $claims['exp'] ?? null;
        $iat = $claims['iat'] ?? null;
        // Both are in range already (the verifier). A fraction is legal (RFC 7519).
        if (!(is_int($exp) || is_float($exp)) || floor($exp) + $skew < $now) {
            throw new AuthError('logout token has expired');
        }
        // The signature step leaves every time claim to this method, `nbf` included.
        if (array_key_exists('nbf', $claims)) {
            $nbf = $claims['nbf'];
            if (!(is_int($nbf) || is_float($nbf)) || ceil($nbf) - $skew > $now) {
                throw new AuthError('logout token is not yet valid');
            }
        }
        if (!(is_int($iat) || is_float($iat)) || ceil($iat) - $skew > $now) {
            throw new AuthError('logout token was issued in the future');
        }
        if ($now - floor($iat) > self::MAX_LOGOUT_TOKEN_AGE_SECONDS + $skew) {
            throw new AuthError('logout token is too old to be a live delivery');
        }

        $jti = $claims['jti'] ?? null;
        if (!is_string($jti) || $jti === '') {
            throw new AuthError('logout token carries no jti, so the RP cannot dedup redeliveries');
        }

        return new VerifiedLogoutToken(sid: $sid, sub: $sub, jti: $jti);
    }

    /**
     * Whether `events` carries the back-channel-logout key mapped to a JSON **object**.
     *
     * Two shapes have to be accepted on the way in: the JWT decoder hands nested JSON
     * objects back as `stdClass`, while an empty JSON object round-trips through
     * `json_decode(..., true)` as an empty array. Both are the same wire value, so both
     * count.
     *
     * The object-ness itself is the check that matters: Back-Channel Logout 1.0 §2.4
     * specifies a JSON object (normally empty), and accepting `null` or a string would
     * let a near-miss token through on a technicality.
     */
    private static function carriesBackchannelLogoutEvent(mixed $events): bool
    {
        $map = match (true) {
            is_array($events) => $events,
            $events instanceof \stdClass => (array) $events,
            default => null,
        };
        if ($map === null || !array_key_exists(self::BACKCHANNEL_LOGOUT_EVENT, $map)) {
            return false;
        }

        $entry = $map[self::BACKCHANNEL_LOGOUT_EVENT];

        return is_array($entry) || $entry instanceof \stdClass;
    }

    /**
     * `aud` may be a single string or a list (RFC 7519 §4.1.3); both must be honoured,
     * because rejecting the list form would refuse tokens the spec permits.
     */
    private static function audienceContains(mixed $aud, string $clientId): bool
    {
        if (is_string($aud)) {
            return $aud === $clientId;
        }
        if (is_array($aud)) {
            return in_array($clientId, $aud, true);
        }

        return false;
    }

    // -------------------------------------------------------------------------
    // 6. introspect
    // -------------------------------------------------------------------------

    /**
     * `POST /oauth2/introspect` (RFC 7662, §12.1) — ask the server whether a token is
     * active and, if so, for its metadata.
     *
     * Requires confidential-client credentials (§12.1 note 4). A `401` here is a
     * *client-credential* failure surfaced as {@see \Axiam\Sdk\Core\OAuthProtocolError};
     * it never enters the §9 refresh guard — this method's `$http` transport carries
     * NO `RefreshMiddleware` at all, so there is structurally no guard for it to enter
     * (§12.3 rule 3).
     *
     * @throws AuthError when no `clientSecret` is configured.
     */
    public function introspect(
        Sensitive|string $token,
        ?string $tokenTypeHint = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): IntrospectionResult {
        $clientId = $this->requireClientId('introspect');
        $configuration ??= $this->oidcDiscover();

        $form = [
            'token' => self::exposeSecret($token),
            'client_id' => $clientId,
            'client_secret' => $this->requireClientSecret('introspect'),
        ];
        if ($tokenTypeHint !== null) {
            $form['token_type_hint'] = $tokenTypeHint;
        }

        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->introspection_endpoint,
                $configuration->introspection_endpoint,
                'introspection_endpoint',
            ),
            $tenantId,
        );
        $response = $this->postForm($url, $form, 'introspect request failed');
        $wire = json_decode((string) $response->getBody(), true);
        if (!is_array($wire)) {
            throw NetworkError::fromResponse($response, 'introspect: response body is not a JSON object');
        }

        return new IntrospectionResult(
            active: (bool) ($wire['active'] ?? false),
            sub: is_string($wire['sub'] ?? null) ? $wire['sub'] : null,
            clientId: is_string($wire['client_id'] ?? null) ? $wire['client_id'] : null,
            scope: is_string($wire['scope'] ?? null) ? $wire['scope'] : null,
            tokenType: is_string($wire['token_type'] ?? null) ? $wire['token_type'] : null,
            exp: is_int($wire['exp'] ?? null) ? $wire['exp'] : null,
            iat: is_int($wire['iat'] ?? null) ? $wire['iat'] : null,
            // Absent is not empty (§12.1): a member that is there but unreadable stays there.
            cnf: isset($wire['cnf']) ? (is_array($wire['cnf']) ? $wire['cnf'] : []) : null,
            aud: isset($wire['aud']) && (is_string($wire['aud']) || is_array($wire['aud']))
                ? (is_string($wire['aud']) ? $wire['aud'] : array_values(array_filter($wire['aud'], 'is_string')))
                : null,
            permissions: isset($wire['permissions']) ? array_map(
                static fn (array $p): RptPermission => new RptPermission($p['resource_id'], $p['resource_scopes'], $p['exp']),
                IdentityClaims::parsePermissions($wire['permissions']) ?? [],
            ) : null,
        );
    }

    // -------------------------------------------------------------------------
    // 7. revoke
    // -------------------------------------------------------------------------

    /**
     * `POST /oauth2/revoke` (RFC 7009, §12.1) — revoke an access or refresh token.
     * Returns nothing.
     *
     * Per RFC 7009 the server answers `200` for unknown, expired and already-revoked
     * tokens alike, so revocation is **idempotent**: any `200` is success and no error
     * is raised for a token the server has never seen. Only a `401` (client
     * authentication failed) is an error, surfaced as
     * {@see \Axiam\Sdk\Core\OAuthProtocolError} (§12.1 note 5, §12.3 rule 3). A `5xx`
     * stays a {@see NetworkError} — it never becomes "success" just because RFC 7009
     * treats an unknown token as success.
     *
     * A public client (no `clientSecret` configured) revokes too: `client_id` is sent alone.
     *
     * @throws AuthError when no `clientId` is configured.
     */
    public function revoke(
        Sensitive|string $token,
        ?string $tokenTypeHint = null,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): void {
        $clientId = $this->requireClientId('revoke');
        $configuration ??= $this->oidcDiscover();

        $form = [
            'token' => self::exposeSecret($token),
            'client_id' => $clientId,
        ];
        $this->appendClientSecret($form);
        if ($tokenTypeHint !== null) {
            $form['token_type_hint'] = $tokenTypeHint;
        }

        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->revocation_endpoint,
                $configuration->revocation_endpoint,
                'revocation_endpoint',
            ),
            $tenantId,
        );
        $this->postForm($url, $form, 'revoke request failed');
    }

    // -------------------------------------------------------------------------
    // 8. ssoStart
    // -------------------------------------------------------------------------

    /**
     * `POST /api/v1/auth/federation/oidc/start` (§12.1) — step 1 of first-time SSO
     * against an **upstream** IdP. No JWT required.
     *
     * One tenant form (`$tenantId` or `$tenantSlug`) and one org form (`$orgId` or
     * `$orgSlug`) must be resolvable, from the arguments or from the client's
     * construction options (§5.1). Redirect the browser to the returned
     * `authorizeUrl` and round-trip `state` back into {@see self::ssoComplete()}
     * unmodified — the server keeps the nonce to itself (§12.1 note 7).
     *
     * @throws AuthError client-side, without a wire call, when tenant or org context
     *                    cannot be resolved.
     */
    public function ssoStart(
        string $federationConfigId,
        string $redirectUri,
        ?string $tenantId = null,
        ?string $tenantSlug = null,
        ?string $orgId = null,
        ?string $orgSlug = null,
    ): SsoStartResult {
        return $this->ssoStartVia('ssoStart', self::SSO_START_PATH, $federationConfigId, $redirectUri, $tenantId, $tenantSlug, $orgId, $orgSlug);
    }

    // -------------------------------------------------------------------------
    // 9. ssoComplete
    // -------------------------------------------------------------------------

    /**
     * `POST /api/v1/auth/federation/oidc/callback` (§12.1) — step 2 of upstream SSO:
     * consumes the single-use `state`, provisions or links the user, and establishes
     * the session.
     *
     * The session arrives as **`Set-Cookie`**, not in the response body (§12.1 note 6)
     * — `$this->http` shares {@see \Axiam\Sdk\AxiamClient}'s §4 cookie jar, so the
     * session is captured automatically. On success the §3 CSRF token freshly set by
     * the server is captured too, exactly as `login()` does.
     *
     * §12.4 does not apply here — no ID token ever reaches the SDK on the federation
     * path.
     */
    public function ssoComplete(
        string $state,
        string $code,
        ?string $callbackConfigId = null,
        ?string $iss = null,
    ): SsoCompleteResult
    {
        $body = ['state' => $state, 'code' => $code] + self::callbackMembers($callbackConfigId, $iss);

        return $this->session->signIn(function (SignIn $signIn) use ($body): SsoCompleteResult {
            $response = $this->postJson(self::SSO_CALLBACK_PATH, $body, 'ssoComplete request failed', $signIn->options());

            $wire = json_decode((string) $response->getBody(), true);
            if (
                !is_array($wire)
                || !is_string($wire['user_id'] ?? null)
                || !is_string($wire['session_id'] ?? null)
                || !is_string($wire['redirect_uri'] ?? null)
            ) {
                throw NetworkError::fromResponse($response, 'ssoComplete: malformed response body');
            }

            // Only a well-formed answer signs in (§9 rule 10). SSO reports no LoginUserInfo, so
            // adoption also drops what an earlier login reported (§5.2 rule 1).
            $signIn->adopt($response);

            return new SsoCompleteResult(
                userId: $wire['user_id'],
                sessionId: $wire['session_id'],
                expiresIn: (int) ($wire['expires_in'] ?? 0),
                redirectUri: $wire['redirect_uri'],
            );
        });
    }

    // -------------------------------------------------------------------------
    // §20 UMA 2.0 — Protection API and ticket grant
    // -------------------------------------------------------------------------

    /**
     * `POST /uma2/rreg/resource_set` (§20.1) — register a resource set.
     *
     * The returned `$id` is **the AXIAM resource id**, directly usable as the
     * `$resourceId` of a later {@see umaRequestTicket} call and anywhere else this SDK
     * takes a resource id.
     *
     * @param Sensitive|string $pat The Protection API Token — a *client-credentials*
     *        token carrying the `uma_protection` scope (§20.2 rule 1). This SDK never
     *        falls back to the session's own token when one is not passed.
     * @param list<string> $resourceScopes
     */
    public function umaRegisterResource(
        Sensitive|string $pat,
        string $name,
        ?string $type = null,
        array $resourceScopes = [],
    ): ResourceSet {
        $response = $this->umaProtectionRequest(
            'POST',
            self::RREG_PATH,
            $pat,
            'uma register resource failed',
            self::resourceSetWire($name, $type, $resourceScopes),
        );

        return self::resourceSetFromWire($response, 'uma register resource');
    }

    /** `GET /uma2/rreg/resource_set/{id}` (§20.1) — read a registered resource set. */
    public function umaReadResource(Sensitive|string $pat, string $id): ResourceSet
    {
        $response = $this->umaProtectionRequest(
            'GET',
            self::RREG_PATH . '/' . PathSegment::uuid($id, 'uma read resource'),
            $pat,
            'uma read resource failed',
        );

        return self::resourceSetFromWire($response, 'uma read resource');
    }

    /**
     * `PUT /uma2/rreg/resource_set/{id}` (§20.1) — replace a resource set's state.
     *
     * **`$resourceScopes` replaces the declared list; it does not merge with it**
     * (§20.2 rule 8). This method deliberately performs no read-modify-write: folding
     * the current scopes into the payload as a convenience would make removing a scope
     * impossible through this SDK.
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
        $response = $this->umaProtectionRequest(
            'PUT',
            self::RREG_PATH . '/' . PathSegment::uuid($id, 'uma update resource'),
            $pat,
            'uma update resource failed',
            self::resourceSetWire($name, $type, $resourceScopes),
        );

        return self::resourceSetFromWire($response, 'uma update resource');
    }

    /** `DELETE /uma2/rreg/resource_set/{id}` (§20.1) — deregister a resource set. */
    public function umaDeleteResource(Sensitive|string $pat, string $id): void
    {
        $this->umaProtectionRequest(
            'DELETE',
            self::RREG_PATH . '/' . PathSegment::uuid($id, 'uma delete resource'),
            $pat,
            'uma delete resource failed',
        );
    }

    /**
     * `GET /uma2/rreg/resource_set` (§20.1) — the ids **this client** registered.
     *
     * Not the tenant's resource tree: the server scopes the listing to the registering
     * client, so a PAT is not an enumeration handle.
     *
     * @return list<string>
     */
    public function umaListResources(Sensitive|string $pat): array
    {
        $response = $this->umaProtectionRequest('GET', self::RREG_PATH, $pat, 'uma list resources failed');
        $decoded = json_decode((string) $response->getBody(), true);
        if (!is_array($decoded)) {
            throw NetworkError::fromMessage('uma list resources: response body is not a JSON array');
        }

        return self::stringList($decoded);
    }

    /**
     * `POST /uma2/perm` (§20.1) — mint a permission ticket for the pairs a caller lacks.
     *
     * The ticket comes back wrapped: for its 60-second life it is the credential that
     * converts into an RPT, and a short lifetime is not the same as a harmless one
     * (§20.6).
     *
     * @param list<RequestedPermission> $permissions
     */
    public function umaRequestTicket(Sensitive|string $pat, array $permissions): Sensitive
    {
        $body = array_map(
            static fn (RequestedPermission $permission): array => [
                'resource_id' => $permission->resourceId,
                'resource_scopes' => $permission->resourceScopes,
            ],
            array_values($permissions),
        );

        $response = $this->umaProtectionRequest('POST', '/uma2/perm', $pat, 'uma request ticket failed', $body);
        $wire = self::decodeJsonObject($response, 'uma request ticket: response body is not a JSON object');

        $ticket = $wire['ticket'] ?? null;
        if (!is_string($ticket) || $ticket === '') {
            throw NetworkError::fromMessage('uma request ticket: malformed PermissionTicketResponse (missing ticket)');
        }

        return new Sensitive($ticket);
    }

    /**
     * `POST /oauth2/token` with the UMA ticket grant (§20.1) — redeem a permission
     * ticket for a Requesting Party Token.
     *
     * Unlike the Protection API above, this is a token-endpoint grant: the *client*
     * authenticates through the form body (`client_secret_post`), so a client with no
     * secret fails here client-side with no wire call.
     *
     * What this method deliberately does **not** do:
     *
     * - **No retry, ever** (§20.2 rule 6) — not on `5xx`, not on a timeout, not on
     *   `invalid_grant`. This is the one documented exception to §16, and it is a
     *   security rule rather than a performance one: the ticket is consumed *before* the
     *   request is evaluated, so a failed exchange has already spent it, and a retry is a
     *   second redemption — exactly the concurrent redemption a server whose storage
     *   engine this SDK cannot attest may admit twice (ilpanich/axiam#302). This SDK gets
     *   that for free: no `/oauth2/*` call
     *   passes through {@see \Axiam\Sdk\Core\RetryPolicy}, and the transport this class
     *   holds carries no {@see \Axiam\Sdk\Rest\RefreshMiddleware}.
     * - **No defaulted `$claimToken`** (rule 2). It is the only channel that names the
     *   requesting party; defaulting it to the resource server's own PAT would mint an
     *   RPT for the resource server rather than for the user.
     * - **No auto-narrowing on `access_denied`** (rule 3). A partial grant is refused
     *   whole, and whether two-of-three permissions is useful is the application's
     *   judgment, not this SDK's.
     * - **No adoption** (rule 4). The RPT is the *requesting party's* token; adopting it
     *   would re-privilege every later call this resource server makes as that user.
     * - **No refresh token** (rule 5) — the grant issues none, and
     *   {@see RequestingPartyToken} has nowhere to put one. Re-run the grant with a new
     *   ticket to get a fresh RPT.
     *
     * The four ticket refusals — unknown, expired, already used, minted by another
     * client — all arrive as one `invalid_grant`, and this SDK does not guess which
     * (§20.4): the server collapses them because telling them apart lets a caller probe
     * for live ticket handles.
     *
     * @throws AuthError when no `clientSecret` is configured.
     */
    public function umaExchangeTicket(
        Sensitive|string $ticket,
        Sensitive|string $claimToken,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): RequestingPartyToken {
        $clientId = $this->requireClientId('umaExchangeTicket');
        $configuration ??= $this->oidcDiscover();

        $form = [
            'grant_type' => self::UMA_TICKET_GRANT_TYPE,
            'ticket' => self::exposeSecret($ticket),
            'claim_token' => self::exposeSecret($claimToken),
            'claim_token_format' => self::UMA_CLAIM_TOKEN_FORMAT,
            'client_id' => $clientId,
            'client_secret' => $this->requireClientSecret('umaExchangeTicket'),
        ];

        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->token_endpoint,
                $configuration->token_endpoint,
                'token_endpoint',
            ),
            $tenantId,
        );
        // `access_denied` arrives as HTTP 403 on this grant (UMA 2.0 §3.3.6), where
        // RFC 8628's is a 400. ErrorMapper::fromOAuth2Response dispatches on the `error`
        // field before the status, so it maps correctly without a status-specific branch
        // here — which is what §20.4 asks for.
        $response = $this->postForm($url, $form, 'uma ticket exchange failed');
        $wire = self::decodeJsonObject($response, 'uma ticket exchange: response body is not a JSON object');

        $accessToken = $wire['access_token'] ?? null;
        $tokenType = $wire['token_type'] ?? null;
        $expiresIn = $wire['expires_in'] ?? null;
        if (!is_string($accessToken) || $accessToken === '' || !is_string($tokenType) || !is_int($expiresIn)) {
            throw NetworkError::fromMessage(
                'uma ticket exchange: malformed TokenResponse (missing access_token/token_type/expires_in)'
            );
        }

        return new RequestingPartyToken(
            accessToken: new Sensitive($accessToken),
            tokenType: $tokenType,
            expiresIn: $expiresIn,
        );
    }

    /**
     * Parse a `WWW-Authenticate: UMA …` header (§20.3) — pure local computation.
     *
     * **Performs no exchange**, deliberately: the `as_uri` names an authorization server
     * this client has not necessarily chosen to trust. See {@see UmaChallenge::parse()}.
     */
    public function umaParseChallenge(string $header): ?UmaChallenge
    {
        return UmaChallenge::parse($header);
    }

    /**
     * Format a `WWW-Authenticate: UMA` header (§20.3, emit half) — pure local
     * computation, for a resource server that has just minted a ticket.
     */
    public function umaChallengeHeader(string $realm, string $asUri, Sensitive|string $ticket): string
    {
        return UmaChallenge::header($realm, $asUri, $ticket);
    }

    /**
     * One Protection API call, PAT-authenticated (§20.2 rule 1).
     *
     * The PAT travels as a per-request Guzzle option rather than a header because
     * {@see \Axiam\Sdk\Rest\AuthMiddleware} overwrites `Authorization` unconditionally;
     * a header set here would be replaced by the session's token, which is the silent
     * fallback rule 1 forbids. See {@see \Axiam\Sdk\Rest\AuthMiddleware::CREDENTIAL_OVERRIDE_OPTION}.
     *
     * @param array<mixed>|null $json
     */
    private function umaProtectionRequest(
        string $method,
        string $path,
        Sensitive|string $pat,
        string $context,
        ?array $json = null,
    ): ResponseInterface {
        $options = [AuthMiddleware::CREDENTIAL_OVERRIDE_OPTION => self::exposeSecret($pat)];
        if ($json !== null) {
            $options['json'] = $json;
        }

        try {
            return $this->http->request($method, $path, $options);
        } catch (RequestException $e) {
            // §20.4 maps the Protection API by status (401 / 403 / 400), not through the
            // OAuth2 `error` rows — those belong to the token endpoint.
            throw $this->mapRequestException($e, $context, oauth2: false);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $context);
        }
    }

    /**
     * The registration payload. `type` is omitted rather than sent empty when the caller
     * gave none (§12.1's absent-optional rule), leaving the server to apply its
     * `uma_resource` default.
     *
     * @param list<string> $resourceScopes
     *
     * @return array<string,mixed>
     */
    private static function resourceSetWire(string $name, ?string $type, array $resourceScopes): array
    {
        $wire = ['name' => $name, 'resource_scopes' => array_values($resourceScopes)];
        if ($type !== null && $type !== '') {
            $wire['type'] = $type;
        }

        return $wire;
    }

    private static function resourceSetFromWire(ResponseInterface $response, string $context): ResourceSet
    {
        $wire = self::decodeJsonObject($response, $context . ': response body is not a JSON object');

        $name = $wire['name'] ?? null;
        if (!is_string($name)) {
            throw NetworkError::fromMessage($context . ': malformed ResourceSet (missing name)');
        }

        $id = $wire['_id'] ?? null;
        $type = $wire['type'] ?? null;
        $scopes = $wire['resource_scopes'] ?? [];

        return new ResourceSet(
            name: $name,
            id: is_string($id) && $id !== '' ? $id : null,
            type: is_string($type) && $type !== '' ? $type : null,
            resourceScopes: is_array($scopes) ? self::stringList($scopes) : [],
        );
    }

    /**
     * The string members of a decoded JSON array, in order.
     *
     * A non-string member is dropped rather than fataling the call: neither a scope list
     * nor an id list is a credential, and a server that grows a richer member should not
     * take an otherwise-usable response down with it.
     *
     * @param array<mixed> $values
     *
     * @return list<string>
     */
    private static function stringList(array $values): array
    {
        $strings = [];
        foreach ($values as $value) {
            if (is_string($value)) {
                $strings[] = $value;
            }
        }

        return $strings;
    }

    // -------------------------------------------------------------------------
    // §33 CIBA — client-initiated backchannel authentication (contract 1.58)
    // -------------------------------------------------------------------------

    /** `grant_type` of the CIBA token request (CIBA Core §10.1). */
    public const CIBA_GRANT_TYPE = 'urn:openid:params:grant-type:ciba';

    /** The interval used when the initiate response carries none (§33.7 rule 2). */
    public const DEFAULT_CIBA_INTERVAL_SECONDS = 5;

    /** Seconds added to the CIBA interval per `slow_down`, permanently (§33.7 rule 3). */
    public const CIBA_SLOW_DOWN_INCREMENT_SECONDS = 5;

    /** The lifetime of a signed request this SDK mints: inside the server's 60-minute bound. */
    public const CIBA_SIGNED_REQUEST_LIFETIME_SECONDS = 300;

    /**
     * `POST /oauth2/bc-authorize` (CIBA Core §7, CONTRACT.md §33.1) — ask AXIAM to authenticate
     * a user **on another device**.
     *
     * The client authenticates with the credential this SDK uses at `/oauth2/token`: its
     * `client_secret` (`client_secret_post`), or — for a `tls_client_auth` client — the §6.1
     * certificate, sending `client_id` only. A CIBA client is never public, so a client with
     * neither is refused locally. `tenant_id` travels in the query, never the body; on an mTLS
     * call the discovery document's `mtls_endpoint_aliases` entry is preferred.
     *
     * **Never retried** — not on a transport error, a `5xx` or a `429` (§33.7 rule 1): every
     * accepted call stores a request and may notify a person. On a lost answer, let it expire
     * and ask again deliberately.
     *
     * **A success proves nothing about the user** (§33.3 rule 4): AXIAM answers a hint that
     * names nobody, a locked user and a real one identically.
     *
     * @throws AuthError locally, when the client has no credential, or when the discovery
     *         document advertises no `backchannel_authentication_endpoint`.
     * @throws OAuthProtocolError for the server's refusals at any status — for example
     *         `invalid_binding_message` with its `errorDescription`, or a `429`'s
     *         `rate_limit_exceeded`.
     */
    public function cibaInitiate(
        CibaInitiateRequest $request,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        ?CibaClock $clock = null,
    ): CibaInitiateResponse {
        $form = $this->cibaClientAuthentication('cibaInitiate');
        $configuration ??= $this->oidcDiscover();
        $endpoint = $this->preferredEndpoint(
            $configuration,
            static fn (MtlsEndpointAliases $a): ?string => $a->backchannel_authentication_endpoint,
            $configuration->backchannel_authentication_endpoint,
            'backchannel_authentication_endpoint',
        );
        if ($endpoint === null) {
            throw new AuthError(
                'the authorization server\'s discovery document advertises no '
                . 'backchannel_authentication_endpoint: this server does not support CIBA '
                . '(CONTRACT.md §33.1)'
            );
        }
        $url = $this->endpointUrl($endpoint, $tenantId);

        if ($request->signer !== null) {
            // §33.2's signed form: client authentication + `request`, and nothing else.
            $form['request'] = $this->cibaSignedRequest($request, $request->signer, $form['client_id'], $configuration->issuer)->reveal();
        } else {
            foreach ($request->members() as $member => $value) {
                $form[$member] = $value instanceof Sensitive ? $value->reveal() : (string) $value;
            }
        }

        // postForm() is a single request: nothing here retries it.
        $response = $this->postForm($url, $form, 'ciba_initiate request failed');
        $wire = self::decodeJsonObject($response, 'ciba_initiate: response body is not a JSON object');
        $authReqId = $wire['auth_req_id'] ?? null;
        $expiresIn = $wire['expires_in'] ?? null;
        if (!is_string($authReqId) || $authReqId === '' || !is_int($expiresIn)) {
            throw NetworkError::fromMessage('ciba_initiate: malformed CibaInitiateResponse (missing auth_req_id/expires_in)');
        }
        $interval = $wire['interval'] ?? null;

        return new CibaInitiateResponse(
            authReqId: new Sensitive($authReqId),
            expiresIn: $expiresIn,
            // §33.7 rule 2: absent (or a meaningless 0) is 5 s — never a faster floor.
            interval: is_int($interval) && $interval > 0 ? $interval : self::DEFAULT_CIBA_INTERVAL_SECONDS,
            receivedAt: ($clock ?? new SystemCibaClock())->now(),
        );
    }

    /**
     * `POST /oauth2/token` with `grant_type=urn:openid:params:grant-type:ciba` (CIBA Core §10.1,
     * CONTRACT.md §33.1) — **one** token request, with the same client authentication as
     * {@see self::cibaInitiate()} and the mTLS alias rule of every token call.
     *
     * The answers of §33.3 rule 6 surface as {@see OAuthProtocolError}: `authorization_pending`
     * and `slow_down` (non-terminal), `access_denied` and `expired_token` (terminal, and told
     * apart by {@see OAuthProtocolError::isAccessDenied()} /
     * {@see OAuthProtocolError::isExpiredToken()}), `invalid_grant`. A protocol answer is never
     * retried; a transport failure, a `5xx`, `408` or a bodiless `429` is retried per §16 within
     * this call; any other `4xx` is not. A `5xx` is transient **whatever its body** — AXIAM's
     * token endpoint answers `500 {"error":"server_error"}` — so it surfaces as a
     * {@see NetworkError}, never an `OAuthProtocolError` (§33.4, §34.2 P8).
     *
     * **Store the returned tokens before anything else**: a request is redeemed once, and a
     * second `cibaPoll` for it is `invalid_grant` (§33.7 rule 7). The ID token is validated as
     * for every other grant (no nonce). The set is returned, not adopted as this client's
     * credential.
     *
     * @throws AuthError locally, when the client has no credential.
     */
    public function cibaPoll(
        Sensitive $authReqId,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
    ): OidcTokenSet {
        $status = null;

        return $this->cibaPollTracked($authReqId, $tenantId, $configuration, $status);
    }

    /**
     * Poll for `$initiated`'s outcome until it is decided or expires (CONTRACT.md §33.1,
     * §33.7). Surfaces nothing to the user — AXIAM notified them.
     *
     * - The first poll waits one `interval` (the response's, or 5 s): polling earlier only
     *   earns `slow_down` and a longer wait.
     * - `slow_down` adds 5 s to the interval, cumulatively and permanently;
     *   `authorization_pending` never lowers it.
     * - A transport failure, `5xx` or `429` that outlived §16 is not terminal: the loop waits
     *   the interval, or the failure's `Retry-After` if longer (once; the interval is never
     *   raised, whatever a `429`'s body says), and polls again. A wait that would reach the
     *   deadline ends the flow with `expired_token`.
     * - Polling stops at `receivedAt + expiresIn`, even if the server has not said
     *   `expired_token`; the same `expired_token` {@see OAuthProtocolError} is then raised
     *   locally, without a request.
     * - Anything else — `access_denied`, `expired_token`, `invalid_grant`, an unknown code, the
     *   call refused — is raised.
     *
     * Returns the token set without adopting it as this client's credential (the posture of
     * `deviceLogin` and `loginClientCredentials` without their opt-in flag).
     *
     * In **ping** mode do not loop from the start: answer the ping, call
     * {@see self::cibaPoll()} once from the ping handler (again at `interval` after
     * `slow_down` / `authorization_pending`), and fall back to this loop only once half of
     * `expiresIn` has passed without a ping (§33.7 rule 6) — a ping is delivered at least once,
     * never exactly once, and may not arrive at all.
     *
     * @param CibaClock|null $clock The clock to wait on; {@see SystemCibaClock} when omitted.
     */
    public function cibaAwait(
        CibaInitiateResponse $initiated,
        ?string $tenantId = null,
        ?OidcConfiguration $configuration = null,
        ?CibaClock $clock = null,
    ): OidcTokenSet {
        $clock ??= new SystemCibaClock();
        $configuration ??= $this->oidcDiscover();
        $deadline = $initiated->receivedAt + $initiated->expiresIn;
        $interval = $initiated->interval > 0 ? $initiated->interval : self::DEFAULT_CIBA_INTERVAL_SECONDS;

        // The next round's wait when it is not the interval: the `Retry-After` of a failure the poll's
        // own §16 retry did not (or could not) serve — a floor (§16.1) that, like any wait, the
        // deadline below caps.
        $waitSeconds = null;
        // §16/§18.1: the poll belongs to the session in effect now.
        $startedUnder = $this->session->requestGeneration();

        while (true) {
            $roundSeconds = $waitSeconds ?? $interval;
            $waitSeconds = null;
            // §33.7 rule 4: the deadline is authoritative. Checked before sleeping, so no
            // request is made that could only be refused, and reported under the server's
            // own code.
            if ($clock->now() + $roundSeconds >= $deadline) {
                throw new OAuthProtocolError(
                    'expired_token',
                    'the CIBA request expired before it was decided (client-side deadline from '
                    . 'expires_in; CONTRACT.md §33.7 rule 4)',
                );
            }
            $clock->sleep($roundSeconds);
            // A login, logout, close or tenant switch abandons it.
            $this->session->assertSameRequestGeneration($startedUnder);

            $status = null;
            try {
                return $this->cibaPollTracked(
                    $initiated->authReqId,
                    $tenantId,
                    $configuration,
                    $status,
                    // §34.2 P10: the §16 retry inside the poll sees this loop's deadline and its clock.
                    // Whole seconds, the unit the clock serves a wait in: a retry is admitted only when
                    // its rounded-up wait fits (C164-54), so the wait cannot end past the deadline.
                    static fn (): float => floor($deadline - $clock->now()),
                    static function (float $ms) use ($clock): void {
                        $clock->sleep((int) ceil($ms / 1000.0));
                    },
                );
            } catch (OAuthProtocolError $e) {
                if ($e->error === 'rate_limit_exceeded' || $e->httpStatus === 429) {
                    // §33.7 rule 5: a 429 is waited out — its `Retry-After` is a minimum for the next
                    // wait (never shortening the interval, never raising it), capped by the deadline
                    // check above (C164-52).
                    if ($e->retryAfterMs !== null) {
                        $waitSeconds = self::retryAfterRound($interval, $e->retryAfterMs);
                    }
                    continue;
                }
                if ($e->error === 'authorization_pending') {
                    continue;
                }
                if ($e->error === 'slow_down') {
                    $interval += self::CIBA_SLOW_DOWN_INCREMENT_SECONDS;
                    continue;
                }
                throw $e;
            } catch (NetworkError $e) {
                // §33.7 rule 5: a transport failure, 5xx, 408 or 429 that survived §16 counts
                // as one interval. A bodiless 4xx is an answer, not a fault.
                if ($status === null || $status >= 500 || $status === 408 || $status === 429) {
                    if ($e->retryAfterMs !== null) {
                        $waitSeconds = self::retryAfterRound($interval, $e->retryAfterMs);
                    }
                    continue;
                }
                throw $e;
            }
        }
    }

    /**
     * Check a ping AXIAM delivered to your notification endpoint, and return the `auth_req_id`
     * it names (CIBA Core §10.2, CONTRACT.md §33.1). **No I/O.**
     *
     * 1. Exactly one `Authorization` header (names compared case-insensitively), whose value is
     *    the scheme `Bearer` (any case), one space, and `$expectedToken` — compared in constant
     *    time ({@see hash_equals()}). Otherwise an {@see AuthError} whose message names no value.
     * 2. A JSON object with a non-empty string `auth_req_id`; any other member is ignored.
     *    Otherwise a local {@see \Axiam\Sdk\Management\ValidationError}.
     *
     * It neither answers the HTTP request nor calls the token endpoint: answer `204` as soon
     * as this returns, **then** call {@see self::cibaPoll()} — AXIAM retries a ping that is not
     * answered quickly, and the ping says only that the request was decided, never how. Nor
     * does it check that the `auth_req_id` is one you issued: the token endpoint answers
     * `invalid_grant` for any other.
     *
     * @param array<string|int, string|list<string>> $headers The request's headers: a PSR-7
     *        `getHeaders()` map (name => list of values), a `getallheaders()` map
     *        (name => value), or a mix.
     * @param string    $body          The raw request body.
     * @param Sensitive $expectedToken The `client_notification_token` you sent with the request.
     */
    public static function cibaHandlePing(array $headers, string $body, Sensitive $expectedToken): Sensitive
    {
        $refused = static fn (): AuthError => new AuthError(
            'ciba ping refused: the Authorization header is not the expected bearer (CONTRACT.md §33.1)',
        );

        $values = [];
        foreach ($headers as $name => $value) {
            if (strcasecmp((string) $name, 'authorization') !== 0) {
                continue;
            }
            foreach ((array) $value as $one) {
                $values[] = (string) $one;
            }
        }
        if (count($values) !== 1) {
            throw $refused();
        }
        $space = strpos($values[0], ' ');
        if ($space === false) {
            throw $refused();
        }
        $scheme = substr($values[0], 0, $space);
        $presented = substr($values[0], $space + 1);
        $expected = $expectedToken->reveal();
        // Exactly one space: a token never starts with one, so "Bearer  x" is refused here.
        if (strcasecmp($scheme, 'bearer') !== 0 || $presented === '' || $expected === ''
            || !hash_equals($expected, $presented)) {
            throw $refused();
        }

        $parsed = json_decode($body);
        if (!$parsed instanceof \stdClass) {
            throw new \Axiam\Sdk\Management\ValidationError(
                'ciba_handle_ping: the ping body is not a JSON object (CONTRACT.md §33.1)',
                [new \Axiam\Sdk\Management\FieldError('body', 'not a JSON object')],
            );
        }
        $authReqId = $parsed->auth_req_id ?? null;
        if (!is_string($authReqId) || $authReqId === '') {
            throw new \Axiam\Sdk\Management\ValidationError(
                'ciba_handle_ping: the ping body carries no non-empty auth_req_id string (CONTRACT.md §33.1)',
                [new \Axiam\Sdk\Management\FieldError('auth_req_id', 'not a non-empty string')],
            );
        }

        return new Sensitive($authReqId);
    }

    /**
     * One CIBA token request, reporting the HTTP status of the attempt that decided it in
     * `$status` (`null` for a transport failure) so {@see self::cibaAwait()} can tell a fault
     * from an answer.
     *
     * With `$remaining` (the seconds left to `cibaAwait()`'s deadline) the §16 retry inside the
     * poll is bounded by it (CONTRACT.md §34.2 P10, §33.7 rule 5): a retry whose longest wait — the
     * backoff ceiling, raised to `Retry-After` — would reach the deadline is not taken, and the
     * attempt refuses to send once the time is up. `$retrySleep` (milliseconds) is the sleeper of
     * those waits. A bare {@see self::cibaPoll()} passes neither and keeps the unbounded §16 behaviour.
     *
     * @param (callable():float)|null $remaining
     * @param (callable(float):void)|null $retrySleep
     */
    private function cibaPollTracked(
        Sensitive $authReqId,
        ?string $tenantId,
        ?OidcConfiguration $configuration,
        ?int &$status,
        ?callable $remaining = null,
        ?callable $retrySleep = null,
    ): OidcTokenSet {
        $startedUnder = $this->session->requestGeneration();
        $form = $this->cibaClientAuthentication('cibaPoll');
        $configuration ??= $this->oidcDiscover();
        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->token_endpoint,
                $configuration->token_endpoint,
                'token_endpoint',
            ),
            $tenantId,
        );
        $form = ['grant_type' => self::CIBA_GRANT_TYPE, 'auth_req_id' => $authReqId->reveal()] + $form;

        /** @var \ArrayObject<string, mixed> $attempt */
        $attempt = new \ArrayObject(['n' => 0, 'last' => null]);
        $retryable = static function (NetworkError $e) use (&$status, $attempt, $remaining): bool {
            if (!($status === null || $status >= 500 || $status === 408 || $status === 429)) {
                return false;
            }
            if ($remaining === null) {
                return true;
            }
            $n = $attempt['n'];
            $longestWaitMs = max($e->retryAfterMs ?? 0.0, RetryPolicy::backoffMs(\is_int($n) ? $n : 1));

            return $longestWaitMs / 1000.0 < $remaining();
        };
        $response = RetryPolicy::execute(
            'ciba_poll',
            $this->retryEnabled,
            $this->telemetry ?? new TelemetryDispatcher(null),
            function (int $n) use ($url, $form, &$status, $attempt, $remaining, $startedUnder): ResponseInterface {
                if ($n > 1) {
                    $this->session->assertSameRequestGeneration($startedUnder);
                }
                $previous = $attempt['last'];
                if ($n > 1 && $previous instanceof NetworkError && $remaining !== null && $remaining() <= 0.0) {
                    // The wait ran past the deadline after all: send nothing, surface the failure.
                    throw $previous;
                }
                $attempt['n'] = $n;
                $status = null;
                return $this->postTokenPoll($url, $form, 'ciba_poll request failed', $attempt, static function (int $code) use (&$status): void {
                    $status = $code;
                });
            },
            null,
            $retrySleep,
            $retryable,
        );

        // §33.7 rule 7: the 200 is consumed before anything else, and never re-requested.
        $wire = self::decodeJsonObject($response, 'ciba_poll: response body is not a JSON object');

        $tokenSet = $this->toTokenSet($wire, $configuration, null);
        // §16/§18.1: tokens that arrive after a session change are dropped.
        $this->session->assertSameRequestGeneration($startedUnder);

        return $tokenSet;
    }

    /**
     * One token-endpoint poll attempt, shared by `deviceToken`'s and `cibaPoll`'s retry loops:
     * POST the form, record the status, and map the answer. A transport failure, a 3xx
     * (§12.1 rule 3: decided, not followed, not §16-retried) and a 5xx (transient, so a
     * {@see NetworkError} which §16 retries) are remembered in `$attempt['last']` for the
     * deadline check of the next attempt; any other non-2xx is the endpoint's own answer
     * ({@see ErrorMapper::fromOAuth2Response()} — an OAuthProtocolError when the body carries
     * `error`, which §16 never retries) and is thrown without being remembered.
     *
     * @param array<string, string> $form
     * @param \ArrayObject<string, mixed> $attempt
     * @param callable(int): void $recordStatus Told the HTTP status once there is one.
     */
    private function postTokenPoll(string $url, array $form, string $label, \ArrayObject $attempt, callable $recordStatus): ResponseInterface
    {
        try {
            $response = $this->http->post($url, self::oauth2PostOptions($form, ['http_errors' => false]));
        } catch (GuzzleException $e) {
            throw $attempt['last'] = NetworkError::fromException($e, $label);
        }
        $status = $response->getStatusCode();
        $recordStatus($status);
        // §12.1 rule 3: a 3xx is the poll's decided answer, never §16-retried (not a 5xx, not a
        // transport failure); the Location is not followed and not carried into the error.
        if ($status >= 300 && $status < 400) {
            throw $attempt['last'] = self::redirectRefused($response, $label);
        }
        if ($status >= 500) {
            // §33.4, §33.7 rule 5, §34.2 P8: a 5xx is transient whatever its body — AXIAM's own
            // token endpoint answers 500 {"error":"server_error"} — so it is a NetworkError,
            // which §16 retries.
            throw $attempt['last'] = NetworkError::fromResponse($response, $label);
        }
        if ($status < 200 || $status >= 300) {
            // An OAuth body is an OAuthProtocolError, which §16 never retries; a bodiless
            // status maps per §2.
            throw ErrorMapper::fromOAuth2Response($response, $label);
        }

        return $response;
    }

    /**
     * The client-authentication members for a CIBA call: `client_id`, plus `client_secret`
     * (`client_secret_post`) — or `client_id` alone for a `tls_client_auth` client presenting
     * its §6.1 certificate. A CIBA client is never public (§33.1), so neither is refused.
     *
     * @return array{client_id: string, client_secret?: string}
     */
    private function cibaClientAuthentication(string $operation): array
    {
        $form = ['client_id' => $this->requireClientId($operation)];
        if ($this->clientSecret !== null) {
            $form['client_secret'] = $this->clientSecret->reveal();
        } elseif (!$this->presentsClientCertificate) {
            throw new AuthError(sprintf(
                '%s requires client authentication: a CIBA client is never public — construct the '
                . 'client with an oidcClientSecret or a §6.1 client certificate (CONTRACT.md §33.1)',
                $operation,
            ));
        }

        return $form;
    }

    /**
     * The CIBA Core §7.1.1 signed request: every member inside the JWT (`requested_expiry` as
     * a number), plus `iss` = the client id, `aud` = the issuer, `iat` = `nbf` = now,
     * `exp` = now + 300 s and a fresh 128-bit `jti`.
     */
    private function cibaSignedRequest(
        CibaInitiateRequest $request,
        CibaRequestSigner $signer,
        string $clientId,
        string $issuer,
    ): Sensitive {
        $now = time();
        $claims = [
            'iss' => $clientId,
            'aud' => $issuer,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + self::CIBA_SIGNED_REQUEST_LIFETIME_SECONDS,
            'jti' => bin2hex(random_bytes(16)),
        ];
        foreach ($request->members() as $member => $value) {
            $claims[$member] = $value instanceof Sensitive ? $value->reveal() : $value;
        }

        return $signer->sign($claims);
    }

    // -------------------------------------------------------------------------
    // internals
    // -------------------------------------------------------------------------

    /**
     * POST a form body to the token endpoint from the discovery document (synchronous).
     *
     * @param array<string,string> $form
     *
     * @return array<string,mixed>
     */
    private function postToken(OidcConfiguration $configuration, array $form, ?string $tenantId): array
    {
        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->token_endpoint,
                $configuration->token_endpoint,
                'token_endpoint',
            ),
            $tenantId,
        );
        $response = $this->postForm($url, $form, 'token request failed');

        return self::decodeJsonObject($response, 'token request: response body is not a JSON object');
    }

    /**
     * Decode a response body expected to be a JSON object, raising {@see NetworkError}
     * (built from the live `$response`, so its `Set-Cookie`/`Authorization` headers are
     * redacted per {@see NetworkError::fromResponse()}) when it is not.
     *
     * @return array<string,mixed>
     */
    private static function decodeJsonObject(ResponseInterface $response, string $context): array
    {
        $wire = json_decode((string) $response->getBody(), true);
        if (!is_array($wire)) {
            throw NetworkError::fromResponse($response, $context);
        }

        /** @var array<string,mixed> $wire */
        return $wire;
    }

    /**
     * Async variant used by {@see self::oidcRefresh()} so the wire call can run INSIDE
     * {@see Session::refreshGuard()}, which is itself Guzzle-promise-based (§9).
     *
     * @param array<string,string> $form
     *
     * @return PromiseInterface<array<string,mixed>|NetworkError, \Throwable> A refused redirect (§12.1 rule 3)
     *         is a fulfilled {@see NetworkError} VALUE, not a rejection: the refresh guard turns every
     *         rejection that is not an `AuthError` into one, and the contract wants a `NetworkError`.
     *         The callers throw it.
     */
    private function postTokenAsync(OidcConfiguration $configuration, array $form, ?string $tenantId): PromiseInterface
    {
        $url = $this->endpointUrl(
            (string) $this->preferredEndpoint(
                $configuration,
                static fn (MtlsEndpointAliases $a): ?string => $a->token_endpoint,
                $configuration->token_endpoint,
                'token_endpoint',
            ),
            $tenantId,
        );

        return $this->http->requestAsync('POST', $url, self::oauth2PostOptions($form))->then(
            /** @return array<string,mixed>|NetworkError */
            function (ResponseInterface $response): array|NetworkError {
                if ($response->getStatusCode() >= 300 && $response->getStatusCode() < 400) {
                    return self::redirectRefused($response, 'token request failed');
                }

                return self::decodeJsonObject($response, 'token request: response body is not a JSON object');
            },
            function (\Throwable $reason): never {
                throw $this->mapTransportFailure($reason, 'oauth2 token endpoint', 'token request failed', oauth2: true);
            },
        );
    }

    /**
     * Convert a `TokenResponse` into an {@see OidcTokenSet}, validating any `id_token`
     * first (§12.4). Validation precedes construction, so a failure discards the whole
     * set — the caller never sees the access or refresh token from a response whose ID
     * token was rejected (§12.4 rule 7).
     *
     * @param array<string,mixed> $wire
     */
    private function toTokenSet(array $wire, OidcConfiguration $configuration, ?string $nonce): OidcTokenSet
    {
        $accessToken = $wire['access_token'] ?? null;
        $tokenType = $wire['token_type'] ?? null;
        $expiresIn = $wire['expires_in'] ?? null;
        if (!is_string($accessToken) || $accessToken === '' || !is_string($tokenType) || !is_int($expiresIn)) {
            throw NetworkError::fromMessage('token request: malformed TokenResponse (missing access_token/token_type/expires_in)');
        }

        $idClaims = null;
        $idToken = $wire['id_token'] ?? null;
        if (is_string($idToken) && $idToken !== '') {
            $signatureVerified = $this->jwksVerifier->verifyIdTokenSignature($idToken);
            $idClaims = IdTokenValidator::checkClaims(
                $signatureVerified,
                $configuration->issuer,
                $this->requireClientId('oidc id_token validation'),
                $nonce,
                $this->clockSkewSec,
            );
        }

        return new OidcTokenSet(
            accessToken: new Sensitive($accessToken),
            tokenType: $tokenType,
            expiresIn: $expiresIn,
            scope: is_string($wire['scope'] ?? null) ? $wire['scope'] : null,
            refreshToken: is_string($wire['refresh_token'] ?? null) ? new Sensitive($wire['refresh_token']) : null,
            idToken: is_string($idToken) && $idToken !== '' ? new Sensitive($idToken) : null,
            idClaims: $idClaims,
        );
    }

    /**
     * Build the final endpoint URL: the discovery document's endpoint plus the
     * mandatory `?tenant_id=<uuid>` query parameter (§12.1 note 2). Existing query
     * parameters on the endpoint are preserved.
     */
    /**
     * The endpoint a call should use, preferring its RFC 8705 §5 alias when this client
     * presents a §6.1 certificate (CONTRACT.md §21.3 rule 2).
     *
     * Three things this deliberately does NOT do, each of them a documented way to get
     * rule 2 wrong:
     *
     * - An absent `mtls_endpoint_aliases` is never an error. It means "no separate mTLS
     *   host", not "mTLS unsupported" — a deployment running `client_auth = optional` on
     *   one listener serves both populations at the conventional endpoints and correctly
     *   publishes nothing.
     * - `$pick` can only reach {@see MtlsEndpointAliases}, so `authorization_endpoint`,
     *   `end_session_endpoint` and `jwks_uri` are unreachable rather than merely unused:
     *   they are front-channel or public, and an mTLS host would raise a
     *   certificate-chooser dialog in the user's browser.
     * - `issuer` is untouched. It is an identifier, not an endpoint, and §12.4 rule 3
     *   still compares a token's `iss` against `$configuration->issuer` by exact string —
     *   including for a token minted at an alias endpoint.
     *
     * A `null` result for a conditionally-advertised endpoint still means "this server
     * does not support the feature" — the caller raises that, and never concatenates a URL
     * onto the issuer.
     *
     * @param callable(MtlsEndpointAliases): (string|null) $pick
     */
    private function preferredEndpoint(
        OidcConfiguration $configuration,
        callable $pick,
        ?string $topLevel,
        string $member,
    ): ?string {
        if ($this->presentsClientCertificate && $configuration->mtls_endpoint_aliases !== null) {
            $alias = $pick($configuration->mtls_endpoint_aliases);
            if ($alias !== null && $alias !== '') {
                self::assertUsableMtlsAlias($alias, $topLevel);
                self::assertDiscoveredUrl($alias, 'mtls_endpoint_aliases.' . $member);

                return $alias;
            }
        }
        if ($topLevel !== null) {
            self::assertDiscoveredUrl($topLevel, $member);
        }

        return $topLevel;
    }

    /**
     * §6 rule 2: a discovered address is judged by itself, before the first request to it.
     * Only the operation that needs it fails.
     *
     * @throws AuthError
     */
    private static function assertDiscoveredUrl(string $url, string $member): void
    {
        if (!UrlPolicy::allows($url)) {
            throw new AuthError(sprintf(
                'the discovery document\'s %s is not an https URL; http is accepted only for a loopback '
                . 'host (CONTRACT.md §6). No request was sent.',
                $member,
            ));
        }
    }

    /**
     * Refuse an `mtls_endpoint_aliases` entry that cannot carry a client certificate
     * (CONTRACT.md §21.3.1 vector C, contract 1.43).
     *
     * Falling back to the top-level endpoint looks like the safe answer and is the
     * dangerous one: the caller asked to authenticate with a certificate, the operator
     * published something unusable, and sending the certificate to the front-channel host
     * authenticates nothing while appearing to work.
     *
     * Two defects, each a refusal on its own:
     *
     * - NOT AN ABSOLUTE URL. A relative alias resolves against nothing the client holds,
     *   and the one base that might seem obvious — the issuer's host — is precisely the
     *   host the alias exists to name a different one from.
     * - A SCHEME WEAKER THAN THE ENDPOINT IT REPLACES. An alias substitutes for exactly
     *   one top-level endpoint, so that is what it is compared against: https -> http is a
     *   downgrade, while http -> http is a development deployment, which AXIAM's own
     *   `build_mtls_aliases` supports.
     *
     * The refusal is an {@see AuthError}, matching every other "the discovery document
     * advertises something this client cannot use" in this SDK. It also matters
     * operationally: §16.3 retries {@see NetworkError} and only {@see NetworkError}, so the
     * other choice would have attempted a permanent, deterministic misconfiguration three
     * times and reported it as transient.
     *
     * @throws AuthError when the alias is relative, or downgrades the scheme it replaces
     */
    private static function assertUsableMtlsAlias(string $alias, ?string $replaces): void
    {
        $parsed = parse_url($alias);
        if ($parsed === false || !isset($parsed['scheme'], $parsed['host'])) {
            throw new AuthError(sprintf(
                'mtls_endpoint_aliases publishes "%s", which is not an absolute URL. Refusing rather than '
                . 'falling back to the top-level endpoint: this call presents a client certificate, and '
                . 'sending it to the front-channel host would authenticate nothing while appearing to work '
                . '(CONTRACT.md §21.3.1 vector C).',
                $alias,
            ));
        }

        $replacedScheme = null;
        if ($replaces !== null && $replaces !== '') {
            $replacedParts = parse_url($replaces);
            if ($replacedParts !== false && isset($replacedParts['scheme'])) {
                $replacedScheme = strtolower($replacedParts['scheme']);
            }
        }

        if ($replacedScheme === 'https' && strtolower($parsed['scheme']) !== 'https') {
            throw new AuthError(sprintf(
                'mtls_endpoint_aliases publishes "%s", whose scheme is "%s", in place of an https endpoint. '
                . 'That is a downgrade, and mutual TLS over cleartext is a contradiction; refusing rather '
                . 'than falling back to the top-level endpoint (CONTRACT.md §21.3.1 vector C).',
                $alias,
                strtolower($parsed['scheme']),
            ));
        }
    }

    /**
     * `callback_config_id` and `iss` of a return (§12.1 rule 12e), passed through unchanged and
     * omitted when not given.
     *
     * @internal
     *
     * @return array<string,string>
     */
    public static function callbackMembers(?string $callbackConfigId, ?string $iss): array
    {
        return array_filter(
            ['callback_config_id' => $callbackConfigId, 'iss' => $iss],
            static fn (?string $value): bool => $value !== null,
        );
    }

    private function endpointUrl(string $endpoint, ?string $tenantId): string
    {
        return self::withQuery($endpoint, ['tenant_id' => $this->resolveTenantId($tenantId)]);
    }

    /**
     * Resolve the tenant UUID for the `tenant_id` query parameter (§12.3 rule 4): the
     * explicit argument, else the client-level `tenantId` — and only ever a UUID. A
     * client with no UUID configured raises the taxonomy error client-side, with no
     * wire call, rather than sending a slug where the server requires a UUID.
     */
    private function resolveTenantId(?string $explicit): string
    {
        $candidate = $explicit ?? $this->tenantId;
        if ($candidate === null || $candidate === '') {
            throw new AuthError(
                'this operation requires a tenant_id UUID for the /oauth2 query parameter: pass tenantId explicitly, '
                . 'or construct the client with an oidcTenantId (UUID) (CONTRACT.md §12.3 rule 4).',
            );
        }
        if (preg_match(self::UUID_RE, $candidate) !== 1) {
            throw new AuthError(
                'tenant_id must be a UUID for the /oauth2 query parameter; a tenant slug cannot be substituted '
                . '(CONTRACT.md §12.3 rule 4).',
            );
        }

        return $candidate;
    }

    /**
     * Add `client_secret` to a form body for a confidential client, and omit it
     * entirely for a public client — §12.1 forbids sending an empty/null value for an
     * absent optional field.
     *
     * @param array<string,string> $form
     */
    private function appendClientSecret(array &$form): void
    {
        if ($this->clientSecret !== null) {
            $form['client_secret'] = $this->clientSecret->reveal();
        }
    }

    /** The `client_secret` for an operation that cannot be performed without one (§12.1 note 4). */
    private function requireClientSecret(string $operation): string
    {
        if ($this->clientSecret === null) {
            throw new AuthError(sprintf(
                '%s requires confidential-client credentials: construct the client with an oidcClientSecret (CONTRACT.md §12.1 note 4).',
                $operation,
            ));
        }

        return $this->clientSecret->reveal();
    }

    /** The configured `client_id`, or a clear client-side error when none was configured. */
    private function requireClientId(string $operation): string
    {
        if ($this->clientId === null || $this->clientId === '') {
            throw new AuthError(sprintf(
                '%s requires an OIDC client_id: construct the client with an oidcClientId (CONTRACT.md §12.1).',
                $operation,
            ));
        }

        return $this->clientId;
    }

    /** Read a secret that the caller may have supplied wrapped or bare (§12.3 rule 6 judgment call). */
    private static function exposeSecret(Sensitive|string $value): string
    {
        return $value instanceof Sensitive ? $value->reveal() : $value;
    }

    /**
     * The request options of every form POST to an `/oauth2/*` endpoint: the form body, its content
     * type and `allow_redirects => false`. One place, so no OAuth2 POST can omit the refusal
     * (§12.1 rule 3 / §37.2 rule 12: a 307/308 would re-send `client_secret`, `refresh_token`,
     * `device_code` or `auth_req_id` to the redirect target — Guzzle strips only `Authorization`
     * and `Cookie` across hosts).
     *
     * @param array<string,string> $form
     * @param array<string,mixed> $extra
     *
     * @return array<string,mixed>
     */
    private static function oauth2PostOptions(array $form, array $extra = []): array
    {
        return $extra + [
            'form_params' => $form,
            'headers' => ['Content-Type' => 'application/x-www-form-urlencoded'],
            'allow_redirects' => false,
            // §9 rule 10: a sign-in has a total deadline that covers the body.
            'timeout' => Session::AUTH_TIMEOUT_SECONDS,
        ];
    }

    /** A 3xx from an `/oauth2/*` POST is a {@see NetworkError} (§12.1 rule 3); the `Location` is never followed. */
    private static function refuseRedirect(ResponseInterface $response, string $context): void
    {
        if ($response->getStatusCode() >= 300 && $response->getStatusCode() < 400) {
            throw self::redirectRefused($response, $context);
        }
    }

    /** The error for a refused redirect: the status only, never the `Location` (it is not followed and not echoed). */
    private static function redirectRefused(ResponseInterface $response, string $context): NetworkError
    {
        return NetworkError::fromMessage(sprintf('%s (redirect refused): HTTP %d', $context, $response->getStatusCode()));
    }

    /**
     * POST a form-encoded body (§12.1 note 1) through the session transport, synchronously.
     *
     * @param array<string,string> $form
     */
    private function postForm(string $url, array $form, string $context): ResponseInterface
    {
        try {
            // §12.1 rule 3 / §37.2 rule 12: no redirect is followed from an /oauth2/* POST — a 307/308
            // would re-send the form (provider token, nonce, client_secret) to the redirect target.
            $response = $this->http->post($url, self::oauth2PostOptions($form));
            self::refuseRedirect($response, $context);

            return $response;
        } catch (RequestException $e) {
            throw $this->mapRequestException($e, $context, oauth2: true);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $context);
        }
    }

    /**
     * POST a JSON body (the federation endpoints) through the session transport.
     *
     * @param array<string,string> $body
     */
    // -------------------------------------------------------------------------
    // 10-13. Public "Sign in with X" login providers (contract 1.38)
    // -------------------------------------------------------------------------

    /**
     * `GET /api/v1/auth/federation/providers` (§12.1) — which "Sign in with X"
     * buttons to render for a workspace.
     *
     * The identifiers travel as **query** parameters; this is a `GET` and sends no
     * body. The neighbouring start operations take the same four in a JSON body,
     * and the two are one copy-paste apart.
     *
     * **An empty list is a success.** An unknown organization, a known one with
     * nothing configured, and a request naming no workspace at all all answer
     * `200` with an empty `providers` array (§12.1 note 9). Every one of them comes
     * back as an ordinary result and nothing here synthesises a not-found: the
     * endpoint is deliberately shaped so it cannot be used to enumerate
     * organization or tenant slugs, and an SDK that reintroduced the distinction
     * would reintroduce the oracle. A caller learns it named the workspace wrongly
     * at the start operations, where every failure is a uniform `401`.
     *
     * For the same reason this is the one federation operation that does **not**
     * throw client-side when no workspace resolves.
     */
    public function ssoProviders(
        ?string $orgId = null,
        ?string $orgSlug = null,
        ?string $tenantId = null,
        ?string $tenantSlug = null,
    ): FederationProviderList {
        $resolvedTenantId = $tenantId ?? $this->tenantId;
        $resolvedTenantSlug = $tenantSlug ?? $this->tenantSlugForSso ?? $this->session->tenant();
        $resolvedOrgId = $orgId ?? $this->orgId;
        $resolvedOrgSlug = $orgSlug ?? $this->orgSlug;

        $query = [];
        if ($resolvedOrgId !== null) {
            $query['org_id'] = $resolvedOrgId;
        } elseif ($resolvedOrgSlug !== null) {
            $query['org_slug'] = $resolvedOrgSlug;
        }
        if ($resolvedTenantId !== null) {
            $query['tenant_id'] = $resolvedTenantId;
        } elseif ($resolvedTenantSlug !== '') {
            $query['tenant_slug'] = $resolvedTenantSlug;
        }

        try {
            $response = $this->http->get(self::SSO_PROVIDERS_PATH, ['query' => $query]);
        } catch (RequestException $e) {
            throw $this->mapRequestException($e, 'ssoProviders request failed', oauth2: false);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, 'ssoProviders request failed');
        }

        $wire = json_decode((string) $response->getBody(), true);
        if (!is_array($wire)) {
            throw NetworkError::fromResponse($response, 'ssoProviders: malformed response body');
        }

        $rawProviders = $wire['providers'] ?? [];
        if (!is_array($rawProviders)) {
            throw NetworkError::fromResponse($response, 'ssoProviders: malformed providers list');
        }

        $providers = [];
        foreach ($rawProviders as $entry) {
            if (!is_array($entry)) {
                throw NetworkError::fromResponse($response, 'ssoProviders: malformed provider entry');
            }
            $providers[] = new FederationProvider(
                id: (string) ($entry['id'] ?? ''),
                providerKind: (string) ($entry['provider_kind'] ?? ''),
                displayName: (string) ($entry['display_name'] ?? ''),
                protocol: (string) ($entry['protocol'] ?? ''),
                hasBundledMark: (bool) ($entry['has_bundled_mark'] ?? false),
                inherited: (bool) ($entry['inherited'] ?? false),
                buttonIcon: is_string($entry['button_icon'] ?? null) ? $entry['button_icon'] : null,
            );
        }

        return new FederationProviderList($providers);
    }

    /**
     * `POST /api/v1/auth/federation/oauth2/start` (§12.1) — step 1 of a login
     * through a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`).
     *
     * Call this, rather than {@see self::ssoStart()}, exactly when the provider's
     * `protocol` is {@see FederationProvider::PROTOCOL_OAUTH2} (§12.1 note 10). The
     * server refuses a mismatch with `400` rather than accepting it silently, so a
     * client that assumes OIDC fails on every GitHub button.
     *
     * PKCE is mandatory on this path and is generated and stored **server-side**;
     * nothing about it appears in the request or the response (§12.1 note 11).
     *
     * A `400` here can mean the `$redirectUri` is not on an origin the deployment
     * accepts (§12.1 rule 12a). §2's `400` row makes that a {@see NetworkError} —
     * this taxonomy's configuration/programming-error member, as distinct from the
     * {@see AuthError} a `401` gets. It is not retried.
     *
     * @throws AuthError client-side, without a wire call, when tenant or org context
     *                    cannot be resolved.
     */
    public function ssoStartOauth2(
        string $federationConfigId,
        string $redirectUri,
        ?string $tenantId = null,
        ?string $tenantSlug = null,
        ?string $orgId = null,
        ?string $orgSlug = null,
    ): SsoStartResult {
        // No PKCE anywhere in this body, and there must not be (§12.1 note 11).
        return $this->ssoStartVia('ssoStartOauth2', self::SSO_OAUTH2_START_PATH, $federationConfigId, $redirectUri, $tenantId, $tenantSlug, $orgId, $orgSlug);
    }

    /**
     * The shared body of {@see self::ssoStart()} and {@see self::ssoStartOauth2()}: the two
     * differ only in the endpoint and the operation name their error messages carry.
     *
     * @throws AuthError client-side, without a wire call, when tenant or org context
     *                    cannot be resolved.
     */
    private function ssoStartVia(
        string $operation,
        string $path,
        string $federationConfigId,
        string $redirectUri,
        ?string $tenantId,
        ?string $tenantSlug,
        ?string $orgId,
        ?string $orgSlug,
    ): SsoStartResult {
        $resolvedTenantId = $tenantId ?? $this->tenantId;
        $resolvedTenantSlug = $tenantSlug ?? $this->tenantSlugForSso ?? $this->session->tenant();
        $resolvedOrgId = $orgId ?? $this->orgId;
        $resolvedOrgSlug = $orgSlug ?? $this->orgSlug;

        if ($resolvedTenantId === null && $resolvedTenantSlug === '') {
            throw new AuthError(
                $operation . ' requires tenant context: pass tenantId or tenantSlug, or construct the client with one (CONTRACT.md §5.1).',
            );
        }
        if ($resolvedOrgId === null && $resolvedOrgSlug === null) {
            throw new AuthError(
                $operation . ' requires organization context: pass orgId or orgSlug, or construct the client with one (CONTRACT.md §5.1).',
            );
        }

        $body = [
            'federation_config_id' => $federationConfigId,
            'redirect_uri' => $redirectUri,
        ];
        // One tenant form AND one org form (§5.1) — the UUID form wins when both are
        // present, mirroring how a slug/UUID pair already resolves elsewhere in §5.
        if ($resolvedTenantId !== null) {
            $body['tenant_id'] = $resolvedTenantId;
        } else {
            $body['tenant_slug'] = $resolvedTenantSlug;
        }
        if ($resolvedOrgId !== null) {
            $body['org_id'] = $resolvedOrgId;
        } else {
            $body['org_slug'] = $resolvedOrgSlug;
        }

        $response = $this->postJson($path, $body, $operation . ' request failed');
        $wire = json_decode((string) $response->getBody(), true);
        if (!is_array($wire) || !is_string($wire['authorize_url'] ?? null) || !is_string($wire['state'] ?? null)) {
            throw NetworkError::fromResponse($response, $operation . ': malformed response body');
        }

        return new SsoStartResult(
            authorizeUrl: $wire['authorize_url'],
            state: $wire['state'],
            expiresInSecs: (int) ($wire['expires_in_secs'] ?? 0),
        );
    }

    /**
     * `POST /api/v1/auth/federation/oauth2/callback` (§12.1) — step 2 of a
     * plain-OAuth2 login.
     *
     * The session arrives as **`Set-Cookie`** (§12.1 note 6) through the same §4
     * cookie jar {@see self::ssoComplete()} uses, and the §3 CSRF token is captured
     * the same way.
     *
     * §12.4 does not apply: an `OAuth2` provider issues no ID token, so there is
     * nothing to validate — the server authenticated the user by calling a
     * configured userinfo endpoint with the access token it had just received
     * (§12.1 note 11).
     */
    public function ssoCompleteOauth2(
        string $state,
        string $code,
        ?string $callbackConfigId = null,
        ?string $iss = null,
    ): SsoCompleteResult
    {
        return $this->completeFederationSession(
            self::SSO_OAUTH2_CALLBACK_PATH,
            ['state' => $state, 'code' => $code] + self::callbackMembers($callbackConfigId, $iss),
            'ssoCompleteOauth2',
        );
    }

    /**
     * `POST /api/v1/auth/federation/handoff` (§12.1) — redeem the single-use code
     * the SAML and Apple flows deliver.
     *
     * Those two protocols return **cross-site**, so the server cannot set
     * `SameSite=Strict` session cookies on that response. It instead redirects the
     * browser to the SPA's callback URL with a
     * {@see FederationProviderList::HANDOFF_QUERY_PARAM} query parameter; this call
     * posts that code back same-origin, and *this* response is the one that carries
     * the cookies (§12.1 note 12).
     *
     * **The code is gone either way.** It is valid for
     * {@see FederationProviderList::HANDOFF_CODE_TTL_SECONDS} seconds and redeemable
     * **once**. Redeem it from the same origin, immediately, and never retry a
     * failed redemption: a `401` is terminal, and this makes exactly one wire call
     * so that it cannot become a retry by accident. Unknown, expired and
     * already-redeemed all answer the same `401`, deliberately.
     */
    public function ssoCompleteHandoff(string $code): SsoCompleteResult
    {
        return $this->completeFederationSession(
            self::SSO_HANDOFF_PATH,
            ['code' => $code],
            'ssoCompleteHandoff',
        );
    }

    /**
     * The shared body of the two session-establishing federation POSTs: one wire
     * call, the §2 status mapping on anything but success, and the same §4 cookie
     * jar / §3 CSRF capture `ssoComplete()` performs.
     *
     * @param array<string, string> $body
     */
    private function completeFederationSession(string $path, array $body, string $operation): SsoCompleteResult
    {
        return $this->session->signIn(function (SignIn $signIn) use ($path, $body, $operation): SsoCompleteResult {
            $response = $this->postJson($path, $body, $operation . ' request failed', $signIn->options());

            $wire = json_decode((string) $response->getBody(), true);
            if (
                !is_array($wire)
                || !is_string($wire['user_id'] ?? null)
                || !is_string($wire['session_id'] ?? null)
                || !is_string($wire['redirect_uri'] ?? null)
            ) {
                throw NetworkError::fromResponse($response, $operation . ': malformed response body');
            }

            // As ssoComplete().
            $signIn->adopt($response);

            return new SsoCompleteResult(
                userId: $wire['user_id'],
                sessionId: $wire['session_id'],
                expiresIn: (int) ($wire['expires_in'] ?? 0),
                redirectUri: $wire['redirect_uri'],
            );
        });
    }

    /**
     * @param array<string, mixed> $body the request body, JSON-encoded by Guzzle
     * @param array<string,mixed> $options
     */
    private function postJson(string $path, array $body, string $context, array $options = []): ResponseInterface
    {
        try {
            return $this->http->post($path, ['json' => $body] + $options);
        } catch (RequestException $e) {
            // Port-brief addendum item 12: the federation endpoints document no
            // response schema for their errors — never OAuthProtocolError here.
            throw $this->mapRequestException($e, $context, oauth2: false);
        } catch (GuzzleException $e) {
            throw NetworkError::fromException($e, $context);
        }
    }

    private function mapRequestException(RequestException $e, string $context, bool $oauth2): \Axiam\Sdk\Core\AxiamException
    {
        $response = $e instanceof BadResponseException ? $e->getResponse() : null;
        if ($response === null) {
            return NetworkError::fromException($e, $context);
        }

        if ($oauth2) {
            return ErrorMapper::fromOAuth2Response($response, $context);
        }

        $error = ErrorMapper::fromResponse($response, $context);
        // §38.3: a sign-in through a provider refused because the account exists.
        if ($error instanceof AuthzError && $response->getStatusCode() === 409) {
            $decoded = json_decode((string) $response->getBody(), true);
            $offer = \is_array($decoded) ? ($decoded['link_offer'] ?? null) : null;
            if (\is_string($offer) && $offer !== '') {
                $error->attachLinkOffer(new Sensitive($offer));
            }
        }

        return $error;
    }

    /**
     * Maps a rejected Guzzle async promise's reason the same way
     * {@see self::mapRequestException()} maps a caught exception. `$url` is currently
     * unused (kept for parity with the synchronous call sites' context building) but is
     * part of the private call signature every `mapTransportFailure()` caller shares.
     */
    private function mapTransportFailure(\Throwable $reason, string $url, string $context, bool $oauth2 = false): \Throwable
    {
        if ($reason instanceof \Axiam\Sdk\Core\AxiamException) {
            return $reason;
        }
        if ($reason instanceof RequestException) {
            return $this->mapRequestException($reason, $context, $oauth2);
        }
        if ($reason instanceof GuzzleException) {
            return NetworkError::fromException($reason, $context);
        }

        return $reason;
    }
}
