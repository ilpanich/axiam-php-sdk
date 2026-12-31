<?php

declare(strict_types=1);

namespace Axiam\Sdk;

use Axiam\Sdk\Auth\DetachedSession;
use Axiam\Sdk\Auth\RefreshFlight;
use Axiam\Sdk\Auth\RefreshGuard;
use Axiam\Sdk\Auth\SignIn;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\Sensitive;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\Promise;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\Psr7\Request;
use Psr\Http\Message\ResponseInterface;

/**
 * Per-`AxiamClient` session state (CONTRACT.md §3/§4/§5/§9): owns the shared Guzzle
 * `CookieJar` (§4), captures/exposes the non-browser CSRF token (§3), and is the
 * single-flight home for the shared refresh `Promise` (§9, D-06).
 *
 * `tenant` is a required constructor parameter with no nullable default (D-13) — there
 * is no default-tenant fallback anywhere in this class or in any of its callers.
 *
 * The refresh is published as a promise before its request is sent, and the first caller that
 * waits sends it; concurrent Guzzle promises, Fibers and coroutines all share that one.
 *
 * The `$http` client passed in is used directly for the refresh POST. In production
 * wiring (a later plan assembles `AxiamClient`), that client is expected to be
 * constructed WITHOUT `RefreshMiddleware` attached, so a 401 response to the refresh
 * call itself can never recursively re-enter the single-flight guard; this plan does
 * not need to solve that wiring, only provide the guard itself.
 */
final class Session
{
    /**
     * Guard-slot kind for the §1 cookie-session refresh path
     * ({@see self::refreshIfNeeded()}) — the default `refreshGuard()` kind.
     */
    public const REFRESH_KIND_SESSION = 'session';

    /**
     * Guard-slot kind for the §12 `oidc_refresh` OAuth2 token-endpoint path
     * (CONTRACT.md §9 rule 5 / F-06). Used by {@see \Axiam\Sdk\Oidc\OidcClient::oidcRefresh()}
     * together with a per-refresh-token key, so a second concurrent caller presenting the
     * SAME token shares the one wire call's outcome instead of replaying an already-consumed
     * (single-use, rotating) token, while a caller with a different token has its own flight.
     */
    public const REFRESH_KIND_OIDC = 'oidc';

    /**
     * The §9 single-flight slots, one per flight identity: the §1 cookie-session refresh owns
     * the slot named by its kind, and each `oidc_refresh` flight owns a slot named by its kind
     * plus the SHA-256 digest of (tenant, refresh token) it was started for (CONTRACT.md §9,
     * per-token keying) — the raw token is never a key. A slot is created when its flight is
     * published and removed when it is vacated (see {@see self::refreshGuard()}'s `onClear`),
     * so the map never grows beyond the flights actually in the air.
     *
     * @var array<string, array{promise: PromiseInterface, kind: string}>
     */
    private array $refreshSlots = [];

    /** Total deadline of a login, refresh or logout request, reading the body included. */
    public const AUTH_TIMEOUT_SECONDS = 30.0;

    /** Changes with every session change: a sign-in's start and adoption, logout and close. */
    private int $credentialEpoch = 0;

    private int $signInsStarted = 0;

    /** The number of the latest sign-in that was adopted. */
    private int $adoptedSignIn = 0;

    /** How many logouts and closes there have been. */
    private int $ended = 0;

    private ?RefreshFlight $flight = null;

    private ?string $principalTenantId = null;

    private bool $signedOut = false;

    private ?string $csrfToken = null;

    /** The server's federation browser-binding cookie, over TLS and over plain http. */
    private const FEDERATION_BINDING_COOKIES = ['__Host-axiam_fed_bind', 'axiam_fed_bind'];

    private readonly CookieJar $cookieJar;

    private ?\Closure $listener = null;

    /**
     * CONTRACT.md §12.1 "`login_client_credentials` as a credential source" (a MAY):
     * the access token adopted via {@see self::adoptBearerCredential()}, held behind
     * {@see Sensitive} and consulted by {@see self::accessToken()} ONLY when the shared
     * cookie jar carries none. A sign-in that adopts it empties the jar, so it is what is
     * sent; a later cookie session drops it again. Never written to a public property, the cookie jar, or
     * sent to `/oauth2/*` ({@see \Axiam\Sdk\Rest\AuthMiddleware} skips the
     * `Authorization` header entirely on that path, §12.3 rule 2).
     */
    private ?Sensitive $adoptedAccessToken = null;

    /**
     * Whether the adopted token has a session of its own at the server, which `logout` then
     * ends. Only a native sign-in token has one (CONTRACT.md §6.1 rule 11).
     */
    private bool $adoptedNamesSession = false;

    /** How many times the acting tenant has changed. */
    private int $tenantSwitches = 0;

    /**
     * CONTRACT.md §5.2 rule 1 (contract 1.51): the tenant this client currently ACTS ON,
     * sent as `X-Axiam-Tenant` by {@see \Axiam\Sdk\Rest\AuthMiddleware} on every
     * `/api/v1` request while set, and on NO request while `null` (the default — byte-
     * for-byte what every request sent before 1.51). Distinct from `$tenant` above,
     * which is the constructor's OWN tenant slug and is always sent as `X-Tenant-ID`
     * (§5 rule 2) regardless of this value. Deliberately shared, mutable session state
     * rather than per-handle: PHP's request lifecycle has no concurrent tasks sharing
     * one client the way a long-lived Rust/Go process does, so
     * {@see \Axiam\Sdk\AxiamClient::actingTenant()}/`clearActingTenant()` mutate this in
     * place and return `$this`, a deliberate simplification from the reference
     * implementation's per-handle isolation, recorded in the README/CHANGELOG.
     */
    private ?string $actingTenant = null;

    /**
     * CONTRACT.md §5.2/§5.2.3 — what the last completed login reported about the
     * principal's reach, or `null` when this client holds no such result (a service
     * account, an injected token, or a session completed without a `LoginUserInfo` —
     * OPAQUE, SSO and WebAuthn AUTHENTICATION reset it; password login, verify-MFA,
     * OPAQUE's finish and the MFA/WebAuthn SETUP completions set it, since the server
     * sends a user object on all five). `null` on purpose rather than a defaulted
     * `false`: "the server did not say" must not gate
     * {@see \Axiam\Sdk\AxiamClient::actingTenant()} as though the server had said
     * "not organization-level" — that would refuse a caller the server would admit.
     *
     * @var array{organizationLevel: bool, reachableTenantIds: ?list<string>}|null
     */
    private ?array $principalScope = null;

    /**
     * @param string         $baseUrl   AXIAM server base URL (HTTPS; `http://` is rejected
     *                                  except on loopback).
     * @param string         $tenant    Tenant slug every request is scoped to.
     * @param Client         $http      Guzzle client carrying this session's middleware stack.
     * @param CookieJar|null $cookieJar Persistent cookie store (CONTRACT.md §4). Defaults to a
     *                                  fresh in-memory jar — REQUIRED, because AXIAM delivers the
     *                                  access and refresh tokens as `httpOnly` cookies, so a client
     *                                  that does not persist them fails every request after login.
     */
    public function __construct(
        private readonly string $baseUrl,
        private readonly string $tenant,
        private readonly Client $http,
        ?CookieJar $cookieJar = null,
    ) {
        $this->cookieJar = $cookieJar ?? new CookieJar();
    }

    /** AXIAM server base URL this session is bound to. */
    public function baseUrl(): string
    {
        return $this->baseUrl;
    }

    /** Tenant slug every request in this session is scoped to. */
    public function tenant(): string
    {
        return $this->tenant;
    }

    /** §4: the single cookie jar every REST-facing Guzzle client MUST share. */
    public function cookieJar(): CookieJar
    {
        return $this->cookieJar;
    }

    /** §3 non-browser CSRF: the most recently captured `X-CSRF-Token` response header. */
    public function csrfToken(): ?string
    {
        return $this->csrfToken;
    }

    /**
     * Public seam for {@see \Axiam\Sdk\Oidc\OidcClient::ssoComplete()} (CONTRACT.md
     * §12.1 note 6): `ssoComplete` establishes the session as `Set-Cookie` rather than
     * a response body, but the server ALSO freshly sets `X-CSRF-Token` on that same
     * response (exactly as `login()`'s response does), so this wraps the same private
     * capture logic {@see self::refreshIfNeeded()} already uses.
     */
    public function captureCsrfTokenFromResponse(ResponseInterface $response): void
    {
        $this->captureCsrfToken($response);
    }

    /**
     * CONTRACT.md §12.1 "`login_client_credentials` as a credential source" (a MAY):
     * adopt `$accessToken` as this session's bearer credential for subsequent
     * same-origin REST calls (never `/oauth2/*` — {@see \Axiam\Sdk\Rest\AuthMiddleware}
     * excludes that path unconditionally). A cookie-sourced access token from a real
     * `login()`/`verifyMfa()` session always takes precedence over an adopted one — see
     * {@see self::accessToken()}.
     */
    public function adoptBearerCredential(Sensitive $accessToken): void
    {
        $this->adoptedNamesSession = false;
        $this->adoptedAccessToken = $accessToken;
    }

    /**
     * Clears the adopted bearer credential (CONTRACT.md §6.1 rule 11 / C-12 N4.4:
     * "logout clears it"). Called only by {@see \Axiam\Sdk\AxiamClient::logout()},
     * after a successful server-side logout — mirroring how the cookie jar, CSRF token
     * and principal scope are also cleared only then, never on a refused call.
     *
     * Without this, a device token or adopted client-credentials token from EARLIER in
     * this client's life — merely SHADOWED, never cleared, by a subsequent
     * `login()`'s cookie session, since {@see self::accessToken()} always prefers a
     * cookie-sourced token when one is present — resurfaces once `logout()` clears that
     * cookie again: a client that believes it logged itself out would still be
     * authenticated as the stale device/service credential.
     */
    public function clearBearerCredential(): void
    {
        $this->adoptedAccessToken = null;
    }

    /**
     * Drops the adopted bearer credential when it names `$accountId` (CONTRACT.md §12.1):
     * rotating a service account's secret ends its tokens. A change of credential.
     */
    public function dropAdoptedTokenOf(string $accountId): void
    {
        if ($this->adoptedAccessToken === null) {
            return;
        }
        $subject = $this->decodeUnverifiedClaims($this->adoptedAccessToken->reveal())['sub'] ?? null;
        if (!is_string($subject) || strcasecmp($subject, $accountId) !== 0) {
            return;
        }
        $this->adoptedAccessToken = null;
        $this->adoptedNamesSession = false;
        $this->resetPrincipalScope();
        $this->credentialsChanged();
    }

    /**
     * The tenant this client currently acts on (CONTRACT.md §5.2 rule 1), or `null`
     * when it acts on its own tenant — the state {@see \Axiam\Sdk\Rest\AuthMiddleware}
     * reads to decide whether to send `X-Axiam-Tenant` at all.
     */
    public function actingTenant(): ?string
    {
        return $this->actingTenant;
    }

    /**
     * Sets, or clears (`null`), the acting tenant (CONTRACT.md §5.2 rule 1). The caller
     * ({@see \Axiam\Sdk\AxiamClient::actingTenant()}/`clearActingTenant()`) is
     * responsible for validating `$tenantId` as a UUID first — this setter trusts it.
     */
    public function setActingTenant(?string $tenantId): void
    {
        // Counted, not compared by value: there and back again is still a change.
        if ($tenantId !== $this->actingTenant) {
            $this->tenantSwitches++;
        }
        $this->actingTenant = $tenantId;
    }

    /**
     * What the last completed login reported about the principal's reach (CONTRACT.md
     * §5.2/§5.2.3), or `null` when this client holds no such result. See
     * {@see self::$principalScope}'s own doc for which sessions set/reset it.
     *
     * @return array{organizationLevel: bool, reachableTenantIds: ?list<string>}|null
     */
    public function principalScope(): ?array
    {
        return $this->principalScope;
    }

    /**
     * Records what a just-completed login/verify-MFA/OPAQUE-finish/setup-completion
     * reported about the principal's reach (§5.2/§5.2.3).
     *
     * @param list<string>|null $reachableTenantIds
     */
    public function recordPrincipalScope(bool $organizationLevel, ?array $reachableTenantIds): void
    {
        $this->principalScope = ['organizationLevel' => $organizationLevel, 'reachableTenantIds' => $reachableTenantIds];
    }

    /**
     * Resets the principal scope to "unknown" (§5.2 rule 1): a session that just
     * completed WITHOUT reporting a `LoginUserInfo` — WebAuthn authentication, SSO, a
     * device login, or an ordinary logout — must not let
     * {@see \Axiam\Sdk\AxiamClient::actingTenant()} keep gating on a PREVIOUS
     * principal's reach.
     */
    public function resetPrincipalScope(): void
    {
        $this->principalScope = null;
        $this->principalTenantId = null;
    }

    /** The tenant the signed-in principal's account lives in (§5.2.2), when a login reported it. */
    public function principalTenantId(): ?string
    {
        return $this->principalTenantId;
    }

    /** Records {@see self::principalTenantId()}. */
    public function recordPrincipalTenantId(?string $tenantId): void
    {
        $this->principalTenantId = $tenantId;
    }

    /**
     * Registers what to run when the credentials change (the decision memo is cleared).
     *
     * @param \Closure(): void $listener
     */
    public function onCredentialsChanged(\Closure $listener): void
    {
        $this->listener = $listener;
    }

    /**
     * Clears the captured CSRF token — called by {@see \Axiam\Sdk\AxiamClient::logout()} so a
     * logged-out session never echoes a stale `X-CSRF-Token` on a subsequent (re-authenticated)
     * request. Purely additive: does not change {@see self::csrfToken()}'s or
     * {@see self::refreshIfNeeded()}'s existing behavior in any other way.
     */
    public function resetCsrf(): void
    {
        $this->csrfToken = null;
    }

    /**
     * Whether the credential {@see self::accessToken()} would currently return can be
     * refreshed through the §9 `/api/v1/auth/refresh` guard (CONTRACT.md §6.1 rule 11,
     * C-12 N4.5): true exactly when a cookie-sourced session exists — a real
     * `login()`/`verifyMfa()`/OPAQUE/MFA-setup/WebAuthn-setup/SSO session has a
     * server-stored refresh token behind its `axiam_access` cookie. An ADOPTED bearer
     * credential — {@see \Axiam\Sdk\AxiamClient::authenticateDevice()}'s device token
     * (§6.1 rule 6: no refresh token is ever issued for it), or a `client_credentials`/
     * device-grant token adopted via {@see self::adoptBearerCredential()} (RFC 6749
     * §4.4.3: `client_credentials` issues no `refresh_token` either) — has none, and
     * MUST NEVER be refreshed, on either transport. Mirrors {@see self::accessToken()}'s
     * own cookie-first precedence exactly, so this is true whenever THAT method would
     * hand back a cookie-sourced token and false whenever it would fall back to the
     * adopted one (or return `null`).
     *
     * Consulted by {@see \Axiam\Sdk\Rest\RefreshMiddleware} (REST, before ever calling
     * {@see self::refreshIfNeeded()}) and {@see \Axiam\Sdk\AuthzDispatcher} (gRPC,
     * before ever calling its own `$refreshAccessor`) — never by this class itself,
     * which stays agnostic of which credential is "current" beyond what
     * {@see self::accessToken()} already resolves.
     */
    public function canRefresh(): bool
    {
        return $this->cookieValue('axiam_access') !== null;
    }

    /**
     * The current access token, read live from the shared cookie jar's `axiam_access`
     * entry rather than cached separately — avoids a second, potentially-stale, copy
     * of the token (mirrors the Java SDK's `SessionState::cachedAccessToken()` and
     * the Go SDK's `cookieValue()` helper).
     */
    public function accessToken(): ?string
    {
        $cookieToken = $this->cookieValue('axiam_access');
        if ($cookieToken !== null) {
            return $cookieToken;
        }

        // §12.1 "login_client_credentials as a credential source" fallback — only
        // consulted when there is no real cookie-sourced session (see class doc on
        // self::$adoptedAccessToken).
        return $this->adoptedAccessToken?->reveal();
    }

    private function cookieValue(string $name): ?string
    {
        foreach ($this->cookieJar as $cookie) {
            if ($cookie->getName() === $name) {
                return $cookie->getValue();
            }
        }

        return null;
    }

    /**
     * Identifies the session this object currently holds. A request belongs to the one it was
     * sent under: it is not repeated under another (CONTRACT.md §9 rule 8).
     */
    public function credentialEpoch(): int
    {
        return $this->credentialEpoch;
    }

    /** What a request has to match to be sent again: the session and the acting tenant. */
    public function requestGeneration(): string
    {
        return $this->credentialEpoch . '|' . $this->tenantSwitches . '|' . ($this->actingTenant ?? '');
    }

    /**
     * Raises {@see AuthError} if the {@see self::requestGeneration()} a request was sent
     * under is no longer the current one (CONTRACT.md §9 rule 8).
     *
     * @throws AuthError
     */
    public function assertSameRequestGeneration(string $generation): void
    {
        if ($generation !== $this->requestGeneration()) {
            throw self::sessionChanged();
        }
    }

    /**
     * Raises {@see AuthError} if the session has changed since `$epoch`.
     *
     * @throws AuthError
     */
    public function assertSameSession(int $epoch): void
    {
        if ($epoch !== $this->credentialEpoch) {
            throw self::sessionChanged();
        }
    }

    /**
     * Runs a sign-in. Nothing of the current session changes until what it receives is adopted
     * through the {@see SignIn} it is given (§9 rule 10): a sign-in that fails or ends in a
     * challenge is not a session change, and a refresh in flight meanwhile is still committed.
     *
     * @template T
     *
     * @param \Closure(SignIn): T $operation
     *
     * @return T
     */
    public function signIn(\Closure $operation): mixed
    {
        return $operation($this->beginSignIn());
    }

    /**
     * A sign-in that changes nothing until it is adopted: for a grant that polls for a long
     * time, during which the current session stays usable.
     */
    public function beginSignIn(): SignIn
    {
        return new SignIn($this, ++$this->signInsStarted, $this->ended);
    }

    /**
     * @throws AuthError if a logout, a close or a later sign-in overtook `$signIn`.
     */
    public function assertCurrent(SignIn $signIn): void
    {
        if ($signIn->ended !== $this->ended || $signIn->number < $this->adoptedSignIn) {
            throw self::sessionChanged();
        }
    }

    /** How many logouts and closes there have been. */
    public function endCount(): int
    {
        return $this->ended;
    }

    /**
     * Fails once a logout or close happened after {@see self::endCount()} returned `$count`:
     * a waiting retry or poll is then abandoned (§16, §18.1).
     *
     * @throws AuthError
     */
    public function assertNotEndedSince(int $count): void
    {
        if ($count !== $this->ended) {
            throw self::sessionChanged();
        }
    }

    private static function carriesAccessCookie(CookieJar $received): bool
    {
        foreach ($received as $cookie) {
            if ($cookie->getName() === 'axiam_access' && (string) $cookie->getValue() !== '' && !$cookie->isExpired()) {
                return true;
            }
        }

        return false;
    }

    /**
     * Adopts a cookie session in one step. Called by {@see SignIn::adopt()}.
     *
     * @throws AuthError
     */
    public function adoptSession(SignIn $signIn, CookieJar $received, string $csrfToken): void
    {
        $this->assertCurrent($signIn);
        // Before any change: an answer that sets no session leaves the one held as it was.
        if (!self::carriesAccessCookie($received)) {
            throw new AuthError(
                'sign-in failed: the answer set no usable axiam_access cookie, so no session was opened',
            );
        }
        // The federation browser binding is not part of the session: a sign-in between a refused
        // provider sign-in and the accept of its link offer must not drop it (§38.3).
        $bindings = [];
        foreach ($this->cookieJar as $cookie) {
            if (\in_array($cookie->getName(), self::FEDERATION_BINDING_COOKIES, true)) {
                $bindings[] = clone $cookie;
            }
        }
        $this->cookieJar->clear();
        foreach ([...$bindings, ...$received] as $cookie) {
            $this->cookieJar->setCookie($cookie);
        }
        $this->csrfToken = $csrfToken === '' ? null : $csrfToken;
        $this->adoptedAccessToken = null;
        $this->adopted($signIn);
    }

    /**
     * Adopts a bearer credential. Called by {@see SignIn::adoptBearer()}. This is a sign-in: the
     * previous session's cookies and CSRF token go in the same step, because the server reads
     * the access cookie before the bearer and would keep acting as the previous user.
     * `$dropCookies` is no longer consulted.
     */
    public function adoptBearer(SignIn $signIn, Sensitive $accessToken, bool $dropCookies, bool $namesSession = false): void
    {
        $this->assertCurrent($signIn);
        $this->cookieJar->clear();
        $this->csrfToken = null;
        $this->adoptedAccessToken = $accessToken;
        $this->adoptedNamesSession = $namesSession;
        $this->adopted($signIn);
    }

    private function adopted(SignIn $signIn): void
    {
        $this->adoptedSignIn = $signIn->number;
        $this->signedOut = false;
        $this->resetPrincipalScope();
        $this->credentialsChanged();
    }

    private function credentialsChanged(): void
    {
        $this->credentialEpoch++;
        $this->flight = null;
        if ($this->listener !== null) {
            ($this->listener)();
        }
    }

    /**
     * Takes the session out of the client and ends it locally, before a logout is sent
     * (§9 rule 9).
     */
    public function detach(): DetachedSession
    {
        $token = $this->accessToken();
        $expired = false;
        foreach ($this->cookieJar as $cookie) {
            if ($cookie->getName() === 'axiam_access') {
                $expired = $cookie->isExpired();
                break;
            }
        }
        $exp = $token === null ? null : ($this->decodeUnverifiedClaims($token)['exp'] ?? null);
        $detached = new DetachedSession(
            new CookieJar(false, $this->cookieJar->toArray()),
            $token,
            $token !== null && !$expired && !(is_int($exp) && $exp <= time()),
            $this->csrfToken,
            $this->flight?->running === true ? $this->flight : null,
            $this->cookieValue('axiam_access') === null
                && $this->adoptedAccessToken !== null
                && !$this->adoptedNamesSession,
        );
        $this->signOut();

        return $detached;
    }

    /**
     * Ends the session: drops the cookies, the CSRF token, any adopted credential and what the
     * last login reported.
     */
    public function signOut(): void
    {
        $this->ended++;
        $this->signedOut = true;
        $this->cookieJar->clear();
        $this->resetCsrf();
        $this->resetPrincipalScope();
        $this->clearBearerCredential();
        $this->credentialsChanged();
    }

    /** True after a logout or close until a new session or credential is held. */
    public function isSignedOut(): bool
    {
        return $this->signedOut && $this->accessToken() === null;
    }

    private static function sessionChanged(): AuthError
    {
        return new AuthError('the session changed under this call (login, logout, close or tenant switch)');
    }

    /**
     * Returns a promise of the one cookie-session refresh in flight, creating it if there is
     * none. Nothing is sent until a caller waits. Every caller of a refresh whose session is
     * gone gets an {@see AuthError}.
     */
    public function refreshIfNeeded(): PromiseInterface
    {
        if ($this->isSignedOut()) {
            return Create::rejectionFor(self::noSessionToRefresh());
        }

        $epoch = $this->credentialEpoch;

        return $this->flight()->outcome->then(
            function (mixed $response) use ($epoch): mixed {
                $this->assertSameSession($epoch);

                return $response;
            },
            function (\Throwable $reason) use ($epoch): never {
                $this->assertSameSession($epoch);
                throw $reason;
            },
        );
    }

    /** Whether a refresh request is being sent or is on the wire. */
    public function refreshRunning(): bool
    {
        return $this->flight?->running === true;
    }

    /**
     * The blocking form: sends the refresh, or waits for the caller that is sending it.
     *
     * @throws AuthError
     */
    public function refreshNow(): void
    {
        if ($this->isSignedOut()) {
            throw self::noSessionToRefresh();
        }
        $epoch = $this->credentialEpoch;
        $flight = $this->flight();
        if (!$flight->running) {
            $flight->outcome->wait(false);
        }
        try {
            // Never wait() on a refresh another caller drives: see RefreshGuard::join().
            RefreshGuard::join($flight->outcome);
        } finally {
            $this->assertSameSession($epoch);
        }
    }

    private static function noSessionToRefresh(): AuthError
    {
        return new AuthError('no session to refresh: the client is logged out');
    }

    private function flight(): RefreshFlight
    {
        if ($this->flight === null) {
            $flight = new RefreshFlight();
            $epoch = $this->credentialEpoch;
            $flight->outcome = new Promise(function () use ($flight, $epoch): void {
                $this->sendRefresh($flight, $epoch);
            });
            $this->flight = $flight;
        }

        return $this->flight;
    }

    /**
     * The generic single-flight primitive behind {@see self::refreshIfNeeded()}
     * (CONTRACT.md §9) — and, additively, behind `oidc_refresh`'s own single-flight
     * requirement (§12.1: "`oidc_refresh` MUST be governed by a §9-conformant
     * single-flight guard").
     *
     * Flights are identified by `$kind` plus the optional `$key`. The §1 cookie-session
     * refresh passes no key (its token is the session's own, so one slot per session);
     * `oidc_refresh` passes a key derived from the refresh token it was called with, so
     * only callers presenting the SAME token share a flight (§9, per-token keying).
     *
     * If no refresh is currently in flight for that identity, invokes `$startRefresh`
     * (which must return the wire-call `PromiseInterface`) as THIS refresh and publishes
     * it into its own slot. If one is already in flight, `$startRefresh` is NOT invoked
     * and the existing promise is returned instead.
     *
     * **Result sharing (CONTRACT.md §9 rule 2, F-06).** `ran === true` means this call
     * started the refresh — its own outcome IS the shared outcome, and only it may
     * `wait()` on the promise. `ran === false` means the guard is busy with a flight of
     * the SAME identity: the returned `promise` resolves to that one leader's exact
     * outcome, and the caller MUST await it with {@see RefreshGuard::join()}, **never**
     * with `PromiseInterface::wait()` (which would consume the leader's wait function and
     * destroy its in-flight refresh, F-06), and reuse it rather than issuing its own wire
     * call: refresh tokens are single-use with rotation, so a second call would replay an
     * already-consumed token. A caller with a different `$key` never lands here — it gets
     * its own slot and its own wire call (rule 6d: never another grant's outcome).
     *
     * @param \Closure(): PromiseInterface $startRefresh Produces the wire-call promise
     *        for THIS refresh attempt. Invoked only when the identity's slot is free.
     * @param (\Closure(mixed): mixed)|null $onSuccess Runs after the shared promise
     *        resolves successfully, before the settled value is handed back (e.g. CSRF
     *        capture) — same contract as {@see RefreshGuard::settle()}'s own parameter.
     * @param string $kind One of {@see self::REFRESH_KIND_SESSION} /
     *        {@see self::REFRESH_KIND_OIDC} (or a future operation-specific kind).
     * @param string|null $key Flight discriminator within the kind — a digest, never a raw
     *        secret (see {@see \Axiam\Sdk\Oidc\OidcClient::refreshFlightKey()}); `null`
     *        for a kind with a single flight per session.
     *
     * @return array{ran: bool, promise: PromiseInterface, kind: string} `ran` is
     *         `true` only when `$startRefresh` was actually invoked by THIS call;
     *         `kind` is the kind that owns the returned `promise`.
     */
    public function refreshGuard(
        \Closure $startRefresh,
        ?\Closure $onSuccess = null,
        string $kind = self::REFRESH_KIND_SESSION,
        ?string $key = null,
    ): array {
        $slotId = $key === null ? $kind : $kind . ':' . $key;

        if (isset($this->refreshSlots[$slotId])) {
            $slot = $this->refreshSlots[$slotId];

            return ['ran' => false, 'promise' => $slot['promise'], 'kind' => $slot['kind']];
        }

        // Check-and-store completes synchronously here — nothing above this point
        // awaits or yields, so no concurrent caller can observe a free $slotId again
        // until this whole method returns. This holds whether $startRefresh() below
        // returns a real in-flight HTTP promise or an immediately-rejected one —
        // either way exactly ONE PromiseInterface is stored and shared per slot.
        $refreshCall = $startRefresh();

        $promise = RefreshGuard::settle(
            $refreshCall,
            onClear: function () use ($slotId, &$promise): void {
                // Identity-checked vacate (§9 rule 6): only the flight that owns the slot
                // removes it, never a different, still-live attempt that took it since.
                if (isset($this->refreshSlots[$slotId]) && $this->refreshSlots[$slotId]['promise'] === $promise) {
                    unset($this->refreshSlots[$slotId]);
                }
            },
            onSuccess: $onSuccess,
        );
        $this->refreshSlots[$slotId] = ['promise' => $promise, 'kind' => $kind];

        return ['ran' => true, 'promise' => $promise, 'kind' => $kind];
    }

    /**
     * Sends the refresh of `$flight` and settles it. The session is checked as the last step
     * before the send (§9 rule 10). The slot is vacated on every way out, the caller's
     * cancellation included: an exception, or the destruction of the fiber that was sending.
     */
    private function sendRefresh(RefreshFlight $flight, int $epoch): void
    {
        $flight->running = true;
        $response = null;
        $failure = null;
        try {
            $this->assertSameSession($epoch);
            $body = $this->refreshBody($this->accessToken());
            try {
                $response = $this->http->post('/api/v1/auth/refresh', [
                    'json' => $body,
                    // A copy: the session takes the cookies only if it is still the same one.
                    'cookies' => new CookieJar(false, $this->cookieJar->toArray()),
                    'timeout' => self::AUTH_TIMEOUT_SECONDS,
                ]);
            } catch (BadResponseException $e) {
                $flight->wire->resolve($e->getResponse());
                $this->assertSameSession($epoch);
                $this->commitRefresh($e->getResponse());
                throw $e;
            }
            $flight->wire->resolve($response);
            $this->assertSameSession($epoch);
            $this->commitRefresh($response);
            if ($response->getStatusCode() < 300 && $this->listener !== null) {
                // §9 rule 10: a successful refresh clears the decision memo.
                ($this->listener)();
            }
        } catch (\Throwable $e) {
            $failure = $e instanceof AuthError ? $e : new AuthError('token refresh failed: ' . $e->getMessage());
            if ($flight->wire->getState() === PromiseInterface::PENDING) {
                $flight->wire->resolve($e);
            }
        } finally {
            if ($this->flight === $flight) {
                $this->flight = null;
            }
            if ($failure === null && $response === null) {
                $failure = new AuthError('token refresh abandoned: the caller that was sending it was cancelled');
            }
            if ($flight->wire->getState() === PromiseInterface::PENDING) {
                $flight->wire->resolve($failure);
            }
            if ($failure !== null) {
                $flight->outcome->reject($failure);
            } else {
                $flight->outcome->resolve($response);
            }
        }
    }

    /**
     * The `/api/v1/auth/refresh` body per `openapi.json`'s `RefreshRequest`: `tenant_id` and
     * `org_id`, both read from the access token's unverified claims (the token was trusted when
     * it was received, and this only builds the request).
     *
     * @return array{tenant_id: string, org_id: string}
     *
     * @throws AuthError when there is no token or it names neither.
     */
    public function refreshBody(?string $accessToken): array
    {
        if ($accessToken === null) {
            throw new AuthError('no access token to refresh — login must succeed before refresh');
        }
        $claims = $this->decodeUnverifiedClaims($accessToken);
        $body = [];
        foreach (['tenant_id', 'org_id'] as $name) {
            $value = $claims[$name] ?? null;
            if (!is_string($value) || $value === '') {
                throw new AuthError(
                    $name . ' could not be resolved from the current access token; login must succeed before refresh',
                );
            }
            $body[$name] = $value;
        }

        return ['tenant_id' => $body['tenant_id'], 'org_id' => $body['org_id']];
    }

    private function commitRefresh(ResponseInterface $response): void
    {
        $this->cookieJar->extractCookies(
            new Request('POST', rtrim($this->baseUrl, '/') . '/api/v1/auth/refresh'),
            $response,
        );
        $this->captureCsrfToken($response);
    }

    /**
     * Unverified decode of a JWT's payload segment (base64url + JSON, NO signature
     * check) — used ONLY to resolve `tenant_id`/`org_id` for the refresh request body
     * above. Never used for an authorization decision (that is exclusively
     * {@see \Axiam\Sdk\Auth\JwksVerifier::verify()}'s job); mirrors
     * `AxiamClient::currentClaimsOrNull()`'s identical decode logic, kept local here
     * so `Session` does not depend on `AxiamClient`.
     *
     * @return array<string,mixed>|null
     */
    private function decodeUnverifiedClaims(string $jwt): ?array
    {
        $parts = explode('.', $jwt);
        if (\count($parts) !== 3) {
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

    private function captureCsrfToken(ResponseInterface $response): void
    {
        // §3 non-browser CSRF: capture the X-CSRF-Token response header, echoed later
        // on mutating requests by AuthMiddleware.
        $token = $response->getHeaderLine('X-CSRF-Token');
        if ($token !== '') {
            $this->csrfToken = $token;
        }
    }
}
