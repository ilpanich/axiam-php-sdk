<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\AxiamException;
use Axiam\Sdk\Core\ConfigClampedEvent;
use Axiam\Sdk\Core\TelemetryDispatcher;
use Axiam\Sdk\Management\FieldError;
use Axiam\Sdk\Management\ValidationError;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Promise\PromiseInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Psr\Http\Message\ResponseInterface;

/**
 * Local JWKS verification of `EdDSA` (Ed25519) and `ES384` (P-384) tokens (CONTRACT.md D-08).
 *
 * Keys are sourced via OIDC discovery (`GET /.well-known/openid-configuration` ->
 * `jwks_uri`, falling back to `{baseUrl}/oauth2/jwks` if discovery is unavailable or
 * omits `jwks_uri`), TTL-cached, and refetched exactly once when an unknown `kid` is
 * encountered before failing closed.
 *
 * {@see self::verify()} applies the COMPLETE CONTRACT.md §10.1 "minimum
 * local-verification set", every rule of which fails closed:
 *
 *  1. **signature** — Pitfall 5 / T-alg-confusion: the header `alg` is pinned to
 *     `EdDSA` or `ES384` BEFORE any key lookup is attempted (and must then fit the key's
 *     type), so `alg: none` and HS-family
 *     confusion are rejected without ever consulting a key. A token never gets to
 *     choose its own verification algorithm.
 *  2. **`exp` — REQUIRED.** A token with no `exp`, or an `exp` that is not a JSON
 *     number, is rejected. An absent `exp` is a *permanent credential*, never "no
 *     expiry constraint" — treating it as the latter is the `SEC-080` defect.
 *  3. **`nbf`** — honoured when present; an `nbf` in the future is rejected. An absent
 *     `nbf` is valid.
 *  4. **`tenant_id` — REQUIRED and asserted.** Pitfall 3 / T-cross-tenant:
 *     `GET /oauth2/jwks` is organization-wide, not tenant-scoped, so a validly-signed
 *     token for a different tenant under the same organization must still be rejected.
 *     The claim is checked AFTER signature verification succeeds; an absent claim, or
 *     an empty expected tenant, fails closed.
 *  5. **`iss`** — checked only when this verifier was constructed with an expected
 *     issuer. Unset by default.
 *  6. **`aud`** — must contain one of the configured audiences, unless the verifier was told
 *     to accept any audience of the tenant; both RFC 7519 shapes (single string, array).
 *  7. **clock skew** — {@see self::CLOCK_SKEW_LEEWAY_SECONDS}, a named 60-second
 *     constant applied to rules 2 and 3, deliberately not operator-configurable.
 *  9. **`cnf` (contract 1.51)** — a token carrying `cnf` is not a bearer token and
 *     MUST NOT be accepted without evidence satisfying every constraint it names.
 *     {@see self::verify()} has no transport to ask for that evidence, so it applies
 *     this rule with NONE presented — which refuses every bound token and accepts every
 *     unbound one, exactly as before this rule existed for the tokens that never set
 *     `cnf`. {@see self::verifyWithProofs()} is the same check with real evidence.
 *
 * (There is no rule 8 in this numbered list — §10.1 rule 8, "the guard decides on the
 * caller's credential and no other", is a control-flow discipline for the CALLER of this
 * class, not a claim this method checks; see {@see \Axiam\Sdk\AxiamClient::verifyLocally()}
 * vs `verifyLocallyOrFallback()`.)
 *
 * What `firebase/php-jwt` does versus what §10.1 requires: `JWT::decode()` validates
 * `nbf`/`iat`/`exp` and rejects a non-numeric `exp` — but ONLY when the claim is
 * present (`isset($payload->exp) && ...`). A token with **no** `exp` at all sails
 * straight through it, which is precisely the `SEC-080` gap. Its `is_numeric()` test
 * also accepts a quoted `"1700000000"`, which is a JSON string, not an RFC 7519
 * NumericDate. And its `JWT::$leeway` is a public mutable static that any code in the
 * process can set to an unbounded value, which §10.1 rule 7 forbids. This class
 * therefore enforces rules 2, 3 and 7 itself rather than inheriting the library's
 * behaviour, and pins `JWT::$leeway` to its own named constant for the duration of each
 * decode so a global override cannot widen the window.
 *
 * Deliberately does NOT use firebase/php-jwt's `CachedKeySet` convenience class — it
 * requires a PSR-18 client + PSR-17 request factory + PSR-6 cache pool, a dependency
 * chain D-07 explicitly avoids. This hand-rolled TTL cache mirrors every sibling SDK's
 * own JWKS-cache shape (e.g. the Python SDK's `_jwks.py`).
 *
 * Contract 1.75: a verifier with neither an expected audience nor the opt-out refuses every
 * call with a {@see ValidationError}, before the token is read, and a UMA permission token is
 * refused unless the verifier was told to accept it (rule 14).
 *
 * `verify()` never throws on attacker-controlled token input — malformed/short/
 * non-3-part tokens, unknown algorithms, unknown kids, bad signatures, and every §10.1
 * claim-policy failure all return `null` (fail closed). The only thrown exception is
 * the `ext-sodium`-missing guard, which is an environment/deployment misconfiguration,
 * not attacker input.
 */
final class JwksVerifier
{
    /**
     * The single, named, bounded clock-skew allowance applied to the `exp` and `nbf`
     * checks (CONTRACT.md §10.1 rule 7 — RECOMMENDED 60 s).
     *
     * Deliberately a class constant and not a constructor parameter: §10.1 requires the
     * leeway be "a named constant, not an inline literal" and forbids it being
     * "operator-configurable to an unbounded value". Exposing it as a knob is the exact
     * failure mode the rule exists to prevent — and `firebase/php-jwt`'s own public
     * mutable `JWT::$leeway` static is that knob, which is why this class pins it for
     * the duration of every decode instead of trusting whatever the process has set.
     */
    public const CLOCK_SKEW_LEEWAY_SECONDS = 60;

    /**
     * The cooldown window for a JWKS re-fetch caused by an unknown `kid` (CONTRACT.md §12.4
     * rule 2, shared by §10.1 rule 12): while the cache is otherwise fresh, a token naming a
     * `kid` the cache does not hold is rejected FROM THE CACHE, with no network I/O, unless
     * this many seconds have passed since the last re-fetch an unknown `kid` caused. Without
     * it an unauthenticated caller could make every forged token cost two outbound requests
     * (discovery and `jwks_uri`) — security audit 2026-11-14, C5.
     */
    public const UNKNOWN_KID_REFETCH_COOLDOWN_SECONDS = 60;

    /**
     * The longest a fetched key set lives before a refresh is due, and the extra time the held keys
     * may keep verifying while every refresh fails (CONTRACT.md §12.4 rule 2 "Stale-if-error,
     * bounded", contract 1.69, D-10): both 300 s. A larger configured or advertised lifetime is
     * clamped down to this, never honoured.
     */
    public const MAX_TTL_SECONDS = 300;

    /** The stale window beyond the TTL: held keys verify until TTL + this after the last successful fetch. */
    public const STALE_WINDOW_SECONDS = 300;

    /** @var array<string,\Firebase\JWT\Key>|null */
    private ?array $keysByKid = null;

    /**
     * The anchor of the cache's age: when the last SUCCESSFUL fetch (a 200 with at least one key,
     * or a 304 to a conditional request) completed. A failed refresh never moves it.
     */
    private int $fetchedAt = 0;

    /** The lifetime in force for the held set: the configured TTL, or the response's `max-age`, clamped to 300 s. */
    private int $ttl;

    /** The held set's `ETag`, sent as `If-None-Match` on the next refresh. */
    private ?string $etag = null;

    /** Unix time the last fetch attempt STARTED, successful or not; 0 = none. Every TTL-driven refresh respects the 60 s window (a `max-age=0` is not one fetch per verification). */
    private int $lastFetchAttemptAt = 0;

    /** Wall-clock (microtime) instant by which the fetch in flight must have settled: one total deadline for discovery plus JWKS. */
    private float $fetchDeadline = 0.0;

    /** Total deadline, in seconds, for one fetch: discovery and JWKS together. */
    public const FETCH_TIMEOUT_SECONDS = 10;

    /** Connect deadline, in seconds, of each JWKS or discovery request. */
    public const CONNECT_TIMEOUT_SECONDS = 5;

    /** True once a refresh has been made for the current backward step of the clock (a negative age bypasses the window once). */
    private bool $stepBackRefreshed = false;

    /** Unix time of the last FAILED refresh attempt; 0 = none. Counts toward the one-fetch-per-window rule. */
    private int $lastFailedRefreshAt = 0;

    /** Unix time of the last re-fetch an unknown `kid` caused; 0 = none yet (C5). */
    private int $lastUnknownKidRefetchAt = 0;

    /** The `jwks_uri` discovery resolved, reused until it is as old as the key cache (C5). */
    private ?string $resolvedJwksUri = null;

    private int $resolvedJwksUriAt = 0;

    /** @var \Closure(): int Seconds since the epoch; `time()` unless a test supplies one. */
    private readonly \Closure $clock;

    /**
     * Guzzle-promise-based single-flight guard (D-08/D-09, RESEARCH Pitfall 6):
     * concurrent `verify()`-triggered refetches within ONE process/coroutine
     * await this SAME in-flight promise instead of each independently issuing
     * their own discovery+JWKS request. Reset to `null` once the shared fetch
     * settles (success or failure), so the next cache-miss burst starts exactly
     * one new fetch.
     *
     * Classic-FPM vacuity (RESEARCH Pitfall 6): this guard is only observable
     * via Guzzle's async interface (`sendAsync`/`requestAsync` +
     * `Promise\Utils::settle`) or a long-running coroutine runtime
     * (Swoole/RoadRunner) — see {@see JwksSingleFlightTest}. Under classic
     * synchronous PHP-FPM, each HTTP request is served by its own worker
     * PROCESS with no shared memory or event loop between processes, so there
     * is only ever one in-flight fetch per process by construction and no
     * possible race to coalesce. That is not a defect and is not "fixable"
     * without a cross-process shared cache — explicitly out of this phase's
     * scope (single-flight WITHIN one process, not cross-process caching).
     */
    private ?PromiseInterface $inFlightFetch = null;

    /** @var list<string> The configured audiences; empty when none was stated. */
    private readonly array $audiences;

    /**
     * @param string      $expectedIssuer   The `iss` value this verifier requires
     *                                      (CONTRACT.md §10.1 rule 5). CONDITIONAL:
     *                                      `null` (the default) means no issuer check
     *                                      is performed at all; once supplied, a token
     *                                      whose `iss` differs — or which carries no
     *                                      `iss` — is rejected. There is no default and
     *                                      no hardcoded AXIAM issuer.
     * @param string|list<string>|null $expectedAudience The `aud` value, or values, this
     *                                      verifier requires (CONTRACT.md §10.1 rule 6): a
     *                                      token is accepted when its `aud` contains one of
     *                                      them. A blank value, an empty list and a list with
     *                                      a blank member count as not stated. There is no
     *                                      default; `axiam:user` suits a resource server for
     *                                      signed-in users, `axiam:m2m` one for services.
     *                                      Contract 1.75: {@see self::verify()} refuses to
     *                                      run unless this or `$acceptAnyTenantAudience` is
     *                                      set, and not both.
     */
    public function __construct(
        private readonly ClientInterface $http,
        private readonly string $baseUrl,
        private readonly ?int $cacheTtlSeconds = null,
        private readonly ?string $expectedIssuer = null,
        string|array|null $expectedAudience = null,
        /**
         * The CONTRACT.md §10.4 session-revocation feed (contract 1.44). OPTIONAL, and
         * null — the default — is the feature OFF: nothing is fetched, and this verifier
         * behaves byte-for-byte as it did before contract 1.44. Supplying one lets a
         * revoked session be rejected within one poll interval rather than one token
         * lifetime; it can only ever turn an accept into a reject, and a feed that is
         * unreachable or unusable behaves exactly as no feed at all.
         */
        private readonly ?RevocationFeed $revocationFeed = null,
        /**
         * The time source, in seconds since the epoch. `null` — the default — is `time()`.
         * Exists so the unknown-`kid` cooldown and the cache lifetime can be tested without
         * sleeping; production code never passes it.
         *
         * @internal
         *
         * @var (\Closure(): int)|null
         */
        ?\Closure $clock = null,
        ?TelemetryDispatcher $telemetry = null,
        /**
         * The explicit statement that a token with ANY audience of this tenant is accepted
         * (contract 1.75). Relaxes the audience check only. Cannot be combined with
         * `$expectedAudience`.
         */
        private readonly bool $acceptAnyTenantAudience = false,
        /**
         * Accept a UMA permission token (an RPT: any token with a `permissions` claim) on this
         * verifier (CONTRACT.md §10.1 rule 14). Off by default. A resource server that turns it
         * on MUST decide what the holder may do from the `permissions` list, never from the
         * sign-in alone.
         */
        private readonly bool $acceptPermissionTokens = false,
        /** Debug line for a refused token, warning for a failed key fetch. Never a token. */
        private readonly LoggerInterface $logger = new NullLogger(),
        /**
         * The time the `exp` and `nbf` of an access token are judged against; `time()` when
         * omitted. Exists for the fixed-instant conformance vectors.
         *
         * @internal
         *
         * @var (\Closure(): int)|null
         */
        private readonly ?\Closure $wallClock = null,
    ) {
        \Axiam\Sdk\Core\UrlPolicy::requireConfigured($baseUrl, 'baseUrl');
        $this->audiences = self::normalizeAudiences($expectedAudience);
        $this->clock = $clock ?? static fn (): int => time();
        self::requireDeadlineCapableTransport($this->http);
        $this->ttl = max(0, min(self::MAX_TTL_SECONDS, $this->cacheTtlSeconds ?? self::MAX_TTL_SECONDS));
        if ($this->cacheTtlSeconds !== null && $this->cacheTtlSeconds > self::MAX_TTL_SECONDS && $telemetry !== null && $telemetry->installed()) {
            // §12.4 rule 2 / §19 rule 6: a caller-supplied value the contract clamps is reported once.
            $telemetry->emit(new ConfigClampedEvent(
                'cacheTtlSeconds',
                (string) $this->cacheTtlSeconds,
                (string) self::MAX_TTL_SECONDS,
                '§12.4 rule 2',
            ));
        }
    }

    /**
     * @param string|array<mixed>|null $audience
     *
     * @return list<string> Empty when the value states no audience.
     */
    private static function normalizeAudiences(string|array|null $audience): array
    {
        $list = [];
        foreach ((array) $audience as $member) {
            if (!is_string($member) || trim($member) === '') {
                return [];
            }
            $list[] = $member;
        }

        return $list;
    }

    /**
     * Refuses a verifier whose audience configuration cannot guard anything: none stated, or
     * both an audience and the opt-out (contract 1.75, §10.1 rule 6).
     *
     * @internal Called by the framework guards at construction and by {@see self::verify()}.
     *
     * @throws ValidationError Naming both options.
     */
    public function assertGuardConfigured(): void
    {
        if (($this->audiences !== []) !== $this->acceptAnyTenantAudience) {
            return;
        }
        $message = 'AXIAM guard configuration error: state the audience this resource server accepts with '
            . "expectedAudience (usually 'axiam:user' for signed-in users or 'axiam:m2m' for services), "
            . 'or set acceptAnyTenantAudience to accept any audience of the tenant; set exactly one of the two.';

        throw new ValidationError($message, [new FieldError('expectedAudience', $message)]);
    }

    /** Whether {@see self::$acceptPermissionTokens} was set. */
    public function acceptsPermissionTokens(): bool
    {
        return $this->acceptPermissionTokens;
    }

    /**
     * Every audience this verifier accepts; empty when none is configured.
     *
     * @return list<string>
     */
    public function expectedAudiences(): array
    {
        return $this->audiences;
    }

    /**
     * The single audience this verifier was constructed with (CONTRACT.md §10.1
     * rule 6), or `null` when none, or more than one, is configured.
     *
     * Public so a §10 guard built around this verifier can read back its own audience
     * configuration — {@see \Axiam\Sdk\Mcp\McpGuardOptions::build()} (CONTRACT.md §28.5
     * rule 2) reads it via {@see \Axiam\Sdk\AxiamClient::expectedAudience()} rather than
     * requiring a second, independently-configured audience option for §28.
     */
    public function expectedAudience(): ?string
    {
        return count($this->audiences) === 1 ? $this->audiences[0] : null;
    }

    /**
     * Verifies a token against the COMPLETE CONTRACT.md §10.1 minimum local-verification
     * set, INCLUDING rule 9 — see the class docblock for the rules and for what
     * `firebase/php-jwt` does versus what §10.1 requires.
     *
     * **This is the guard entry point** — the one {@see \Axiam\Sdk\AxiamClient::verifyLocally()}
     * / `verifyLocallyOrFallback()` and the Laravel/Symfony framework bridges call — and
     * it has no transport to ask for a peer certificate or a DPoP proof. A token carrying
     * `cnf` is therefore REFUSED here, unconditionally: this method has no evidence for
     * it, and accepting one anyway would be exactly the downgrade rule 9 exists to
     * prevent (contract 1.51 — before this, a bound token reached this call with its
     * claim intact and no check against it, which is the SEC-071/SEC-080-shaped defect
     * the same fan-out found independently in the Rust, TypeScript, Go, Python and C#
     * ports). A resource server that DOES want to accept bound tokens on this entry
     * point calls {@see self::verifyWithProofs()} instead, supplying the evidence its
     * OWN connection established (never a request header — §10.1 rule 9 detail 2).
     *
     * @param string $expectedTenantId The configured tenant the token's `tenant_id` must
     *                                 equal (§10.1 rule 4). An empty string fails closed:
     *                                 with nothing to compare against, the check would be
     *                                 vacuous, and a vacuous tenant check is how a token
     *                                 from another tenant gets in.
     *
     * @return array<string,mixed>|null Verified claims, or null on any verification
     *                                   failure (never throws on attacker input).
     *
     * @throws ValidationError When the audience configuration is missing or contradictory.
     */
    public function verify(string $jwt, string $expectedTenantId): ?array
    {
        return $this->verifyWithProofs($jwt, $expectedTenantId, PresentedProofs::none());
    }

    /**
     * {@see self::verify()}, plus rule 9 applied against `$proofs` — what YOUR
     * connection established for THIS request (the peer certificate's `x5t#S256`, an
     * ALREADY-VERIFIED DPoP proof's `jkt`), never a value taken from a caller-settable
     * request header (§10.1 rule 9 detail 2). An unbound token is accepted with or
     * without proofs, exactly as {@see self::verify()} — rule 9 constrains tokens that
     * claim a constraint, it does not make evidence mandatory.
     *
     * A resource server whose guard entry point has connection evidence to offer (an
     * mTLS-terminating listener, a DPoP-verifying middleware) should route through this
     * method rather than {@see self::verify()}, which always evaluates as though no
     * evidence were available.
     *
     * @return array<string,mixed>|null Verified claims, or null on any verification
     *                                   failure, INCLUDING a bound token whose `cnf` is
     *                                   not satisfied by `$proofs`.
     */
    public function verifyWithProofs(string $jwt, string $expectedTenantId, PresentedProofs $proofs): ?array
    {
        $claims = $this->verifyClaims($jwt, $expectedTenantId, $proofs);
        if ($claims === null) {
            $this->logger->debug('axiam_sdk: access token refused');
        }

        return $claims;
    }

    /**
     * The checks behind {@see self::verifyWithProofs()}.
     *
     * @return array<string,mixed>|null
     */
    private function verifyClaims(string $jwt, string $expectedTenantId, PresentedProofs $proofs): ?array
    {
        $this->assertGuardConfigured();

        if ($expectedTenantId === '') {
            // §10.1 rule 4: "no configured tenant to compare against MUST fail closed".
            return null;
        }

        if (!extension_loaded('sodium')) {
            // ext-sodium is compiled into PHP core by default since 7.2, but a small
            // subset of minimal/distroless builds compile --without-sodium. Fail with
            // a clear, actionable error rather than a cryptic "Call to undefined
            // function" fatal deep inside firebase/php-jwt's EdDSA branch.
            throw new AxiamException(
                'ext-sodium is required for EdDSA JWT verification but is not loaded'
            );
        }

        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }

        $header = $this->decodeHeader($parts[0]);
        if ($header === null || !in_array($header['alg'] ?? null, VerificationJwk::ALGORITHMS, true)) {
            // Alg-pin BEFORE key lookup (Pitfall 5) — never trust the token to select
            // its own verifier, and never attempt a key lookup for a rejected alg.
            return null;
        }

        // §10.1 rule 10 (contract 1.68; N14): when the header carries `typ` it MUST be
        // `at+jwt`. Checked before any key lookup, so a token the server typed as anything
        // else (an MFA challenge, a WebAuthn state, a logout or security-event token, a
        // pre-1.67 `JWT`) costs no network I/O.
        if (!self::isAccessTokenTyp($header)) {
            return null;
        }

        // §10.1 rule 12: `kid` is REQUIRED on this path and selects the key. A token with
        // none is refused outright — there is no "the only key in the set" fallback and no
        // trying every key (php-jwt's own lookup is by `kid`, so none can creep in here).
        $kid = $header['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            return null;
        }

        $this->ensureFresh($kid);
        $keys = $this->usableKeys();
        if (!isset($keys[$kid])) {
            return null; // unknown kid, even after the one re-fetch the cooldown allows
        }

        // Pin firebase/php-jwt's public mutable $leeway static to OUR named, bounded
        // constant for the duration of this one decode, restoring it immediately after.
        // Left alone, any code in the process could set it to an unbounded value and
        // silently widen this SDK's exp/nbf window — exactly what §10.1 rule 7 forbids.
        $originalLeeway = JWT::$leeway;
        $originalTimestamp = JWT::$timestamp;
        JWT::$leeway = self::CLOCK_SKEW_LEEWAY_SECONDS;
        JWT::$timestamp = $this->wallClock !== null ? ($this->wallClock)() : null;
        try {
            $decoded = JWT::decode($jwt, $keys);
        } catch (\Throwable) {
            return null;
        } finally {
            JWT::$leeway = $originalLeeway;
            JWT::$timestamp = $originalTimestamp;
        }
        $claims = (array) $decoded;

        // §10.1 rule 11 (contract 1.68; N14): a token whose claim set contains a `purpose`
        // member is one of AXIAM's own purpose tokens (MFA challenge, MFA setup, WebAuthn
        // state), signed with the access-token key. Refused whatever its value (`null`
        // included) and whatever its `typ` says. Read from the VERIFIED payload itself.
        if (array_key_exists('purpose', $claims)) {
            return null;
        }

        if (!NumericDate::allInRange($claims) || !$this->applyClaimPolicy($claims, $expectedTenantId)) {
            return null;
        }

        // Rule 13: `sub` is a non-empty JSON string. Read from the payload itself, because the
        // library hands an integer above PHP_INT_MAX back as a string.
        $payload = json_decode((string) JWT::urlsafeB64Decode($parts[1]));
        if (!$payload instanceof \stdClass || !is_string($payload->sub ?? null) || $payload->sub === '') {
            return null;
        }

        // Rule 14 (contract 1.75): a `permissions` member, whatever its value, marks a UMA
        // permission token, which is not a sign-in.
        if (
            array_key_exists('permissions', $claims)
            && (!$this->acceptPermissionTokens || IdentityClaims::parsePermissions($claims['permissions']) === null)
        ) {
            return null;
        }

        // Rule 9 (contract 1.51): a token carrying `cnf` is not a bearer token and MUST
        // NOT be accepted without evidence satisfying it. `verify()` calls this with
        // PresentedProofs::none(), so an unbound token still passes (the first row of
        // the rule-9 table) while a bound one is refused here for want of evidence.
        if (!self::verifyTokenBinding($claims, $proofs)) {
            return null;
        }

        // CONTRACT.md §10.4 (contract 1.44) — LAST, and only after every §10.1 rule has
        // already decided to accept. The feed "only ever rejects" (rule 4), so running it
        // here rather than earlier is what makes that true: a token that fails a §10.1
        // rule is rejected whatever the feed says, and the feed is not consulted — nor
        // fetched — for it at all.
        //
        // This sits here and NOT in verifyIdTokenSignature(), so the §12.4 ID-token path
        // cannot reach it: an ID token carries no AXIAM session and has no `sid` to match.
        if ($this->revocationFeed !== null) {
            $sid = $claims['sid'] ?? null;

            // Rule 6: a token with no `sid` — client credentials, an RPT, a token
            // exchange — is never matched. Hashing `jti` instead would match nothing
            // while looking like it worked.
            if ($this->revocationFeed->isRevoked(is_string($sid) ? $sid : null)) {
                return null;
            }
        }

        return $claims;
    }

    /**
     * Applies CONTRACT.md §10.1 rules 2–6 to already signature-verified claims (rule 1
     * is the alg pin, enforced before any key lookup; rule 7's leeway is applied inside
     * this method and around the decode above).
     *
     * Every rule fails closed. A required claim that is absent, unparseable, or of the
     * wrong JSON type is a rejection; "the claim was missing so there was nothing to
     * check" is never treated as success. That conflation is precisely the `SEC-080`
     * defect this method exists to prevent — and it is why rules 2 and 3 are re-checked
     * here rather than left to `JWT::decode()`, whose own `exp` gate is conditional on
     * the claim being PRESENT.
     *
     * @param array<string,mixed> $claims
     *
     * @return bool True to accept; false to REJECT.
     */
    private function applyClaimPolicy(array $claims, string $expectedTenantId): bool
    {
        // Rule 4 — tenant_id: REQUIRED and asserted. The JWKS is organization-wide, not
        // tenant-scoped (Pitfall 3), so signature validity alone does NOT imply tenant
        // authorization. Checked strictly AFTER signature verification succeeds. The
        // empty-expectation case is already rejected by verify()'s guard clause.
        $tenantId = $claims['tenant_id'] ?? null;
        if (!is_string($tenantId) || $tenantId !== $expectedTenantId) {
            self::warnOnceIfTenantComparandLooksLikeASlug($tenantId, $expectedTenantId);

            return false;
        }

        $now = $this->wallClock !== null ? ($this->wallClock)() : time();

        // Rule 2 — exp: REQUIRED. Absent, or present but not a JSON number, is a
        // rejection. An absent exp is a permanent credential, not an absent constraint.
        $exp = self::numericDate($claims['exp'] ?? null);
        if ($exp === null || ($now - self::CLOCK_SKEW_LEEWAY_SECONDS) >= $exp) {
            return false;
        }

        // Rule 3 — nbf: honoured when present, absent is valid. Present-but-malformed is
        // still a rejection (wrong JSON type => reject), which is why "absent" and
        // "unparseable" are distinguished here rather than collapsed.
        if (array_key_exists('nbf', $claims)) {
            // Rounded up: a fraction must not make the token valid sooner.
            $nbf = self::numericDate(is_float($claims['nbf']) ? ceil($claims['nbf']) : $claims['nbf']);
            if ($nbf === null || $nbf > ($now + self::CLOCK_SKEW_LEEWAY_SECONDS)) {
                return false;
            }
        }

        // Rule 5 — iss: checked ONLY when an expected issuer was configured.
        if ($this->expectedIssuer !== null && ($claims['iss'] ?? null) !== $this->expectedIssuer) {
            return false;
        }

        // Rule 6 — aud: one of the configured audiences, unless the caller opted out. RFC
        // 7519 §4.1.3 permits a single string or an array of strings; an absent aud can
        // never contain an expectation, so it fails closed with no special case.
        if ($this->acceptAnyTenantAudience) {
            return true;
        }
        foreach ($this->audiences as $audience) {
            if (self::audienceContains($claims['aud'] ?? null, $audience)) {
                return true;
            }
        }

        return false;
    }

    /** Guards {@see self::warnOnceIfTenantComparandLooksLikeASlug()} to one emission per process. */
    private static bool $tenantComparandWarningEmitted = false;

    /**
     * Deployment-footgun diagnostic (§13.4 observation 6). AXIAM access tokens always carry
     * the tenant **UUID** in `tenant_id`, but this SDK's client is configured with a tenant
     * **slug** (`tenant_slug` is what `login()` sends). An integrator who passes that same
     * slug to a guard gets a comparand that can never match, so the guard rejects 100% of
     * traffic — fail-closed and therefore not a vulnerability, but indistinguishable at the
     * call site from "the token was bad", which is a miserable thing to debug.
     *
     * Emits a single `E_USER_WARNING` naming the actual cause. Deliberately:
     *
     *  - **once per process** — so it is a configuration diagnostic, not a log-flood sink;
     *  - **keyed on the SHAPE of the configured value**, which is operator-controlled, not
     *    on anything an attacker supplies, so it cannot be triggered on demand;
     *  - **after the rejection is already decided** — this only ever explains a failure, it
     *    never influences one. The security behaviour is byte-for-byte unchanged.
     */
    private static function warnOnceIfTenantComparandLooksLikeASlug(mixed $claimed, string $expected): void
    {
        if (self::$tenantComparandWarningEmitted) {
            return;
        }

        // Only the specific confusable case: the token names a UUID tenant and the guard was
        // configured with something that is not a UUID at all. A UUID-vs-UUID mismatch is a
        // genuine cross-tenant rejection and must stay silent.
        if (!is_string($claimed) || !self::looksLikeUuid($claimed) || self::looksLikeUuid($expected)) {
            return;
        }

        self::$tenantComparandWarningEmitted = true;
        trigger_error(
            'AXIAM: the tenant this guard was configured with ("' . $expected . '") is not a UUID, '
            . 'but access tokens carry the tenant UUID in their `tenant_id` claim, so this guard '
            . 'will reject every request. Configure the guard with the tenant UUID, not the slug. '
            . '(CONTRACT.md §10.1 rule 4; this warning is emitted once per process and does not '
            . 'affect the rejection itself.)',
            E_USER_WARNING,
        );
    }

    /**
     * CONTRACT.md §10.1 **rule 9** — enforce a token's sender constraint against the
     * certificate the caller presented on **this** connection (RFC 8705 §3 / RFC 7800,
     * contract 1.15).
     *
     * A token carrying `cnf` is **not** a bearer token. Accepting one without proving the
     * caller holds the named key converts it straight back into one, discarding the whole
     * protection the operator turned on — which is why this is a rule and not a
     * recommendation.
     *
     * The four cases:
     *
     * | token's `cnf`            | `$presentedThumbprint`   | result  |
     * |--------------------------|--------------------------|---------|
     * | absent                   | anything                 | `true`  |
     * | `x5t#S256`               | equal                    | `true`  |
     * | `x5t#S256`               | different, or `null`     | `false` |
     * | present, no `x5t#S256`   | anything                 | `false` |
     *
     * The first row is why adopting this rule breaks nothing: an **unbound** token is
     * still accepted whether or not a certificate is present. Rule 9 constrains tokens
     * that claim a constraint; it does not make certificates mandatory.
     *
     * The last row is the one that is easy to get wrong. A `cnf` naming a confirmation
     * method this SDK cannot check — a DPoP `jkt`, say — is an *unverifiable constraint*,
     * never *no constraint*. Read the other way, a sender-constrained token silently
     * degrades to a bearer token the day a newer AXIAM issues a confirmation this SDK
     * predates.
     *
     * **The thumbprint must come from the transport.** Under PHP-FPM behind an mTLS
     * terminator that is typically `$_SERVER['SSL_CLIENT_CERT']` converted to DER and
     * fingerprinted with {@see self::certificateThumbprintS256()} — and only where that
     * variable is set by a proxy **you** control. Never from a caller-settable request
     * header: a forgeable input makes the whole mechanism decorative.
     *
     * Returns `bool` rather than throwing, matching {@see self::verify()}: this class
     * never throws on attacker input.
     *
     * @param array<string,mixed> $claims             Verified claims from {@see self::verify()}.
     * @param string|null         $presentedThumbprint RFC 8705 §3.1 `x5t#S256` of the peer
     *                                                 certificate, or null if none.
     */
    public static function verifyCertificateBinding(array $claims, ?string $presentedThumbprint): bool
    {
        $cnf = $claims['cnf'] ?? null;
        if ($cnf === null) {
            // An ordinary bearer token. Accepted with or without a certificate.
            return true;
        }

        // `verify()` hands back a top-level array, but NESTED objects stay
        // `stdClass` — that is what `firebase/php-jwt` decodes JSON objects to,
        // and this class only casts the outermost level. Accepting both shapes
        // is load-bearing, not defensive: an `is_array()`-only check rejects
        // every legitimately certificate-bound token, which is the exact
        // failure mode rule 9 exists to prevent, inverted.
        if ($cnf instanceof \stdClass) {
            $cnf = (array) $cnf;
        }
        if (!is_array($cnf)) {
            return false;
        }

        $expected = $cnf['x5t#S256'] ?? null;
        if (!is_string($expected) || $expected === '') {
            // A confirmation naming a method this entry point cannot verify —
            // including a DPoP `jkt`. Fail closed; use verifyTokenBinding for DPoP.
            return false;
        }
        // A `cnf` naming BOTH methods is a CONJUNCTION (contract 1.16): this method
        // can establish one half and must not answer for the whole. Refusing here is
        // what stops "check whichever we can".
        $jkt = $cnf['jkt'] ?? null;
        if (is_string($jkt) && $jkt !== '') {
            return false;
        }
        if ($presentedThumbprint === null || $presentedThumbprint === '') {
            return false;
        }

        // Constant-time. The thumbprint is usually public — it derives from a certificate
        // sent in the clear during the handshake — so this is defence in depth. It matters
        // most for a self-signed client, where the registered thumbprint is the whole
        // credential.
        return hash_equals($expected, $presentedThumbprint);
    }

    /**
     * Compute the RFC 8705 §3.1 `x5t#S256` thumbprint of a DER client certificate:
     * base64url-encoded SHA-256, **without** padding.
     *
     * Unpadded is not a style choice — RFC 7515 §2 defines base64url in JOSE as omitting
     * `=`, and a padded value will not compare equal to what AXIAM put in the token.
     *
     * @param string $der Raw DER bytes of the peer's leaf certificate. To convert a PEM
     *                    (what `SSL_CLIENT_CERT` carries), strip the armour and
     *                    base64-decode the body.
     */
    public static function certificateThumbprintS256(string $der): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $der, true)), '+/', '-_'), '=');
    }

    /** Canonical 8-4-4-4-12 hex form; shape only, no version/variant validation. */
    private static function looksLikeUuid(string $value): bool
    {
        return preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $value) === 1;
    }

    /**
     * Reads an RFC 7519 NumericDate ("A JSON numeric value"), returning null when the
     * claim is absent, JSON null, or of any type other than a number.
     *
     * A quoted `"1700000000"` is a JSON string, not a NumericDate, and is rejected
     * rather than coerced — note that `firebase/php-jwt`'s own `is_numeric()` guard
     * would accept it.
     *
     * `json_decode()` (used by php-jwt) maps a JSON number onto a PHP int or float and
     * nothing else, so an int|float test here is exactly a "was a JSON number" test.
     */
    private static function numericDate(mixed $value): ?int
    {
        if (!is_int($value) && !is_float($value)) {
            return null;
        }
        if (is_float($value) && (is_nan($value) || is_infinite($value))) {
            return null;
        }

        // RFC 7519 permits a non-integer NumericDate; truncate toward zero, so that an
        // `exp` never gains time. `nbf` is rounded up by the caller.
        return (int) $value;
    }

    /**
     * Whether an `aud` claim contains $expected, honouring both RFC 7519 shapes (a
     * single string, or an array of strings).
     */
    private static function audienceContains(mixed $aud, string $expected): bool
    {
        if (is_string($aud)) {
            return $aud === $expected;
        }
        if (is_array($aud)) {
            foreach ($aud as $entry) {
                if (is_string($entry) && $entry === $expected) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * §12.4 rules 1–2 (CONTRACT.md, OIDC/SSO relying-party helpers) — algorithm and
     * Ed25519 signature verification for an OIDC ID token, reusing this SAME verifier's
     * key cache and single-refetch-on-unknown-`kid` behavior (§12 forbids forking the
     * JWKS verifier the §10 middleware already uses).
     *
     * Deliberately distinct from {@see self::verify()}: an ID token carries no
     * `tenant_id` claim to check (that check is specific to AXIAM's own access tokens),
     * and §12.4 requires a stable machine-readable failure reason rather than a bare
     * `null`, so this method THROWS {@see AuthError} (with `invalid_alg`, `unknown_kid`,
     * or `invalid_signature` in {@see AuthError::getReason()}) instead of returning one.
     * Issuer/audience/time/nonce (§12.4 rules 3–6) are the caller's job —
     * {@see \Axiam\Sdk\Oidc\IdTokenValidator::checkClaims()} — since they need
     * expectations (issuer, client_id, nonce) this verifier has no reason to know about.
     *
     * @return array<string,mixed> Decoded claims — signature-verified, but NOT yet
     *                              issuer/audience/time/nonce-checked.
     */
    public function verifyIdTokenSignature(string $jwt): array
    {
        if (!extension_loaded('sodium')) {
            throw new AxiamException(
                'ext-sodium is required for EdDSA JWT verification but is not loaded'
            );
        }

        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new AuthError(
                'id_token is not a well-formed JWT (expected 3 dot-separated segments)',
                reason: 'invalid_signature',
            );
        }

        $header = $this->decodeHeader($parts[0]);
        $alg = is_array($header) ? ($header['alg'] ?? null) : null;
        // §12.4 rule 1: the alg check is read from the header and enforced BEFORE any
        // key lookup — `none` is rejected by this SAME equality test as every other
        // non-EdDSA value, with no special case and no separate code path.
        if (!in_array($alg, VerificationJwk::ALGORITHMS, true)) {
            throw new AuthError(
                sprintf('expected alg "EdDSA" or "ES384", got %s', is_string($alg) ? sprintf('"%s"', $alg) : 'no alg header'),
                reason: 'invalid_alg',
            );
        }

        $kid = is_array($header) ? ($header['kid'] ?? null) : null;
        if (!is_string($kid) || $kid === '') {
            // Port brief addendum item 12: "unknown_kid also covers 'no kid header at
            // all', not just 'no matching key'" — no re-fetch is useful here (there is no
            // kid value a fresh JWKS document could possibly satisfy), so this fails
            // immediately with the same reason code.
            throw new AuthError('id_token has no kid header', reason: 'unknown_kid');
        }

        $this->ensureFresh($kid);
        $keys = $this->usableKeys();
        if (!isset($keys[$kid])) {
            throw new AuthError(
                sprintf('id_token kid "%s" is unknown, even after a JWKS refetch', $kid),
                reason: 'unknown_kid',
            );
        }

        // firebase/php-jwt's own JWT::decode() enforces exp/nbf/iat internally (via the
        // static $leeway it consults), throwing ExpiredException/BeforeValidException
        // BEFORE ever returning the claims. This method's job is ONLY §12.4 rules 1–2
        // (alg + signature) — time/issuer/audience/nonce (rules 3–6) are
        // IdTokenValidator::checkClaims()'s job, over the claims of a token that may be
        // signature-valid but time-invalid. A momentary, try/finally-scoped $leeway
        // override neutralizes firebase/php-jwt's own time gate for the duration of
        // this ONE decode call (restored immediately after, so it can never leak into
        // this class's own self::verify() call for AXIAM's own access tokens, nor into
        // any concurrent decode within the same process) so an expired-but-genuinely-
        // signed token still reaches IdTokenValidator and is correctly rejected with
        // `token_expired`, never misreported as `invalid_signature`.
        $originalLeeway = JWT::$leeway;
        JWT::$leeway = PHP_INT_MAX >> 2;
        try {
            $decoded = JWT::decode($jwt, $keys);
        } catch (\Throwable $e) {
            throw new AuthError(
                'id_token signature verification failed: ' . $e->getMessage(),
                reason: 'invalid_signature',
            );
        } finally {
            JWT::$leeway = $originalLeeway;
        }

        $claims = (array) $decoded;
        if (!NumericDate::allInRange($claims)) {
            throw new AuthError('id_token carries a time claim outside the valid range', reason: 'token_expired');
        }

        return $claims;
    }

    /**
     * §10.1 rule 10: true when the header has no `typ`, or its `typ` is `at+jwt` — compared
     * ASCII case-insensitively, with or without the `application/` prefix (RFC 7515 §4.1.9),
     * exactly as the server compares it. A `typ` that is not a string is refused.
     *
     * @param array<string,mixed> $header
     */
    private static function isAccessTokenTyp(array $header): bool
    {
        if (!array_key_exists('typ', $header)) {
            return true;
        }
        $typ = $header['typ'];
        if (!is_string($typ)) {
            return false;
        }
        $typ = strtolower($typ);
        if (str_starts_with($typ, 'application/')) {
            $typ = substr($typ, strlen('application/'));
        }

        return $typ === 'at+jwt';
    }

    /** @return array<string,mixed>|null */
    private function decodeHeader(string $headerSegment): ?array
    {
        $decoded = base64_decode(strtr($headerSegment, '-_', '+/'), true);
        if ($decoded === false) {
            return null;
        }

        try {
            $header = json_decode($decoded, true, flags: JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        return is_array($header) ? $header : null;
    }

    /**
     * The keys that may verify a token now: the held set while it is within TTL + 300 s of the last
     * successful fetch, none after (CONTRACT.md §12.4 rule 2, "Stale-if-error, bounded"). Held keys
     * are never used past the bound, whatever the cause and however many attempts failed.
     *
     * @return array<string,\Firebase\JWT\Key>
     */
    private function usableKeys(): array
    {
        if ($this->keysByKid === null) {
            return [];
        }
        $age = ($this->clock)() - $this->fetchedAt;
        if ($age < 0 || $age > $this->ttl + self::STALE_WINDOW_SECONDS) {
            return []; // a clock that moved backwards is never "fresh"
        }

        return $this->keysByKid;
    }

    /**
     * Synchronous entry point used by {@see verify()} — waits on the same
     * in-flight guard {@see ensureFreshAsync()} builds, so a burst of
     * synchronous `verify()` calls sharing one event loop (e.g. Guzzle's
     * curl-multi-driven `wait()`) still only ever resolves ONE underlying
     * fetch (D-09).
     */
    private function ensureFresh(string $unknownKid): void
    {
        $this->ensureFreshAsync($unknownKid)->wait();
    }

    /** Starts the cooldown after a failed fetch, and leaves a trace that names no token. */
    private function refreshFailed(): void
    {
        $this->lastFailedRefreshAt = ($this->clock)();
        $this->logger->warning('axiam_sdk: could not fetch the JWKS signing keys');
    }

    /**
     * Async in-flight guard (D-08): if the cache is already fresh, returns an
     * already-resolved promise with no HTTP call at all. If a fetch triggered
     * by a concurrent caller is already underway, returns that SAME promise
     * instead of issuing a second discovery+JWKS request. Otherwise starts
     * exactly one new fetch and stores it as the shared in-flight promise
     * until it settles.
     *
     * Exercised directly (bypassing `verify()`/`wait()`) by
     * {@see JwksSingleFlightTest} via `sendAsync`-style concurrency to prove
     * the guard is meaningful under Guzzle's async interface (RESEARCH
     * Pitfall 6) — never touches `firebase/php-jwt`'s verification call.
     */
    private function ensureFreshAsync(string $unknownKid): PromiseInterface
    {
        $now = ($this->clock)();
        $expired = ($now - $this->fetchedAt) > $this->ttl || $now < $this->fetchedAt;
        $unknown = !isset($this->keysByKid[$unknownKid]);
        $cacheFresh = $this->keysByKid !== null && !$expired;
        if ($cacheFresh && !$unknown) {
            return Create::promiseFor(null);
        }

        if ($this->inFlightFetch !== null) {
            // A fetch triggered by a concurrent caller is already underway —
            // join it instead of issuing a new discovery+JWKS request.
            return $this->inFlightFetch;
        }

        // A clock stepped back (negative age) makes a refresh due once: the window it would hit
        // started "in the future" of this clock and must not keep a healthy endpoint from being asked.
        $stepBack = $this->keysByKid !== null && $now < $this->fetchedAt;
        $bypassWindow = false;
        if ($stepBack && !$this->stepBackRefreshed) {
            $bypassWindow = true;
            $this->stepBackRefreshed = true;
        } elseif (!$stepBack) {
            $this->stepBackRefreshed = false;
        }

        if (!$bypassWindow && !$cacheFresh && $this->keysByKid !== null && self::inWindow($this->lastFetchAttemptAt, $now)) {
            // Every TTL-driven refresh, successful or not, respects the window: a `max-age=0` or a
            // configured TTL under 60 s is not one fetch per verification. The held set verifies.
            return Create::promiseFor(null);
        }

        if (!$bypassWindow && !$cacheFresh && self::inWindow($this->lastFailedRefreshAt, $now)) {
            // A refresh that failed (a failed first fetch included) counts toward the window: a
            // failing endpoint costs one fetch per window, not one per token. The held keys keep verifying (usableKeys()) until the
            // stale bound.
            return Create::promiseFor(null);
        }

        if ($cacheFresh) {
            // C5 / §12.4 rule 2: an unknown `kid` against an otherwise fresh cache may cost
            // at most ONE re-fetch per cooldown window. Inside the window the token is
            // rejected from the cache with no network I/O, so a caller who invents a `kid`
            // per request cannot turn each forged token into outbound requests. The window
            // is anchored on the last re-fetch an unknown `kid` CAUSED, so a rotated key is
            // picked up as soon as the window has passed.
            if (self::inWindow($this->lastUnknownKidRefetchAt, $now)) {
                return Create::promiseFor(null);
            }
            $this->lastUnknownKidRefetchAt = $now;
        }

        $this->lastFetchAttemptAt = $now;
        $this->fetchDeadline = microtime(true) + self::FETCH_TIMEOUT_SECONDS;
        $fetch = $this->resolveJwksUriAsync()
            ->then(function (string $jwksUri): PromiseInterface {
                // A conditional request when a set is held (its ETag, which the server sends): a 304
                // re-confirms it and moves the anchor.
                $remaining = $this->fetchDeadline - microtime(true);
                if ($remaining <= 0.0) {
                    // Discovery spent the whole deadline: no second connection.
                    return Create::rejectionFor(new \RuntimeException('JWKS fetch deadline exceeded'));
                }
                $options = $this->requestOptions($remaining);
                if ($this->keysByKid !== null && $this->etag !== null) {
                    $options['headers'] = ['If-None-Match' => $this->etag];
                }

                return $this->http->requestAsync('GET', $jwksUri, $options);
            })
            ->then(function (ResponseInterface $response): void {
                if (!$this->adopt($response)) {
                    $this->refreshFailed();
                }
            })
            ->otherwise(function (\Throwable $e): void {
                // Transport failure, or a body/key-parse failure — the held set (if any) is left
                // untouched, the anchor does not move, and verify() fails closed on a still-unknown
                // kid or once the stale bound passes.
                $this->refreshFailed();
            });

        // Reset the guard once settled so the NEXT cache-miss burst starts a
        // fresh single-flight fetch rather than replaying this one forever.
        $this->inFlightFetch = $fetch->then(function (): void {
            // The upstream chain resolves to void, so there is no value to
            // propagate — just clear the single-flight guard. (Returning the
            // void $value tripped PHPStan's return.void under the promises v2
            // typing pulled in by guzzle ^8.0.)
            $this->inFlightFetch = null;
        });

        return $this->inFlightFetch;
    }

    /**
     * The per-request options of a JWKS or discovery fetch: a total timeout (the smaller of the
     * fetch deadline's remainder and 10 s), a connect timeout, and NO redirect following — a 3xx
     * would otherwise carry the request past the same-origin check on `jwks_uri` (https to http
     * included). The HTTP client used here adds no retry, so one window costs one attempt.
     *
     * @return array<string,mixed>
     */
    private function requestOptions(float $remaining): array
    {
        return [
            'timeout' => max(0.001, min((float) self::FETCH_TIMEOUT_SECONDS, $remaining)),
            'connect_timeout' => self::CONNECT_TIMEOUT_SECONDS,
            'allow_redirects' => false,
            // A client-level `stream => true` default would route to the StreamHandler, which cannot
            // bound the header phase.
            'stream' => false,
        ];
    }

    /**
     * The `timeout` option is a TOTAL deadline only under the cURL handler. Under Guzzle's
     * StreamHandler it is the http wrapper's idle timeout and is checked after the headers, so a
     * host that drips header bytes holds a synchronous `verify()` indefinitely. A client built on a
     * StreamHandler (the default one when ext-curl is absent) is therefore refused here, at
     * construction, rather than allowed to hang a request later.
     *
     * @throws AxiamException
     */
    private static function requireDeadlineCapableTransport(ClientInterface $http): void
    {
        $base = method_exists($http, 'getConfig') ? $http->getConfig('handler') : null;
        if ($base instanceof \GuzzleHttp\HandlerStack) {
            try {
                $base = (new \ReflectionProperty($base, 'handler'))->getValue($base);
            } catch (\ReflectionException) {
                $base = null;
            }
        }
        // A closure (or other callable) that wraps a StreamHandler cannot be detected. When the base
        // handler is not recognisably cURL-based either, cURL's own presence is the only signal left.
        $recognised = $base instanceof \GuzzleHttp\Handler\CurlHandler
            || $base instanceof \GuzzleHttp\Handler\CurlMultiHandler;
        if ($base instanceof \GuzzleHttp\Handler\StreamHandler
            || (!$recognised && !function_exists('curl_multi_exec'))) {
            throw new AxiamException(
                'JwksVerifier needs the cURL HTTP handler (ext-curl): the PHP stream handler cannot bound '
                . 'a header-dripping JWKS host with a total deadline (CONTRACT.md §12.4 rule 2)'
            );
        }
    }

    /**
     * True when a window started at `$start` is still running at `$now`. A start more than one
     * window in the FUTURE means the wall clock stepped back: that window is over.
     */
    private static function inWindow(int $start, int $now): bool
    {
        return $start !== 0
            && $start <= $now + self::UNKNOWN_KID_REFETCH_COOLDOWN_SECONDS
            && ($now - $start) < self::UNKNOWN_KID_REFETCH_COOLDOWN_SECONDS;
    }

    /**
     * Adopts a JWKS response when it is a SUCCESSFUL fetch (CONTRACT.md §12.4 rule 2): a `200`
     * whose body is a JWKS document with at least one key replaces the held set; a `304` to a
     * conditional request re-confirms it. Either moves the anchor and re-reads the lifetime from
     * `Cache-Control: max-age` (clamped to 300 s). Anything else — another status, a body that is
     * not a JWKS document, an EMPTY key set — is a failure, and changes nothing.
     */
    private function adopt(ResponseInterface $response): bool
    {
        $status = $response->getStatusCode();
        if ($status === 304) {
            if ($this->keysByKid === null || $this->etag === null) {
                return false; // not an answer to a conditional request
            }
            $this->confirm($response);

            return true;
        }
        if ($status !== 200) {
            return false;
        }

        $jwksJson = json_decode((string) $response->getBody(), true);
        if (!is_array($jwksJson) || !is_array($jwksJson['keys'] ?? null)
            || !array_is_list($jwksJson['keys'])) {
            return false; // `keys` must be a JSON array
        }
        // "A JWKS document holding at least one key": at least one entry is a JWK object with a
        // string `kty`, even if this SDK cannot use it. Entries are parsed one by one, so an unusable
        // one (an RSA key without `alg`, say) is skipped rather than refusing the set.
        $holdsAKey = false;
        $keys = [];
        foreach ($jwksJson['keys'] as $entry) {
            if (!is_array($entry) || !is_string($entry['kty'] ?? null)) {
                continue;
            }
            $holdsAKey = true;
            // §10.1 rule 12: a key is chosen by `kid`; one without it can never be selected.
            $algorithm = VerificationJwk::algorithmOf($entry);
            if (!is_string($entry['kid'] ?? null) || $entry['kid'] === '' || $algorithm === null) {
                continue;
            }
            try {
                // `+=`: the FIRST entry for a duplicate `kid` wins.
                $key = JWK::parseKey($entry, $algorithm);
                if ($key !== null) {
                    $keys += [$entry['kid'] => $key];
                }
            } catch (\Throwable) {
                // unusable here: skipped
            }
        }
        if (!$holdsAKey) {
            return false;
        }

        $this->keysByKid = $keys;
        $etag = $response->getHeaderLine('ETag');
        $this->etag = self::usableEtag($etag) ? $etag : null;
        $this->confirm($response);

        return true;
    }

    /** An ETag that is safe to echo as `If-None-Match`: at most 256 bytes of printable ASCII (0x21-0x7E). */
    private static function usableEtag(string $etag): bool
    {
        return $etag !== '' && strlen($etag) <= 256 && preg_match('/^[\x21-\x7e]+$/D', $etag) === 1;
    }

    /** Moves the anchor to now and takes the lifetime from the response (clamped, default the configured TTL). */
    private function confirm(ResponseInterface $response): void
    {
        $this->fetchedAt = ($this->clock)();
        $this->lastFailedRefreshAt = 0;
        $this->stepBackRefreshed = false; // the next backward step gets its own refresh
        // A CONFIGURED TTL wins (clamped to 300 s); an advertised max-age is used only when none is set.
        $ttl = max(0, min(self::MAX_TTL_SECONDS, $this->cacheTtlSeconds ?? self::MAX_TTL_SECONDS));
        if ($this->cacheTtlSeconds === null && preg_match('/(?:^|[\s,])max-age\s*=\s*"?(\d{1,10})"?/i', $response->getHeaderLine('Cache-Control'), $m) === 1) {
            $ttl = min(self::MAX_TTL_SECONDS, (int) $m[1]);
        }
        $this->ttl = $ttl;
    }

    /**
     * Resolve `jwks_uri` via OIDC discovery (cheap, avoids a second hardcoded path constant
     * drifting from the server's actual configuration), falling back to the conventional
     * `/oauth2/jwks` path on any discovery failure.
     *
     * The answer is CACHED (C5) for as long as the key cache itself lives: a re-fetch then
     * costs one request, not two. What is cached is any ANSWER discovery gave (a response that
     * resolved): a usable `jwks_uri`, or — when the answer's body is not an object, has no
     * `jwks_uri`, or names one that is not same-origin https — the conventional `/oauth2/jwks`
     * fallback it resolves to, for the key cache's life. A TRANSPORT failure (the promise is
     * rejected: a network error, or a 4xx/5xx under Guzzle's `http_errors`) yields the fallback
     * for THIS fetch only and is retried on the next, so a transient outage is not pinned for a
     * whole TTL.
     */
    private function resolveJwksUriAsync(): PromiseInterface
    {
        if ($this->resolvedJwksUri !== null
            && (($this->clock)() - $this->resolvedJwksUriAt) >= 0
            && (($this->clock)() - $this->resolvedJwksUriAt) <= max($this->ttl, self::UNKNOWN_KID_REFETCH_COOLDOWN_SECONDS)
        ) {
            return Create::promiseFor($this->resolvedJwksUri);
        }

        return $this->http->requestAsync('GET', '/.well-known/openid-configuration', $this->requestOptions(self::FETCH_TIMEOUT_SECONDS))
            ->then(function (ResponseInterface $response): string {
                $discovery = json_decode((string) $response->getBody(), true);
                $uri = $this->baseUrl . '/oauth2/jwks';
                if (is_array($discovery)
                    && is_string($discovery['jwks_uri'] ?? null)
                    && $discovery['jwks_uri'] !== ''
                    && $this->isSameOriginHttps($discovery['jwks_uri'])
                ) {
                    $uri = $discovery['jwks_uri'];
                }
                $this->resolvedJwksUri = $uri;
                $this->resolvedJwksUriAt = ($this->clock)();

                return $uri;
            })
            ->otherwise(fn (): string => $this->baseUrl . '/oauth2/jwks');
    }

    /**
     * Anti-key-substitution / anti-SSRF guard (SDK-19): the discovery document
     * is fetched over the network and its `jwks_uri` is fetched next, then its
     * keys are trusted to verify EdDSA signatures. If the discovery response is
     * attacker-influenced, an unvalidated `jwks_uri` would let an attacker point
     * key resolution at a host of their choosing (substituting their own signing
     * keys) or coerce the client into fetching an arbitrary internal URL (SSRF).
     *
     * We therefore only honour a discovered `jwks_uri` that is same-origin with
     * the configured `baseUrl`: it MUST be an absolute `https` URL whose host
     * (case-insensitive) and port match `baseUrl`'s. Anything else — a relative
     * path, a plaintext `http` URL, or an off-host absolute URL — is rejected by
     * the caller, which falls back to the conventional `{baseUrl}/oauth2/jwks`
     * (the path every sibling SDK hardcodes). This keeps key resolution pinned
     * to the trusted origin regardless of what discovery returns.
     */
    private function isSameOriginHttps(string $candidate): bool
    {
        $candidateParts = parse_url($candidate);
        $baseParts = parse_url($this->baseUrl);
        if (!is_array($candidateParts) || !is_array($baseParts)) {
            return false;
        }

        // Require an absolute https URL — a relative path (no scheme/host) or a
        // plaintext http URL never qualifies. Scheme comparison is
        // case-insensitive per RFC 3986 (`HTTPS` == `https`).
        $candidateScheme = $candidateParts['scheme'] ?? null;
        if (!is_string($candidateScheme) || strcasecmp($candidateScheme, 'https') !== 0) {
            return false;
        }

        $candidateHost = $candidateParts['host'] ?? null;
        $baseHost = $baseParts['host'] ?? null;
        if (!is_string($candidateHost) || !is_string($baseHost) || $baseHost === '') {
            return false;
        }

        // Same host (case-insensitive, mirroring SessionState::isBaseHost in the
        // sibling SDKs) AND same effective port — together with the https scheme
        // check above this is a same-origin comparison.
        if (strcasecmp($candidateHost, $baseHost) !== 0) {
            return false;
        }

        return ($candidateParts['port'] ?? null) === ($baseParts['port'] ?? null);
    }

    /**
     * CONTRACT.md §10.1 **rule 9** in full — enforce a token's sender constraint
     * against **every** proof the caller presented (contract 1.16).
     *
     * This is the complete rule, and the one to use unless your transport genuinely
     * cannot produce a DPoP thumbprint.
     *
     * The ten cases:
     *
     * ```
     * token's cnf             certificate     DPoP        result
     * absent                  anything        anything    true
     * x5t#S256                equal           ignored     true
     * x5t#S256                different       ignored     false
     * x5t#S256                null            ignored     false
     * jkt                     ignored         equal       true
     * jkt                     ignored         different   false
     * jkt                     ignored         null        false
     * both                    equal           equal       true
     * both                    wrong/missing   —           false
     * present, names neither  anything        anything    false
     * ```
     *
     * Two rows carry the weight. **Both named is a conjunction**: an operator who
     * turned on two constraints asked for two, and satisfying the more convenient one
     * is not compliance. **Names neither is a refusal**: a confirmation this SDK
     * cannot interpret is an unverifiable constraint, and reading it as
     * "unconstrained" is the exact downgrade rule 9 exists to prevent. That includes
     * an *empty* `cnf`, which is also how proto3 delivers an empty `CnfClaim` over
     * gRPC (§10.3 rule 3).
     *
     * @param array<string,mixed> $claims Verified claims from {@see self::verify()}.
     * @param PresentedProofs     $proofs What the caller proved on this connection
     *   and request.
     *
     * @return bool `true` when the token may be accepted, `false` on any rejecting row.
     */
    public static function verifyTokenBinding(array $claims, PresentedProofs $proofs): bool
    {
        // The fast path, and the common one. First on purpose: an unbound token is
        // accepted with no proofs at all, which is what keeps existing deployments
        // working when a guard adopts this rule.
        $cnf = $claims['cnf'] ?? null;
        if ($cnf === null) {
            return true;
        }

        // `verify()` hands back a top-level array, but NESTED objects stay stdClass —
        // that is what firebase/php-jwt decodes JSON objects to. Accepting both shapes
        // is load-bearing, not defensive: an is_array()-only check would reject every
        // legitimately bound token, which is rule 9's failure mode inverted.
        if ($cnf instanceof \stdClass) {
            $cnf = (array) $cnf;
        }
        if (!is_array($cnf)) {
            return false;
        }

        $expectedCert = $cnf['x5t#S256'] ?? null;
        $expectedCert = is_string($expectedCert) && $expectedCert !== '' ? $expectedCert : null;
        $expectedJkt = $cnf['jkt'] ?? null;
        $expectedJkt = is_string($expectedJkt) && $expectedJkt !== '' ? $expectedJkt : null;

        if ($expectedCert === null && $expectedJkt === null) {
            return false;
        }

        // Each arm that applies must pass. Two independent checks rather than a branch
        // on the pair, precisely so "both named" needs no case of its own — it is
        // simply where both run.
        if ($expectedCert !== null) {
            $presented = $proofs->certificateThumbprint;
            if ($presented === null || $presented === '') {
                return false;
            }
            if (!hash_equals($expectedCert, $presented)) {
                return false;
            }
        }

        if ($expectedJkt !== null) {
            $presented = $proofs->dpopThumbprint;
            if ($presented === null || $presented === '') {
                return false;
            }
            if (!hash_equals($expectedJkt, $presented)) {
                return false;
            }
        }

        return true;
    }

}
