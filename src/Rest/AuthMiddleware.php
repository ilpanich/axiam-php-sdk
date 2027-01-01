<?php

declare(strict_types=1);

namespace Axiam\Sdk\Rest;

use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Session;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Uri;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\UriInterface;

/**
 * `HandlerStack` middleware: injects `Authorization` (current access token) and
 * `X-Tenant-ID` on EVERY outgoing request, `X-Axiam-Tenant` (CONTRACT.md §5.2 rule 1,
 * contract 1.51) on every request while an acting tenant is set, and `X-CSRF-Token`
 * (captured from a prior response, {@see Session::csrfToken()}) on state-changing
 * requests (CONTRACT.md §3 non-browser CSRF, §5 tenant context contract).
 *
 * Pushed on the `HandlerStack` AFTER {@see RefreshMiddleware} (`AxiamClient` builds
 * `$authzStack` that way). `HandlerStack` runs the first pushed middleware first on a request,
 * so Guzzle's own middleware (cookies included) run first, then `RefreshMiddleware`, then this
 * one, then the base handler. The replay {@see RefreshMiddleware} issues after a single-flight
 * refresh goes through the handler it wraps, which is this middleware, so a retried request is
 * re-decorated with the FRESH access token / CSRF value picked up from the shared
 * {@see Session} — never the stale headers from the original 401'd attempt
 * (tests/Contract164/RetriedRequestHeadersTest.php).
 *
 * CONTRACT.md §12.1 note 3 / §12.3 rule 2: a request to `/oauth2/*` never gets the
 * `Authorization` header, regardless of whether {@see Session::accessToken()} is
 * currently returning a cookie-sourced session token or a
 * `login_client_credentials`-adopted one (§12.1's opt-in credential-adoption MAY) —
 * those endpoints authenticate the CLIENT through the form body
 * (`client_secret_post`, never `Authorization: Basic` or `Bearer`).
 */
final class AuthMiddleware
{
    /** @var list<string> HTTP methods §3 requires the CSRF header on. */
    private const STATE_CHANGING_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    /**
     * Per-request Guzzle option naming a bearer credential that is **not** the session's
     * (CONTRACT.md §20.2 rule 1: the UMA Protection API carries a PAT).
     *
     * It exists because this middleware overwrites `Authorization` unconditionally — it
     * has to, so a request retried after a single-flight refresh is re-decorated with the
     * fresh token rather than the stale one it already carries. A caller therefore cannot
     * express "use *this* credential" by setting the header; it would be silently
     * replaced by the session token, which is exactly the fallback §20.2 rule 1 forbids.
     * When this option is present the session token is never consulted.
     */
    public const CREDENTIAL_OVERRIDE_OPTION = 'axiam_credential_override';

    /**
     * Per-request Guzzle option (bool) that suppresses `Authorization` and `X-CSRF-Token`
     * entirely, regardless of what {@see Session::accessToken()}/{@see Session::csrfToken()}
     * currently hold. Set by {@see \Axiam\Sdk\AxiamClient::postWithoutSessionCredentials()},
     * which the §24.1 `setup/register/*` pair uses (CONTRACT.md §24.1/§25.2, contract 1.45):
     * a setup token travels in the body as the ONLY credential those two calls accept, and an
     * SDK MUST NOT attach the session's on top of it — even when one happens to be configured.
     *
     * `X-Tenant-ID` is unaffected — it is routing context, not a credential (§5 rule 2), and
     * a request carrying this option still carries it.
     */
    public const NO_SESSION_CREDENTIALS_OPTION = 'axiam_no_session_credentials';

    /** @param Session $session Session supplying the tenant, bearer token and CSRF token. */
    public function __construct(private readonly Session $session)
    {
    }

    /**
     * Wraps the next Guzzle handler, decorating same-origin requests with the tenant header,
     * bearer token and — on state-changing methods (§3) — the `X-CSRF-Token` header.
     *
     * Cross-host requests (and cross-host redirects) are deliberately left undecorated so the
     * credentials never leak to a third-party URL.
     *
     * @param callable $handler Next handler in the Guzzle stack.
     *
     * @return callable Decorated handler.
     */
    public function __invoke(callable $handler): callable
    {
        $base = new Uri($this->session->baseUrl());
        // C163-19: a base URL may carry a path prefix (`https://gw.example/axiam`), under which
        // the OAuth2 endpoints live at `<prefix>/oauth2/*`; anchor the match to that prefix.
        $basePath = parse_url($this->session->baseUrl(), PHP_URL_PATH);
        $oauth2Prefix = rtrim(\is_string($basePath) ? $basePath : '', '/') . '/oauth2/';

        return function (RequestInterface $request, array $options) use ($handler, $base, $oauth2Prefix) {
            // Host-isolation (3A, defense in depth): only same-origin requests
            // are decorated, so the tenant id, bearer token, and CSRF token
            // never leak to an absolute third-party URL or a followed cross-host
            // redirect. A request whose host differs from our base origin is
            // forwarded untouched. Mirrors the Python SDK's _prepare_request guard.
            // Scheme, host and port: another port is another service.
            $uri = $request->getUri();
            // A base URL on `http:80` also owns `https:443` of its host: the one redirect off
            // the origin that a read follows (§12.1 rule 3).
            $upgraded = self::origin($base) === 'http://' . strtolower($base->getHost()) . ':80'
                && self::origin($uri) === 'https://' . strtolower($base->getHost()) . ':443';
            if ($uri->getHost() !== '' && self::origin($uri) !== self::origin($base) && !$upgraded) {
                return $handler($request, $options);
            }

            $request = $request->withHeader('X-Tenant-ID', $this->session->tenant());

            // CONTRACT.md §5.2 rule 1 (contract 1.51): sent ONLY while an acting tenant
            // is set — a client that never called actingTenant() sends byte-for-byte
            // what it sent before 1.51. Distinct from X-Tenant-ID above, which the
            // server does not read as a tenant switch (§5's own callout).
            $actingTenant = $this->session->actingTenant();
            if ($actingTenant !== null) {
                $request = $request->withHeader('X-Axiam-Tenant', $actingTenant);
            }

            $noSessionCredentials = ($options[self::NO_SESSION_CREDENTIALS_OPTION] ?? false) === true;

            // CONTRACT.md §12.1 note 3 / §12.3 rule 2: never attach a bearer credential
            // (cookie-sourced OR client-credentials-adopted) to an /oauth2/* request.
            // The base prefix OR a root `/oauth2/`: a discovery document or a prefix-stripping proxy
            // may name the endpoint at the root of a prefixed host, and that URL must not carry the
            // session either (C164-24). Federation routes (`/api/v1/auth/federation/...`) match neither.
            $path = $request->getUri()->getPath();
            $isOAuth2Path = str_starts_with($path, $oauth2Prefix) || str_starts_with($path, '/oauth2/');

            // §9 rule 8: after a logout an authenticated call fails without being sent.
            if (
                !$noSessionCredentials
                && str_contains($path, '/api/v1/')
                && !str_contains($path, '/api/v1/auth/')
                && $this->session->isSignedOut()
            ) {
                return Create::rejectionFor(new AuthError('logged out: sign in again before this call'));
            }

            // §20.2 rule 1: a caller's own credential (the PAT) is the only one on its request.
            $override = $options[self::CREDENTIAL_OVERRIDE_OPTION] ?? null;
            if (\is_string($override)) {
                if ($override === '') {
                    return Create::rejectionFor(new AuthError('the credential of this call is empty; not sent'));
                }
                $options['cookies'] = false;

                return $handler(
                    $request->withoutHeader('Cookie')->withoutHeader('X-CSRF-Token')
                        ->withHeader('Authorization', 'Bearer ' . $override),
                    $options,
                );
            }
            $accessToken = match (true) {
                $isOAuth2Path, $noSessionCredentials => null,
                default => $this->session->accessToken(),
            };
            // A discovery document is public: no bearer goes to it.
            if ($accessToken !== null && !str_contains($path, '/.well-known/')) {
                $request = $request->withHeader('Authorization', 'Bearer ' . $accessToken);
            }

            // CONTRACT.md §6.1 rule 11 / §12.1 rule 3 (contract 1.63): no `axiam_*` session
            // cookie and no `X-CSRF-Token` on any /oauth2/* request. Guzzle's cookie middleware
            // runs BEFORE this one (the first pushed runs first), so the jar's `Cookie` header is
            // already on the request and is removed here; `cookies => false` only reaches the
            // middleware inside this one. A `Set-Cookie` on the response is still extracted into
            // the jar by that outer middleware: this rule is about what is SENT.
            if ($isOAuth2Path) {
                $options['cookies'] = false;
                $request = $request->withoutHeader('Cookie')->withoutHeader('X-CSRF-Token');
            }

            if (!$isOAuth2Path && !$noSessionCredentials && \in_array(strtoupper($request->getMethod()), self::STATE_CHANGING_METHODS, true)) {
                $csrfToken = $this->session->csrfToken();
                if ($csrfToken !== null) {
                    $request = $request->withHeader('X-CSRF-Token', $csrfToken);
                }
            }

            return $handler($request, $options);
        };
    }

    /** `scheme://host:port`, lowercase, with the scheme's default port filled in. */
    private static function origin(UriInterface $uri): string
    {
        $scheme = strtolower($uri->getScheme());

        return $scheme . '://' . strtolower($uri->getHost()) . ':' . ($uri->getPort() ?? ($scheme === 'https' ? 443 : 80));
    }
}
