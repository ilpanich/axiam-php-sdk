<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Session;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Cookie\CookieJarInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * One sign-in in progress (CONTRACT.md §9 rule 10). What its requests receive is held here and
 * reaches the session only in {@see self::adopt()}, in one step, and only if no logout, close or
 * later sign-in happened meanwhile.
 *
 * @internal
 */
final class SignIn
{
    private readonly CookieJar $received;

    /**
     * @param Session $session The session being signed in to.
     * @param int     $number  Order of this sign-in's start.
     * @param int     $ended   How many logouts and closes preceded it.
     */
    public function __construct(
        private readonly Session $session,
        public readonly int $number,
        public readonly int $ended,
    ) {
        $this->received = new CookieJar();
    }

    /**
     * Options for a request of this sign-in: the session's cookies (or none) are sent, what
     * comes back is kept aside, and the request has a total deadline.
     *
     * @return array<string,mixed>
     */
    public function options(bool $sendSessionCookies = true): array
    {
        return [
            'cookies' => $this->jar($sendSessionCookies),
            'timeout' => Session::AUTH_TIMEOUT_SECONDS,
        ];
    }

    private function jar(bool $sendSessionCookies): CookieJarInterface
    {
        return new BoundCookieJar(
            $sendSessionCookies ? $this->session->cookieJar() : new CookieJar(),
            $this->received,
            static fn (): bool => true,
        );
    }

    /**
     * Fails if this sign-in may no longer complete.
     *
     * @throws \Axiam\Sdk\Core\AuthError
     */
    public function assertCurrent(): void
    {
        $this->session->assertCurrent($this);
    }

    /**
     * Makes the answer's cookies and CSRF token the session.
     *
     * @throws \Axiam\Sdk\Core\AuthError
     */
    public function adopt(ResponseInterface $response): void
    {
        $this->session->adoptSession($this, $this->received, $response->getHeaderLine('X-CSRF-Token'));
    }

    /**
     * Makes a bearer token the session's credential.
     *
     * @param bool $dropCookies Ignored: the cookie session is always dropped. Kept for compatibility.
     * @param bool $namesSession Whether the token has a session of its own for `logout` to end.
     *
     * @throws \Axiam\Sdk\Core\AuthError
     */
    public function adoptBearer(Sensitive $accessToken, bool $dropCookies = false, bool $namesSession = false): void
    {
        $this->session->adoptBearer($this, $accessToken, $dropCookies, $namesSession);
    }
}
