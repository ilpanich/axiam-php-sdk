<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

use GuzzleHttp\Cookie\CookieJar;

/**
 * The credentials a `logout` took out of the client before it sent anything (CONTRACT.md §9
 * rule 9). Nothing done with them is written back.
 *
 * @internal
 */
final class DetachedSession
{
    /**
     * @param CookieJar          $cookies     A copy of the session's cookies.
     * @param string|null        $accessToken The access token, expired or not.
     * @param bool               $usable      Whether that token can still be presented.
     * @param string|null        $csrfToken   The CSRF token.
     * @param RefreshFlight|null $inFlight    A refresh already on the wire.
     * @param bool               $nothingToEnd The credential has no session of its own at the
     *                                        server: nothing is sent for it.
     */
    public function __construct(
        public readonly CookieJar $cookies,
        public ?string $accessToken,
        public bool $usable,
        public ?string $csrfToken,
        public readonly ?RefreshFlight $inFlight,
        public readonly bool $nothingToEnd = false,
    ) {
    }

    /** Whether a refresh cookie is held. */
    public function canRefresh(): bool
    {
        foreach ($this->cookies as $cookie) {
            if ($cookie->getName() === 'axiam_refresh') {
                return true;
            }
        }

        return false;
    }
}
