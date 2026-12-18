<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

/**
 * Internal: the framework-neutral half of "where does this request's credential come
 * from" shared by the Laravel and Symfony bridges.
 *
 * CONTRACT.md §3: the credential is read from the `Authorization: Bearer` header first,
 * falling back to the `axiam_access` cookie ONLY when no `Authorization` header is
 * present at all (a present-but-malformed header is a rejection, never a fall-through).
 * Each bridge reads the two raw values off its own request type and hands them here.
 *
 * @internal
 */
final class CredentialExtractor
{
    /** The cookie a browser session presents its access token in. */
    public const ACCESS_COOKIE_NAME = 'axiam_access';

    /**
     * @param string $authorizationHeader The raw `Authorization` header value, `''` when absent.
     * @param mixed  $accessCookie        The raw `axiam_access` cookie value (anything the
     *                                    framework hands back), `null` when absent.
     *
     * @return array{token: string, fromCookie: bool}|null `fromCookie` tells the caller
     *         whether the CSRF double-submit check applies (a Bearer credential never needs it).
     */
    public static function extract(string $authorizationHeader, mixed $accessCookie): ?array
    {
        if ($authorizationHeader !== '') {
            [$scheme, $credentials] = array_pad(explode(' ', $authorizationHeader, 2), 2, '');
            if (strtolower($scheme) === 'bearer' && trim($credentials) !== '') {
                return ['token' => trim($credentials), 'fromCookie' => false];
            }

            return null;
        }

        return is_string($accessCookie) && $accessCookie !== '' ? ['token' => $accessCookie, 'fromCookie' => true] : null;
    }
}
