<?php

declare(strict_types=1);

namespace Axiam\Sdk\Core;

/**
 * Internal: the one `https`-only rule (CONTRACT.md §6, contract 1.77). `http` is accepted
 * only for a loopback host: exactly `localhost` (ASCII case ignored), an IPv4 address in
 * `127.0.0.0/8`, or `[::1]`. There is no option that accepts anything else.
 *
 * The host is read with `parse_url()`, as Guzzle reads it; a value it could read differently
 * from cURL (white space, a control or non-ASCII byte, a backslash) is refused.
 *
 * @internal
 */
final class UrlPolicy
{
    /** True when `$url` is an absolute `https` URL, or `http` on a loopback host. */
    public static function allows(string $url): bool
    {
        if (preg_match('/^[\x21-\x7E]+$/D', $url) !== 1 || str_contains($url, '\\')) {
            return false;
        }
        $parts = parse_url($url);
        $host = is_array($parts) ? ($parts['host'] ?? '') : '';
        if ($host === '') {
            return false;
        }

        return match (strtolower($parts['scheme'] ?? '')) {
            'https' => true,
            'http' => self::isLoopbackHost($host),
            default => false,
        };
    }

    /** True for `localhost`, an address in `127.0.0.0/8`, and `::1` (brackets allowed). */
    public static function isLoopbackHost(string $host): bool
    {
        if (strcasecmp($host, 'localhost') === 0 || $host === '[::1]' || $host === '::1') {
            return true;
        }

        return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && str_starts_with($host, '127.');
    }

    /**
     * Refuses an address the application configured, naming the option and never the value
     * (it may carry a credential).
     *
     * @throws \InvalidArgumentException
     */
    public static function requireConfigured(string $url, string $option): void
    {
        if (!self::allows($url)) {
            throw new \InvalidArgumentException(sprintf(
                '%s must be an https URL; http is accepted only for a loopback host (CONTRACT.md §6)',
                $option,
            ));
        }
    }
}
