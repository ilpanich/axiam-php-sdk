<?php

declare(strict_types=1);

namespace Axiam\Sdk\Rest;

use GuzzleHttp\Exception\BadResponseException;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\UriInterface;

/**
 * `HandlerStack` middleware: a request other than `GET` or `HEAD` reaches one server once.
 *
 * No redirect is followed for it, so a `307`/`308` cannot carry a password, a token or a write
 * to another place. On cURL it also gets a connection of its own that nothing reuses: libcurl
 * re-sends a request by itself when a REUSED connection closes before any byte of the reply,
 * and has no switch for that. The authorization checks, which are reads sent as `POST`, keep
 * the connection pool.
 *
 * Unshifted onto every stack, so it runs outside Guzzle's redirect middleware.
 *
 * @internal
 */
final class SingleDeliveryMiddleware
{
    /** Reads sent as `POST`: a second delivery changes nothing. */
    private const REPEATABLE_PATHS = ['/api/v1/authz/check', '/api/v1/authz/check/batch'];

    /** @param bool $curl Whether the base handler is known to take cURL options. */
    public function __construct(private readonly bool $curl)
    {
    }

    /**
     * @param callable $handler Next handler in the Guzzle stack.
     *
     * @return callable Decorated handler.
     */
    public function __invoke(callable $handler): callable
    {
        return function (RequestInterface $request, array $options) use ($handler) {
            // A call that turned redirects off itself already decides what a 3xx means.
            $decides = ($options['allow_redirects'] ?? null) === false;
            // §12.1 rule 3 (contract 1.76): a read follows a redirect only within its origin.
            // Guzzle would take the session's headers and cookies to another port of the host.
            $options['allow_redirects'] = $decides ? false : ['on_redirect' => self::withinOrigin(...)];
            // `axiam_once` marks a read that is sent once too (the one-time export link).
            if (!\in_array($request->getMethod(), ['GET', 'HEAD'], true) || ($options['axiam_once'] ?? false) === true) {
                $options['allow_redirects'] = false;
                $path = $request->getUri()->getPath();
                $repeatable = false;
                foreach (self::REPEATABLE_PATHS as $read) {
                    $repeatable = $repeatable || str_ends_with($path, $read);
                }
                if ($this->curl && !$repeatable) {
                    $curl = \is_array($options['curl'] ?? null) ? $options['curl'] : [];
                    $curl[\CURLOPT_FRESH_CONNECT] = true;
                    $curl[\CURLOPT_FORBID_REUSE] = true;
                    $options['curl'] = $curl;
                }
            }

            $sent = $handler($request, $options);
            if ($decides || $options['allow_redirects'] !== false || !($options['http_errors'] ?? true)) {
                return $sent;
            }

            // Not followed, so not an answer either: fail it as `http_errors` fails a 4xx.
            return $sent->then(static function (ResponseInterface $response) use ($request) {
                if ($response->getStatusCode() >= 300 && $response->getStatusCode() < 400) {
                    throw new BadResponseException('a redirect of this request is not followed', $request, $response);
                }

                return $response;
            });
        };
    }

    /**
     * Guzzle's `on_redirect`: refuses a hop that leaves the origin (scheme, host, port) of the
     * request before it, other than `http:80` to `https:443` of the same host. The error names no
     * part of the `Location`.
     */
    private static function withinOrigin(RequestInterface $from, ResponseInterface $response, UriInterface $to): void
    {
        $was = $from->getUri();
        $port = static fn (UriInterface $u): int => $u->getPort() ?? ($u->getScheme() === 'https' ? 443 : 80);
        $sameHost = strcasecmp($was->getHost(), $to->getHost()) === 0;
        $same = $was->getScheme() === $to->getScheme() && $port($was) === $port($to);
        $upgrade = $was->getScheme() === 'http' && $port($was) === 80 && $to->getScheme() === 'https' && $port($to) === 443;
        if (!$sameHost || (!$same && !$upgrade)) {
            throw new BadResponseException('a redirect off the origin is not followed', $from, $response);
        }
    }
}
