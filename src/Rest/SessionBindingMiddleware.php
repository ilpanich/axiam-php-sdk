<?php

declare(strict_types=1);

namespace Axiam\Sdk\Rest;

use Axiam\Sdk\Auth\BoundCookieJar;
use Axiam\Sdk\Session;
use Psr\Http\Message\RequestInterface;

/**
 * Outermost middleware: binds each request that uses the session's cookie jar to the session it
 * is sent under, so that a late answer writes no cookie (CONTRACT.md §9 rule 10). An
 * `/oauth2/*` answer never writes one.
 *
 * @internal
 */
final class SessionBindingMiddleware
{
    /** @param Session $session The session whose jar is guarded. */
    public function __construct(private readonly Session $session)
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
            $jar = $this->session->cookieJar();
            if (($options['cookies'] ?? null) === $jar) {
                $epoch = $this->session->credentialEpoch();
                $tokenEndpoint = str_contains($request->getUri()->getPath(), '/oauth2/');
                $options['cookies'] = new BoundCookieJar(
                    $jar,
                    $jar,
                    fn (): bool => !$tokenEndpoint && $epoch === $this->session->credentialEpoch(),
                );
            }

            return $handler($request, $options);
        };
    }
}
