<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

use GuzzleHttp\Cookie\CookieJarInterface;
use GuzzleHttp\Cookie\SetCookie;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * The cookie jar of ONE request (CONTRACT.md §9 rule 10): cookies are sent from one jar, and
 * the response's `Set-Cookie` is stored in another only if `$accept` still says so.
 *
 * @internal
 */
final class BoundCookieJar implements CookieJarInterface
{
    /**
     * @param CookieJarInterface $send    Where the `Cookie` header comes from.
     * @param CookieJarInterface $receive Where `Set-Cookie` goes.
     * @param \Closure(): bool  $accept  Asked when the response arrives.
     */
    public function __construct(
        private readonly CookieJarInterface $send,
        private readonly CookieJarInterface $receive,
        private readonly \Closure $accept,
    ) {
    }

    /** {@inheritDoc} */
    public function withCookieHeader(RequestInterface $request): RequestInterface
    {
        return $this->send->withCookieHeader($request);
    }

    /** {@inheritDoc} */
    public function extractCookies(RequestInterface $request, ResponseInterface $response): void
    {
        if (($this->accept)()) {
            $this->receive->extractCookies($request, $response);
        }
    }

    /** {@inheritDoc} */
    public function setCookie(SetCookie $cookie): bool
    {
        return ($this->accept)() && $this->receive->setCookie($cookie);
    }

    /** {@inheritDoc} */
    public function clear(?string $domain = null, ?string $path = null, ?string $name = null): void
    {
        $this->receive->clear($domain, $path, $name);
    }

    /** {@inheritDoc} */
    public function clearSessionCookies(): void
    {
        $this->receive->clearSessionCookies();
    }

    /** @return array<int, array<string, mixed>> */
    public function toArray(): array
    {
        return $this->send->toArray();
    }

    /** {@inheritDoc} */
    public function count(): int
    {
        return $this->send->count();
    }

    /** @return \Traversable<int, SetCookie> */
    public function getIterator(): \Traversable
    {
        return $this->send->getIterator();
    }
}
