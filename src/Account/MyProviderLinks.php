<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

/**
 * `GET /api/v1/users/me/federation-links` (CONTRACT.md §38, `MyFederationLinksResponse`): the
 * providers already linked to the caller and the ones still available to link.
 */
final readonly class MyProviderLinks
{
    /**
     * @param list<LinkedProvider>   $links
     * @param list<LinkableProvider> $providers
     */
    public function __construct(
        public array $links,
        public array $providers,
    ) {
    }

    /** @param array<string,mixed> $wire */
    public static function fromWire(array $wire): self
    {
        $links = [];
        foreach (is_array($wire['links'] ?? null) ? $wire['links'] : [] as $item) {
            if (is_array($item)) {
                $links[] = LinkedProvider::fromWire($item);
            }
        }
        $providers = [];
        foreach (is_array($wire['providers'] ?? null) ? $wire['providers'] : [] as $item) {
            if (is_array($item)) {
                $providers[] = LinkableProvider::fromWire($item);
            }
        }

        return new self($links, $providers);
    }
}
