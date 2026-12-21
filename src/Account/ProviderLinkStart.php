<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

/**
 * The answer to {@see \Axiam\Sdk\AxiamClient::startProviderLink()} (CONTRACT.md §38,
 * `StartFederationLinkResponse`).
 *
 * The application — never the SDK — sends the browser to `$authorizeUrl` (§38.1 rule 11). At the
 * `redirect_uri` callback it passes `$state` and the provider's `code` to
 * {@see \Axiam\Sdk\AxiamClient::completeProviderLink()} **on the same client**, because the
 * server's browser-binding cookie lives in that client's cookie jar (§38.1 rule 10).
 * `$state` is single-use but not secret.
 */
final readonly class ProviderLinkStart
{
    public function __construct(
        public string $authorizeUrl,
        public string $state,
        public int $expiresInSecs,
    ) {
    }

    /** @param array<string,mixed> $wire */
    public static function fromWire(array $wire): self
    {
        return new self(
            (string) ($wire['authorize_url'] ?? ''),
            (string) ($wire['state'] ?? ''),
            (int) ($wire['expires_in_secs'] ?? 0),
        );
    }
}
