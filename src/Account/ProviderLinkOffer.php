<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

/**
 * Who the link offer of a refused sign-in would link, as the provider reported it (CONTRACT.md
 * §38.3, `LinkOfferResponse`).
 *
 * Show the person BOTH `$externalName` (when present) and `$externalAccount`: the account's
 * address is that of the existing account too, so alone it does not show whose provider account
 * this is. An offer does not mean that the account has a password.
 */
final readonly class ProviderLinkOffer
{
    public function __construct(
        public string $providerName,
        public string $providerKind,
        public string $federationConfigId,
        public string $externalAccount,
        public ?string $externalName,
        /** The address, to fill in on the sign-in page. */
        public string $email,
        public string $orgSlug,
        /** `null` for the organization's own scope. */
        public ?string $tenantSlug,
        public int $expiresInSecs,
    ) {
    }

    /** @param array<string,mixed> $wire */
    public static function fromWire(array $wire): self
    {
        $name = $wire['external_name'] ?? null;
        $tenant = $wire['tenant_slug'] ?? null;

        return new self(
            (string) ($wire['provider_name'] ?? ''),
            (string) ($wire['provider_kind'] ?? ''),
            (string) ($wire['federation_config_id'] ?? ''),
            (string) ($wire['external_account'] ?? ''),
            is_string($name) ? $name : null,
            (string) ($wire['email'] ?? ''),
            (string) ($wire['org_slug'] ?? ''),
            is_string($tenant) ? $tenant : null,
            (int) ($wire['expires_in_secs'] ?? 0),
        );
    }
}
