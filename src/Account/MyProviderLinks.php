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
     * @param string|null            $stepUp        How the account confirms a change (contract
     *                                              1.75): `password`, `provider`, `unavailable`
     *                                              or a method added later; `null` from an older
     *                                              server.
     * @param string|null            $firstPassword With `unavailable`: how the account can get a
     *                                              password — `reset_mail`, `verify_email_first`,
     *                                              `administrator` or a route added later.
     * @param bool                   $managed       A provider manages the accounts it signs in:
     *                                              the account changes none of its links itself,
     *                                              and those calls are refused with reason code
     *                                              `managed_by_provider`. Only an administrator
     *                                              can change them (an invitation still works).
     *                                              `false` from a server that does not send it.
     */
    public function __construct(
        public array $links,
        public array $providers,
        public ?string $stepUp = null,
        public ?string $firstPassword = null,
        public bool $managed = false,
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

        $stepUp = $wire['step_up'] ?? null;
        $firstPassword = $wire['first_password'] ?? null;

        return new self(
            $links,
            $providers,
            is_string($stepUp) ? $stepUp : null,
            is_string($firstPassword) ? $firstPassword : null,
            ($wire['managed'] ?? null) === true,
        );
    }
}
