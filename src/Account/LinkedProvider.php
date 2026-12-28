<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

/**
 * One sign-in provider already linked to the caller's account (CONTRACT.md §38, `LinkedProviderResponse`).
 *
 * `$providerKind` is an open string (§27.13 rule 2): a kind this SDK has no name for is carried
 * verbatim rather than refused. `$externalAccount` is what the provider reported — the email, or
 * its subject masked to the last four characters — and is what an application shows the person
 * before it calls a link done (§38.1 rule 3 and 13). Neither field is secret.
 */
final readonly class LinkedProvider
{
    public function __construct(
        public string $id,
        public string $federationConfigId,
        public string $providerName,
        public string $providerKind,
        public string $externalAccount,
        public ?string $externalEmail,
        public string $createdAt,
        /**
         * Whether a new sign-in at this provider can confirm a change (contract 1.75). `null`
         * from an older server means unknown, not `false`.
         */
        public ?bool $canStepUp = null,
    ) {
    }

    /** @param array<string,mixed> $wire */
    public static function fromWire(array $wire): self
    {
        $email = $wire['external_email'] ?? null;

        return new self(
            (string) ($wire['id'] ?? ''),
            (string) ($wire['federation_config_id'] ?? ''),
            (string) ($wire['provider_name'] ?? ''),
            (string) ($wire['provider_kind'] ?? ''),
            (string) ($wire['external_account'] ?? ''),
            is_string($email) ? $email : null,
            (string) ($wire['created_at'] ?? ''),
            is_bool($wire['can_step_up'] ?? null) ? $wire['can_step_up'] : null,
        );
    }
}
