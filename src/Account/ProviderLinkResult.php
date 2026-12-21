<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

/**
 * A provider link that succeeded (CONTRACT.md §38, `FederationLinkResultResponse`).
 *
 * `$alreadyLinked` is `true` when the same provider identity was already linked to this account:
 * a success, not an error (§38.1 rule 3 and 12). `$link->externalAccount` is what was linked and
 * is for showing to the person (rule 13).
 */
final readonly class ProviderLinkResult
{
    public function __construct(
        public LinkedProvider $link,
        public bool $alreadyLinked,
    ) {
    }

    /** @param array<string,mixed> $wire */
    public static function fromWire(array $wire): self
    {
        $link = is_array($wire['link'] ?? null) ? $wire['link'] : [];

        return new self(LinkedProvider::fromWire($link), ($wire['already_linked'] ?? false) === true);
    }
}
