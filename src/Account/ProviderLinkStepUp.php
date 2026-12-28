<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

use Axiam\Sdk\Core\Sensitive;

/**
 * The answer to {@see \Axiam\Sdk\AxiamClient::completeProviderLinkStepUp()}: the token that takes
 * the password's place, as {@see LinkProof::stepUpToken()}.
 */
final readonly class ProviderLinkStepUp
{
    public function __construct(
        public Sensitive $stepUpToken,
        public int $expiresInSecs,
    ) {
    }

    /** @param array<string,mixed> $wire */
    public static function fromWire(array $wire): self
    {
        return new self(
            new Sensitive((string) ($wire['step_up_token'] ?? '')),
            (int) ($wire['expires_in_secs'] ?? 0),
        );
    }
}
