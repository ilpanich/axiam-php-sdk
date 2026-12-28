<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

use Axiam\Sdk\Core\Sensitive;

/**
 * What confirms a change to the account's provider links (CONTRACT.md §38, contract 1.75): the
 * current password, or the step-up token of
 * {@see \Axiam\Sdk\AxiamClient::completeProviderLinkStepUp()}. It holds exactly one of the two.
 */
final class LinkProof
{
    private function __construct(
        private readonly string $member,
        private readonly Sensitive $value,
    ) {
    }

    /** The caller's current password, sent as `current_password`. */
    public static function password(#[\SensitiveParameter] Sensitive|string $password): self
    {
        return new self('current_password', is_string($password) ? new Sensitive($password) : $password);
    }

    /**
     * The token of a step-up at a provider, sent as `step_up_token`. It is good for one start,
     * native link, unlink or accept of this session.
     */
    public static function stepUpToken(#[\SensitiveParameter] Sensitive|string $token): self
    {
        return new self('step_up_token', is_string($token) ? new Sensitive($token) : $token);
    }

    /**
     * The one member to put into a request body.
     *
     * @internal
     *
     * @return array<string,string>
     */
    public function toBody(): array
    {
        return [$this->member => $this->value->reveal()];
    }
}
