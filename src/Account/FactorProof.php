<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

use Axiam\Sdk\Core\Sensitive;

/**
 * Proof of a second factor the account already has (CONTRACT.md §5.2 rule 4, contract 1.77),
 * sent as `factor_proof` beside the password or step-up token: a code of the authenticator
 * app, or the signed answer to {@see \Axiam\Sdk\AxiamClient::webauthnStepUpStart()}. It holds
 * exactly one of the two. Every proof works once.
 */
final class FactorProof
{
    /** @param array<string,Sensitive|\stdClass> $members */
    private function __construct(private readonly array $members)
    {
    }

    /** A code of the account's authenticator app. The one used to sign in does not work again. */
    public static function totp(#[\SensitiveParameter] Sensitive|string $code): self
    {
        return new self(['totp_code' => is_string($code) ? new Sensitive($code) : $code]);
    }

    /**
     * A passkey's or security key's signature.
     *
     * @param Sensitive|string $stateToken The `stateToken` of the step-up challenge.
     * @param string $response The platform's response JSON, as it was given.
     *
     * @throws \InvalidArgumentException when `$response` is not a JSON object.
     */
    public static function webauthn(
        #[\SensitiveParameter] Sensitive|string $stateToken,
        #[\SensitiveParameter] string $response,
    ): self {
        // Decoded as objects, so that `{}` stays `{}` on the wire.
        $decoded = json_decode($response);
        if (!$decoded instanceof \stdClass) {
            throw new \InvalidArgumentException('FactorProof: the authenticator response must be a JSON object');
        }

        return new self([
            'state_token' => is_string($stateToken) ? new Sensitive($stateToken) : $stateToken,
            'response' => $decoded,
        ]);
    }

    /**
     * The value of `factor_proof` in a request body.
     *
     * @internal
     *
     * @return array<string,mixed>
     */
    public function toWire(): array
    {
        return array_map(
            static fn (Sensitive|\stdClass $value): mixed => $value instanceof Sensitive ? $value->reveal() : $value,
            $this->members,
        );
    }
}
