<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

/**
 * Which JWKS entries may verify an AXIAM signature (CONTRACT.md §12.4 rule 1). The accepted
 * algorithms are fixed here: a JWK's `alg` can only narrow them, never add to them.
 *
 * @internal
 */
final class Ed25519Jwk
{
    /** The one algorithm this SDK accepts. */
    public const ALGORITHM = 'EdDSA';

    /**
     * True for an Ed25519 public key whose `alg` is `EdDSA` or absent. A member that is present
     * with any other value, `""` and `null` included, verifies nothing.
     *
     * @param array<array-key,mixed> $jwk
     */
    public static function isUsable(array $jwk): bool
    {
        return ($jwk['kty'] ?? null) === 'OKP'
            && ($jwk['crv'] ?? null) === 'Ed25519'
            && (!array_key_exists('alg', $jwk) || $jwk['alg'] === self::ALGORITHM);
    }
}
