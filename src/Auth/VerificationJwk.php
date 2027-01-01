<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

/**
 * Which JWKS entries may verify an AXIAM signature (CONTRACT.md §10.1 rule 1, §12.4 rule 1,
 * §32.7). The accepted algorithms are fixed here and each is bound to one key type: `EdDSA`
 * to an OKP `Ed25519` key, `ES384` to an EC `P-384` key. A JWK's `alg` can only narrow that,
 * never add to it.
 *
 * @internal
 */
final class VerificationJwk
{
    /** The length of an ES384 signature: `r` and `s`, 48 bytes each. */
    public const ES384_SIGNATURE_BYTES = 96;

    /** The accepted algorithms. */
    public const ALGORITHMS = ['EdDSA', 'ES384'];

    /**
     * The one algorithm `$jwk` may verify, or `null` for a key this SDK does not use. An `alg`
     * member that is present with any other value, `""` and `null` included, verifies nothing.
     *
     * @param array<array-key,mixed> $jwk
     */
    public static function algorithmOf(array $jwk): ?string
    {
        $algorithm = match ([$jwk['kty'] ?? null, $jwk['crv'] ?? null]) {
            ['OKP', 'Ed25519'] => 'EdDSA',
            ['EC', 'P-384'] => 'ES384',
            default => null,
        };

        return array_key_exists('alg', $jwk) && $jwk['alg'] !== $algorithm ? null : $algorithm;
    }

    /**
     * Verifies an ES384 signature in its JWS form, the 96 bytes `r || s`, which
     * `openssl_verify()` takes only as DER.
     */
    public static function verifyEs384(\OpenSSLAsymmetricKey|string $publicKey, string $input, string $signature): bool
    {
        if (strlen($signature) !== self::ES384_SIGNATURE_BYTES) {
            return false;
        }
        $der = '';
        foreach (str_split($signature, self::ES384_SIGNATURE_BYTES >> 1) as $integer) {
            $integer = ltrim($integer, "\x00");
            if ($integer === '' || ord($integer[0]) > 0x7f) {
                $integer = "\x00" . $integer;
            }
            $der .= "\x02" . chr(strlen($integer)) . $integer;
        }

        return openssl_verify($input, "\x30" . chr(strlen($der)) . $der, $publicKey, OPENSSL_ALGO_SHA384) === 1;
    }
}
