<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\Amqp\ReplayGuard;
use Axiam\Sdk\Auth\DpopRequest;
use Axiam\Sdk\Auth\DpopVerifier;
use Axiam\Sdk\Auth\JtiStore;
use Firebase\JWT\JWT;
use PHPUnit\Framework\TestCase;

/** A replay entry outlives the last instant its message would still be accepted. */
final class ReplayRetentionTest extends TestCase
{
    public function testANonceIsHeldThroughTheLastAcceptedSecond(): void
    {
        $issued = 1_800_000_000;
        $now = $issued - 300;
        $guard = new ReplayGuard(300, static function () use (&$now): int {
            return $now;
        });
        $message = ['key_version' => 2, 'issued_at' => gmdate('Y-m-d\TH:i:s\Z', $issued), 'nonce' => 'n-1'];

        self::assertNull($guard->check($message));
        $now = $issued + 300;
        self::assertSame('nonce', $guard->check($message));
    }

    public function testADpopJtiIsKeptPastTheLastAcceptedSecond(): void
    {
        $pair = sodium_crypto_sign_keypair();
        $b64 = static fn (string $raw): string => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
        $iat = time();
        $proof = JWT::encode(
            ['htm' => 'POST', 'htu' => 'https://rs.example.com/x', 'iat' => $iat, 'jti' => 'j-1',
                'ath' => $b64(hash('sha256', 'a.b.c', true))],
            base64_encode(sodium_crypto_sign_secretkey($pair)),
            'EdDSA',
            null,
            ['typ' => 'dpop+jwt', 'jwk' => ['kty' => 'OKP', 'crv' => 'Ed25519',
                'x' => $b64(sodium_crypto_sign_publickey($pair))]],
        );
        $store = new class () implements JtiStore {
            public int $until = 0;

            public function claim(string $jti, int $expiresAtUnix): bool
            {
                $this->until = $expiresAtUnix;

                return true;
            }
        };
        $request = new DpopRequest('POST', 'https://rs.example.com/x', 'a.b.c');

        DpopVerifier::verifyProof($proof, $request, $store);

        self::assertGreaterThan($iat + $request->leewaySeconds, $store->until);
    }
}
