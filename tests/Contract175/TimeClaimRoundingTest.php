<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Auth\IdentityClaims;
use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Auth\NumericDate;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Oidc\IdTokenValidator;
use PHPUnit\Framework\TestCase;

/**
 * A fraction is a legal NumericDate (RFC 7519). It is rounded so that the token never lives
 * longer: `exp` down, `nbf` and `iat` up. A present `null` is not a number.
 */
final class TimeClaimRoundingTest extends TestCase
{
    public function testAPresentNullIsNotATime(): void
    {
        foreach (['exp', 'nbf', 'iat'] as $claim) {
            self::assertFalse(NumericDate::allInRange([$claim => null]), $claim);
        }
    }

    public function testIdTokenRoundsExpDownAndNbfAndIatUp(): void
    {
        $now = 1_800_000_000;
        $skew = IdTokenValidator::MAX_CLOCK_SKEW_SEC;
        $base = ['iss' => 'i', 'aud' => 'a', 'sub' => 's', 'iat' => $now, 'exp' => $now + 60];
        foreach (['exp' => $now - $skew + 0.5, 'nbf' => $now + $skew + 0.5, 'iat' => $now + $skew + 0.5] as $claim => $value) {
            try {
                IdTokenValidator::checkClaims([$claim => $value] + $base, 'i', 'a', nowSec: $now);
                self::fail($claim . ' accepted');
            } catch (AuthError $e) {
                self::assertSame('token_expired', $e->getReason());
            }
        }
    }

    public function testAccessTokenRoundsNbfUp(): void
    {
        $pair = json_decode((string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_keypair.json'), true);
        $secret = base64_encode((string) base64_decode(strtr($pair['secret_key_b64url'], '-_', '+/'), true));
        $jwks = (string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_jwks.json');
        $client = new \Axiam\Sdk\AxiamClient('https://api.test', 't', expectedAudience: 'a', transportHandler: static fn () => \GuzzleHttp\Promise\Create::promiseFor(new \GuzzleHttp\Psr7\Response(200, [], $jwks)));

        do {
            $now = time();
            $nbf = $now + JwksVerifier::CLOCK_SKEW_LEEWAY_SECONDS + 0.5;
            $token = \Firebase\JWT\JWT::encode(
                ['sub' => 's', 'tenant_id' => 't', 'aud' => 'a', 'nbf' => $nbf, 'exp' => $now + 600],
                $secret,
                'EdDSA',
                $pair['kid'],
            );
            $claims = $client->verifyLocally($token, 't');
        } while (time() !== $now);

        self::assertNull($claims);
    }

    public function testAPermissionEntryTakesAnyNumberInRange(): void
    {
        foreach ([5.0, 1e10, 1_800_000_000.9] as $exp) {
            $list = IdentityClaims::parsePermissions([
                ['resource_id' => '55555555-5555-4555-8555-555555555555', 'resource_scopes' => ['read'], 'exp' => $exp],
            ]);
            self::assertSame((int) floor($exp), $list[0]['exp'] ?? null);
        }
        foreach ([-1, 1e300, '5', null] as $exp) {
            self::assertNull(IdentityClaims::parsePermissions([
                ['resource_id' => '55555555-5555-4555-8555-555555555555', 'resource_scopes' => [], 'exp' => $exp],
            ]));
        }
    }
}
