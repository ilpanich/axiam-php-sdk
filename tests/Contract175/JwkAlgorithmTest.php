<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Ssf\SetVerificationError;
use Axiam\Sdk\Ssf\SsfEventTypes;
use Axiam\Sdk\Ssf\SsfReceiver;
use Axiam\Sdk\Tests\Fixtures\AccessTokenFixtureTrait;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/**
 * Contract 1.75, §12.4 rule 1: the accepted algorithms are the SDK's own (`EdDSA`), a JWK's
 * `alg` may only agree with them, and a missing one is implied for an Ed25519 key only.
 */
final class JwkAlgorithmTest extends TestCase
{
    use AccessTokenFixtureTrait;

    /** @return iterable<string, array{array<string,mixed>, bool}> changes to a good JWK; usable */
    public static function keys(): iterable
    {
        yield 'alg EdDSA' => [[], true];
        yield 'no alg' => [['alg' => '-'], true];
        yield 'alg empty' => [['alg' => ''], false];
        yield 'alg null' => [['alg' => null], false];
        yield 'alg a number' => [['alg' => 1], false];
        yield 'alg Ed25519' => [['alg' => 'Ed25519'], false];
        yield 'alg ML-DSA-65' => [['alg' => 'ML-DSA-65'], false];
        yield 'alg HS256' => [['alg' => 'HS256'], false];
        yield 'no alg, RSA' => [['alg' => '-', 'kty' => 'RSA', 'n' => 'AQAB', 'e' => 'AQAB'], false];
        yield 'EdDSA with another crv' => [['crv' => 'X25519'], false];
    }

    /**
     * @param array<string,mixed> $changes `'alg' => '-'` removes the member
     *
     * @return Response a JWKS holding the changed key and one unrelated, unusable key
     */
    private static function jwks(array $changes): Response
    {
        $set = json_decode((string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_jwks.json'), true);
        $key = array_merge($set['keys'][0], ['alg' => 'EdDSA'], $changes);
        if (($changes['alg'] ?? null) === '-') {
            unset($key['alg']);
        }

        return new Response(200, [], (string) json_encode(['keys' => [['kty' => 'RSA', 'kid' => 'other'], $key]]));
    }

    /**
     * @dataProvider keys
     *
     * @param array<string,mixed> $changes
     */
    public function testAccessAndIdTokenKeys(array $changes, bool $usable): void
    {
        $verifier = new JwksVerifier(
            new Client(['handler' => HandlerStack::create(new MockHandler([new Response(200, [], '{}'), self::jwks($changes)]))]),
            'https://api.test',
            expectedAudience: 'axiam:user',
        );

        $claims = $verifier->verify($this->mintAccessToken(['aud' => 'axiam:user']), 'acme-tenant');

        self::assertSame($usable, $claims !== null);
    }

    public function testAnotherHeaderAlgorithmCostsNoFetch(): void
    {
        $verifier = new JwksVerifier(
            new Client(['handler' => HandlerStack::create(new MockHandler([]))]),
            'https://api.test',
            expectedAudience: 'axiam:user',
        );

        self::assertNull($verifier->verify($this->mintAccessToken([], ['alg' => 'ML-DSA-65']), 'acme-tenant'));
    }

    /**
     * @dataProvider keys
     *
     * @param array<string,mixed> $changes
     */
    public function testSecurityEventTokenKeys(array $changes, bool $usable): void
    {
        $receiver = new SsfReceiver(
            http: new Client(['handler' => HandlerStack::create(new MockHandler([self::jwks($changes), self::jwks($changes)]))]),
            baseUrl: 'https://api.test',
            issuer: 'https://api.test',
            audience: 'rx',
            jwksUri: 'https://api.test/oauth2/jwks',
            accessTokenProvider: static fn (): Sensitive => new Sensitive('t'),
            retryEnabled: false,
        );
        $set = $this->mintAccessToken(
            [
                'iss' => 'https://api.test', 'aud' => 'rx', 'jti' => 'e1', 'sub_id' => ['format' => 'opaque', 'id' => 'x'],
                'events' => [SsfEventTypes::SESSION_REVOKED => new \stdClass()],
            ],
            ['typ' => 'secevent+jwt'],
            removeClaims: ['exp', 'sub', 'tenant_id'],
        );

        if (!$usable) {
            $this->expectException(SetVerificationError::class);
        }
        self::assertSame('e1', $receiver->verifySet($set)->jti);
    }
}
