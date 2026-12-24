<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Auth\DpopRequest;
use Axiam\Sdk\Auth\DpopVerifier;
use Axiam\Sdk\Auth\InMemoryJtiStore;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Oidc\IdTokenValidator;
use Axiam\Sdk\Oidc\OidcConfiguration;
use Axiam\Sdk\Ssf\SsfEventTypes;
use Axiam\Sdk\Ssf\SsfReceiver;
use Axiam\Sdk\Ssf\SetVerificationError;
use Axiam\Sdk\Core\Sensitive;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/**
 * A signed `exp`, `nbf` or `iat` outside 0 .. 9999-12-31 is refused on every path, with the
 * path's typed refusal: no overflow, wrap-around or cast may turn it into an acceptable time.
 */
final class SignedTimeClaimsTest extends TestCase
{
    /** JSON number literals, written into the payload as they stand. */
    private const BAD = [
        '9007199254740992', '9223372036854775807', '99999999999999999999', '1e300', '1e999', '-1', '-1e300',
    ];

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function fixture(string $name): string
    {
        return (string) file_get_contents(__DIR__ . '/../Fixtures/' . $name);
    }

    /**
     * @param array<string,mixed> $claims
     * @param array<string,mixed> $header
     */
    private static function sign(array $claims, string $claim, string $literal, array $header, ?string $secret = null): string
    {
        unset($claims[$claim]);
        $json = substr((string) json_encode($claims), 0, -1) . ',"' . $claim . '":' . $literal . '}';
        $pair = json_decode(self::fixture('ed25519_keypair.json'), true);
        $secret ??= (string) base64_decode(strtr($pair['secret_key_b64url'], '-_', '+/'), true);
        $header += ['alg' => 'EdDSA', 'kid' => $pair['kid']];
        $input = self::b64((string) json_encode($header)) . '.' . self::b64($json);

        return $input . '.' . self::b64(sodium_crypto_sign_detached($input, $secret));
    }

    private static function jwks(): Response
    {
        return new Response(200, [], self::fixture('ed25519_jwks.json'));
    }

    private static function client(): AxiamClient
    {
        return new AxiamClient(
            'https://api.test',
            'acme-tenant',
            oidcClientId: 'app',
            oidcTenantId: '22222222-2222-2222-2222-222222222222',
            expectedAudience: 'app',
            transportHandler: HandlerStack::create(new MockHandler([
                new Response(200, [], '{"jwks_uri":"/oauth2/jwks"}'), self::jwks(), self::jwks(),
            ])),
        );
    }

    /** @return array<string,mixed> */
    private static function claims(): array
    {
        return [
            'iss' => 'https://api.test', 'aud' => 'app', 'sub' => 'u', 'tenant_id' => 'acme-tenant',
            'iat' => time(), 'exp' => time() + 120, 'jti' => 'j1', 'sid' => 's1',
            'events' => ['http://schemas.openid.net/event/backchannel-logout' => new \stdClass()],
        ];
    }

    /** A sane value on every path, so that a refusal below is about the value and nothing else. */
    public function testASaneValueIsAcceptedOnEveryPath(): void
    {
        $exp = (string) (time() + 100);
        $this->checkAccessToken('exp', $exp, true);
        $this->checkIdToken('exp', $exp, true);
        $this->checkLogoutToken('exp', $exp, true);
        $this->checkDpopProof('exp', $exp, true);
        $this->checkSecurityEventToken('iat', (string) time(), true);
    }

    /** A fraction is a legal time on every path (RFC 7519). */
    public function testAFractionIsAcceptedOnEveryPath(): void
    {
        $exp = sprintf('%d.5', time() + 100);
        $iat = sprintf('%d.5', time() - 1);
        $this->checkAccessToken('exp', $exp, true);
        $this->checkIdToken('exp', $exp, true);
        $this->checkLogoutToken('exp', $exp, true);
        $this->checkLogoutToken('iat', $iat, true);
        $this->checkDpopProof('iat', $iat, true);
        $this->checkSecurityEventToken('iat', $iat, true);
    }

    /** @return iterable<string, array{string, string}> */
    public static function badValues(): iterable
    {
        foreach (['exp', 'nbf', 'iat'] as $claim) {
            foreach (self::BAD as $literal) {
                yield "{$claim} {$literal}" => [$claim, $literal];
            }
        }
    }

    /** @dataProvider badValues */
    public function testAccessToken(string $claim, string $literal): void
    {
        $this->checkAccessToken($claim, $literal, false);
    }

    private function checkAccessToken(string $claim, string $literal, bool $accepted): void
    {
        $token = self::sign(self::claims(), $claim, $literal, ['typ' => 'at+jwt']);

        self::assertSame($accepted, self::client()->verifyLocally($token, 'acme-tenant') !== null);
    }

    /** @dataProvider badValues */
    public function testIdToken(string $claim, string $literal): void
    {
        $this->checkIdToken($claim, $literal, false);
    }

    private function checkIdToken(string $claim, string $literal, bool $accepted): void
    {
        $token = self::sign(self::claims(), $claim, $literal, ['typ' => 'JWT']);
        $verifier = new \Axiam\Sdk\Auth\JwksVerifier(
            new Client(['handler' => HandlerStack::create(new MockHandler([
                new Response(200, [], '{}'), self::jwks(),
            ]))]),
            'https://api.test',
        );

        $this->refusedUnless($accepted, AuthError::class, static fn () => IdTokenValidator::checkClaims(
            $verifier->verifyIdTokenSignature($token),
            'https://api.test',
            'app',
        ));
    }

    /** @dataProvider badValues */
    public function testLogoutToken(string $claim, string $literal): void
    {
        $this->checkLogoutToken($claim, $literal, false);
    }

    private function checkLogoutToken(string $claim, string $literal, bool $accepted): void
    {
        $token = self::sign(self::claims(), $claim, $literal, ['typ' => 'logout+jwt']);
        $configuration = new OidcConfiguration(
            issuer: 'https://api.test',
            authorization_endpoint: 'https://api.test/a',
            token_endpoint: 'https://api.test/t',
            userinfo_endpoint: 'https://api.test/u',
            jwks_uri: 'https://api.test/oauth2/jwks',
            revocation_endpoint: 'https://api.test/r',
            introspection_endpoint: 'https://api.test/i',
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['EdDSA'],
            scopes_supported: ['openid'],
            token_endpoint_auth_methods_supported: ['client_secret_post'],
            claims_supported: ['sub'],
            grant_types_supported: ['authorization_code'],
        );

        $this->refusedUnless($accepted, AuthError::class, static fn () => self::client()->verifyLogoutToken($token, $configuration));
    }

    /** @return iterable<string, array{string, string}> */
    public static function badLogoutSubjects(): iterable
    {
        yield 'sub empty' => ['sub', '""'];
        yield 'sub a number' => ['sub', '7'];
        yield 'sid empty' => ['sid', '""'];
        yield 'sid a number' => ['sid', '7'];
    }

    /**
     * §12.7.3 rule 5: each of `sid` and `sub` that is present is a non-empty string.
     *
     * @dataProvider badLogoutSubjects
     */
    public function testLogoutTokenSubjects(string $claim, string $literal): void
    {
        $this->checkLogoutToken($claim, $literal, false);
    }

    /** @dataProvider badValues */
    public function testDpopProof(string $claim, string $literal): void
    {
        $this->checkDpopProof($claim, $literal, false);
    }

    private function checkDpopProof(string $claim, string $literal, bool $accepted): void
    {
        $pair = sodium_crypto_sign_keypair();
        $jwk = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::b64(sodium_crypto_sign_publickey($pair))];
        $claims = [
            'htm' => 'GET', 'htu' => 'https://rs.test/x', 'iat' => time(), 'jti' => 'p1',
            'ath' => DpopVerifier::accessTokenHash('at'),
        ];
        $proof = self::sign($claims, $claim, $literal, ['typ' => 'dpop+jwt', 'jwk' => $jwk], sodium_crypto_sign_secretkey($pair));

        $this->refusedUnless($accepted, AuthError::class, static fn () => DpopVerifier::verifyProof(
            $proof,
            new DpopRequest('GET', 'https://rs.test/x', 'at'),
            new InMemoryJtiStore(),
        ));
    }

    /** @dataProvider badValues */
    public function testSecurityEventToken(string $claim, string $literal): void
    {
        $this->checkSecurityEventToken($claim, $literal, false);
    }

    private function checkSecurityEventToken(string $claim, string $literal, bool $accepted): void
    {
        $claims = [
            'iss' => 'https://api.test', 'aud' => 'rx', 'iat' => time(), 'jti' => 'e1', 'sub_id' => ['format' => 'opaque', 'id' => 'x'],
            'events' => [SsfEventTypes::SESSION_REVOKED => new \stdClass()],
        ];
        $set = self::sign($claims, $claim, $literal, ['typ' => 'secevent+jwt']);
        $receiver = new SsfReceiver(
            http: new Client(['handler' => HandlerStack::create(new MockHandler([self::jwks()]))]),
            baseUrl: 'https://api.test',
            issuer: 'https://api.test',
            audience: 'rx',
            jwksUri: 'https://api.test/oauth2/jwks',
            accessTokenProvider: static fn (): Sensitive => new Sensitive('t'),
            retryEnabled: false,
        );

        $this->refusedUnless($accepted, SetVerificationError::class, static fn () => $receiver->verifySet($set));
    }

    /** @param class-string<\Throwable> $refusal any other throwable fails the test */
    private function refusedUnless(bool $accepted, string $refusal, \Closure $verify): void
    {
        if (!$accepted) {
            $this->expectException($refusal);
        }
        self::assertNotNull($verify());
    }
}
