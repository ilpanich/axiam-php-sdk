<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Oidc\OidcConfiguration;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

/** CONTRACT.md §12.4 rule 2 and §21.5 as of contract 1.76. */
final class TokensContract176Test extends TestCase
{
    public function testAJwksWithTwoKeys(): void
    {
        $pairs = ['first' => sodium_crypto_sign_keypair(), 'second' => sodium_crypto_sign_keypair()];
        $keys = [];
        foreach ($pairs as $kid => $pair) {
            $keys[] = [
                'kty' => 'OKP', 'crv' => 'Ed25519', 'alg' => 'EdDSA', 'use' => 'sig', 'kid' => $kid,
                'x' => self::b64(sodium_crypto_sign_publickey($pair)),
            ];
        }
        $history = [];
        $jwks = static fn (): Response => new Response(200, [], (string) json_encode(['keys' => $keys]));
        $discovery = static fn (): Response => new Response(200, [], (string) json_encode(['jwks_uri' => '/oauth2/jwks']));
        $stack = HandlerStack::create(new MockHandler([$discovery(), $jwks(), $discovery(), $jwks()]));
        $stack->push(Middleware::history($history));
        $verifier = new JwksVerifier(new Client(['handler' => $stack]), 'https://api.test', acceptAnyTenantAudience: true);

        foreach (['second', 'first'] as $kid) {
            self::assertNotNull($verifier->verify(self::token($pairs[$kid], $kid), 't'), $kid . ' key');
        }
        $listed = \count($history);

        self::assertNull($verifier->verify(self::token(sodium_crypto_sign_keypair(), 'unlisted'), 't'));
        // At most one re-fetch (discovery and the key set).
        self::assertLessThanOrEqual($listed + 2, \count($history));
        $after = \count($history);
        self::assertNull($verifier->verify(self::token(sodium_crypto_sign_keypair(), 'unlisted'), 't'));
        self::assertCount($after, $history);
    }

    public function testARefusalAndAKeyOutageLeaveATraceWithoutTheToken(): void
    {
        $logger = new class () extends AbstractLogger {
            /** @var list<string> */
            public array $lines = [];

            public function log($level, \Stringable|string $message, array $context = []): void
            {
                $this->lines[] = $level . ' ' . $message . ' ' . json_encode($context);
            }
        };
        $verifier = new JwksVerifier(
            new Client(['handler' => HandlerStack::create(new MockHandler([new Response(503)]))]),
            'https://api.test',
            acceptAnyTenantAudience: true,
            logger: $logger,
        );
        $token = self::token(sodium_crypto_sign_keypair(), 'k');

        self::assertNull($verifier->verify($token, 't'));

        self::assertSame([
            'warning axiam_sdk: could not fetch the JWKS signing keys []',
            'debug axiam_sdk: access token refused []',
        ], $logger->lines);
    }

    public function testDiscoveryWithoutTheFourSigningAlgMembers(): void
    {
        $document = OidcConfiguration::fromWire(new Response(200, [], (string) json_encode([
            'issuer' => 'https://api.test',
            'authorization_endpoint' => 'https://api.test/oauth2/authorize',
            'token_endpoint' => 'https://api.test/oauth2/token',
            'userinfo_endpoint' => 'https://api.test/oauth2/userinfo',
            'jwks_uri' => 'https://api.test/oauth2/jwks',
            'revocation_endpoint' => 'https://api.test/oauth2/revoke',
            'introspection_endpoint' => 'https://api.test/oauth2/introspect',
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['EdDSA'],
            'scopes_supported' => ['openid'],
            'token_endpoint_auth_methods_supported' => ['client_secret_post'],
            'claims_supported' => ['sub'],
            'grant_types_supported' => ['authorization_code'],
        ])));

        self::assertNull($document->token_endpoint_auth_signing_alg_values_supported);
        self::assertNull($document->revocation_endpoint_auth_signing_alg_values_supported);
        self::assertNull($document->introspection_endpoint_auth_signing_alg_values_supported);
        self::assertNull($document->backchannel_authentication_request_signing_alg_values_supported);
    }

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function token(string $pair, string $kid): string
    {
        $input = self::b64((string) json_encode(['alg' => 'EdDSA', 'typ' => 'at+jwt', 'kid' => $kid]))
            . '.' . self::b64((string) json_encode(['sub' => 'u', 'tenant_id' => 't', 'exp' => time() + 300]));

        return $input . '.' . self::b64(sodium_crypto_sign_detached($input, sodium_crypto_sign_secretkey($pair)));
    }
}
