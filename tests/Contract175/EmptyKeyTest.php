<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Amqp\Consumer;
use Axiam\Sdk\Amqp\Hmac;
use Axiam\Sdk\Amqp\SignedEventType;
use Axiam\Sdk\Auth\JwksVerifier;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Reactor\ReactorProtocol;
use Axiam\Sdk\Tests\Fixtures\AccessTokenFixtureTrait;
use Axiam\Sdk\Webhook\AxiamWebhooks;
use Axiam\Sdk\Webhook\WebhookVerificationException;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

/**
 * Contract 1.75: an empty AMQP key (§8 rule 1) or webhook secret (§13.3 rule 8) signs for
 * anybody and is refused; a token without a usable `sub` is refused (§10.1 rule 13).
 */
final class EmptyKeyTest extends TestCase
{
    use AccessTokenFixtureTrait;

    /** @return iterable<string, array{\Closure}> */
    public static function amqpUses(): iterable
    {
        $signed = '{"a":1,"hmac_signature":"' . hash_hmac('sha256', '{"a":1}', '') . '"}';
        yield 'consumer' => [static fn () => new Consumer('', 't', SignedEventType::cases()[0], new NullLogger())];
        yield 'verify' => [static fn () => Hmac::verify('', $signed)];
        yield 'verifiedCanonical' => [static fn () => Hmac::verifiedCanonical('', $signed)];
        yield 'signatureMatches' => [static fn () => Hmac::signatureMatches('', 'x', hash_hmac('sha256', 'x', ''))];
        yield 'reactor sign' => [static fn () => ReactorProtocol::sign('', 'x')];
        yield 'reactor verify' => [static fn () => ReactorProtocol::verify('', 'x', hash_hmac('sha256', 'x', ''))];
    }

    /** @dataProvider amqpUses */
    public function testAnEmptyAmqpKeyIsRefused(\Closure $use): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('signingKey is empty');
        $use();
    }

    public function testAnEmptyWebhookSecretIsRefused(): void
    {
        $t = time();
        $header = "t={$t},v1=" . hash_hmac('sha256', "{$t}.{}", '');

        $this->expectException(WebhookVerificationException::class);
        $this->expectExceptionMessage('secret is empty');
        AxiamWebhooks::verify(new Sensitive(''), $header, '{}');
    }

    /** @return iterable<string, array{mixed}> */
    public static function subjects(): iterable
    {
        yield 'absent' => ['-'];
        yield 'empty' => [''];
        yield 'null' => [null];
        yield 'a number' => [7];
        yield 'a huge number' => ['99999999999999999999'];
    }

    /** @dataProvider subjects */
    public function testTheVerifierRefusesATokenWithoutASubject(mixed $sub): void
    {
        $verifier = new JwksVerifier(
            new Client(['handler' => HandlerStack::create(new MockHandler([
                new Response(200, [], '{}'),
                new Response(200, [], (string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_jwks.json')),
            ]))]),
            'https://api.test',
            expectedAudience: 'axiam:user',
        );
        $remove = $sub === '-' ? ['sub'] : [];
        $token = $this->mintAccessToken(['aud' => 'axiam:user', 'sub' => $sub], removeClaims: $remove);
        if ($sub === '99999999999999999999') {
            // A JSON integer above PHP_INT_MAX, which the JWT library hands back as a string.
            $token = $this->resign($token, '"sub":"99999999999999999999"', '"sub":99999999999999999999');
        }

        self::assertNull($verifier->verify($token, 'acme-tenant'));
    }

    private function resign(string $token, string $from, string $to): string
    {
        $pair = json_decode((string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_keypair.json'), true);
        $secret = (string) base64_decode(strtr($pair['secret_key_b64url'], '-_', '+/'), true);
        [$header, $payload] = explode('.', $token);
        $json = str_replace($from, $to, (string) base64_decode(strtr($payload, '-_', '+/'), true));
        self::assertStringContainsString($to, $json);
        $input = $header . '.' . rtrim(strtr(base64_encode($json), '+/', '-_'), '=');

        return $input . '.' . rtrim(strtr(base64_encode(sodium_crypto_sign_detached($input, $secret)), '+/', '-_'), '=');
    }
}
