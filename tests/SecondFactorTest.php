<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\Account\FactorProof;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Tests\Fixtures\RoutedHandler;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** CONTRACT.md §5.2 rule 4, §24.1 (contract 1.77): the second proof and where it comes from. */
final class SecondFactorTest extends TestCase
{
    private const ID = '11111111-1111-4111-8111-111111111111';
    private const RESET = '/api/v1/users/' . self::ID . '/reset-mfa';

    private static function client(RoutedHandler $routes): AxiamClient
    {
        $routes->on('POST', '/api/v1/auth/login', new Response(
            200,
            ['Set-Cookie' => 'axiam_access=t0ken; Path=/'],
            (string) json_encode(['user' => ['id' => self::ID]]),
        ));
        $client = new AxiamClient('https://axiam.test', 'acme', orgId: self::ID, transportHandler: $routes);
        $client->login('admin@axiam.test', 'pw');

        return $client;
    }

    private static function lastBody(RoutedHandler $routes): string
    {
        return (string) $routes->requests[array_key_last($routes->requests)]->getBody();
    }

    public function testEachFormOfFactorProofAndTheStepUpTokenReachTheWire(): void
    {
        $routes = (new RoutedHandler())
            ->on('POST', self::RESET, new Response(204))
            ->on('POST', '/api/v1/auth/mfa/confirm', RoutedHandler::json(200, ['mfa_enabled' => true]));
        $client = self::client($routes);

        $client->users()->resetMfa(self::ID, stepUpToken: new Sensitive('su'), factorProof: FactorProof::totp('111111'));
        self::assertSame(
            '{"step_up_token":"su","factor_proof":{"totp_code":"111111"}}',
            self::lastBody($routes),
        );

        $client->mfaConfirm('222222', 'pw', factorProof: FactorProof::webauthn('st', '{"id":"k","ext":{}}'));
        self::assertSame(
            '{"totp_code":"222222","current_password":"pw","factor_proof":{"state_token":"st","response":{"id":"k","ext":{}}}}',
            self::lastBody($routes),
        );

        $client->mfaConfirm('222222');
        self::assertSame('{"totp_code":"222222"}', self::lastBody($routes));
    }

    public function testAChangeCarryingAProofIsNotSentAgainAfterA401(): void
    {
        $routes = (new RoutedHandler())
            ->on('POST', self::RESET, new Response(401))
            ->on('POST', '/api/v1/auth/refresh', new Response(200));
        $client = self::client($routes);
        $sent = count($routes->requests);

        try {
            $client->users()->resetMfa(self::ID, stepUpToken: new Sensitive('su'));
            self::fail('a 401 is the caller\'s');
        } catch (AuthError) {
            self::assertCount($sent + 1, $routes->requests);
        }
    }

    public function testStepUpStartAnswersAChallengeAndSendsNoBody(): void
    {
        $routes = (new RoutedHandler())->on(
            'POST',
            '/api/v1/auth/webauthn/step-up/start',
            RoutedHandler::json(200, ['challenge' => ['publicKey' => []], 'state_token' => 'st']),
        );
        $challenge = self::client($routes)->webauthnStepUpStart();

        self::assertSame('st', $challenge->stateToken->reveal());
        self::assertSame('', self::lastBody($routes));
    }

    public function testAResponseThatIsNoJsonObjectIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        FactorProof::webauthn('st', '[1]');
    }
}
