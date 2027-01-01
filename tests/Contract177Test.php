<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Tests\Fixtures\RoutedHandler;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** Smaller clauses of contract 1.77: §12.1 rule 12e, §12.3 rule 6, §20.2 rule 1. */
final class Contract177Test extends TestCase
{
    private const ID = '11111111-1111-4111-8111-111111111111';

    private static function client(RoutedHandler $routes, ?string $issuer = null): AxiamClient
    {
        $routes->on('POST', '/api/v1/auth/login', new Response(
            200,
            ['Set-Cookie' => ['axiam_access=session-token; Path=/', 'axiam_csrf=csrf-value; Path=/']],
            (string) json_encode(['user' => ['id' => self::ID]]),
        ));

        return new AxiamClient(
            'https://axiam.test',
            'acme',
            orgId: self::ID,
            oidcClientId: 'app',
            oidcTenantId: self::ID,
            expectedIssuer: $issuer,
            retryEnabled: false,
            transportHandler: $routes,
        );
    }

    public function testAProtectionApiCallCarriesThePatAndNothingOfTheSession(): void
    {
        $routes = (new RoutedHandler())->on('POST', '/uma2/perm', RoutedHandler::json(201, ['ticket' => 'tk']));
        $client = self::client($routes);
        $client->login('a@b.test', 'pw');

        $client->umaRequestTicket('the-pat', [
            new \Axiam\Sdk\Oidc\RequestedPermission(self::ID, ['read']),
        ]);

        $request = $routes->requests[array_key_last($routes->requests)];
        self::assertSame(['Bearer the-pat'], $request->getHeader('Authorization'));
        self::assertFalse($request->hasHeader('Cookie'));
        self::assertFalse($request->hasHeader('X-CSRF-Token'));
    }

    public function testAnEmptyPatIsRefusedRatherThanReplacedByTheSession(): void
    {
        $routes = new RoutedHandler();
        $client = self::client($routes);
        $client->login('a@b.test', 'pw');

        $this->expectException(AuthError::class);
        $client->umaListResources('');
    }

    public function testADiscoveryDocumentIsHeldToTheConfiguredIssuer(): void
    {
        $document = [
            'issuer' => 'https://issuer.test',
            'authorization_endpoint' => 'https://issuer.test/oauth2/authorize',
            'token_endpoint' => 'https://issuer.test/oauth2/token',
            'userinfo_endpoint' => 'https://issuer.test/oauth2/userinfo',
            'jwks_uri' => 'https://issuer.test/oauth2/jwks',
            'revocation_endpoint' => 'https://issuer.test/oauth2/revoke',
            'introspection_endpoint' => 'https://issuer.test/oauth2/introspect',
            'response_types_supported' => ['code'],
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['EdDSA'],
            'scopes_supported' => ['openid'],
            'token_endpoint_auth_methods_supported' => ['client_secret_post'],
            'claims_supported' => ['sub'],
            'grant_types_supported' => [],
        ];
        $routes = (new RoutedHandler())
            ->on('GET', '/.well-known/openid-configuration', RoutedHandler::json(200, $document));

        // Unconfigured, and configured to the same value: the base URL never counts.
        self::assertSame('https://issuer.test', self::client($routes)->oidcDiscover()->issuer);
        self::assertSame(
            'https://issuer.test',
            self::client($routes, 'https://issuer.test')->oidcDiscover()->issuer,
        );

        $this->expectException(AuthError::class);
        self::client($routes, 'https://other.test')->oidcDiscover();
    }

    public function testCompletionsPassTheCallbackAddressAndIssuerThrough(): void
    {
        $answer = new Response(200, ['Set-Cookie' => 'axiam_access=next; Path=/'], (string) json_encode([
            'user_id' => self::ID, 'session_id' => self::ID, 'redirect_uri' => 'https://app.test/',
        ]));
        $routes = (new RoutedHandler())
            ->on('POST', '/api/v1/auth/federation/oidc/callback', $answer)
            ->on('POST', '/api/v1/auth/federation/oauth2/callback', $answer)
            ->on('POST', '/api/v1/users/me/federation-links/complete', RoutedHandler::json(200, ['link' => []]))
            ->on('POST', '/api/v1/users/me/federation-links/step-up/complete', RoutedHandler::json(200, []));
        $client = self::client($routes);
        $client->login('a@b.test', 'pw');
        $extra = '"callback_config_id":"' . self::ID . '","iss":"https://idp.test"';
        $body = static fn (): string => (string) $routes->requests[array_key_last($routes->requests)]->getBody();

        foreach (['ssoComplete', 'ssoCompleteOauth2', 'completeProviderLink', 'completeProviderLinkStepUp'] as $op) {
            $client->login('a@b.test', 'pw');
            $client->{$op}('s', 'c', self::ID, 'https://idp.test');
            self::assertStringContainsString($extra, stripslashes($body()), $op);
            $client->login('a@b.test', 'pw');
            $client->{$op}('s', 'c');
            self::assertSame('{"state":"s","code":"c"}', $body(), $op);
        }
    }

    public function testAGzipExportCutShortIsAnError(): void
    {
        $whole = (string) gzencode('{"users":[1,2,3]}');
        foreach ([$whole => false, substr($whole, 0, -6) => true] as $body => $cut) {
            $routes = (new RoutedHandler())->on(
                'GET',
                '/api/v1/account/export/tok',
                new Response(200, ['Content-Encoding' => 'gzip'], (string) $body),
            );
            $client = self::client($routes);
            $client->login('a@b.test', 'pw');
            try {
                self::assertSame('{"users":[1,2,3]}', $client->privacy()->downloadExport('tok'));
                self::assertFalse($cut, 'a cut stream is no export');
            } catch (\Axiam\Sdk\Core\NetworkError) {
                self::assertTrue($cut);
            }
        }
    }
}
