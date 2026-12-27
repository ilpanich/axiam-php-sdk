<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Management;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Management\ConflictError;
use Axiam\Sdk\Management\Models\AccountLockReport;
use Axiam\Sdk\Management\Models\UserStatus;
use Axiam\Sdk\Oidc\OidcClient;
use GuzzleHttp\Psr7\Response;

/**
 * Contract 1.75, final spec: revoking a registration token (H-063), the backend's
 * statement of the end user's address on a token exchange (§15.2 rule 11), the status an
 * account had before a lock report, and the decoding of a body from a server up to 1.7.1.
 */
final class Contract175VendorTest extends ManagementTestCase
{
    private const ID = '22222222-2222-4222-8222-222222222222';

    public function testARegistrationTokenIsRevoked(): void
    {
        $client = $this->signedInWith(new Response(204));
        $client->management()->oauth2Clients()->revokeRegistrationToken(self::ID);

        $request = $this->lastRequest();
        self::assertSame('DELETE', $request->getMethod());
        self::assertSame(
            '/api/v1/oauth2-clients/registration-tokens/' . self::ID,
            $request->getUri()->getPath(),
        );
    }

    public function testAUsedRegistrationTokenIsAConflict(): void
    {
        $client = $this->signedInWith(new Response(409, [], (string) json_encode([
            'error' => 'conflict',
            'message' => 'The token has already been used',
        ])));

        $this->expectException(ConflictError::class);
        $client->management()->oauth2Clients()->revokeRegistrationToken(self::ID);
    }

    public function testARevokedTokenListsWhenItWasRevoked(): void
    {
        $client = $this->signedInWith(new Response(200, [], (string) json_encode([[
            'id' => self::ID,
            'tenant_id' => self::ID,
            'name' => 'ci',
            'created_by' => self::ID,
            'expires_at' => '2026-12-28T00:00:00Z',
            'created_at' => '2026-12-27T00:00:00Z',
            'revoked_at' => '2026-12-27T01:00:00Z',
        ]])));

        $tokens = $client->management()->oauth2Clients()->listRegistrationTokens();
        self::assertSame('2026-12-27T01:00:00Z', $tokens[0]->revokedAt);
    }

    public function testALockReportSaysTheStatusTheAccountHad(): void
    {
        $report = [
            'id' => self::ID,
            'tenant_id' => self::ID,
            'user_id' => self::ID,
            'status' => 'open',
            'change_id' => self::ID,
            'changed_at' => '2026-12-27T00:00:00Z',
            'reported_at' => '2026-12-27T00:00:00Z',
            'old_email' => 'a@example.test',
            'new_email' => 'b@example.test',
            'previous_address_restored' => true,
            'email_restored' => true,
            'lock_incomplete' => false,
        ];
        self::assertNull(AccountLockReport::fromArray($report)->previousStatus);

        $report['previous_status'] = 'PendingVerification';
        self::assertSame(
            UserStatus::PendingVerification,
            AccountLockReport::fromArray($report)->previousStatus,
        );
    }

    public function testAFederationListingFromAServerUpTo171Decodes(): void
    {
        $client = $this->signedInClient(200, [
            'items' => [[
                'id' => self::ID,
                'tenant_id' => self::ID,
                'provider' => 'corp',
                'provider_kind' => 'saml',
                'protocol' => 'Saml',
                'client_id' => 'axiam',
                'enabled' => true,
                'allow_sha1_signatures' => false,
                'native_login' => ['client_ids' => [], 'enabled' => false, 'max_token_age_secs' => 300],
                'allow_tenant_inheritance' => false,
                'allowed_algorithms' => [],
                'allowed_issuer_tenants' => [],
                'attribute_map' => null,
                'effective_scopes' => [],
                'has_bundled_mark' => false,
                'mints_client_secret' => false,
                'pkce_required' => false,
                'scopes' => [],
                'token_exchange' => [
                    'accepted_audiences' => [],
                    'enabled' => false,
                    'max_token_age_secs' => 300,
                    'scope_map' => [],
                    'subject_mapping' => 'email',
                ],
                'created_at' => '2026-10-05T00:00:00Z',
                'updated_at' => '2026-10-05T00:00:00Z',
            ]],
            'total' => 1,
            'offset' => 0,
            'limit' => 50,
        ]);

        $config = $client->management()->federation()->listConfigs()->items[0];
        self::assertFalse($config->managesAccounts);
        self::assertSame([], $config->tokenExchange->allowedClientIds);
        self::assertFalse($config->tokenExchange->singleUse);
    }

    /**
     * @return iterable<string,array{?string}>
     */
    public static function addresses(): iterable
    {
        yield 'none' => [null];
        yield 'one' => ['2001:db8::1'];
    }

    /** @dataProvider addresses */
    public function testClientIpIsSentOnceAndOnlyWhenGiven(?string $address): void
    {
        $history = [];
        $stack = \GuzzleHttp\HandlerStack::create(new \GuzzleHttp\Handler\MockHandler([
            new Response(200, [], (string) json_encode([
                'access_token' => 'narrow',
                'issued_token_type' => OidcClient::ACCESS_TOKEN_TYPE,
                'token_type' => 'Bearer',
                'expires_in' => 300,
            ])),
        ]));
        $stack->push(\GuzzleHttp\Middleware::history($history));
        $client = new AxiamClient(
            self::BASE_URL,
            self::TENANT,
            oidcClientId: 'gateway',
            oidcClientSecret: 'gateway-secret',
            oidcTenantId: self::ID,
            transportHandler: $stack,
        );

        $client->tokenExchange(
            'subject',
            OidcClient::ACCESS_TOKEN_TYPE,
            configuration: new \Axiam\Sdk\Oidc\OidcConfiguration(
                issuer: self::BASE_URL,
                authorization_endpoint: self::BASE_URL . '/oauth2/authorize',
                token_endpoint: self::BASE_URL . '/oauth2/token',
                userinfo_endpoint: self::BASE_URL . '/oauth2/userinfo',
                jwks_uri: self::BASE_URL . '/oauth2/jwks',
                revocation_endpoint: self::BASE_URL . '/oauth2/revoke',
                introspection_endpoint: self::BASE_URL . '/oauth2/introspect',
                response_types_supported: ['code'],
                subject_types_supported: ['public'],
                id_token_signing_alg_values_supported: ['EdDSA'],
                scopes_supported: ['openid'],
                token_endpoint_auth_methods_supported: ['client_secret_post'],
                claims_supported: ['sub'],
                grant_types_supported: ['urn:ietf:params:oauth:grant-type:token-exchange'],
            ),
            clientIp: $address,
        );

        parse_str((string) $history[0]['request']->getBody(), $form);
        self::assertSame($address, $form['axiam_client_ip'] ?? null);
    }

    public function testAnUnknownRegistrationTokenIsNotFound(): void
    {
        $client = $this->signedInWith(new Response(404, ['Content-Type' => 'application/json'], (string) json_encode([
            'error' => 'not_found',
            'message' => 'Resource not found',
        ])));

        $this->expectException(\Axiam\Sdk\Management\NotFoundError::class);
        $client->management()->oauth2Clients()->revokeRegistrationToken(self::ID);
    }

    /** `scope_map` is a map: an empty one is `{}`, which the server reads, never `[]`. */
    public function testAnEmptyScopeMapIsSentAsAnObject(): void
    {
        $client = $this->signedInWith(new Response(500));
        $trust = new \Axiam\Sdk\Management\Models\TokenExchangeTrustRequest(enabled: true, scopeMap: []);

        try {
            $client->management()->federation()->updateConfig(
                self::ID,
                new \Axiam\Sdk\Management\Models\UpdateFederationConfigRequest(tokenExchange: $trust),
            );
        } catch (\Axiam\Sdk\Core\NetworkError) {
        }

        self::assertStringContainsString('"scope_map":{}', (string) $this->lastRequest()->getBody());
    }
}
