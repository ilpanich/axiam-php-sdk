<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AxiamException;
use Axiam\Sdk\Oidc\OidcConfiguration;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/** A tenant configured by UUID is the `tenant_id` of the code exchange. */
final class CodeExchangeTenantTest extends TestCase
{
    private const TENANT = '11111111-1111-1111-1111-111111111111';
    private const OTHER = '22222222-2222-2222-2222-222222222222';

    private function sentQuery(string $tenant, ?string $oidcTenantId): ?string
    {
        $query = null;
        $client = new AxiamClient(
            'https://api.test',
            $tenant,
            oidcClientId: 'app',
            oidcTenantId: $oidcTenantId,
            transportHandler: static function (RequestInterface $request) use (&$query) {
                $query = $request->getUri()->getQuery();

                return Create::promiseFor(new Response(400, [], '{"error":"invalid_grant"}'));
            },
        );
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
        try {
            $client->oidcExchange('code', 'verifier', 'https://app.test/cb', 'nonce', configuration: $configuration);
        } catch (AxiamException) {
            // The answer does not matter, only the request.
        }

        return $query;
    }

    public function testAUuidTenantIsUsedWhenNoOidcTenantIdIsGiven(): void
    {
        self::assertSame('tenant_id=' . self::TENANT, $this->sentQuery(self::TENANT, null));
        self::assertSame('tenant_id=' . self::OTHER, $this->sentQuery(self::TENANT, self::OTHER));
        self::assertNull($this->sentQuery('acme', null));
    }
}
