<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Fixtures;

use Axiam\Sdk\Oidc\MemoryOidcStateStore;
use Axiam\Sdk\Oidc\OidcStateEntry;
use Axiam\Sdk\Oidc\OidcStateStoreInterface;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\Utils;
use Psr\Http\Message\RequestInterface;

/**
 * Makes a queue of canned answers behave as AXIAM does for a login flow: a code exchange is
 * answered with an `id_token` carrying the nonce of the login being completed.
 */
trait ConformingTokenServerTrait
{
    use OidcJwtFixtureTrait;

    private ?string $consumedNonce = null;

    /** A memory store that remembers the nonce of the entry last consumed. */
    private function stateStore(): OidcStateStoreInterface
    {
        $remember = function (string $nonce): void {
            $this->consumedNonce = $nonce;
        };

        return new class ($remember) implements OidcStateStoreInterface {
            private MemoryOidcStateStore $inner;

            public function __construct(private readonly \Closure $remember)
            {
                $this->inner = new MemoryOidcStateStore();
            }

            public function save(OidcStateEntry $entry): void
            {
                $this->inner->save($entry);
            }

            public function consume(string $state): ?OidcStateEntry
            {
                $entry = $this->inner->consume($state);
                if ($entry !== null) {
                    ($this->remember)($entry->nonce);
                }

                return $entry;
            }

            public function size(): int
            {
                return $this->inner->size();
            }
        };
    }

    private function conforming(callable $queue, string $issuer, string $clientId): callable
    {
        $exchanged = false;

        return function (RequestInterface $request, array $options) use ($queue, $issuer, $clientId, &$exchanged) {
            $path = $request->getUri()->getPath();
            if ($path === '/oauth2/jwks') {
                return Create::promiseFor(new Response(200, [], (string) json_encode($this->fixtureJwks())));
            }
            if ($exchanged && $path === '/.well-known/openid-configuration') {
                return Create::promiseFor(new Response(200, [], (string) json_encode(['jwks_uri' => $issuer . '/oauth2/jwks'])));
            }
            $answer = $queue($request, $options);
            if ($path !== '/oauth2/token') {
                return $answer;
            }
            $exchanged = true;

            return $answer->then(function (Response $response) use ($issuer, $clientId): Response {
                $body = json_decode((string) $response->getBody(), true);
                if ($response->getStatusCode() !== 200 || !is_array($body) || !isset($body['access_token']) || isset($body['id_token'])) {
                    return $response;
                }
                $body['id_token'] = $this->signIdToken([
                    'iss' => $issuer,
                    'sub' => 'user-0001',
                    'aud' => $clientId,
                    'exp' => time() + 900,
                    'iat' => time(),
                    'nonce' => $this->consumedNonce,
                ]);

                return $response->withBody(Utils::streamFor((string) json_encode($body)));
            });
        };
    }
}
