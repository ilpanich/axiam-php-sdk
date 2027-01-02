<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Management\ValidationError;
use Axiam\Sdk\Mcp\McpGuardOptions;
use Axiam\Sdk\Tests\Fixtures\RoutedHandler;
use PHPUnit\Framework\TestCase;

/** Audit hardening entries (TA-54). */
final class HardeningTest extends TestCase
{
    public function testABatchAnswerWithAnotherNumberOfResultsIsRefused(): void
    {
        $routes = (new RoutedHandler())->on(
            'POST',
            '/api/v1/authz/check/batch',
            RoutedHandler::json(200, ['results' => [['allowed' => true]]]),
        );
        $client = new AxiamClient('https://axiam.test', 'acme', retryEnabled: false, transportHandler: $routes);
        $resource = '11111111-1111-4111-8111-111111111111';

        $this->expectException(NetworkError::class);
        $client->batchCheck([
            ['action' => 'read', 'resourceId' => $resource],
            ['action' => 'write', 'resourceId' => $resource],
        ]);
    }

    public function testTheMcpGuardExemptsOnlyAWellKnownDocumentPath(): void
    {
        foreach (['https://h.example/admin/users', 'https://h.example', 'https://h.example/.well-known/oauth-protected-resource-x'] as $url) {
            $options = McpGuardOptions::build('test', $url, 'https://h.example/mcp');
            self::assertSame($url, $options->resourceMetadataUrl);
            $path = parse_url($url, PHP_URL_PATH) ?? '/';
            foreach ([$path, '', '/'] as $requested) {
                self::assertFalse($options->isMetadataDocumentRequest('GET', $requested), $url);
            }
        }
    }
}
