<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Mcp;

use Axiam\Sdk\Mcp\McpGuardOptions;
use PHPUnit\Framework\TestCase;

/** CONTRACT.md §28.5 rule 3: a guard with a metadata URL admits one audience. */
final class McpSingleAudienceTest extends TestCase
{
    private const URL = 'https://mcp.example.com/.well-known/oauth-protected-resource';
    private const RESOURCE = 'https://mcp.example.com';

    public function testSeveralDistinctAudiencesRefuseToStart(): void
    {
        foreach ([[self::RESOURCE, 'axiam:user'], ['axiam:user', self::RESOURCE]] as $audiences) {
            try {
                McpGuardOptions::build('t', self::URL, $audiences);
                self::fail('accepted ' . implode(',', $audiences));
            } catch (\Throwable $e) {
                self::assertStringContainsString('one value', $e->getMessage());
            }
        }
    }

    public function testOneAudienceOnceOrTwiceIsAccepted(): void
    {
        foreach ([self::RESOURCE, [self::RESOURCE], [self::RESOURCE, self::RESOURCE]] as $audience) {
            self::assertSame(self::URL, McpGuardOptions::build('t', self::URL, $audience)->resourceMetadataUrl);
        }
    }
}
