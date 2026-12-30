<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\Tests\Management\ManagementTestCase;

/** CONTRACT.md §27.4 rule 6 (contract 1.76): the path values that are text, not UUIDs. */
final class TextPathParamsTest extends ManagementTestCase
{
    public function testTotpAndAUrlClientIdReachTheWireAsOneSegmentEach(): void
    {
        $client = $this->signedInClient();
        $client->users()->deleteMfaMethod(self::ORG_ID, 'totp');
        self::assertStringEndsWith('/mfa-methods/totp', $this->lastRequest()->getUri()->getPath());

        $client = $this->signedInClient();
        $client->privacy()->withdrawScopeConsent('https://app.example/client');
        self::assertStringContainsString('https%3A%2F%2Fapp.example%2Fclient', $this->lastRequest()->getUri()->getPath());
    }
}
