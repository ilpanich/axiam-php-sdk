<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Oidc\IdTokenValidator;
use PHPUnit\Framework\TestCase;

/** §12.4 rule 8: an ID token names its subject with a non-empty string. */
final class IdTokenSubjectTest extends TestCase
{
    /** @return iterable<string, array{array<string,mixed>}> */
    public static function badSubjects(): iterable
    {
        yield 'absent' => [[]];
        yield 'empty' => [['sub' => '']];
        yield 'a number' => [['sub' => 7]];
        yield 'null' => [['sub' => null]];
    }

    /**
     * @dataProvider badSubjects
     * @param array<string,mixed> $sub
     */
    public function testAnIdTokenWithoutASubjectIsRefused(array $sub): void
    {
        $claims = $sub + ['iss' => 'https://i', 'aud' => 'app', 'iat' => time(), 'exp' => time() + 60];

        try {
            IdTokenValidator::checkClaims($claims, 'https://i', 'app');
            self::fail('accepted');
        } catch (AuthError $e) {
            self::assertSame('invalid_signature', $e->getReason());
        }
    }
}
