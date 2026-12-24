<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Ssf\InMemoryReplayStore;
use Axiam\Sdk\Ssf\ReplayStore;
use Axiam\Sdk\Ssf\SetFailureReason;
use Axiam\Sdk\Ssf\SetVerificationError;
use Axiam\Sdk\Ssf\SsfEventTypes;
use Axiam\Sdk\Ssf\SsfReceiver;
use Axiam\Sdk\Tests\Fixtures\AccessTokenFixtureTrait;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/** Contract 1.75, §32.7 steps 8 and 9: a captured SET cannot be replayed. */
final class SetAgeTest extends TestCase
{
    use AccessTokenFixtureTrait;

    private const NOW = 1800000000;
    private const WINDOW = SsfReceiver::MIN_REPLAY_WINDOW_SECONDS;

    /** @var list<int> the lengths the store was asked to keep an entry for */
    private array $kept = [];

    private int $now = self::NOW;

    private function receiver(?ReplayStore $store = null, int $window = self::WINDOW): SsfReceiver
    {
        $jwks = (string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_jwks.json');

        return new SsfReceiver(
            http: new Client(['handler' => HandlerStack::create(new MockHandler(array_fill(0, 3, new Response(200, [], $jwks))))]),
            baseUrl: 'https://api.test',
            issuer: 'https://api.test',
            audience: 'rx',
            jwksUri: 'https://api.test/oauth2/jwks',
            accessTokenProvider: static fn (): Sensitive => new Sensitive('t'),
            replayWindowSeconds: $window,
            replayStore: $store ?? new class (function (int $seconds): void {
                $this->kept[] = $seconds;
            }) implements ReplayStore {
                public function __construct(private readonly \Closure $record)
                {
                }

                public function checkAndRecord(string $jti, int $windowSeconds): bool
                {
                    ($this->record)($windowSeconds);

                    return true;
                }
            },
            retryEnabled: false,
            clock: fn (): int => $this->now,
        );
    }

    /** @param array<string,mixed> $extra */
    private function set(int|float $iat, array $extra = []): string
    {
        return $this->mintAccessToken(
            $extra + [
                'iss' => 'https://api.test', 'aud' => 'rx', 'jti' => 'e1', 'iat' => $iat,
                'sub_id' => ['format' => 'opaque', 'id' => 'x'],
                'events' => [SsfEventTypes::SESSION_REVOKED => new \stdClass()],
            ],
            ['typ' => 'secevent+jwt'],
            removeClaims: ['exp', 'sub', 'tenant_id'],
        );
    }

    /** @return iterable<string, array{int|float, bool}> */
    public static function ages(): iterable
    {
        yield 'now' => [self::NOW, true];
        yield 'oldest accepted' => [self::NOW - self::WINDOW, true];
        yield 'one second too old' => [self::NOW - self::WINDOW - 1, false];
        yield 'half a second too old' => [self::NOW - self::WINDOW - 0.5, false];
        yield 'latest accepted' => [self::NOW + 300, true];
        yield 'one second early' => [self::NOW + 301, false];
        yield 'zero' => [0, false];
        yield 'negative' => [-self::NOW, false];
        yield 'huge' => [1.0e300, false];
        yield 'largest integer' => [PHP_INT_MAX, false];
    }

    /** @dataProvider ages */
    public function testTheAgeIsBoundedOnBothSides(int|float $iat, bool $accepted): void
    {
        try {
            $this->receiver()->verifySet($this->set($iat));
            self::assertTrue($accepted, 'accepted');
            self::assertSame([self::WINDOW + 600], $this->kept);
        } catch (SetVerificationError $e) {
            self::assertFalse($accepted, $e->getMessage());
            self::assertSame(SetFailureReason::InvalidRequest, $e->failureReason);
            self::assertSame([], $this->kept, 'a refused SET is not recorded');
        }
    }

    public function testACapturedSetIsRefusedAfterItsRecordExpired(): void
    {
        $receiver = $this->receiver(new InMemoryReplayStore(fn (): int => $this->now));
        $set = $this->set(self::NOW);
        $receiver->verifySet($set);

        foreach ([[self::WINDOW, SetFailureReason::Replayed], [self::WINDOW + 601, SetFailureReason::InvalidRequest]] as [$later, $reason]) {
            $this->now = self::NOW + $later;
            try {
                $receiver->verifySet($set);
                self::fail('accepted again');
            } catch (SetVerificationError $e) {
                self::assertSame($reason, $e->failureReason);
            }
        }
    }

    public function testAHugeReplayWindowOverflowsNothing(): void
    {
        $receiver = $this->receiver(new InMemoryReplayStore(fn (): int => $this->now), PHP_INT_MAX);
        $set = $this->set(self::NOW);
        $receiver->verifySet($set);

        $this->expectException(SetVerificationError::class);
        $receiver->verifySet($set);
    }

    public function testAFutureNbfIsRefusedBeyondTheTolerance(): void
    {
        foreach ([3600, 301] as $ahead) {
            try {
                $this->receiver()->verifySet($this->set(self::NOW, ['nbf' => self::NOW + $ahead]));
                self::fail("an nbf $ahead s ahead was accepted");
            } catch (SetVerificationError $e) {
                self::assertSame(SetFailureReason::InvalidRequest, $e->failureReason);
            }
        }
        $this->receiver()->verifySet($this->set(self::NOW, ['nbf' => self::NOW + 300]));
        self::assertNotSame([], $this->kept);
    }
}
