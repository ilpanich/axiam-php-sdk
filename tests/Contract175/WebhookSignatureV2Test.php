<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Webhook\AxiamWebhooks;
use Axiam\Sdk\Webhook\WebhookEvent;
use Axiam\Sdk\Webhook\WebhookVerificationException;
use PHPUnit\Framework\TestCase;

/**
 * Webhook signature v2 (CONTRACT.md §13, contract 1.75), driven by the shared vectors in
 * tests/Fixtures, which are copied unchanged.
 */
final class WebhookSignatureV2Test extends TestCase
{
    /** @return array<string, array{array<string, mixed>}> */
    public static function vectorProvider(): array
    {
        $raw = file_get_contents(__DIR__ . '/../Fixtures/webhook-signature-vectors.json');
        $cases = [];
        foreach (json_decode((string) $raw, true, 16, JSON_THROW_ON_ERROR)['cases'] as $case) {
            $cases[$case['name']] = [$case];
        }

        return $cases;
    }

    /** @return array<string, mixed> */
    private static function vector(string $name): array
    {
        return self::vectorProvider()[$name][0];
    }

    /** @param array<string, mixed> $case */
    private static function run_(array $case, ?string $header = null): WebhookEvent
    {
        return AxiamWebhooks::verify(
            new Sensitive($case['secret']),
            $header ?? $case['signature_header'],
            (string) hex2bin($case['body_hex']),
            now: static fn (): int => $case['now'],
            deliveryId: $case['delivery_header'],
            eventType: $case['event_header'],
            requireV2: $case['require_v2'],
        );
    }

    public function testThereAreSeventeenVectors(): void
    {
        self::assertCount(17, self::vectorProvider());
    }

    /**
     * @dataProvider vectorProvider
     * @param array<string, mixed> $case
     */
    public function testVector(array $case): void
    {
        if ($case['expect'] === 'reject') {
            $this->expectException(WebhookVerificationException::class);
            self::run_($case);

            return;
        }

        $event = self::run_($case);
        self::assertSame($case['signed_by'], $event->signatureVersion);
        if ($case['signed_by'] === 'v2') {
            self::assertSame($case['delivery_header'], $event->deliveryId);
            self::assertSame($case['event_header'], $event->eventType);
        } else {
            self::assertNull($event->deliveryId);
            self::assertSame('user.created', $event->eventType);
        }
    }

    public function testOnlyTheSecondOfTwoSignaturesMatches(): void
    {
        $mixed = self::vector('mixed');
        [$t, $v1, $v2] = explode(',', $mixed['signature_header']);
        $wrongV1 = 'v1=' . str_repeat('00', 32);
        $wrongV2 = 'v2=' . str_repeat('00', 64);

        $only1 = self::vector('v1_only_default');
        self::assertSame('v1', self::run_($only1, "$t,$wrongV1,$v1")->signatureVersion);
        self::assertSame('v2', self::run_($mixed, "$t,$v1,$wrongV2,$v2")->signatureVersion);
        self::assertSame('v2', self::run_($mixed, "$t,$v1,v2=zz,v2=ab,$v2")->signatureVersion);
        self::assertSame('v1', self::run_($only1, "$t,v1=zz,v1=abc,$v1")->signatureVersion);
    }

    /** @return array<string, array{string, string}> */
    public static function unsignableProvider(): array
    {
        $id = '0197f3a0-0000-7000-8000-000000000001';

        return [
            'empty id' => ['', 'user.created'],
            'space in id' => ['a b', 'user.created'],
            'long id' => [str_repeat('x', 129), 'user.created'],
            'id with newline' => ["$id\n", 'user.created'],
            'empty type' => [$id, ''],
            'long type' => [$id, str_repeat('x', 256)],
            'non-ASCII type' => [$id, 'user.créated'],
        ];
    }

    /** @dataProvider unsignableProvider */
    public function testUnsignableHeaderValuesAreRefusedAlthoughV1Matches(string $id, string $type): void
    {
        $this->expectException(WebhookVerificationException::class);
        self::run_(array_merge(self::vector('mixed'), ['delivery_header' => $id, 'event_header' => $type]));
    }

    public function testOneHeaderValueAloneLeavesV1(): void
    {
        $event = self::run_(array_merge(self::vector('mixed'), ['event_header' => null]));
        self::assertSame('v1', $event->signatureVersion);
        self::assertNull($event->deliveryId);
    }

    /** @return array<string, array{string}> */
    public static function badHeaderProvider(): array
    {
        [$t, $v1, $v2] = explode(',', self::vector('mixed')['signature_header']);
        $wrongV2 = 'v2=' . str_repeat('00', 64);

        return [
            'wrong v1' => ["$t,v1=" . str_repeat('00', 32)],
            'wrong v2' => ["$t,$v1,$wrongV2"],
            'empty v2 beside a good v1' => ["$t,$v1,v2="],
            'negative t' => ["t=-1,$v1,$v2"],
            'huge t' => ['t=' . str_repeat('9', 400) . ",$v1,$v2"],
        ];
    }

    /** @dataProvider badHeaderProvider */
    public function testRefusalNamesNeitherSignatureNorSecret(string $header): void
    {
        $mixed = self::vector('mixed');
        $body = (string) hex2bin($mixed['body_hex']);
        $secrets = [
            $mixed['secret'],
            hash_hmac('sha256', $mixed['now'] . '.' . $body, $mixed['secret']),
            substr(explode(',', $mixed['signature_header'])[2], 3),
        ];

        try {
            self::run_($mixed, $header);
            self::fail('accepted');
        } catch (WebhookVerificationException $e) {
            foreach ($secrets as $secret) {
                self::assertStringNotContainsString($secret, $e->getMessage());
            }
        }
    }
}
