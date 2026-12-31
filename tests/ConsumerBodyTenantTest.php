<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\Amqp\Consumer;
use Axiam\Sdk\Amqp\SignedEventType;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

/**
 * CONTRACT.md §8, "The body names the consumer's tenant" (contract 1.76): every holder of a
 * tenant's subkey can sign, so a correctly signed body naming another tenant is refused as
 * `malformed`, before its nonce is recorded.
 */
final class ConsumerBodyTenantTest extends TestCase
{
    /** Hex letters, so that upper and lower case differ. */
    private const TENANT = 'abcdefab-cdef-4bcd-afab-cdefabcdefab';

    private string $key;

    /** @var list<string> */
    private array $outcomes = [];

    /** @var list<string> */
    private array $reasons = [];

    protected function setUp(): void
    {
        $this->key = random_bytes(32);
    }

    private function consumer(string $configured): Consumer
    {
        $logger = new class (function (string $tenant, string $reason) use ($configured): void {
            self::assertSame($configured, $tenant);
            $this->reasons[] = $reason;
        }) extends AbstractLogger {
            public function __construct(private readonly \Closure $record)
            {
            }

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                ($this->record)($context['tenant_id'], $context['reason']);
            }
        };

        return new Consumer($this->key, $configured, SignedEventType::AuthzRequest, $logger);
    }

    private function deliver(Consumer $consumer, string $tenant, string $nonce): void
    {
        $canonical = (string) json_encode([
            'correlation_id' => '11111111-1111-1111-1111-111111111111',
            'tenant_id' => $tenant,
            'subject_id' => '33333333-3333-3333-3333-333333333333',
            'action' => 'read',
            'resource_id' => '44444444-4444-4444-4444-444444444444',
            'key_version' => 2,
            'nonce' => $nonce,
            'issued_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
        $body = substr($canonical, 0, -1) . ',"hmac_signature":"' . hash_hmac('sha256', $canonical, $this->key) . '"}';

        $consumer->verifyAndDispatch(
            $body,
            function (): void {
                $this->outcomes[] = 'handled';
            },
            ack: function (): void {
                $this->outcomes[] = 'ack';
            },
            nackNoRequeue: function (): void {
                $this->outcomes[] = 'nack';
            },
            nackRequeue: function (): void {
                $this->outcomes[] = 'requeue';
            },
            exchange: '',
            routingKey: 'q',
        );
    }

    /** @return iterable<string, array{string}> */
    public static function otherTenants(): iterable
    {
        yield 'another tenant' => ['22222222-2222-2222-2222-222222222222'];
        yield 'not a UUID' => ['not-a-uuid'];
    }

    /** @dataProvider otherTenants */
    public function testABodyOfAnotherTenantIsMalformedAndSpendsNoNonce(string $other): void
    {
        $consumer = $this->consumer(self::TENANT);
        $nonce = '55555555-5555-5555-5555-555555555555';

        $this->deliver($consumer, $other, $nonce);

        self::assertSame(['nack'], $this->outcomes);
        self::assertSame(['malformed'], $this->reasons);

        // The refused body left the nonce unspent.
        $this->deliver($consumer, self::TENANT, $nonce);

        self::assertSame(['nack', 'handled', 'ack'], $this->outcomes);
    }

    public function testTheTenantIsComparedAsAUuid(): void
    {
        $this->deliver($this->consumer(strtoupper(self::TENANT)), self::TENANT, '55555555-5555-5555-5555-555555555555');

        self::assertSame(['handled', 'ack'], $this->outcomes);
        self::assertSame([], $this->reasons);
    }

    public function testAConfiguredTenantThatIsNotAUuidIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('tenantId is not a UUID');

        new Consumer($this->key, 'acme', SignedEventType::AuthzRequest);
    }
}
