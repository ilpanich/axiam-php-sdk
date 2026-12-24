<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Amqp\Consumer;
use Axiam\Sdk\Amqp\SignedEventType;
use PHPUnit\Framework\TestCase;

/** A failed acknowledgement is not a failed handler: the nonce stays spent (§8). */
final class AckFailureTest extends TestCase
{
    private const KEY = 'ack-failure-test-key';

    public function testTheRedeliveryOfAHandledMessageWhoseAckFailedIsDiscarded(): void
    {
        $canonical = (string) json_encode([
            'correlation_id' => '11111111-1111-1111-1111-111111111111',
            'tenant_id' => '22222222-2222-2222-2222-222222222222',
            'subject_id' => '33333333-3333-3333-3333-333333333333',
            'action' => 'read',
            'resource_id' => '44444444-4444-4444-4444-444444444444',
            'key_version' => 2,
            'nonce' => '55555555-5555-4555-8555-555555555555',
            'issued_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
        $body = substr($canonical, 0, -1) . ',"hmac_signature":"' . hash_hmac('sha256', $canonical, self::KEY) . '"}';
        $consumer = new Consumer(self::KEY, '22222222-2222-2222-2222-222222222222', SignedEventType::AuthzRequest);

        $handled = $requeued = $dropped = 0;
        $deliver = static function (\Closure $ack) use ($consumer, $body, &$handled, &$requeued, &$dropped): void {
            $consumer->verifyAndDispatch(
                $body,
                static function () use (&$handled): void {
                    ++$handled;
                },
                ack: $ack,
                nackNoRequeue: static function () use (&$dropped): void {
                    ++$dropped;
                },
                nackRequeue: static function () use (&$requeued): void {
                    ++$requeued;
                },
                exchange: '',
                routingKey: 'q',
            );
        };

        try {
            $deliver(static fn () => throw new \RuntimeException('channel closed'));
        } catch (\RuntimeException) {
            // The failure may reach the caller; the message is still handled.
        }
        $deliver(static fn (): bool => true);

        self::assertSame([1, 0, 1], [$handled, $requeued, $dropped]);
    }
}
