<?php

declare(strict_types=1);

namespace Axiam\Sdk\Webhook;

/**
 * A webhook delivery whose `X-Axiam-Signature` has already been verified by
 * {@see AxiamWebhooks::verify()} (CONTRACT.md §13). Only signed data is carried: after `v2`,
 * {@see self::$eventType} and {@see self::$deliveryId} are the signed header values; after
 * `v1`, the delivery id is `null` and the event type is the body's `event` member or `null`.
 *
 * Deduplication is the receiver's job: the key is the webhook plus `$deliveryId`, from a `v2`
 * result only; keep it at least as long as the webhook retries and never under 24 hours, and
 * mark it done after the work succeeded. Answer a done key with `2xx` and one still in progress
 * with `503`. Never key on the signature, `t` or the body.
 */
final class WebhookEvent
{
    /**
     * @param int         $timestamp The unix-seconds timestamp from the signature header's `t=` field (already checked against the freshness tolerance).
     * @param string      $body      The exact raw body bytes that were verified.
     * @param string|null $eventType The signed event type, or after `v1` the body's `"event"` field (`null` if absent/not a string).
     * @param string|null $deliveryId The signed delivery id after `v2`, else `null`.
     * @param string      $signatureVersion Which signature was checked: `v1` or `v2`.
     */
    public function __construct(
        public readonly int $timestamp,
        public readonly string $body,
        public readonly ?string $eventType,
        public readonly ?string $deliveryId,
        public readonly string $signatureVersion = 'v1',
    ) {
    }
}
