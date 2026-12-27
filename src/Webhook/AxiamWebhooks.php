<?php

declare(strict_types=1);

namespace Axiam\Sdk\Webhook;

use Axiam\Sdk\Core\Sensitive;

/**
 * Verifies the `X-Axiam-Signature` header AXIAM attaches to every webhook delivery
 * (CONTRACT.md §13, T-145; `v2` since contract 1.75):
 * `t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]`, where
 *
 * - `v1` is HMAC-SHA256 over `<t>.<raw_body>`;
 * - `v2` is HMAC-SHA-512 over `axiam-webhook-v2`, `t`, `X-Axiam-Delivery` and `X-Axiam-Event`,
 *   each followed by one line feed, then the raw body.
 *
 * Both are keyed with the secret's raw bytes. `v2` covers the delivery id and the event type;
 * `v1` covers neither. A version occurs twice while a rotated secret is in its grace window.
 */
final class AxiamWebhooks
{
    /**
     * The default freshness window (CONTRACT.md §13.2): a signature whose `t=` is more
     * than this far in the past OR the future (relative to the `$now` clock — see
     * {@see self::verify()}) is rejected.
     */
    public const DEFAULT_TOLERANCE_SECONDS = 300;

    /** Visible ASCII, 1 to 128 bytes: what a signed delivery id may be. */
    private const DELIVERY_ID_PATTERN = '/\A[\x21-\x7e]{1,128}\z/';

    /** Visible ASCII, 1 to 255 bytes: what a signed event type may be. */
    private const EVENT_TYPE_PATTERN = '/\A[\x21-\x7e]{1,255}\z/';

    /**
     * Verifies a webhook delivery's `X-Axiam-Signature` header against `$body` and
     * returns the parsed {@see WebhookEvent} on success.
     *
     * @param Sensitive    $secret          The webhook's plaintext signing secret (CONTRACT.md §7). Its raw
     *                                      UTF-8 bytes are the HMAC key.
     * @param string       $signatureHeader The raw, unparsed `X-Axiam-Signature` header value —
     *                                      `t=<unix_seconds>,v1=<hex>,v2=<hex>`, with two entries of a version
     *                                      during secret rotation.
     * @param string       $body            The **exact raw bytes** received off the wire, before any JSON
     *                                      decoding. Re-serializing a parsed body (different key order/whitespace)
     *                                      changes these bytes and breaks the MAC — callers MUST pass the
     *                                      untouched request body, e.g. `file_get_contents('php://input')` read
     *                                      BEFORE any framework has parsed it as JSON.
     * @param int          $toleranceSeconds The freshness window in seconds; a non-positive value falls back to
     *                                      {@see self::DEFAULT_TOLERANCE_SECONDS} (300). Rejects a `t=` more
     *                                      than this far in the past OR the future — a two-sided check, so a
     *                                      future-dated timestamp is rejected just like a stale one (clock-skew
     *                                      abuse).
     * @param (callable(): int)|null $now   Test/injection seam for "now" (unix seconds); defaults to `time()`.
     *                                      Pass a fake clock to deterministically exercise the freshness check.
     * @param string|null  $deliveryId      The `X-Axiam-Delivery` header exactly as received. With `$eventType`
     *                                      it lets `v2` be checked, and then `v2` alone decides.
     * @param string|null  $eventType       The `X-Axiam-Event` header exactly as received.
     * @param bool         $requireV2       Refuse a delivery that cannot be checked with `v2`. Switch it on when
     *                                      your server is AXIAM 1.8.0 or later: without it, somebody who captured a
     *                                      delivery can strip the new signature and replay the body for up to five
     *                                      minutes under another delivery id.
     *
     * @throws WebhookVerificationException The header is malformed (no `v1` or `v2`, more than one `t`,
     *                                      non-numeric `t`, or empty), no signature of the checked version
     *                                      matches the recomputed MAC, or `t`
     *                                      falls outside the freshness tolerance. The exception message is
     *                                      always a fixed, generic reason string — never the expected signature
     *                                      or the secret (CONTRACT.md §13.3 rule 6).
     */
    public static function verify(
        Sensitive $secret,
        string $signatureHeader,
        string $body,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?callable $now = null,
        ?string $deliveryId = null,
        ?string $eventType = null,
        bool $requireV2 = false,
    ): WebhookEvent {
        $tolerance = $toleranceSeconds > 0 ? $toleranceSeconds : self::DEFAULT_TOLERANCE_SECONDS;
        $clock = $now ?? static fn (): int => time();

        // Contract 1.75, §13.3 rule 8: an empty secret is one anybody can sign with.
        if ($secret->reveal() === '') {
            throw new WebhookVerificationException('The webhook secret is empty.');
        }

        // 1-2. Parse the header: exactly one `t` of digits, and at least one `v1` or `v2`.
        $parsed = self::parseHeader($signatureHeader);
        if ($parsed === null) {
            throw new WebhookVerificationException('Malformed X-Axiam-Signature header.');
        }
        [$timestampRaw, $v1Values, $v2Values] = $parsed;

        if (preg_match('/\A[0-9]+\z/', $timestampRaw) !== 1) {
            throw new WebhookVerificationException('Malformed X-Axiam-Signature header: non-numeric timestamp.');
        }
        $timestamp = (int) $timestampRaw;

        // 3. Freshness — two-sided: reject stale AND future-dated timestamps.
        if (abs($clock() - $timestamp) > $tolerance) {
            throw new WebhookVerificationException('Webhook timestamp outside the freshness tolerance window.');
        }

        // 4. `v2` decides when it can be checked. `<t>` is the EXACT text of the `t=` field.
        if ($v2Values !== [] && $deliveryId !== null && $eventType !== null) {
            if (
                preg_match(self::DELIVERY_ID_PATTERN, $deliveryId) !== 1
                || preg_match(self::EVENT_TYPE_PATTERN, $eventType) !== 1
            ) {
                throw new WebhookVerificationException('The delivery id or event type cannot be signed.');
            }
            $computed = hash_hmac(
                'sha512',
                "axiam-webhook-v2\n{$timestampRaw}\n{$deliveryId}\n{$eventType}\n{$body}",
                $secret->reveal(),
                true,
            );
            // A wrong `v2` is final: falling back to `v1` would let a good old `v1` carry a
            // changed delivery id or event type.
            if (!self::matchesAny($v2Values, $computed)) {
                throw new WebhookVerificationException('Webhook signature verification failed.');
            }

            return new WebhookEvent($timestamp, $body, $eventType, $deliveryId, 'v2');
        }

        // 5. Otherwise `v1`, unless `v2` is required.
        if ($requireV2) {
            throw new WebhookVerificationException('A v2 signature is required and could not be checked.');
        }
        $computed = hash_hmac('sha256', $timestampRaw . '.' . $body, $secret->reveal(), true);
        if (!self::matchesAny($v1Values, $computed)) {
            throw new WebhookVerificationException('Webhook signature verification failed.');
        }

        // Only signed data: neither header is covered by `v1`.
        return new WebhookEvent($timestamp, $body, self::parseEventType($body), null, 'v1');
    }

    /**
     * Constant-time comparison of every candidate with `$computed`, on the DECODED bytes. A
     * candidate that does not decode does not match and does not stop the others.
     *
     * @param list<string> $candidates
     */
    private static function matchesAny(array $candidates, string $computed): bool
    {
        $matched = false;
        foreach ($candidates as $candidate) {
            if (strlen($candidate) !== 2 * strlen($computed) || !ctype_xdigit($candidate)) {
                continue; // never `==` on hex strings
            }
            if (hash_equals($computed, (string) hex2bin($candidate))) {
                $matched = true;
            }
        }

        return $matched;
    }

    /**
     * Parses the comma-separated `key=value` pairs of an `X-Axiam-Signature` header.
     * Returns `null` (caller must reject) unless exactly one `t` and at least one `v1` or
     * `v2` were found. Unknown keys are ignored for forward compatibility.
     *
     * @return array{0: string, 1: list<string>, 2: list<string>}|null [$timestampRaw, $v1, $v2], or null on any malformed shape.
     */
    private static function parseHeader(string $header): ?array
    {
        $timestampRaw = null;
        $v1Values = [];
        $v2Values = [];

        // Split at each comma, each element at its first "=". Spaces and tabs around an element,
        // a key and a value are removed; an element without "=" is a key with an empty value, and
        // unknown keys, the empty one included, are ignored (CONTRACT.md §13.3 rule 3).
        foreach (explode(',', $header) as $part) {
            [$key, $value] = explode('=', $part, 2) + [1 => ''];
            $key = trim($key, " \t");
            $value = trim($value, " \t");

            if ($key === 't') {
                if ($timestampRaw !== null || $value === '') {
                    return null; // exactly one non-empty `t` is required
                }
                $timestampRaw = $value;
            } elseif ($key === 'v1') {
                $v1Values[] = $value;
            } elseif ($key === 'v2') {
                // Kept even when empty: a `v2` that is present decides.
                $v2Values[] = $value;
            }
            // else: unknown/future scheme key -> ignored, forward compat.
        }

        // A header with no signature is ALWAYS a failure — never "nothing to check" == success.
        if ($timestampRaw === null || ($v1Values === [] && $v2Values === [])) {
            return null;
        }

        return [$timestampRaw, $v1Values, $v2Values];
    }

    /**
     * The verified body's string member `event`, or `null`. Never affects the verification
     * result: a non-JSON body still verifies.
     */
    private static function parseEventType(string $body): ?string
    {
        $decoded = json_decode($body, true);

        return is_array($decoded) && isset($decoded['event']) && is_string($decoded['event'])
            ? $decoded['event']
            : null;
    }
}
