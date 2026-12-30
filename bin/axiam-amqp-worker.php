#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Standalone CLI worker entry point for the AXIAM AMQP consumer (SC#4).
 *
 * This is a long-running process, NOT a web request — it blocks on
 * Consumer::consume() until the connection drops or the process is killed.
 * There is no in-SDK auto-reconnect loop (Pitfall 6): on any connection
 * failure this script exits non-zero and relies on a process supervisor
 * (systemd, Kubernetes, supervisord, etc.) to restart it.
 *
 * Required environment variables:
 *   AXIAM_AMQP_SIGNING_KEY  - per-tenant AMQP HMAC signing secret
 *   AXIAM_AMQP_TENANT_ID    - the tenant (UUID) that secret belongs to; a body naming another is discarded
 *   AXIAM_AMQP_EVENT_TYPE   - the ONE signed type this worker consumes: AuthzRequest or
 *                             AuditEventMessage (run one worker per type)
 *   AMQP_URL                - broker URL, which MUST be amqps://user:pass@host:5671/vhost
 *                             (percent-encode reserved characters). amqp:// is refused,
 *                             loopback included (CONTRACT.md §8b); there is no plaintext mode.
 *   AMQP_QUEUE              - queue name to consume
 *
 * Optional:
 *   AMQP_CA_FILE            - PEM CA bundle for a privately issued broker certificate
 */

require __DIR__ . '/../vendor/autoload.php';

use Axiam\Sdk\Amqp\AmqpDropMessage;
use Axiam\Sdk\Amqp\Consumer;
use Axiam\Sdk\Amqp\SignedEventType;

$signingKey = getenv('AXIAM_AMQP_SIGNING_KEY');
if ($signingKey === false || $signingKey === '') {
    fwrite(STDERR, "axiam-amqp-worker: AXIAM_AMQP_SIGNING_KEY is required\n");
    exit(1);
}

$tenantId = getenv('AXIAM_AMQP_TENANT_ID');
if ($tenantId === false || $tenantId === '') {
    fwrite(STDERR, "axiam-amqp-worker: AXIAM_AMQP_TENANT_ID is required\n");
    exit(1);
}
$type = SignedEventType::tryFrom((string) getenv('AXIAM_AMQP_EVENT_TYPE'));
if ($type === null) {
    fwrite(STDERR, "axiam-amqp-worker: AXIAM_AMQP_EVENT_TYPE must be AuthzRequest or AuditEventMessage\n");
    exit(1);
}

$url = getenv('AMQP_URL');
if ($url === false || $url === '') {
    fwrite(STDERR, "axiam-amqp-worker: AMQP_URL is required and must be an amqps:// URL\n");
    exit(1);
}
$caFile = getenv('AMQP_CA_FILE') ?: null;
$queue = getenv('AMQP_QUEUE');
if ($queue === false || $queue === '') {
    fwrite(STDERR, "axiam-amqp-worker: AMQP_QUEUE is required\n");
    exit(1);
}

$consumer = new Consumer(signingKey: $signingKey, tenantId: $tenantId, type: $type);

try {
    $consumer->consume(
        url: $url,
        queue: $queue,
        handler: function (array $event): void {
            // Application-specific handling of the verified, HMAC-checked
            // event. Throw AmqpDropMessage for poison messages that must
            // never be requeued.
            if (!isset($event['action'])) {
                throw new AmqpDropMessage('event missing required "action" field');
            }
            fwrite(STDOUT, sprintf("[axiam-amqp-worker] handled event action=%s\n", $event['action']));
        },
        caFile: $caFile,
    );
} catch (\Throwable $e) {
    // No in-SDK auto-reconnect (Pitfall 6) — exit non-zero so a process
    // supervisor restarts the worker.
    fwrite(STDERR, sprintf("axiam-amqp-worker: connection failure: %s\n", $e->getMessage()));
    exit(1);
}

exit(0);
