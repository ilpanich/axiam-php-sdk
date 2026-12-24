<?php

declare(strict_types=1);

/**
 * examples/grpc_checkaccess.php — demonstrates the OPT-IN gRPC authorization transport
 * (`AxiamClient` with a `grpcTarget`, CONTRACT.md §1/§6/§9, D-03/D-12).
 *
 * ============================================================================
 *  RUNTIME REQUIREMENT (SC#3 — READ BEFORE RUNNING):
 *
 *  The gRPC transport requires:
 *    1. The `grpc` PECL extension installed and enabled (`extension_loaded('grpc')`
 *       must return true) — NOT available on a stock PHP install.
 *    2. A LONG-RUNNING PHP runtime: Swoole, RoadRunner, or a plain CLI script/worker.
 *       A classic PHP-FPM request (share-nothing, per-request process/thread) is NOT a
 *       suitable host for a reused gRPC channel — every request would pay full
 *       TLS+HTTP/2 handshake cost, defeating the entire point of choosing gRPC over
 *       REST. This example is itself a plain CLI script (`php examples/
 *       grpc_checkaccess.php`), the simplest form of "long-running enough" runtime.
 *    3. Without BOTH of the above, `AuthzDispatcher` transparently and correctly
 *       routes over REST instead (D-03) — this is not a degraded mode, it is the
 *       INTENDED behavior, and no code change is required to fall back; simply run
 *       this same example on a REST-only host and every call below still returns a
 *       correct decision, just over `POST /api/v1/authz/check[/batch]` instead of gRPC.
 * ============================================================================
 *
 * Without `ext-grpc` the same calls go over REST. The caller is a **service account**
 * (AXIAM_SA_CLIENT_ID / AXIAM_SA_CLIENT_SECRET); asking about somebody else
 * (AXIAM_SUBJECT_ID) needs a role that grants `authz:check_as`.
 *
 * Run: php examples/grpc_checkaccess.php
 */

require __DIR__ . '/../vendor/autoload.php';

use Axiam\Sdk\AxiamClient;

function envOr(string $key, string $fallback): string
{
    $value = getenv($key);

    return $value === false ? $fallback : $value;
}

$tenantId = envOr('AXIAM_TENANT_ID', '00000000-0000-0000-0000-000000000000');
$subjectId = getenv('AXIAM_SUBJECT_ID') ?: null;
$resourceId = envOr('AXIAM_RESOURCE_ID', '00000000-0000-0000-0000-000000000000');

$client = new AxiamClient(
    baseUrl: envOr('AXIAM_BASE_URL', 'https://localhost:8443'),
    tenant: $tenantId,
    customCa: getenv('AXIAM_CUSTOM_CA') ?: null, // the only TLS option (§6)
    grpcTarget: envOr('AXIAM_GRPC_TARGET', 'localhost:9443'),
    oidcClientId: envOr('AXIAM_SA_CLIENT_ID', 'reports-service-account'),
    oidcClientSecret: envOr('AXIAM_SA_CLIENT_SECRET', 'service-account-secret'),
    oidcTenantId: $tenantId,
);
// The adopted token is what both transports send. It has no refresh token: a worker signs in
// again before it expires.
$client->loginClientCredentials(adoptAsCredential: true);

// extension_loaded('grpc') is checked internally on EVERY call — no separate
// "which transport am I using" branch is needed in application code.
printf("routing over: %s\n", extension_loaded('grpc') ? 'gRPC' : 'REST (grpc extension absent, D-03)');

$allowed = $client->checkAccess('resource:read', $resourceId, subjectId: $subjectId);
printf("checkAccess('resource:read') -> allowed: %s\n", $allowed ? 'true' : 'false');

$results = $client->batchCheck([
    ['action' => 'resource:read', 'resourceId' => $resourceId],
    ['action' => 'resource:delete', 'resourceId' => $resourceId, 'scope' => 'admin'],
]);
foreach ($results as $i => $result) {
    printf("batchCheck[%d] -> allowed: %s\n", $i, $result ? 'true' : 'false');
}
