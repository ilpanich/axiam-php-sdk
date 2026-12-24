<?php

declare(strict_types=1);

/**
 * examples/rest_authz.php — demonstrates `checkAccess()`/`can()`/`batchCheck()` over the
 * ALWAYS-available REST authz transport (FND-04, CONTRACT.md §1, D-03), via the public
 * `AxiamClient` facade only — the same three methods transparently upgrade to gRPC when
 * the `grpc` PECL extension is available (see examples/grpc_checkaccess.php), with no
 * application code change required.
 *
 * This example constructs the client with `restOnly: true` explicitly, since it is only
 * demonstrating the REST path; a real application typically leaves `restOnly` at its
 * default (`null`, auto-resolving to REST-only unless a `grpcTarget` is configured).
 *
 * Run: php examples/rest_authz.php
 * (requires a reachable AXIAM server, AXIAM_TENANT_ID, and a **service account** in
 * AXIAM_SA_CLIENT_ID / AXIAM_SA_CLIENT_SECRET, whose role grants what is asked about.)
 */

require __DIR__ . '/../vendor/autoload.php';

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthzError;
use Axiam\Sdk\Core\AxiamException;

function envOr(string $key, string $fallback): string
{
    $value = getenv($key);

    return $value === false ? $fallback : $value;
}

$baseUrl = envOr('AXIAM_BASE_URL', 'https://localhost:8443');
$tenantId = envOr('AXIAM_TENANT_ID', '00000000-0000-0000-0000-000000000000');
$resourceId = envOr('AXIAM_RESOURCE_ID', '00000000-0000-0000-0000-000000000000');

// §6/D-12: `verify` defaults to strict TLS; AXIAM_CUSTOM_CA (a CA bundle FILE PATH) is
// the ONLY escape hatch — never a TLS-disable option.
$client = new AxiamClient(
    baseUrl: $baseUrl,
    tenant: $tenantId, // required, no default (D-13)
    customCa: getenv('AXIAM_CUSTOM_CA') ?: null,
    restOnly: true, // this example is illustrating the REST transport specifically
    oidcClientId: envOr('AXIAM_SA_CLIENT_ID', 'reports-service-account'),
    oidcClientSecret: envOr('AXIAM_SA_CLIENT_SECRET', 'service-account-secret'),
    oidcTenantId: $tenantId,
);

try {
    // Sign in as the service account (client credentials). There is no refresh token: a
    // long-running process signs in again before the token expires.
    $client->loginClientCredentials(adoptAsCredential: true);

    // `checkAccess` (CONTRACT.md §1): explicit action + resource.
    $allowed = $client->checkAccess('document:read', $resourceId);
    printf("checkAccess('document:read', '%s') -> allowed: %s\n", $resourceId, $allowed ? 'true' : 'false');

    // `can` (CONTRACT.md §1 note): the browser/UI-scenario alias — same endpoint,
    // same (action, resource) argument order as `checkAccess()` (SDK-Q09).
    $canRead = $client->can('document:read', $resourceId);
    printf("can('document:read', '%s') -> %s\n", $resourceId, $canRead ? 'true' : 'false');

    // `batchCheck` (CONTRACT.md §1): results preserve input order.
    $results = $client->batchCheck([
        ['action' => 'document:read', 'resourceId' => $resourceId],
        ['action' => 'document:delete', 'resourceId' => $resourceId, 'scope' => 'admin'],
    ]);
    foreach ($results as $i => $result) {
        printf("batchCheck[%d] -> allowed: %s\n", $i, $result ? 'true' : 'false');
    }
} catch (AuthzError $e) {
    fwrite(STDERR, "authorization denied: " . $e->getMessage() . "\n");
    exit(1);
} catch (AxiamException $e) {
    fwrite(STDERR, "authz request failed (expected without a live server/session): " . $e->getMessage() . "\n");
    exit(1);
}
