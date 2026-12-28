<?php

declare(strict_types=1);

/**
 * examples/uma_resource_server.php — UMA 2.0 (CONTRACT.md §20), the RESOURCE-SERVER half
 * of the pair.
 *
 * The situation: this service holds invoices that belong to *users*, not to itself. When
 * someone asks for one, the useful answer is not just "no" — it is "not with what you're
 * carrying, and here is where to go and get better". That actionable refusal is what UMA
 * adds over plain RBAC.
 *
 * What this shows, in order:
 *
 *   1. Mint a PAT — a client-credentials token carrying `uma_protection`. §20.2 rule 1
 *      requires a *client* token: a minted ticket is bound to the `client_id` that
 *      minted it, so a user token cannot stand in.
 *   2. Register the resource this service guards. The returned id IS the AXIAM resource
 *      id — there is no parallel resource store to keep in sync.
 *   3. Guard `GET /invoices/{id}`: the §10 guard, **opted in to permission tokens**
 *      (`acceptPermissionTokens`, off by default), then an
 *      {@see \Axiam\Sdk\AccessEnforcer} with a {@see \Axiam\Sdk\UmaChallenger}, so a
 *      denial carries `WWW-Authenticate: UMA` with a fresh ticket.
 *
 * Its counterpart is examples/uma_client.php, which consumes that header.
 *
 * Run:  php examples/uma_resource_server.php          (registers, prints the id)
 *       AXIAM_INVOICE_ID=<id> php -S 127.0.0.1:8081 examples/uma_resource_server.php
 *
 * Needs, in the environment: AXIAM_BASE_URL, AXIAM_TENANT_ID (the UUID);
 * AXIAM_OIDC_CLIENT_ID / _SECRET, the confidential client that holds `uma_protection`;
 * AXIAM_SA_CLIENT_ID / _SECRET, a **service account** whose role grants `authz:check_as`
 * (the route asks for decisions about its caller, and the client's PAT cannot).
 */

require __DIR__ . '/../vendor/autoload.php';

use Axiam\Sdk\AccessEnforcer;
use Axiam\Sdk\Attributes\RequireAccess;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Laravel\AxiamMiddleware;
use Axiam\Sdk\Oidc\OidcClient;
use Axiam\Sdk\UmaChallenger;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;

function envOr(string $key, string $fallback): string
{
    $value = getenv($key);

    return $value === false ? $fallback : $value;
}

$baseUrl = envOr('AXIAM_BASE_URL', 'https://localhost:8443');
// The UUID, not the slug: a guard compares it with the token's `tenant_id` claim.
$tenantId = envOr('AXIAM_TENANT_ID', '00000000-0000-0000-0000-000000000000');
$customCa = getenv('AXIAM_CUSTOM_CA') ?: null;

// Verifies callers and speaks the Protection API. A guard states the audience it accepts
// (`axiam:user` for people) and, here only, that it takes permission tokens.
$client = new AxiamClient(
    baseUrl: $baseUrl,
    tenant: $tenantId,
    customCa: $customCa,
    oidcClientId: envOr('AXIAM_OIDC_CLIENT_ID', 'invoices-resource-server'),
    oidcClientSecret: envOr('AXIAM_OIDC_CLIENT_SECRET', 'resource-server-secret'),
    oidcTenantId: $tenantId,
    expectedAudience: 'axiam:user',
    acceptPermissionTokens: true,
);

// §20.2 rule 1: the PAT. Not a user token.
$pat = $client->loginClientCredentials(scope: OidcClient::UMA_PROTECTION_SCOPE)->accessToken;

if (PHP_SAPI !== 'cli-server') {
    // Registering the same name twice creates two resources, so this runs once. The
    // declared scopes are the allow-list a ticket request is validated against.
    $registered = $client->umaRegisterResource($pat, 'invoice-7', 'invoice', ['invoices:read', 'invoices:approve']);
    printf("registered invoice-7 as %s\n", (string) $registered->id);
    printf("now: AXIAM_INVOICE_ID=%s php -S 127.0.0.1:8081 %s\n", (string) $registered->id, __FILE__);

    return;
}

// ---- One request (php -S) ----
//
// Signed in per request, so the token is never stale, and a failed sign-in ends the
// request before anything is allowed. A long-running server signs in once and again
// before the token expires (this grant has no refresh token).
$decisions = new AxiamClient(
    baseUrl: $baseUrl,
    tenant: $tenantId,
    customCa: $customCa,
    oidcClientId: envOr('AXIAM_SA_CLIENT_ID', 'invoices-service-account'),
    oidcClientSecret: envOr('AXIAM_SA_CLIENT_SECRET', 'service-account-secret'),
    oidcTenantId: $tenantId,
);
$decisions->loginClientCredentials(adoptAsCredential: true);

// `asUri` names where the caller redeems the ticket: read it from discovery (§12.3 rule 6).
$challenger = new UmaChallenger('invoices', $client->oidcDiscover()->issuer, $pat, $client);

// Without the third argument this is an ordinary §11 enforcer and a denial is a bare 403.
$enforcer = new AccessEnforcer($decisions, null, $challenger);

$request = Request::createFromGlobals();
$invoiceId = envOr('AXIAM_INVOICE_ID', '');
if ($request->getPathInfo() !== '/invoices/' . $invoiceId) {
    (new JsonResponse(['error' => 'not_found'], 404))->send();

    return;
}

// §10 then §11. For a permission token the enforcer allows only what the token lists, and
// still asks the server, so a deny rule holds.
$guard = new AxiamMiddleware($client, $tenantId);
$response = $guard->handle($request, static function (Request $request) use ($enforcer, $invoiceId): mixed {
    return $enforcer->enforceAccess(
        $request->attributes->get('axiam_user'),
        new RequireAccess(action: 'invoices:read', resourceParam: 'id'),
        ['id' => $invoiceId],
    ) ?? new JsonResponse(['id' => $invoiceId, 'total' => '42.00', 'currency' => 'EUR']);
});
$response->send();
