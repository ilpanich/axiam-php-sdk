# AXIAM PHP SDK — Laravel example

Demonstrates the first-class, **auto-discovered** Laravel bridge (D-01/D-02, CONTRACT.md
§10, SC#4): authentication via the `axiam.auth` middleware alias and authorization via
the `can:axiam,id,'read'` Gate — see [`routes.php`](routes.php).

## Zero-config auto-discovery (D-01)

**No manual provider registration is required.** Once your Laravel application runs:

```bash
composer require axiam/axiam-sdk
```

Laravel's own [package auto-discovery](https://laravel.com/docs/packages#package-discovery)
mechanism reads this package's `composer.json`:

```json
{
  "extra": {
    "laravel": {
      "providers": ["Axiam\\Sdk\\Laravel\\AxiamServiceProvider"]
    }
  }
}
```

and registers `Axiam\Sdk\Laravel\AxiamServiceProvider` automatically. You do **not**
need to add anything to `config/app.php`'s `providers` array, and you do **not** need a
`bootstrap/providers.php` entry (Laravel 11+) either. This is the accurate half of D-01's
"first-class, auto-discovered bridges" — the Symfony bridge (`src/Symfony/`) has
no equivalent zero-config mechanism without a published Flex recipe, and its README says
so explicitly; do not assume Symfony gets the same experience.

## What the ServiceProvider registers

`AxiamServiceProvider::register()` binds a singleton `Axiam\Sdk\AxiamClient` from
`config('axiam.*')`, falling back to environment variables so you never need to publish a
config file to get started:

| Config key         | Env var             | Required |
|---------------------|----------------------|----------|
| `axiam.base_url`    | `AXIAM_BASE_URL`     | yes      |
| `axiam.tenant`      | `AXIAM_TENANT`       | yes: the tenant **UUID** (the guard compares it with the token's `tenant_id`) |
| `axiam.expected_audience` | `AXIAM_EXPECTED_AUDIENCE` | yes (a string, or a list in config): `axiam:user` for people, `axiam:m2m` for service accounts. Without it every guarded request answers 500 and the log says `AXIAM guard configuration error` |
| `axiam.accept_any_tenant_audience` | `AXIAM_ACCEPT_ANY_TENANT_AUDIENCE` | no: the alternative to the line above, never both |
| `axiam.accept_permission_tokens` | `AXIAM_ACCEPT_PERMISSION_TOKENS` | no: UMA permission tokens are refused unless set |
| `axiam.custom_ca`   | `AXIAM_CUSTOM_CA`    | no — a CA bundle **file path**; §6/D-12's ONLY TLS escape hatch, never a TLS-disable flag |

`AxiamServiceProvider::boot()` registers:

- The **`axiam.auth`** route-middleware alias → `Axiam\Sdk\Laravel\AxiamMiddleware`
  (authentication, D-02): verifies the bearer/cookie token locally via
  `AxiamClient::verifyLocally()` — the no-fallback seam §10.1 rule 8 requires of a request
  guard, so the decision is always about the *caller's* credential and never the
  application's own session (SEC-085) — populates the `axiam_user` request attribute
  (`user_id`/`tenant_id`/`roles`/`scopes`), and returns a standardized `401` JSON error body on any
  failure. This bridge never re-implements JWKS/refresh logic — every security decision
  is made by `AxiamClient` itself.
- The **`axiam`** Gate ability (authorization, D-02): `can:axiam,id,'read'` route middleware asks
  AXIAM whether the request's **signed-in user** may `read` the resource in `{id}` (a resource
  UUID), and refuses without a call when `axiam.auth` set no user. Laravel reads each value as a
  route parameter name or a quoted literal. The application's account makes the call, so its role
  must grant `authz:check_as`. The server (default-deny, deny-override) is ALWAYS the
  authoritative decision-maker; the bridge never caches a decision.

## Signing the application in

A permission check asks about the caller, so the application itself signs in, as a **service
account** whose role grants `authz:check_as` (client credentials; put its id, secret and the
tenant UUID in `AXIAM_OIDC_CLIENT_ID`, `AXIAM_OIDC_CLIENT_SECRET`, `AXIAM_OIDC_TENANT_ID`):

```php
// app/Providers/AppServiceProvider.php
public function register(): void
{
    $this->app->resolving(\Axiam\Sdk\AxiamClient::class, static function (\Axiam\Sdk\AxiamClient $client): void {
        // A failure fails the request: nothing is allowed without it.
        $client->loginClientCredentials(adoptAsCredential: true);
    });
}
```

The grant has no refresh token. Under PHP-FPM each request signs in afresh; a long-running
worker (Octane) must sign in again before expiry. An application that also uses "Login with
AXIAM" needs a second `AxiamClient` for this.

## Both halves of SC#4 in one route (`routes.php`)

```php
Route::get('/documents/{id}', function (string $id) {
    return response()->json(['id' => $id, 'title' => 'Q3 Compliance Report']);
})->middleware(['axiam.auth', 'can:axiam,id,\'read\'']);
```

- No `Authorization: Bearer <token>` header (and no `axiam_access` cookie) → **401**
  (`axiam.auth`).
- A valid token but the check denies → **403** (`can:axiam,...`).
- A valid token and an allowed check → `200` with the document body.

A second route in the same file (`/documents/{id}/standalone-gate`) shows
`Axiam\Sdk\Laravel\AxiamGate::authorize()` called directly inside the route closure — for
applications that prefer not to depend on Laravel's `illuminate/auth` Gate/`Authorize`
middleware pipeline at all, it returns the `403` `JsonResponse` itself.

## CONTRACT.md §11 — declarative authorization helpers

`AxiamServiceProvider::boot()` also registers the **`axiam.access`** route-middleware
alias → `Axiam\Sdk\Laravel\AxiamAccessMiddleware`, backed by the SAME
`Axiam\Sdk\AccessEnforcer` the Symfony bridge's `AxiamAccessAttributeListener` uses (so
both frameworks apply identical resource-resolution and error-mapping rules). It
supports two interchangeable styles, both shown in [`routes.php`](routes.php):

```php
// String-param style — no attribute needed: action, scope (optional), resourceParam
// (optional, defaults to 'id').
Route::get('/documents/{id}/require-access', function (string $id) {
    return response()->json(['id' => $id, 'title' => 'Q3 Compliance Report']);
})->middleware(['axiam.auth', 'axiam.access:read']);

// Attribute style — #[RequireAccess] on the controller method, reflected by
// axiam.access (called with no string params) off the route's resolved action.
final class DocumentApiController
{
    #[RequireAccess(action: 'read', resourceParam: 'id')]
    public function show(string $id)
    {
        return response()->json(['id' => $id, 'title' => 'Q3 Compliance Report']);
    }
}

Route::get('/documents/{id}/require-access-attribute', [DocumentApiController::class, 'show'])
    ->middleware(['axiam.auth', 'axiam.access']);
```

`axiam.auth` must still run first — `axiam.access` never extracts or verifies a token
itself (CONTRACT.md §11.2.1); it only reads the `axiam_user` request attribute
`axiam.auth` already populated. The check is always made for the REQUEST's
authenticated user (`subject_id`), never for whatever session `AxiamClient` itself
might separately hold. Error mapping: 401 `authentication_failed` if unauthenticated,
400 `invalid_request` if the resource UUID can't be resolved, 403
`authorization_denied` on a denied check, 503 `authz_unavailable` (fail closed) on a
transport failure.

`#[RequireRole('admin', ...)]` is also available as a LOCAL, no-server-round-trip
check against the verified identity's `roles` — coarser than `#[RequireAccess]` and
not a substitute for it (CONTRACT.md §11.2.9).

## CONTRACT.md §12 — "Login with AXIAM" (OIDC/SSO), optional and off by default

[`oidc_routes.php`](oidc_routes.php) shows the OTHER opt-in surface `AxiamServiceProvider`
registers: a `Route::axiamOidcLogin('/auth/axiam/login', '/auth/axiam/callback')` macro
that wires `Axiam\Sdk\Laravel\OidcLoginController`/`OidcCallbackController` — an
authorization-code + PKCE "Login with AXIAM" flow — onto both paths in one call. Unlike
`axiam.auth`/`axiam.access`, **no route is registered unless your application calls this
macro** (or wires the two controllers itself). Configure via `axiam.oidc.*` config keys
or `AXIAM_OIDC_CLIENT_ID`/`AXIAM_OIDC_CLIENT_SECRET`/`AXIAM_OIDC_TENANT_ID`/
`AXIAM_OIDC_REDIRECT_URI`/`AXIAM_OIDC_SCOPE` env vars. See the main
[README's §12 section](../../README.md#oidc--sso-relying-party-helpers-contractmd-12)
for the full nine-operation surface and the caller-owns-state rule.

## Running this against a real Laravel app

This directory ships as illustrative, `php -l`-clean source (the core `axiam/axiam-sdk`
package intentionally has **zero** `illuminate/*` runtime dependency, D-01 — it does not
bundle a bootable Laravel application). To try it against a real Laravel installation:

```bash
composer create-project laravel/laravel axiam-laravel-demo
cd axiam-laravel-demo
composer config repositories.axiam-sdk path ../axiam-php-sdk
composer require axiam/axiam-sdk:@dev

# Copy this example's routes into your app:
cat ../axiam-php-sdk/examples/laravel_app/routes.php >> routes/web.php

# Configure the client:
echo 'AXIAM_BASE_URL=https://localhost:8443' >> .env
echo 'AXIAM_TENANT=<tenant-uuid>' >> .env
echo 'AXIAM_EXPECTED_AUDIENCE=axiam:user' >> .env

php artisan serve
# The id in the path is the resource's UUID in AXIAM; any other value is refused.
curl -i http://127.0.0.1:8000/documents/7d1f0c3a-9b2e-4f61-8a45-2c9d6e0b1a77
# -> 401 AuthError (no token)
curl -i -H "Authorization: Bearer <valid-access-token>" http://127.0.0.1:8000/documents/7d1f0c3a-9b2e-4f61-8a45-2c9d6e0b1a77
# -> 200 (allowed) or 403 AuthzError (denied) depending on the server's RBAC decision
```

No TLS-disable pattern appears anywhere in this example or the bridge itself — `verify`
defaults to strict TLS, and `AXIAM_CUSTOM_CA` (a CA bundle file path) is the only escape
hatch (§6/D-12).

## Contract conformance

This SDK conforms to CONTRACT.md §1–§12. See [`../../CONTRACT.md`](../../CONTRACT.md).
