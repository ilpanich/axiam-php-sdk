<?php

declare(strict_types=1);

namespace Axiam\Sdk\Laravel;

use Axiam\Sdk\Oidc\OidcHttpFoundationBridge;
use Axiam\Sdk\Oidc\OidcLoginFlow;

// D-01 / CONTRACT.md §12 (plan T8 item 2): guarded and optional exactly like
// {@see OidcLoginController} — see that class's own header comment.
if (class_exists(\Symfony\Component\HttpFoundation\Request::class)) {
    /**
     * Step 2 of "Login with AXIAM" (CONTRACT.md §12.1 `oidc_exchange`): an invokable
     * controller that validates the IdP callback, consumes the single-use stored
     * state, exchanges the authorization code, and redirects (or replies `200 JSON`)
     * on success. All security-critical logic lives in {@see OidcLoginFlow} — see
     * {@see OidcLoginFlow::complete()} for the full 400/401/503 failure mapping.
     */
    final class OidcCallbackController
    {
        public function __construct(private readonly OidcLoginFlow $flow)
        {
        }

        /** Handles the IdP callback GET request and returns the mapped HTTP response. */
        public function __invoke(\Symfony\Component\HttpFoundation\Request $request): \Symfony\Component\HttpFoundation\Response
        {
            return OidcHttpFoundationBridge::callback($this->flow, $request);
        }
    }
}
