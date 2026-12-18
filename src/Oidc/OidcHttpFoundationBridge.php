<?php

declare(strict_types=1);

namespace Axiam\Sdk\Oidc;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Internal: the request-reading and response-building the Laravel and Symfony
 * "Login with AXIAM" controllers share. Both frameworks hand their controllers a
 * `Symfony\Component\HttpFoundation\Request` and expect a `Response` back, so the
 * translation between that pair and {@see OidcLoginFlow} is identical; only the
 * framework-specific wiring around it (the `class_exists`/`interface_exists` guard, route
 * registration) stays in each bridge.
 *
 * Only ever referenced from inside those guards, so the HttpFoundation classes it names
 * are never resolved on a runtime without them.
 *
 * @internal
 */
final class OidcHttpFoundationBridge
{
    /** Step 1 (§12.1 `oidc_begin`): `?return_to=` in, redirect-or-error response out. */
    public static function login(OidcLoginFlow $flow, Request $request): Response
    {
        $returnTo = $request->query->get('return_to');

        return self::toResponse($flow->begin(is_string($returnTo) ? $returnTo : null));
    }

    /** Step 2 (§12.1 `oidc_exchange`): the IdP callback's query and binding cookie in, response out. */
    public static function callback(OidcLoginFlow $flow, Request $request): Response
    {
        $state = $request->query->get('state');
        $code = $request->query->get('code');
        $error = $request->query->get('error');
        $errorDescription = $request->query->get('error_description');

        // CONTRACT.md §12.8 rule 1: only the cookie the login set, by the one name this flow
        // uses — a cookie of the other name is no cookie at all.
        $bindingCookie = $request->cookies->get($flow->bindingCookieName());

        $outcome = $flow->complete(
            state: is_string($state) ? $state : null,
            code: is_string($code) ? $code : null,
            error: is_string($error) ? $error : null,
            errorDescription: is_string($errorDescription) ? $errorDescription : null,
            bindingCookie: is_string($bindingCookie) ? $bindingCookie : null,
            request: $request,
        );

        return self::toResponse($outcome);
    }

    /** Outcome → HTTP-response translation shared by both steps. */
    public static function toResponse(OidcLoginOutcome $outcome): Response
    {
        $response = match ($outcome->kind) {
            OidcLoginOutcome::KIND_REDIRECT => new RedirectResponse(OidcLoginOutcome::encodeLocation((string) $outcome->redirectUrl)),
            OidcLoginOutcome::KIND_JSON => new JsonResponse($outcome->jsonBody()),
            default => new JsonResponse($outcome->errorBody(), (int) $outcome->status),
        };

        // CONTRACT.md §12.8 rule 1: the login response SETS the browser-binding cookie and
        // every callback response CLEARS it. The flow builds the whole header, so the two
        // framework controllers cannot drift on its attributes.
        if ($outcome->setCookie !== null) {
            $response->headers->set('Set-Cookie', $outcome->setCookie, false);
        }

        return $response;
    }
}
