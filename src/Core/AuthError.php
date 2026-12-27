<?php

declare(strict_types=1);

namespace Axiam\Sdk\Core;

/**
 * Authentication failure: wrong credentials, expired session, MFA failure, or a 401
 * on refresh (CONTRACT.md §2). Always constructed via {@see ErrorMapper} so REST and
 * gRPC transports cannot drift on the error taxonomy.
 *
 * NOT `final` (CONTRACT.md §12, contract 1.4): {@see OAuthProtocolError} is a
 * language-idiomatic sub-type of this class, added additively for the §12 OIDC/SSO
 * relying-party helpers — every existing `catch (AuthError $e)` block keeps working
 * unchanged. `$reason` is an optional, stable, machine-readable code — used by the §12.4
 * ID-token validation checklist (`invalid_alg`, `unknown_kid`, `invalid_signature`,
 * `invalid_issuer`, `invalid_audience`, `token_expired`, `nonce_mismatch`) — carried on
 * the SAME `AuthError` type rather than a second error class (contract 1.4 judgment call:
 * ride the existing taxonomy, don't multiply it). It is `null` for every pre-existing
 * `AuthError` use in this SDK.
 *
 * **`$reason` is LAST on purpose (conformance-review F-18).** When §12 first added it, it
 * went in second — ahead of `$previous` — which silently changed what the second
 * positional argument means for every caller that already constructed this class
 * directly. `$previous` is back in the position PHP's own exception convention (and this
 * SDK's {@see NetworkError}) puts it, and new parameters are appended, never inserted.
 * Pass `$reason` by name (`reason:`), which is what every call site in this SDK does.
 */
class AuthError extends AxiamException
{
    /**
     * @param string          $message  Human-readable failure description (CONTRACT.md §2:
     *                                  never carries a token, credential, or claim value).
     * @param \Throwable|null $previous Cause, for `getPrevious()` chaining.
     * @param string|null     $reason   Stable machine-readable §12.4 code — pass by name.
     */
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        private readonly ?string $reason = null,
    ) {
        parent::__construct($message, previous: $previous);
    }

    /**
     * A stable, machine-readable failure code, when this `AuthError` was raised for one
     * of the §12.4 ID-token validation rules. `null` for every other `AuthError` in this
     * SDK (wrong credentials, expired session, MFA failure, 401 on refresh, …).
     */
    public function getReason(): ?string
    {
        return $this->reason;
    }

    /** The `error` member of the refused answer's body. */
    protected ?string $errorCode = null;

    /** The `reason_code` member of the refused answer's body. */
    protected ?string $bodyReasonCode = null;

    /** The `message` member of the refused answer's body. */
    protected ?string $bodyMessage = null;

    /**
     * Keeps the body's `error`, `reason_code` and `message`. None goes into `getMessage()`.
     *
     * @internal Called by the SDK's error mappers.
     *
     * @param mixed $decoded The decoded response body.
     */
    public function attachErrorBody(mixed $decoded): static
    {
        if (\is_array($decoded)) {
            $this->errorCode = \is_string($decoded['error'] ?? null) ? $decoded['error'] : null;
            $this->bodyReasonCode = \is_string($decoded['reason_code'] ?? null) ? $decoded['reason_code'] : null;
            $this->bodyMessage = \is_string($decoded['message'] ?? null) ? $decoded['message'] : null;
        }

        return $this;
    }

    /** The `error` member of a refused REST call's body (contract 1.75), or `null`. */
    public function getErrorCode(): ?string
    {
        return $this->errorCode;
    }

    /** The `reason_code` member (contract 1.75), or `null`. Branch on this, never on a message. */
    public function getReasonCode(): ?string
    {
        return $this->bodyReasonCode;
    }

    /** The server's own `message` (contract 1.75), for a person to read, or `null`. */
    public function getServerMessage(): ?string
    {
        return $this->bodyMessage;
    }
}
