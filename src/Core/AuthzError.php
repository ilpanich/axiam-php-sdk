<?php

declare(strict_types=1);

namespace Axiam\Sdk\Core;

/**
 * Authorization failure: the caller is authenticated but lacks permission for the
 * requested operation (CONTRACT.md §2). Always constructed via {@see ErrorMapper} so
 * REST and gRPC transports cannot drift on the error taxonomy.
 *
 * {@see self::getAction()} and {@see self::getResourceId()} are populated when the
 * server's `authorization_denied` body reports them: `action` is present when known;
 * `resourceId` is present only for a resource-scoped denial. Both may be `null` when
 * the server did not report them (or for a non-authz-shaped error).
 * Not `final`, so CONTRACT.md §27.4 rule 7 can classify a `404` as
 * {@see \Axiam\Sdk\Management\NotFoundError} and a `409` as
 * {@see \Axiam\Sdk\Management\ConflictError} *inside* this type rather than beside
 * it. A `catch (AuthzError $e)` written before §27 existed still catches both, which is
 * exactly the property that rule asks for: the §2 taxonomy stays three top-level types,
 * and these are sub-types of one of them rather than a fourth peer.
 */
class AuthzError extends AxiamException
{
    /**
     * @param string      $message    Human-readable denial reason from the server.
     * @param string|null $action     Action that was denied (e.g. `users:delete`), when the
     *                                server reported it.
     * @param string|null $resourceId Resource the denial applies to; `null` for a denial that
     *                                is not resource-scoped.
     */
    public function __construct(
        string $message,
        private readonly ?string $action = null,
        private readonly ?string $resourceId = null,
    ) {
        parent::__construct($message);
    }

    /**
     * Action the caller was denied (e.g. `users:delete`).
     *
     * @return string|null `null` when the server did not report an action.
     */
    public function getAction(): ?string
    {
        return $this->action;
    }

    /**
     * Resource the denial applies to.
     *
     * @return string|null `null` for a global (non-resource-scoped) denial, or when the
     *                     server did not report a resource.
     */
    public function getResourceId(): ?string
    {
        return $this->resourceId;
    }

    /** The `error` member of the refused answer's body. */
    protected ?string $errorCode = null;

    /** The `reason_code` member of the refused answer's body. */
    protected ?string $bodyReasonCode = null;

    /** The `message` member of the refused answer's body. */
    protected ?string $bodyMessage = null;

    /** The link offer of a refused sign-in through a provider. */
    protected ?Sensitive $linkOffer = null;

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

    /**
     * @internal Called by the SDK's error mappers.
     */
    public function attachLinkOffer(Sensitive $offer): static
    {
        $this->linkOffer = $offer;

        return $this;
    }

    /**
     * The link offer of a `409` from a sign-in through a provider (CONTRACT.md §38.3), for
     * {@see \Axiam\Sdk\AxiamClient::getProviderLinkOffer()}. `null` everywhere else.
     */
    public function getLinkOffer(): ?Sensitive
    {
        return $this->linkOffer;
    }
}
