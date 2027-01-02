<?php

declare(strict_types=1);

namespace Axiam\Sdk\Oidc;

/**
 * The RFC 7662 introspection result (wire schema `IntrospectionResponse`, CONTRACT.md
 * §12.1). Only `$active` is guaranteed; the server omits the metadata fields for an
 * inactive token.
 */
final class IntrospectionResult
{
    /**
     * @param bool        $active   Whether the token is currently active.
     * @param string|null $sub      Subject the token was issued to.
     * @param string|null $clientId Client the token was issued to.
     * @param string|null $scope    Scope granted to the token.
     * @param string|null $tokenType Token type (`Bearer`).
     * @param int|null    $exp      Expiry time, epoch seconds.
     * @param int|null    $iat      Issued-at time, epoch seconds.
     * @param array<array-key,mixed>|null $cnf The confirmation members as sent (`x5t#S256`, `jkt`):
     *        a non-null value means the token is sender-constrained and §10.1 rule 9 applies,
     *        so it is not a bearer token. `[]` is an empty confirmation, not "unbound".
     * @param string|list<string>|null $aud Who the token is for. A resource server compares
     *        it with its own audience.
     * @param list<RptPermission>|null $permissions The entries of a permission token (§20);
     *        `null` for any other token. An entry set this SDK cannot read is `[]`.
     */
    public function __construct(
        public readonly bool $active,
        public readonly ?string $sub = null,
        public readonly ?string $clientId = null,
        public readonly ?string $scope = null,
        public readonly ?string $tokenType = null,
        public readonly ?int $exp = null,
        public readonly ?int $iat = null,
        public readonly ?array $cnf = null,
        public readonly string|array|null $aud = null,
        public readonly ?array $permissions = null,
    ) {
    }
}
