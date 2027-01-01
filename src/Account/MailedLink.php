<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

use Axiam\Sdk\Core\Sensitive;

/**
 * A password-reset or address-confirmation link AXIAM mailed, for an application that serves its
 * own page (CONTRACT.md §25.4 rule 4): `…?tenant_id=<uuid>#token=<token>`. The token is in the
 * fragment, so no server logs it; links from an older server carry `?token=`. Your page reads
 * both with this helper and removes them from the address bar.
 *
 * A browser does not send the fragment to your server: your page's script has to hand the whole
 * address over in a request body.
 */
final class MailedLink
{
    private function __construct(
        public readonly string $tenantId,
        public readonly Sensitive $token,
    ) {
    }

    /**
     * @throws \InvalidArgumentException when the link carries no `tenant_id` or no token. The
     *         message never repeats the link.
     */
    public static function fromUrl(#[\SensitiveParameter] string $url): self
    {
        $parts = parse_url($url);
        $query = [];
        $fragment = [];
        parse_str(is_array($parts) ? ($parts['query'] ?? '') : '', $query);
        parse_str(is_array($parts) ? ($parts['fragment'] ?? '') : '', $fragment);
        $tenantId = $query['tenant_id'] ?? null;
        $token = $fragment['token'] ?? $query['token'] ?? null;
        if (!is_string($tenantId) || $tenantId === '' || !is_string($token) || $token === '') {
            throw new \InvalidArgumentException('not a mailed link: tenant_id and token are required');
        }

        return new self($tenantId, new Sensitive($token));
    }
}
