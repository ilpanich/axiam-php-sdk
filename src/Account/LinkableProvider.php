<?php

declare(strict_types=1);

namespace Axiam\Sdk\Account;

/**
 * A provider the caller could link (CONTRACT.md §38, `LinkableProviderResponse`).
 *
 * `$protocol` and `$providerKind` are open strings (§27.13 rule 2): an unknown value decodes, it
 * is not refused. `$linkableInBrowser` and `$linkableWithNativeToken` say which way in this
 * provider supports (Sign in with Apple, for one, is linkable only with a native token).
 */
final readonly class LinkableProvider
{
    public function __construct(
        public string $id,
        public string $providerName,
        public string $providerKind,
        public string $protocol,
        public bool $linkableInBrowser,
        public bool $linkableWithNativeToken,
    ) {
    }

    /** @param array<string,mixed> $wire */
    public static function fromWire(array $wire): self
    {
        return new self(
            (string) ($wire['id'] ?? ''),
            (string) ($wire['provider_name'] ?? ''),
            (string) ($wire['provider_kind'] ?? ''),
            (string) ($wire['protocol'] ?? ''),
            ($wire['linkable_in_browser'] ?? false) === true,
            ($wire['linkable_with_native_token'] ?? false) === true,
        );
    }
}
