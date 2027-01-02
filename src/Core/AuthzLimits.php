<?php

declare(strict_types=1);

namespace Axiam\Sdk\Core;

use Axiam\Sdk\Management\ValidationError;

/**
 * Internal: the limits of a check (CONTRACT.md §11.2 rule 15). The server evaluates nothing
 * above them, so the SDK refuses before sending; it never cuts a name or splits a batch.
 *
 * @internal
 */
final class AuthzLimits
{
    public const MAX_ITEMS = 100;
    public const MAX_NAME_BYTES = 256;

    /** @throws ValidationError */
    public static function check(string $action, ?string $scope = null): void
    {
        foreach (['action' => $action, 'scope' => $scope ?? ''] as $name => $value) {
            if (strlen($value) > self::MAX_NAME_BYTES) {
                throw new ValidationError(sprintf('%s is longer than %d bytes', $name, self::MAX_NAME_BYTES));
            }
        }
    }

    /**
     * @param list<array<string,mixed>> $checks
     *
     * @throws ValidationError
     */
    public static function checkBatch(array $checks): void
    {
        if (count($checks) > self::MAX_ITEMS) {
            throw new ValidationError(sprintf('a batch holds at most %d checks', self::MAX_ITEMS));
        }
        foreach ($checks as $check) {
            $action = $check['action'] ?? '';
            $scope = $check['scope'] ?? null;
            self::check(is_string($action) ? $action : '', is_string($scope) ? $scope : null);
        }
    }
}
