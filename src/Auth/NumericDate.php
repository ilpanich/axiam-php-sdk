<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

/**
 * The range a signed `exp`, `nbf` or `iat` must lie in, checked on the decoded value before any
 * arithmetic or cast. A float above `PHP_INT_MAX` casts to an unrelated integer, and an integer
 * near it overflows once a leeway is added.
 *
 * @internal
 */
final class NumericDate
{
    /** 9999-12-31T23:59:59Z. */
    public const MAX = 253402300799;

    /**
     * True when each of `exp`, `nbf` and `iat` that the claim set carries is a number between
     * 0 and {@see self::MAX}. Whether a claim is required is each token type's own rule.
     *
     * @param array<array-key,mixed> $claims
     */
    public static function allInRange(array $claims): bool
    {
        foreach (['exp', 'nbf', 'iat'] as $name) {
            $value = $claims[$name] ?? null;
            if ($value === null) {
                continue;
            }
            if (!(is_int($value) || is_float($value)) || !($value >= 0 && $value <= self::MAX)) {
                return false;
            }
        }

        return true;
    }
}
