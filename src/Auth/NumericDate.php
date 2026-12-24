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
     * 0 and {@see self::MAX}, a fraction included. A present `null` is not a number. Whether a claim is required is each token type's own rule.
     *
     * @param array<array-key,mixed> $claims
     */
    public static function allInRange(array $claims): bool
    {
        foreach (['exp', 'nbf', 'iat'] as $name) {
            if (array_key_exists($name, $claims) && !self::isInRange($claims[$name])) {
                return false;
            }
        }

        return true;
    }

    /**
     * True when `$value` is a JSON number between 0 and {@see self::MAX}.
     *
     * @phpstan-assert-if-true int|float $value
     */
    public static function isInRange(mixed $value): bool
    {
        return (is_int($value) || is_float($value)) && $value >= 0 && $value <= self::MAX;
    }
}
