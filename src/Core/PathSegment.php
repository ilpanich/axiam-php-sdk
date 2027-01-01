<?php

declare(strict_types=1);

namespace Axiam\Sdk\Core;

use Axiam\Sdk\Management\ValidationError;

/**
 * One caller-supplied value as one segment of a request path.
 *
 * @internal
 */
final class PathSegment
{
    /**
     * `$value` percent-encoded once. An empty value, `.` and `..` survive encoding and
     * would name another route, so they are refused before anything is sent.
     *
     * @throws ValidationError
     */
    public static function encode(#[\SensitiveParameter] string $value, string $operation): string
    {
        if ($value === '' || $value === '.' || $value === '..') {
            throw new ValidationError(
                sprintf('%s: a path value must not be empty, "." or ".."', $operation),
            );
        }

        return rawurlencode($value);
    }

    /**
     * An identifier in a path: the whole value is the hyphenated form `8-4-4-4-12` of
     * hexadecimal digits, as given (§27.4 rule 2). Nothing is trimmed or repaired.
     *
     * @throws ValidationError
     */
    public static function uuid(#[\SensitiveParameter] string $value, string $operation): string
    {
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iD', $value) !== 1) {
            throw new ValidationError(sprintf('%s: a path identifier must be a UUID', $operation));
        }

        return $value;
    }
}
