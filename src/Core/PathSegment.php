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
}
