<?php

declare(strict_types=1);

namespace Axiam\Sdk\Attributes;

/**
 * Internal: the reflection rule the Laravel and Symfony access bridges share for reading
 * `#[RequireAuth]` / `#[RequireRole]` / `#[RequireScope]` / `#[RequireAccess]` off a
 * controller — method-level attributes take precedence over (replace) class-level ones.
 * Keeping it in one place is what guarantees the two bridges never disagree on which
 * attribute wins.
 *
 * @internal
 */
final class AttributeResolver
{
    /**
     * Reads a single instance of `$attributeClass` off `$method`, falling back to
     * `$class` when the method carries none.
     *
     * @template T of object
     * @param class-string<T> $attributeClass
     * @param \ReflectionClass<object> $class
     *
     * @return T|null
     */
    public static function findAttribute(\ReflectionMethod $method, \ReflectionClass $class, string $attributeClass): ?object
    {
        $methodAttributes = $method->getAttributes($attributeClass);
        if ($methodAttributes !== []) {
            /** @var T */
            return $methodAttributes[0]->newInstance();
        }

        $classAttributes = $class->getAttributes($attributeClass);
        if ($classAttributes !== []) {
            /** @var T */
            return $classAttributes[0]->newInstance();
        }

        return null;
    }

    /**
     * Reads EVERY instance of a repeatable `$attributeClass` off `$method`, falling back to
     * `$class` when the method carries none — method-level attributes replace class-level
     * ones, the same rule {@see self::findAttribute()} applies to single-instance attributes.
     *
     * @template T of object
     * @param class-string<T> $attributeClass
     * @param \ReflectionClass<object> $class
     *
     * @return list<T>
     */
    public static function findAttributes(\ReflectionMethod $method, \ReflectionClass $class, string $attributeClass): array
    {
        $reflected = $method->getAttributes($attributeClass);
        if ($reflected === []) {
            $reflected = $class->getAttributes($attributeClass);
        }

        $instances = [];
        foreach ($reflected as $attribute) {
            /** @var T $instance */
            $instance = $attribute->newInstance();
            $instances[] = $instance;
        }

        return $instances;
    }
}
