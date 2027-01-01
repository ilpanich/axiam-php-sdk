<?php

declare(strict_types=1);

namespace Axiam\Sdk\Attributes;

/**
 * Internal: the reflection rule the Laravel and Symfony access bridges share for reading
 * `#[RequireAuth]` / `#[RequireRole]` / `#[RequireScope]` / `#[RequireAccess]` off a
 * controller. A guard declared on a type holds for every handler of that type and of its
 * sub-types, and for each attribute the nearest declaration decides (CONTRACT.md §11.2
 * rule 14): the method, then a method it overrides or implements, then the class (and its
 * traits), then its parent classes at any depth, then its interfaces. Keeping it in one
 * place is what guarantees the two bridges never disagree on which attribute wins.
 *
 * @internal
 */
final class AttributeResolver
{
    /**
     * Reads the nearest single instance of `$attributeClass` that applies to `$method` of
     * `$class`.
     *
     * @template T of object
     * @param class-string<T> $attributeClass
     * @param \ReflectionClass<object> $class
     *
     * @return T|null
     */
    public static function findAttribute(\ReflectionMethod $method, \ReflectionClass $class, string $attributeClass): ?object
    {
        return self::findAttributes($method, $class, $attributeClass)[0] ?? null;
    }

    /**
     * Reads EVERY instance of a repeatable `$attributeClass` from the nearest declaration
     * that has any: a method-level attribute replaces class-level ones.
     *
     * @template T of object
     * @param class-string<T> $attributeClass
     * @param \ReflectionClass<object> $class
     *
     * @return list<T>
     */
    public static function findAttributes(\ReflectionMethod $method, \ReflectionClass $class, string $attributeClass): array
    {
        foreach (self::declarationSites($method, $class) as $site) {
            $reflected = $site->getAttributes($attributeClass);
            if ($reflected === []) {
                continue;
            }
            $instances = [];
            foreach ($reflected as $attribute) {
                /** @var T $instance */
                $instance = $attribute->newInstance();
                $instances[] = $instance;
            }

            return $instances;
        }

        return [];
    }

    /**
     * Every place that can carry a guard for `$method` of `$class`, nearest first.
     *
     * @param \ReflectionClass<object> $class
     *
     * @return iterable<\ReflectionMethod|\ReflectionClass<object>>
     */
    private static function declarationSites(\ReflectionMethod $method, \ReflectionClass $class): iterable
    {
        $name = $method->getName();
        $ancestors = [];
        for ($parent = $class->getParentClass(); $parent !== false; $parent = $parent->getParentClass()) {
            $ancestors[] = $parent;
        }
        $interfaces = array_values($class->getInterfaces());

        yield $method;
        foreach ([...$ancestors, ...$interfaces] as $type) {
            if ($type->hasMethod($name) && !$type->getMethod($name)->isPrivate()) {
                yield $type->getMethod($name);
            }
        }
        foreach ([$class, ...$ancestors] as $type) {
            yield $type;
            yield from self::traitsOf($type);
        }
        yield from $interfaces;
    }

    /**
     * @param \ReflectionClass<object> $type
     *
     * @return iterable<\ReflectionClass<object>>
     */
    private static function traitsOf(\ReflectionClass $type): iterable
    {
        foreach ($type->getTraits() as $trait) {
            yield $trait;
            yield from self::traitsOf($trait);
        }
    }
}
