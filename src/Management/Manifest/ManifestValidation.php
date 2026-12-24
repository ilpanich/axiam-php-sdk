<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management\Manifest;

/**
 * Refuses an incoherent manifest BEFORE the first wire call (CONTRACT.md §27.6).
 *
 * The timing is the whole design. §27.7 gives apply no rollback, so a manifest that turns
 * out to be unapplicable halfway through leaves a tenant in a state nobody described —
 * some objects created, some not, and a dependency that can never be satisfied. Every
 * check here is one that can be made from the manifest alone, and every one of them runs
 * before a single request is sent.
 */
final class ManifestValidation
{
    /**
     * Throws unless `$manifest` is coherent.
     *
     * @throws ManifestException on a duplicate key, a dangling reference, or a cycle.
     */
    public static function assertValid(ManagementManifest $manifest): void
    {
        $keys = self::assertUniqueKeys($manifest);
        self::assertUniqueNaturalNames($manifest);
        self::assertNoDanglingReferences($manifest, $keys);
        self::assertNoCycles($manifest);
        self::assertNoInvalidBindings($manifest);
        self::assertValidNetwork($manifest);
    }

    /**
     * The `network` rules of CONTRACT.md §27.6.2 item 1 — each one a refusal with ZERO wire
     * calls, like a duplicate key or a dangling reference:
     *
     * - two segments with one **site + kind + name** cannot be reconciled with one server row;
     * - a segment whose `kind` is not the wire spelling `access` or `quarantine` (the builder
     *   refuses it too; this is for a manifest built by hand);
     * - a segment whose `filter_ids` repeats a name — the list is compared as a set, and a set
     *   has no repeated member;
     * - a profile whose segment the manifest does not declare — the manifest does not reach
     *   for a segment it does not state.
     *
     * (Two policies, and two profiles for one segment, share a key and are refused by
     * {@see self::assertUniqueKeys()}.)
     */
    private static function assertValidNetwork(ManagementManifest $manifest): void
    {
        $segments = [];
        $naturalKeys = [];
        foreach ($manifest->entities as $entity) {
            if ($entity->kind !== ManifestKind::NetworkSegment) {
                continue;
            }
            $segments[$entity->key] = true;

            $kind = $entity->fields['kind'] ?? null;
            if ($kind !== 'access' && $kind !== 'quarantine') {
                throw new ManifestException(sprintf(
                    'network segment "%s": kind must be "access" or "quarantine", the wire spelling '
                    . '(CONTRACT.md §27.6.2 item 1)',
                    $entity->key,
                ));
            }

            if (isset($naturalKeys[$entity->name])) {
                $parts = json_decode($entity->name, true);
                throw new ManifestException(sprintf(
                    'manifest declares two network segments with one site, kind and name (%s); '
                    . 'they name one row on the server and cannot both be reconciled with it',
                    \is_array($parts) ? implode(' / ', array_map('strval', $parts)) : $entity->name,
                ));
            }
            $naturalKeys[$entity->name] = true;

            $filterIds = $entity->fields['filter_ids'] ?? [];
            if (\is_array($filterIds) && \count($filterIds) !== \count(array_unique($filterIds))) {
                throw new ManifestException(sprintf(
                    'network segment "%s" lists the same Filter-Id more than once in filter_ids; '
                    . 'the list is compared as a set, and a set has no repeated member',
                    $entity->key,
                ));
            }
        }

        foreach ($manifest->entities as $entity) {
            if ($entity->kind === ManifestKind::NetworkProfile && !isset($segments[(string) $entity->segment])) {
                throw new ManifestException(sprintf(
                    'network_profile:%s names segment "%s", which this manifest does not declare',
                    $entity->key,
                    (string) $entity->segment,
                ));
            }
        }
    }

    /**
     * Every key must be unique within its kind.
     *
     * Two declarations sharing a key do not merge — one silently wins, and which one is an
     * accident of ordering. Since the key is also how an entity is referenced, the loser
     * takes every reference to it along.
     *
     * @return array<string,true> The set of `kind:key` identities.
     */
    private static function assertUniqueKeys(ManagementManifest $manifest): array
    {
        $seen = [];
        foreach ($manifest->entities as $entity) {
            $identity = $entity->kind->value . ':' . $entity->key;
            if (isset($seen[$identity])) {
                throw new ManifestException(sprintf(
                    'manifest declares %s twice — a key must be unique within its kind',
                    $identity,
                ));
            }
            $seen[$identity] = true;
        }

        return $seen;
    }

    /**
     * Two specs of one kind with one natural name describe one server object twice, and each
     * would remove the assignments the other lists (CONTRACT.md §27.6.1 item 4).
     *
     * @throws ManifestException naming the natural name and both keys.
     */
    private static function assertUniqueNaturalNames(ManagementManifest $manifest): void
    {
        $seen = [];
        foreach ($manifest->entities as $entity) {
            if (!in_array($entity->kind, [ManifestKind::Role, ManifestKind::Group, ManifestKind::ServiceAccount], true)) {
                continue;
            }
            $first = $seen[$entity->kind->value][$entity->name] ?? null;
            if ($first !== null) {
                throw new ManifestException(sprintf(
                    'manifest declares two %s entries named "%s", keys "%s" and "%s"; they are one object '
                    . 'on the server',
                    $entity->kind->value,
                    $entity->name,
                    $first,
                    $entity->key,
                ));
            }
            $seen[$entity->kind->value][$entity->name] = $entity->key;
        }
    }

    /**
     * Every `depends` entry must name an entity the manifest actually declares — OF THE
     * RIGHT KIND (CONTRACT 1.52 N6.6, C-12: "references resolve by kind"). A resource's
     * `parent` must be another Resource; a role binding's `role`/`resource` must be a
     * Role/Resource respectively — {@see ManifestEntity::$expectedKinds} names which,
     * per dependency key. A key that exists under a DIFFERENT kind (a role binding
     * naming a Group's key, say) is exactly as dangling as a key that does not exist at
     * all: the server has nothing to resolve it to as the reference intends.
     *
     * A dependency with no entry in `$expectedKinds` — a {@see ManifestEntity} built by
     * hand rather than through {@see ManifestBuilder}, as some direct-construction tests
     * do — falls back to matching ANY kind, the pre-N6.6 behavior, so it keeps working
     * unchanged.
     *
     * A dangling reference is the failure mode this whole class exists for: it is
     * invisible until apply reaches the entity that needs it, by which point the objects
     * before it are already created.
     *
     * @param array<string,true> $keys The `kind:key` identity set {@see self::assertUniqueKeys()} built.
     */
    private static function assertNoDanglingReferences(ManagementManifest $manifest, array $keys): void
    {
        $byKey = [];
        foreach (array_keys($keys) as $identity) {
            $byKey[explode(':', $identity, 2)[1]] = true;
        }

        foreach ($manifest->entities as $entity) {
            foreach ($entity->depends as $dependency) {
                $expectedKind = $entity->expectedKinds[$dependency] ?? null;

                $resolved = $expectedKind !== null
                    ? isset($keys[$expectedKind->value . ':' . $dependency])
                    : isset($byKey[$dependency]);

                if (!$resolved) {
                    throw new ManifestException(sprintf(
                        '%s:%s depends on "%s"%s, which this manifest does not declare',
                        $entity->kind->value,
                        $entity->key,
                        $dependency,
                        $expectedKind !== null ? sprintf(' as a %s', $expectedKind->value) : '',
                    ));
                }
            }
        }
    }

    /**
     * The dependency graph must be acyclic.
     *
     * Resources are the realistic source of one: `parent_id` makes them a tree, and a
     * manifest can describe a shape that is not a tree. There is no ordering that
     * satisfies a cycle, so the only correct response is to refuse.
     */
    /**
     * The §27.6.1 addition 2 rules for role bindings — the two the server itself cannot
     * be argued out of, so refusing them here (before any request) is strictly better
     * than discovering a `409`/`400` partway through an `apply()` with no rollback:
     *
     * - The server keys an assignment on `(subject, role, resource)`, so the same three
     *   stated twice, tenant-wide twice included, describe a state it cannot hold.
     * - A role with `is_global: true` applies everywhere and ignores the resource, so the
     *   server refuses `inherit: false` on it with `400`. §27.6.1 lets an SDK say so
     *   first when that role is declared in the SAME manifest (C-12 question 6: PHP
     *   refuses, matching the reference).
     */
    private static function assertNoInvalidBindings(ManagementManifest $manifest): void
    {
        $globalRoleKeys = [];
        foreach ($manifest->entities as $entity) {
            if ($entity->kind === ManifestKind::Role && ($entity->fields['is_global'] ?? false) === true) {
                $globalRoleKeys[$entity->key] = true;
            }
        }

        $resourceNames = [];
        foreach ($manifest->entities as $entity) {
            if ($entity->kind === ManifestKind::Resource) {
                $resourceNames[$entity->key] = $entity->name;
            }
        }

        foreach ($manifest->entities as $entity) {
            if ($entity->kind !== ManifestKind::Group && $entity->kind !== ManifestKind::ServiceAccount) {
                continue;
            }

            /** @var list<RoleBinding> $bindings */
            $bindings = $entity->fields['roles'] ?? [];
            $seen = [];
            foreach ($bindings as $binding) {
                // By the resource's name: two keys with one name are one server resource.
                $resource = $binding->resource === null
                    ? null
                    : ($resourceNames[$binding->resource] ?? $binding->resource);
                $scope = (string) json_encode([$binding->role, $resource]);
                if (isset($seen[$scope])) {
                    throw new ManifestException(sprintf(
                        '%s "%s" binds role "%s" %s more than once; a subject holds a role once '
                        . 'per scope',
                        $entity->kind->value,
                        $entity->key,
                        $binding->role,
                        $binding->resource === null ? 'tenant-wide' : 'on resource "' . $binding->resource . '"',
                    ));
                }
                $seen[$scope] = true;

                if (!$binding->inherit && isset($globalRoleKeys[$binding->role])) {
                    throw new ManifestException(sprintf(
                        '%s "%s" binds global role "%s" with inherit: false; a global role '
                        . 'applies everywhere and ignores the resource, so the server refuses '
                        . 'the flag',
                        $entity->kind->value,
                        $entity->key,
                        $binding->role,
                    ));
                }
            }
        }
    }

    private static function assertNoCycles(ManagementManifest $manifest): void
    {
        $edges = [];
        foreach ($manifest->entities as $entity) {
            $edges[$entity->key] = $entity->depends;
        }

        /** @var array<string, 'open'|'done'> $state */
        $state = [];

        $walk = static function (string $key, array $path) use (&$walk, &$state, $edges): void {
            if (($state[$key] ?? null) === 'done') {
                return;
            }
            if (($state[$key] ?? null) === 'open') {
                $cycle = array_slice($path, (int) array_search($key, $path, true));
                throw new ManifestException(sprintf(
                    'manifest has a dependency cycle: %s',
                    implode(' -> ', [...$cycle, $key]),
                ));
            }

            $state[$key] = 'open';
            $path[] = $key;
            foreach ($edges[$key] ?? [] as $next) {
                if (isset($edges[$next])) {
                    $walk($next, $path);
                }
            }
            $state[$key] = 'done';
        };

        foreach (array_keys($edges) as $key) {
            $walk($key, []);
        }
    }
}
