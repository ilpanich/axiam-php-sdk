<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Management\Manifest\ManifestBuilder;
use Axiam\Sdk\Management\Manifest\ManifestException;
use Axiam\Sdk\Management\Manifest\RoleBinding;
use PHPUnit\Framework\TestCase;

/** §27.6.1 item 4: two specs with one natural name would each remove what the other lists. */
final class DuplicateNameTest extends TestCase
{
    /** @return iterable<string, array{\Closure(ManifestBuilder): mixed}> */
    public static function duplicates(): iterable
    {
        yield 'role' => [static fn (ManifestBuilder $b) => $b->role('one', 'editor', 'd')->role('two', 'editor', 'd')];
        yield 'group' => [static fn (ManifestBuilder $b) => $b->group('one', 'staff', 'd')->group('two', 'staff', 'd')];
        yield 'service account' => [static fn (ManifestBuilder $b) => $b->serviceAccount('one', 'ci')->serviceAccount('two', 'ci')];
    }

    /**
     * @dataProvider duplicates
     * @param \Closure(ManifestBuilder): mixed $declare
     */
    public function testOneNaturalNameUnderTwoKeysIsRefusedNamingBoth(\Closure $declare): void
    {
        $builder = new ManifestBuilder();
        $declare($builder);

        $this->expectException(ManifestException::class);
        $this->expectExceptionMessageMatches('/"one".*"two"/');
        $builder->build();
    }

    /** Two resource keys with one name are one server resource, so one assignment. */
    public function testOneRoleOnOneResourceUnderTwoKeysIsRefused(): void
    {
        $builder = (new ManifestBuilder())
            ->resource('r1', 'docs', 'folder')
            ->resource('r2', 'docs', 'folder')
            ->role('editor', 'editor', 'd')
            ->group('staff', 'staff', 'd', [RoleBinding::at('editor', 'r1'), RoleBinding::at('editor', 'r2')]);

        $this->expectException(ManifestException::class);
        $builder->build();
    }
}
