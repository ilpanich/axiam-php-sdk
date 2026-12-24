<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Management\Manifest\ChangeAction;
use Axiam\Sdk\Management\Manifest\ManagementManifest;
use Axiam\Sdk\Management\Manifest\ManagementPlan;
use Axiam\Sdk\Management\Manifest\ManifestException;
use Axiam\Sdk\Tests\Management\ManagementTestCase;
use GuzzleHttp\Psr7\Response;

/**
 * `plan` reads every page of every kind it looks up, whatever page size the server answers
 * with, and fails rather than plan from a partial read.
 */
final class ManifestPaginationTest extends ManagementTestCase
{
    private static function id(int $n): string
    {
        return sprintf('50000000-0000-4000-8000-%012d', $n);
    }

    /** @return array<string,mixed> */
    private static function row(string $name, int $n): array
    {
        return [
            'created_at' => '2026-08-26T00:00:00Z',
            'updated_at' => '2026-08-26T00:00:00Z',
            'id' => self::id($n),
            'tenant_id' => self::TENANT_ID,
            'name' => $name,
            'action' => $name,
            'description' => 'd',
            'metadata' => [],
            'resource_type' => 'folder',
            'is_global' => false,
            'status' => 'Active',
            'client_id' => 'c' . $n,
            'site_key' => 'hq',
            'kind' => 'access',
            'vlan_id' => 10,
            'filter_ids' => [],
            'enabled' => true,
            'version' => 1,
            'path' => '/p',
            'created_by' => self::TENANT_ID,
            'updated_by' => self::TENANT_ID,
        ];
    }

    /** One page as a server capping every page at its own size sends it. */
    private static function partOf(int $total, array ...$rows): Response
    {
        return self::page($rows, $total);
    }

    private static function manifestOf(string $kind, string $name = 'wanted'): ManagementManifest
    {
        $builder = ManagementManifest::builder();

        return (match ($kind) {
            'resource' => $builder->resource('k', $name, 'folder'),
            'permission' => $builder->permission('k', $name, 'd'),
            'role' => $builder->role('k', $name, 'd'),
            'group' => $builder->group('k', $name, 'd'),
            'service_account' => $builder->serviceAccount('k', $name),
            'network_segment' => $builder->networkSegment('k', 'hq', 'access', $name, 10),
        })->build();
    }

    /** @return array<string,array{string}> */
    public static function kinds(): array
    {
        $kinds = ['resource', 'permission', 'role', 'group', 'service_account', 'network_segment'];

        return array_combine($kinds, array_map(static fn (string $k): array => [$k], $kinds));
    }

    /** @return list<string> the `offset` of every list request */
    private function offsets(): array
    {
        $out = [];
        foreach (array_slice($this->requests, 1) as $request) {
            parse_str($request->getUri()->getQuery(), $query);
            $out[] = (string) ($query['offset'] ?? '');
        }

        return $out;
    }

    /** @dataProvider kinds */
    public function testAMatchOnTheSecondPageIsFound(string $kind): void
    {
        $client = $this->signedInWith(
            self::partOf(2, self::row('other', 1)),
            self::partOf(2, self::row('wanted', 2)),
            self::page([], 2), // a walk that ends on an empty page
        );

        $plan = $client->management()->manifest()->plan(self::manifestOf($kind));

        self::assertNotSame(ChangeAction::Create, $plan->changes[0]->action);
        self::assertSame(self::id(2), $plan->changes[0]->id);
        // The next page starts after what was received, not after what was asked for.
        self::assertSame(['0', '1'], array_slice($this->offsets(), 0, 2));
    }

    /** @return array<string,array{string}> */
    public static function ambiguousKinds(): array
    {
        return ['resource' => ['resource'], 'service_account' => ['service_account']];
    }

    /** @dataProvider ambiguousKinds */
    public function testAnAmbiguitySplitAcrossTwoPagesIsRefused(string $kind): void
    {
        $client = $this->signedInWith(
            self::partOf(2, self::row('wanted', 1)),
            self::partOf(2, self::row('wanted', 2)),
        );

        $this->expectException(ManifestException::class);
        $this->expectExceptionMessageMatches('/ambiguous/');
        $client->management()->manifest()->plan(self::manifestOf($kind));
    }

    /** @dataProvider kinds */
    public function testAFailingSecondPageFailsPlanAndApply(string $kind): void
    {
        foreach (['plan', 'apply'] as $operation) {
            $client = $this->signedInWith(
                self::partOf(2, self::row('other', 1)),
                self::json(400, ['error' => 'bad', 'message' => 'second page']),
            );
            $returned = null;
            try {
                $returned = $client->management()->manifest()->{$operation}(self::manifestOf($kind));
                self::fail($operation . ' went on from a partial read');
            } catch (\Axiam\Sdk\Core\NetworkError) {
            }
            self::assertNull($returned);
            self::assertSame('GET', $this->lastRequest()->getMethod());
        }
    }

    /** @dataProvider kinds */
    public function testAPageThatRepeatsMakesNoProgressAndFails(string $kind): void
    {
        $client = $this->signedInWith(
            self::partOf(5, self::row('other', 1)),
            self::partOf(5, self::row('other', 1)),
        );

        $this->expectException(ManifestException::class);
        $this->expectExceptionMessageMatches('/no progress/');
        $client->management()->manifest()->plan(self::manifestOf($kind));
    }

    /** A row that moves between pages while they are read is one row, not two. */
    public function testARowSeenTwiceIsNotAnAmbiguity(): void
    {
        $client = $this->signedInWith(
            self::partOf(3, self::row('wanted', 1), self::row('b', 2)),
            self::partOf(3, self::row('wanted', 1), self::row('c', 3)),
        );

        $plan = $client->management()->manifest()->plan(self::manifestOf('resource'));

        self::assertSame(self::id(1), $plan->changes[0]->id);
    }
}
