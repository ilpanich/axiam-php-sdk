<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Management\Manifest\ChangeAction;
use Axiam\Sdk\Management\Manifest\ManagementManifest;
use Axiam\Sdk\Management\Manifest\ManagementPlan;
use Axiam\Sdk\Management\Manifest\ManifestException;
use Axiam\Sdk\Management\Manifest\RoleBinding;
use Axiam\Sdk\Tests\Management\ManagementTestCase;
use GuzzleHttp\Psr7\Response;

/**
 * CONTRACT.md §27.6 rule 2: a resource's natural key is its `name` WITHIN A PARENT. A resource
 * of the same name under another parent is another resource.
 */
final class ManifestResourceIdentityTest extends ManagementTestCase
{
    private const A = '10000000-0000-4000-8000-00000000000a';
    private const B = '10000000-0000-4000-8000-00000000000b';
    private const DOCS_A = '20000000-0000-4000-8000-00000000000a';
    private const DOCS_B = '20000000-0000-4000-8000-00000000000b';
    private const ROLE = '30000000-0000-4000-8000-000000000001';
    private const GROUP = '40000000-0000-4000-8000-000000000001';

    /** @return array<string,mixed> */
    private static function row(string $name, string $id, ?string $parentId = null): array
    {
        return [
            'created_at' => '2026-08-26T00:00:00Z',
            'id' => $id,
            'metadata' => [],
            'name' => $name,
            'parent_id' => $parentId,
            'resource_type' => 'folder',
            'tenant_id' => self::TENANT_ID,
            'updated_at' => '2026-08-26T00:00:00Z',
        ];
    }

    private static function resources(array ...$rows): Response
    {
        return self::page($rows, \count($rows));
    }

    private static function docsUnderA(): ManagementManifest
    {
        return ManagementManifest::builder()
            ->resource('a', 'alpha', 'folder')
            ->resource('b', 'beta', 'folder')
            ->resource('docs', 'docs', 'folder', parentKey: 'a', metadata: ['x' => 1])
            ->build();
    }

    /** @return array<string,array{ChangeAction,?string}> key => [action, id] */
    private static function byKey(ManagementPlan $plan): array
    {
        $out = [];
        foreach ($plan->changes as $change) {
            $out[$change->entity->key] = [$change->action, $change->id];
        }

        return $out;
    }

    public function testAResourceUnderAnotherParentIsNotMatched(): void
    {
        $client = $this->signedInWith(self::resources(
            self::row('alpha', self::A),
            self::row('beta', self::B),
            self::row('docs', self::DOCS_B, self::B),
        ));

        $plan = self::byKey($client->management()->manifest()->plan(self::docsUnderA()));

        self::assertSame([ChangeAction::Create, null], $plan['docs']);
        self::assertSame([ChangeAction::Unchanged, self::B], $plan['b']);
    }

    public function testTheMatchIsTheOneUnderTheDeclaredParent(): void
    {
        $client = $this->signedInWith(self::resources(
            self::row('alpha', self::A),
            self::row('beta', self::B),
            self::row('docs', self::DOCS_A, self::A),
            self::row('docs', self::DOCS_B, self::B),
        ));

        $plan = self::byKey($client->management()->manifest()->plan(self::docsUnderA()));

        self::assertSame([ChangeAction::Update, self::DOCS_A], $plan['docs']);
    }

    public function testAChildOfAParentStillToBeCreatedIsACreate(): void
    {
        $client = $this->signedInWith(self::resources(self::row('docs', self::DOCS_A)));

        $plan = self::byKey($client->management()->manifest()->plan(
            ManagementManifest::builder()
                ->resource('new', 'new-parent', 'folder')
                ->resource('docs', 'docs', 'folder', parentKey: 'new')
                ->build(),
        ));

        self::assertSame([ChangeAction::Create, null], $plan['docs']);
    }

    public function testARootDeclarationDoesNotMatchAResourceUnderAParent(): void
    {
        $client = $this->signedInWith(self::resources(
            self::row('beta', self::B),
            self::row('docs', self::DOCS_B, self::B),
        ));

        $plan = self::byKey($client->management()->manifest()->plan(
            ManagementManifest::builder()->resource('docs', 'docs', 'folder')->build(),
        ));

        self::assertSame([ChangeAction::Create, null], $plan['docs']);
    }

    public function testTwoServerResourcesOfOneNameUnderOneParentAreRefused(): void
    {
        foreach (['plan', 'apply'] as $operation) {
            $client = $this->signedInWith(self::resources(
                self::row('alpha', self::A),
                self::row('docs', self::DOCS_A, self::A),
                self::row('docs', self::DOCS_B, self::A),
            ));
            $manifest = ManagementManifest::builder()
                ->resource('a', 'alpha', 'folder')
                ->resource('docs', 'docs', 'folder', parentKey: 'a', metadata: ['x' => 1])
                ->build();

            try {
                $client->management()->manifest()->{$operation}($manifest);
                self::fail($operation . ' picked one of two resources');
            } catch (ManifestException $refused) {
                self::assertStringContainsString('docs', $refused->getMessage());
            }
            self::assertSame('GET', $this->lastRequest()->getMethod());
        }
    }

    public function testTwoSpecsOfOneNameAndParentAreRefusedBeforeAnyRequest(): void
    {
        $this->expectException(ManifestException::class);
        ManagementManifest::builder()
            ->resource('a', 'alpha', 'folder')
            ->resource('one', 'docs', 'folder', parentKey: 'a')
            ->resource('two', 'docs', 'folder', parentKey: 'a')
            ->build()
            ->ordered();
    }

    private static function boundManifest(): ManagementManifest
    {
        return ManagementManifest::builder()
            ->resource('a', 'alpha', 'folder')
            ->resource('b', 'beta', 'folder')
            ->resource('docsA', 'docs', 'folder', parentKey: 'a')
            ->resource('docsB', 'docs', 'folder', parentKey: 'b')
            ->role('editor', 'editor', 'Editor role')
            ->group('eng', 'Engineering', 'desc', roleKeys: [RoleBinding::at('editor', 'docsA')])
            ->build();
    }

    /** @return array<string,mixed> */
    private static function named(string $name, string $id): array
    {
        $row = [
            'created_at' => '2026-08-26T00:00:00Z',
            'description' => $name === 'editor' ? 'Editor role' : 'desc',
            'id' => $id,
            'name' => $name,
            'tenant_id' => self::TENANT_ID,
            'updated_at' => '2026-08-26T00:00:00Z',
        ];

        return $name === 'editor' ? $row + ['is_global' => false] : $row + ['metadata' => []];
    }

    public function testABindingReachesTheResourceUnderItsDeclaredParent(): void
    {
        $client = $this->signedInWith(
            self::resources(
                self::row('alpha', self::A),
                self::row('beta', self::B),
                self::row('docs', self::DOCS_A, self::A),
                self::row('docs', self::DOCS_B, self::B),
            ),
            self::page([self::named('editor', self::ROLE)], 1),
            self::page([self::named('Engineering', self::GROUP)], 1),
            self::json(200, []),
            new Response(204),
        );

        $report = $client->management()->manifest()->apply(self::boundManifest());

        self::assertTrue($report->isComplete(), $report->failure?->getMessage() ?? '');
        $body = json_decode((string) $this->lastRequest()->getBody(), true);
        self::assertSame(self::DOCS_A, $body['resource_id']);
    }

    public function testOneNameUnderTwoParentsIsCreatedTwiceAndBoundToTheRightOne(): void
    {
        $client = $this->signedInWith(
            self::page([], 0),
            self::page([], 0),
            self::page([], 0),
            self::json(200, self::row('alpha', self::A)),
            self::json(200, self::row('beta', self::B)),
            self::json(200, self::row('docs', self::DOCS_A, self::A)),
            self::json(200, self::row('docs', self::DOCS_B, self::B)),
            self::json(200, self::named('editor', self::ROLE)),
            self::json(200, self::named('Engineering', self::GROUP)),
            new Response(204),
        );

        $report = $client->management()->manifest()->apply(self::boundManifest());

        self::assertTrue($report->isComplete(), $report->failure?->getMessage() ?? '');
        $sent = [];
        foreach ($this->requests as $request) {
            $body = json_decode((string) $request->getBody(), true);
            if (\is_array($body) && ($body['name'] ?? null) === 'docs') {
                $sent[] = $body['parent_id'] ?? null;
            }
        }
        sort($sent);
        self::assertSame([self::A, self::B], $sent);
        $assign = json_decode((string) $this->lastRequest()->getBody(), true);
        self::assertSame(self::DOCS_A, $assign['resource_id']);
    }
}
