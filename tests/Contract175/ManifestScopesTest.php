<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Management\ConflictError;
use Axiam\Sdk\Management\Manifest\ApplyReport;
use Axiam\Sdk\Management\Manifest\ManagementManifest;
use Axiam\Sdk\Management\Manifest\ManifestApi;
use Axiam\Sdk\Management\Manifest\ManifestException;
use Axiam\Sdk\Management\Manifest\PlannedChange;
use Axiam\Sdk\Management\Manifest\RoleBinding;
use Axiam\Sdk\Management\NotFoundError;
use Axiam\Sdk\Management\ValidationError;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * Contract 1.75, §27.6.1 (RS-1): one role on several scopes. The server below keeps state, so
 * that "apply then plan is unchanged" is tested against what was actually written.
 */
final class ManifestScopesTest extends TestCase
{
    private const A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    private const B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    private const EDITOR = '22222222-2222-4222-8222-222222222222';
    private const AUDITOR = '99999999-9999-4999-8999-999999999999';
    private const SUBJECT = '33333333-3333-4333-8333-333333333333';
    private const TENANT = '11111111-1111-4111-8111-111111111111';

    /** @var array<string,list<array<string,mixed>>> collection => rows */
    private array $rows = [];

    /** @var list<array{role: string, resource: string|null, inherit: bool, tenants: list<string>|null}> */
    private array $held = [];

    /** @var list<string> the writes, e.g. `assign editor A`, `unassign editor -` */
    private array $writes = [];

    private ?string $refuse = null;

    private int $refuseStatus = 400;

    /** Answers every unassign with this status (S2-R6). */
    private ?int $unassignStatus = null;

    /** With {@see self::$unassignStatus}: a body that is not AXIAM's own. */
    private ?string $unassignPage = null;

    /** @return iterable<string, array{string}> */
    public static function subjects(): iterable
    {
        yield 'group' => ['groups'];
        yield 'service account' => ['service-accounts'];
    }

    private function api(): ManifestApi
    {
        $handler = function (RequestInterface $request) {
            return Create::promiseFor($this->serve($request));
        };
        $client = new AxiamClient(
            'https://axiam.test',
            'acme',
            orgId: self::TENANT,
            oidcTenantId: self::TENANT,
            transportHandler: $handler,
            retryEnabled: false,
        );
        $client->login('admin@axiam.test', 'pw');

        return $client->management()->manifest();
    }

    private static function json(mixed $body, int $status = 200): Response
    {
        return new Response($status, ['Content-Type' => 'application/json'], (string) json_encode($body));
    }

    /** @return array<string,mixed> */
    private static function row(string $name, string $id): array
    {
        return [
            'id' => $id, 'name' => $name, 'tenant_id' => self::TENANT, 'metadata' => [], 'description' => 'd',
            'is_global' => false, 'resource_type' => 't', 'status' => 'Active', 'client_id' => 'c',
            'parent_id' => null, 'created_at' => '2026-01-01T00:00:00Z', 'updated_at' => '2026-01-01T00:00:00Z',
        ];
    }

    private static function letter(?string $resource): string
    {
        return [self::A => 'A', self::B => 'B'][$resource ?? ''] ?? '-';
    }

    private function serve(RequestInterface $request): Response
    {
        $path = (string) preg_replace('#^/api/v1/#', '', $request->getUri()->getPath());
        $method = $request->getMethod();
        $body = (array) json_decode((string) $request->getBody(), true);
        if (str_ends_with($path, 'auth/login')) {
            return new Response(200, ['Set-Cookie' => 'axiam_access=t; Path=/'], '{"user":{"id":"' . self::TENANT . '"}}');
        }
        $names = [self::EDITOR => 'editor', self::AUDITOR => 'auditor'];
        if (preg_match('#^roles/([^/]+)/(?:groups|service-accounts)(?:/[^/]+)?$#', $path, $m) === 1) {
            parse_str($request->getUri()->getQuery(), $query);
            $resource = $method === 'DELETE' ? ($query['resource_id'] ?? null) : ($body['resource_id'] ?? null);
            $verb = $method === 'DELETE' ? 'unassign' : 'assign';
            $write = "{$verb} {$names[$m[1]]} " . self::letter($resource);
            if ($this->refuse === $write) {
                return self::json(['message' => 'refused'], $this->refuseStatus);
            }
            if ($method === 'DELETE' && $this->unassignStatus !== null) {
                $this->writes[] = $write;
                if ($this->unassignStatus === 404) {
                    // Somebody else removed it since the plan.
                    $this->held = array_values(array_filter(
                        $this->held,
                        static fn (array $h): bool => $h['role'] !== $m[1] || $h['resource'] !== $resource,
                    ));
                }

                return $this->unassignPage === null
                    ? self::json(['error' => 'not_found'], $this->unassignStatus)
                    : new Response($this->unassignStatus, [], $this->unassignPage);
            }
            $this->writes[] = $write;
            if ($method === 'DELETE') {
                $this->held = array_values(array_filter(
                    $this->held,
                    static fn (array $h): bool => $h['role'] !== $m[1] || $h['resource'] !== $resource,
                ));
            } else {
                $this->held[] = [
                    'role' => $m[1], 'resource' => $resource,
                    'inherit' => $body['inherit'] ?? true, 'tenants' => $body['tenant_scope'] ?? null,
                ];
            }

            return new Response(204);
        }
        if (preg_match('#^(?:groups|service-accounts)/[^/]+/roles$#', $path) === 1) {
            return self::json(array_map(static fn (array $h): array => array_filter([
                'role' => self::row($names[$h['role']], $h['role']),
                'inherit' => $h['inherit'],
                'resource_id' => $h['resource'],
                'tenant_scope' => $h['tenants'],
            ], static fn (mixed $v): bool => $v !== null), $this->held));
        }
        if ($method === 'POST') {
            $name = $body['name'];
            $id = ['A' => self::A, 'B' => self::B, 'editor' => self::EDITOR, 'auditor' => self::AUDITOR][$name] ?? self::SUBJECT;
            $this->rows[$path][] = self::row($name, $id);

            return self::json($path === 'service-accounts' ? self::row($name, $id) + ['client_secret' => 's'] : self::row($name, $id));
        }
        $rows = $this->rows[$path] ?? [];

        return self::json(['items' => $rows, 'total' => count($rows), 'offset' => 0, 'limit' => 200]);
    }

    /** Resources A and B, the two roles and the subject exist. */
    private function seed(string $kind): void
    {
        $this->rows = [
            'resources' => [self::row('A', self::A), self::row('B', self::B)],
            'roles' => [self::row('editor', self::EDITOR), self::row('auditor', self::AUDITOR)],
            $kind => [self::row('eng', self::SUBJECT)],
        ];
    }

    private function hold(?string $resource, bool $inherit = true, ?array $tenants = null, string $role = self::EDITOR): void
    {
        $this->held[] = ['role' => $role, 'resource' => $resource, 'inherit' => $inherit, 'tenants' => $tenants];
    }

    /** @param list<RoleBinding|string> $bindings */
    private static function manifest(string $kind, array $bindings): ManagementManifest
    {
        $builder = ManagementManifest::builder()
            ->resource('a', 'A', 't')
            ->resource('b', 'B', 't')
            ->role('editor', 'editor', 'd');

        return ($kind === 'groups'
            ? $builder->group('eng', 'eng', 'd', roleKeys: $bindings)
            : $builder->serviceAccount('eng', 'eng', roleKeys: $bindings))->build();
    }

    /** @return list<string> the role binding entries that are not unchanged */
    private static function pendingBindings(ManifestApi $api, ManagementManifest $manifest): array
    {
        return array_values(array_map(
            static fn (PlannedChange $c): string => $c->action->value . ' ' . $c->binding?->describe(),
            array_filter($api->plan($manifest)->pending(), static fn (PlannedChange $c): bool => $c->binding !== null),
        ));
    }

    private static function complete(ApplyReport $report): void
    {
        self::assertTrue($report->isComplete(), $report->failure?->getMessage() ?? '');
    }

    /** @dataProvider subjects */
    public function testSeveralScopesOfOneRoleConverge(string $kind): void
    {
        $api = $this->api();
        $manifest = self::manifest($kind, [
            RoleBinding::at('editor', 'a'), RoleBinding::at('editor', 'b'), RoleBinding::role('editor'),
        ]);

        self::assertCount(3, self::pendingBindings($api, $manifest));
        self::complete($api->apply($manifest));

        self::assertSame(['assign editor A', 'assign editor B', 'assign editor -'], $this->writes);
        self::assertTrue($api->plan($manifest)->isConverged());
    }

    /** @dataProvider subjects */
    public function testAMoveAssignsFirstAndThenRemoves(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $api = $this->api();
        $manifest = self::manifest($kind, [RoleBinding::at('editor', 'b')]);

        self::assertSame(['create role editor at B', 'remove role editor at A'], self::pendingBindings($api, $manifest));
        self::assertSame([], $this->writes);
        self::complete($api->apply($manifest));

        self::assertSame(['assign editor B', 'unassign editor A'], $this->writes);
        self::assertTrue($api->plan($manifest)->isConverged());
    }

    /** @dataProvider subjects */
    public function testARefusedAssignRemovesNothing(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->refuse = 'assign editor B';

        $report = $this->api()->apply(self::manifest($kind, [RoleBinding::at('editor', 'b')]));

        self::assertFalse($report->isComplete());
        self::assertSame([], $this->writes);
    }

    /** @dataProvider subjects */
    public function testARefusedRemoveNamesTheAssignmentThatRemains(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->refuse = 'unassign editor A';

        $report = $this->api()->apply(self::manifest($kind, [RoleBinding::at('editor', 'b')]));

        self::assertFalse($report->isComplete());
        self::assertSame('role editor at A', $report->failed?->binding?->describe());
        self::assertSame(['assign editor B'], $this->writes, 'no compensating unassign');
    }

    /** @dataProvider subjects */
    public function testTheListIsCompleteForTheRolesItNames(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->hold(self::B);
        $this->hold(null);
        $this->hold(self::A, role: self::AUDITOR);

        self::complete($this->api()->apply(self::manifest($kind, [RoleBinding::at('editor', 'b')])));

        self::assertSame(['unassign editor -', 'unassign editor A'], $this->writes, 'tenant-wide first; auditor kept');
    }

    /** @dataProvider subjects */
    public function testASubjectWithNoRolesLosesNothing(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);

        self::complete($this->api()->apply(self::manifest($kind, [])));

        self::assertSame([], $this->writes);
    }

    public function testAChangedInheritIsOneUpdateBesideAnUnchangedScope(): void
    {
        $this->seed('groups');
        $this->hold(self::A);
        $this->hold(self::B);
        $api = $this->api();
        $manifest = self::manifest('groups', [RoleBinding::atOnly('editor', 'a'), RoleBinding::at('editor', 'b')]);

        self::assertSame(['update role editor at A'], self::pendingBindings($api, $manifest));
        self::complete($api->apply($manifest));
        self::assertSame(['unassign editor A', 'assign editor A'], $this->writes);
    }

    public function testANewAssignmentCarriesTheSharedTenantScope(): void
    {
        $this->seed('groups');
        $this->hold(self::A, tenants: ['t1', 't2']);
        $this->hold(null, tenants: ['t2', 't1']);

        self::complete($this->api()->apply(self::manifest('groups', [
            RoleBinding::at('editor', 'a'), RoleBinding::role('editor'), RoleBinding::at('editor', 'b'),
        ])));

        self::assertEqualsCanonicalizing(['t1', 't2'], $this->held[2]['tenants']);
    }

    public function testAnEmptyTenantScopeTheServerHoldsIsNeverCarriedAsAbsent(): void
    {
        // Carrying it as absent would reach every tenant; sending it would be refused.
        $this->seed('groups');
        $this->hold(self::A, tenants: []);
        $api = $this->api();

        foreach ([
            [RoleBinding::at('editor', 'a'), RoleBinding::at('editor', 'b')],
            [RoleBinding::atOnly('editor', 'a')],
        ] as $bindings) {
            try {
                $api->plan(self::manifest('groups', $bindings));
                self::fail('the empty tenant_scope was carried');
            } catch (ManifestException $refused) {
                self::assertStringContainsString('empty tenant_scope', $refused->getMessage());
            }
        }
        self::assertSame([], $this->writes);
        self::assertSame([], self::pendingBindings($api, self::manifest('groups', [RoleBinding::at('editor', 'a')])));
    }

    public function testDifferingTenantScopesFailThePlanBeforeAnyWrite(): void
    {
        $this->seed('groups');
        $this->hold(self::A, tenants: ['t1']);
        $this->hold(null);
        $api = $this->api();
        // The permission would be the first write of an apply.
        $manifest = ManagementManifest::builder()
            ->permission('read', 'documents:read', 'Read')
            ->resource('b', 'B', 't')
            ->role('editor', 'editor', 'd')
            ->group('eng', 'eng', 'd', roleKeys: [RoleBinding::at('editor', 'b')])
            ->build();

        foreach (['plan', 'apply'] as $call) {
            try {
                $api->{$call}($manifest);
                self::fail("{$call} went on");
            } catch (ManifestException $e) {
                self::assertStringContainsString('group "eng"', $e->getMessage());
                self::assertStringContainsString('role "editor"', $e->getMessage());
            }
        }
        self::assertSame([], $this->writes);
        self::assertArrayNotHasKey('permissions', $this->rows);
    }

    public function testAResourceNotCreatedYetMatchesNoAssignment(): void
    {
        $this->seed('groups');
        unset($this->rows['resources']);
        $this->hold(null);
        $api = $this->api();

        self::assertSame(
            ['create role editor at B', 'remove role editor tenant-wide'],
            self::pendingBindings($api, self::manifest('groups', [RoleBinding::at('editor', 'b')])),
        );
    }

    public function testAnOlderServerAnswers409AndNothingIsUnassigned(): void
    {
        $this->seed('groups');
        $this->hold(self::A);
        $this->refuse = 'assign editor B';
        $this->refuseStatus = 409;

        $report = $this->api()->apply(self::manifest('groups', [RoleBinding::at('editor', 'b')]));

        self::assertInstanceOf(ConflictError::class, $report->failure);
        self::assertStringContainsString('AXIAM 1.8.0 or later', $report->failure->getMessage());
        self::assertSame([], $this->writes);
    }

    // S2-R6: AXIAM 1.8.0 or later answers 404 to an unassign that removed nothing.

    /** @dataProvider subjects */
    public function testA404OnARemoveCountsAsDoneAndTheRunGoesOn(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->hold(self::B);
        $this->hold(null);
        $this->unassignStatus = 404;

        self::complete($this->api()->apply(self::manifest($kind, [RoleBinding::at('editor', 'b')])));

        self::assertSame(['unassign editor -', 'unassign editor A'], $this->writes);
    }

    /** @dataProvider subjects */
    public function testAnUpdateGoesOnToTheAssignAfterA404(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->unassignStatus = 404;

        self::complete($this->api()->apply(self::manifest($kind, [RoleBinding::atOnly('editor', 'a')])));

        self::assertSame(['unassign editor A', 'assign editor A'], $this->writes);
    }

    /** @dataProvider subjects */
    public function testAfterA404AFailedAssignRestoresNothing(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->unassignStatus = 404;
        $this->refuse = 'assign editor A';

        $report = $this->api()->apply(self::manifest($kind, [RoleBinding::atOnly('editor', 'a')]));

        self::assertFalse($report->isComplete());
        // The assign's own refusal, not the 404, and not a rebind with a restore.
        self::assertInstanceOf(ValidationError::class, $report->failure);
        self::assertSame(['unassign editor A'], $this->writes, 'no restore succeeded');
        self::assertSame([], $this->held);
    }

    /** @dataProvider subjects */
    public function testAnotherErrorOnAnUnassignIsStillReported(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->unassignStatus = 500;

        $report = $this->api()->apply(self::manifest($kind, [RoleBinding::atOnly('editor', 'a')]));

        self::assertFalse($report->isComplete());
        self::assertSame(['unassign editor A'], $this->writes);
    }

    public function testADirectUnassignStillThrowsNotFound(): void
    {
        $this->unassignStatus = 404;
        $client = new AxiamClient(
            'https://axiam.test',
            'acme',
            orgId: self::TENANT,
            oidcTenantId: self::TENANT,
            transportHandler: fn (RequestInterface $request) => Create::promiseFor($this->serve($request)),
            retryEnabled: false,
        );
        $client->login('admin@axiam.test', 'pw');

        $this->expectException(NotFoundError::class);
        $client->management()->roles()->unassignFromGroup(self::EDITOR, self::SUBJECT, self::A);
    }

    // Review F1: only AXIAM's own 404 (a JSON object whose `error` is `not_found`) says the
    // assignment is gone. A proxy's or an ingress's 404 removed nothing.

    /** @return iterable<string, array{string, string}> */
    public static function foreignPages(): iterable
    {
        $pages = [
            'html' => '<html>default backend - 404</html>',
            'empty' => '',
            'other error' => '{"error":"no_route"}',
            'array' => '["not_found"]',
            'number' => '{"error":404}',
        ];
        foreach (self::subjects() as $label => [$kind]) {
            foreach ($pages as $name => $page) {
                yield "{$label}, {$name}" => [$kind, $page];
            }
        }
    }

    /** @dataProvider foreignPages */
    public function testAForeign404DoesNotCountAsRemoved(string $kind, string $page): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->hold(self::B);
        $this->unassignStatus = 404;
        $this->unassignPage = $page;

        $remove = $this->api()->apply(self::manifest($kind, [RoleBinding::at('editor', 'b')]));

        self::assertFalse($remove->isComplete());
        self::assertInstanceOf(NotFoundError::class, $remove->failure);

        $this->writes = [];
        $this->seed($kind);
        $this->held = [];
        $this->hold(self::A);
        $update = $this->api()->apply(self::manifest($kind, [RoleBinding::atOnly('editor', 'a')]));

        self::assertFalse($update->isComplete());
        self::assertSame(['unassign editor A'], $this->writes, 'no assign follows');
    }

    // Review F7: after a 404 the run removed nothing, so a failed assign leaves the subject
    // with neither binding, and the failure says so.

    /** @dataProvider subjects */
    public function testAFailedAssignAfterA404SaysNeitherBindingIsHeld(string $kind): void
    {
        $this->seed($kind);
        $this->hold(self::A);
        $this->unassignStatus = 404;
        $this->refuse = 'assign editor A';

        $report = $this->api()->apply(self::manifest($kind, [RoleBinding::atOnly('editor', 'a')]));

        self::assertInstanceOf(ValidationError::class, $report->failure);
        self::assertStringContainsString(
            'the previous assignment was already gone; the subject holds no such binding',
            $report->failure->getMessage(),
        );
    }
}
