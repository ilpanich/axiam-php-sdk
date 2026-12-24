<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Management\ManagementTransport;
use Axiam\Sdk\Management\Page;
use Axiam\Sdk\Management\PageRequest;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * Auto-paging against a server that clamps every page to 200 rows, as the AXIAM server does
 * whatever `limit` asks for: every row exactly once, and the walk ends.
 */
final class AutoPagingTest extends TestCase
{
    private const CAP = 200;

    /** @var list<int> the offset of every list request */
    private array $offsets = [];

    /**
     * A client of a server listing `$names` as organizations.
     *
     * @param list<string> $names
     * @param bool $honoursOffset `organizations.list` of the real server answers the caller's
     *                            own organization whatever the offset.
     */
    private function client(array $names, bool $honoursOffset = true): AxiamClient
    {
        $handler = function (RequestInterface $request) use ($names, $honoursOffset) {
            if ($request->getMethod() === 'POST') {
                return Create::promiseFor(new Response(200, [
                    'Set-Cookie' => 'axiam_access=t0ken; Path=/',
                ], '{"user":{"id":"11111111-1111-4111-8111-111111111111"}}'));
            }
            parse_str($request->getUri()->getQuery(), $query);
            $offset = (int) ($query['offset'] ?? 0);
            $this->offsets[] = $offset;
            self::assertLessThan(20, \count($this->offsets), 'the walk does not end');
            $term = (string) ($query['search'] ?? '');
            $matching = array_values(array_filter(
                $names,
                static fn (string $n): bool => $term === '' || str_contains($n, $term),
            ));
            $rows = \array_slice(
                $matching,
                $honoursOffset ? $offset : 0,
                min(self::CAP, (int) ($query['limit'] ?? 50)),
            );

            return Create::promiseFor(new Response(200, [], (string) json_encode([
                'items' => array_map(static fn (string $n): array => [
                    'id' => $n, 'name' => $n, 'slug' => $n, 'metadata' => [],
                    'created_at' => '2026-08-26T00:00:00Z', 'updated_at' => '2026-08-26T00:00:00Z',
                ], $rows),
                'total' => \count($matching),
                'offset' => $offset,
                'limit' => min(self::CAP, (int) ($query['limit'] ?? 50)),
            ])));
        };

        $client = new AxiamClient('https://axiam.test', 'acme', transportHandler: $handler);
        $client->login('admin@axiam.test', 'pw');

        return $client;
    }

    /** @return list<string> */
    private static function names(string $prefix, int $n): array
    {
        return array_map(static fn (int $i): string => sprintf('%s-%04d', $prefix, $i), range(1, $n));
    }

    /** @return list<string> */
    private static function walked(AxiamClient $client, ?string $search = null): array
    {
        $organizations = $client->management()->organizations();
        $out = [];
        foreach (ManagementTransport::walk(
            static fn (PageRequest $p): Page => $organizations->listItems($p),
            new PageRequest(0, 500, $search),
        ) as $row) {
            $out[] = $row->name;
        }

        return $out;
    }

    public function testTheWalkYieldsEveryRowOnce(): void
    {
        $names = self::names('org', 450);

        self::assertSame($names, self::walked($this->client($names)));
        self::assertSame([0, 200, 400, 450], $this->offsets);
    }

    public function testTheWalkWithASearchTermYieldsEveryMatchOnce(): void
    {
        $matches = self::names('ada', 450);

        $walked = self::walked($this->client([...self::names('bob', 300), ...$matches]), 'ada');

        self::assertSame($matches, $walked);
    }

    public function testNextRequestStartsAfterTheRowsReceived(): void
    {
        $organizations = $this->client(self::names('org', 450))->management()->organizations();

        $first = $organizations->listItems(new PageRequest(0, 500, 'org'));
        $second = $organizations->listItems($first->nextRequest());

        self::assertSame(200, $first->nextRequest()->offset);
        self::assertSame(500, $first->nextRequest()->limit);
        self::assertSame('org', $first->nextRequest()->search);
        self::assertSame('org-0201', $second->items[0]->name);
    }

    public function testAServerThatIgnoresTheOffsetDoesNotLoopForever(): void
    {
        $client = $this->client(['only'], honoursOffset: false);

        self::assertSame(['only'], self::walked($client));
    }

    /** Even short of `total`, a list whose offset is ignored ends once the offset reaches it. */
    public function testARepeatedPageShortOfTheTotalStillEnds(): void
    {
        $walked = self::walked($this->client(self::names('org', 450), honoursOffset: false));

        self::assertSame([0, 200, 400, 600], $this->offsets);
        self::assertCount(600, $walked);
    }
}
