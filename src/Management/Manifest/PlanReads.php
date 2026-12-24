<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management\Manifest;

use Axiam\Sdk\Management\Page;
use Axiam\Sdk\Management\PageRequest;

/**
 * Reading a whole list for a manifest `plan`: an object on a later page must not be planned as a
 * `Create`, and a partial read must not become a plan.
 *
 * @internal
 */
final class PlanReads
{
    private const PAGE_SIZE = 200;

    /**
     * Every item of a paginated list, each once. The next page starts after what was RECEIVED,
     * since a server may send less than was asked for. The list ends on an empty page, or once
     * the server's `total` has been read.
     *
     * @param callable(PageRequest): Page<mixed> $fetch Fetches one page; its failure propagates.
     * @param string $identity The property that identifies an item.
     * @param bool $toEmptyPage Ignore `total` and read on to an empty page (§27.4 rule 4).
     *
     * @return list<mixed>
     *
     * @throws ManifestException when a page holds nothing that was not read before.
     */
    public static function every(callable $fetch, string $identity = 'id', bool $toEmptyPage = false): array
    {
        $items = [];
        $seen = [];
        $read = 0;
        $session = null;
        while (true) {
            $page = $fetch(new PageRequest($read, self::PAGE_SIZE, null, $session));
            if ($page->isEmpty()) {
                return $items;
            }
            $added = 0;
            foreach ($page->items as $item) {
                $id = \is_object($item) ? (string) ($item->{$identity} ?? '') : '';
                if ($id !== '' && isset($seen[$id])) {
                    continue;
                }
                $seen[$id] = true;
                $items[] = $item;
                ++$added;
            }
            if ($added === 0) {
                throw new ManifestException(sprintf(
                    'reading the current state made no progress: the page at offset %d repeats '
                    . 'what was read before',
                    $read,
                ));
            }
            $read += \count($page->items);
            if (!$toEmptyPage && $page->total > 0 && $read >= $page->total) {
                return $items;
            }
            // §9 rule 10: the listing stops once the session it started under is gone.
            $session = $page->session;
        }
    }
}
