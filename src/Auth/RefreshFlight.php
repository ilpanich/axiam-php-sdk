<?php

declare(strict_types=1);

namespace Axiam\Sdk\Auth;

use GuzzleHttp\Promise\Promise;
use GuzzleHttp\Promise\PromiseInterface;

/**
 * The one cookie-session refresh in the air (CONTRACT.md §9). Published before its request is
 * sent; the request is sent by the first caller that waits.
 *
 * @internal
 */
final class RefreshFlight
{
    /** True once the request is being sent or is on the wire. */
    public bool $running = false;

    /** What every caller of this refresh gets. */
    public PromiseInterface $outcome;

    /** The raw answer (a response or a throwable), for a `logout` waiting on it (§9 rule 9). */
    public PromiseInterface $wire;

    /** A flight whose wire answer is still to come. */
    public function __construct()
    {
        $this->wire = new Promise();
    }
}
