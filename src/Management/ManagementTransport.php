<?php

declare(strict_types=1);

namespace Axiam\Sdk\Management;

use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\PathSegment;
use Axiam\Sdk\Core\RequestEndEvent;
use Axiam\Sdk\Core\RequestStartEvent;
use Axiam\Sdk\Core\RetryPolicy;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Core\TelemetryDispatcher;
use Axiam\Sdk\Rest\AuthMiddleware;
use Axiam\Sdk\Session;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\GuzzleException;
use Psr\Http\Message\ResponseInterface;

/**
 * The single wire path every one of the 190 §27 management operations goes through
 * (CONTRACT.md §27.8).
 *
 * §27.8 requires the generated layer to sit on the SDK's EXISTING request path rather
 * than open a second one. It is built on the same Guzzle client that carries
 * {@see \Axiam\Sdk\Rest\AuthMiddleware} and {@see \Axiam\Sdk\Rest\RefreshMiddleware}, so
 * §3 CSRF, the §4 cookie jar, the §5 `X-Tenant-ID` header, §6 TLS and §9 single-flight
 * refresh apply to all 190 by construction — not by 190 opportunities to forget one.
 *
 * What this class adds on top of that path is only what §27 asks for:
 *
 * - **Rule 1** — no session means no wire call. {@see self::requireSession()} throws
 *   before a request is built, so an unauthenticated management call cannot reach the
 *   server at all, let alone be counted against it.
 * - **Rule 8** — only `GET` is retried. A `POST`/`PATCH`/`PUT`/`DELETE` that failed may
 *   well have been applied, and §16's helper cannot tell.
 * - **Rule 10** — nothing is cached. Every call is a wire call; an administrative read
 *   that answers from a stale copy is worse than a slow one.
 * - **Rule 11** — telemetry carries the path TEMPLATE (`/api/v1/users/{user_id}`), never
 *   the substituted path, so identifiers never reach a metrics label and cardinality
 *   stays bounded.
 * - **§27.5** — a {@see Sensitive} in a request body is unwrapped on the way out. This is
 *   the one place in the SDK where that happens, and it happens explicitly rather than by
 *   serializer configuration (see {@see self::encodeBody()}).
 */
final class ManagementTransport
{
    /**
     * @param Client              $http     The full production stack (auth + refresh
     *                                      middleware) — §27.8's "existing request path".
     * @param Session             $session  Consulted for rule 1's session check.
     * @param TelemetryDispatcher $telemetry §19 dispatcher; one event pair per attempt.
     * @param bool                $retryEnabled §16.1 disable switch, honoured as-is.
     */
    /**
     * The path parameters `openapi.json` declares as text; every other one is a UUID
     * (§27.4 rule 2).
     */
    private const TEXT_PATH_PARAMETERS = ['client_id', 'kind', 'method_id', 'token'];

    public function __construct(
        private readonly Client $http,
        private readonly Session $session,
        private readonly TelemetryDispatcher $telemetry,
        private readonly bool $retryEnabled = true,
        private readonly ?string $pinned = null,
    ) {
    }

    /**
     * A transport for one operation of several requests: it sends none once the session or the
     * acting tenant has changed (CONTRACT.md §9 rule 10).
     */
    public function pinnedToSession(): self
    {
        return new self(
            $this->http,
            $this->session,
            $this->telemetry,
            $this->retryEnabled,
            $this->pinned ?? $this->session->requestGeneration(),
        );
    }

    /**
     * Issues one management operation and returns its decoded body.
     *
     * @param string              $operation    Canonical name (`users.get`), used for §19 labels.
     * @param string              $method       HTTP method, uppercase.
     * @param string              $pathTemplate The `{placeholder}` form — what telemetry sees.
     * @param array<string,string> $pathValues  Substituted into the template, URL-encoded.
     * @param array<string,mixed> $query        Query parameters; nulls are dropped.
     * @param array<string,mixed>|null $body    Request body, or `null` for none.
     * @param bool                $public       The registry says the operation needs no session.
     * @return array<mixed>|null The decoded body, or `null` for a `204`/empty response.
     */
    public function send(
        string $operation,
        string $method,
        string $pathTemplate,
        #[\SensitiveParameter]
        array $pathValues = [],
        #[\SensitiveParameter]
        array $query = [],
        ?array $body = null,
        ?string $sessionPin = null,
        bool $public = false,
    ): ?array {
        $response = $this->exchange($operation, $method, $pathTemplate, $pathValues, $query, $body, $sessionPin, public: $public);

        return self::decode($response, $operation);
    }

    /**
     * Issues an operation whose body is data for the caller, not a model, and returns it as
     * received (§27.8, "Raw bodies"). A failed call maps as any other.
     *
     * @param string               $operation    Canonical name.
     * @param string               $method       HTTP method, uppercase.
     * @param string               $pathTemplate The `{placeholder}` form.
     * @param array<string,string> $pathValues   Substituted into the template.
     * @param array<string,mixed>  $query        Query parameters; nulls are dropped.
     * @param array<string,mixed>|null $body     Request body, or `null` for none.
     * @return string The body; never decoded, never put in an error.
     */
    public function sendRaw(
        string $operation,
        string $method,
        string $pathTemplate,
        #[\SensitiveParameter]
        array $pathValues = [],
        #[\SensitiveParameter]
        array $query = [],
        ?array $body = null,
    ): string {
        $response = $this->exchange($operation, $method, $pathTemplate, $pathValues, $query, $body, null, true);

        try {
            $raw = (string) $response->getBody();
        } catch (\Throwable) {
            throw NetworkError::fromMessage(sprintf('%s: could not read the response', $operation));
        }
        $declared = $response->getHeaderLine('Content-Length');
        if (ctype_digit($declared) && \strlen($raw) < (int) $declared) {
            throw NetworkError::fromMessage(sprintf('%s: the response broke off', $operation));
        }
        // Decoded here, not by the transport: a gzip stream a proxy cut short must fail on its
        // missing trailer rather than arrive as a shorter, successful body.
        $encoding = strtolower($response->getHeaderLine('Content-Encoding'));
        if ($encoding === '' || $encoding === 'identity') {
            return $raw;
        }
        $decoded = $encoding === 'gzip' ? @gzdecode($raw) : false;
        if ($decoded === false) {
            throw NetworkError::fromMessage(sprintf('%s: the response broke off', $operation));
        }

        return $decoded;
    }

    /**
     * The request path both forms share.
     *
     * @param array<string,string>     $pathValues
     * @param array<string,mixed>      $query
     * @param array<string,mixed>|null $body
     */
    private function exchange(
        string $operation,
        string $method,
        string $pathTemplate,
        #[\SensitiveParameter]
        array $pathValues,
        #[\SensitiveParameter]
        array $query,
        ?array $body,
        ?string $sessionPin,
        bool $raw = false,
        bool $public = false,
    ): ResponseInterface {
        $sessionPin ??= $this->pinned;
        if ($sessionPin !== null) {
            $this->session->assertSameRequestGeneration($sessionPin);
        }
        // §27.4 rule 1: without a session only a public operation is sent.
        $anonymous = $public && $this->session->accessToken() === null;
        if (!$anonymous) {
            $this->requireSession($operation);
        }

        $path = self::substitute($pathTemplate, $pathValues, $operation);
        $options = $this->options($operation, $query, $body);
        // A single-use token is spent once the server has answered: no §16 replay, and no
        // reused connection, on which curl would replay the request itself.
        // §16.2: the server spends the token of these two when it answers.
        $once = $operation === 'privacy.download_export' || $operation === 'privacy.cancel_delete';
        if ($raw) {
            $options['decode_content'] = false;
        }
        if ($once) {
            // Not a `curl` entry here: a per-request one replaces the client's, TLS
            // options included. The middleware merges instead.
            $options['axiam_once'] = true;
        }
        if ($anonymous) {
            // No session credential: no bearer, no cookie, and no refresh on a 401.
            $options[AuthMiddleware::NO_SESSION_CREDENTIALS_OPTION] = true;
            $options['cookies'] = false;
        }

        // Rule 8: a GET is the only method §16 may replay. Everything else may already
        // have been applied server-side, and no client can tell from a transport failure.
        //
        // A ValidationError is excluded on TOP of that, method regardless. It is a
        // NetworkError only because §27.4 rule 7 puts it there, but it is a decisive
        // answer from the server rather than a transport failure: re-sending a body the
        // server has already rejected just spends the caller's rate limit to be told the
        // same thing three times.
        $retryable = static fn (NetworkError $e): bool
            => $method === 'GET' && !$once && !$e instanceof ValidationError;

        // §9 rule 8: a §16 retry is not sent under another session or acting tenant.
        $generation = $this->session->requestGeneration();
        $response = RetryPolicy::execute(
            $operation,
            $this->retryEnabled,
            $this->telemetry,
            function (int $attempt) use ($generation, $operation, $method, $pathTemplate, $path, $options, $raw, $anonymous): ResponseInterface {
                if ($attempt > 1 && !$anonymous) {
                    $this->session->assertSameRequestGeneration($generation);
                }

                return $this->attempt($operation, $method, $pathTemplate, $path, $options, $attempt, $raw);
            },
            null,
            null,
            $retryable,
        );

        // §12.1: a token of the account whose secret was just rotated is not kept.
        if ($operation === 'service_accounts.rotate_secret') {
            $this->session->dropAdoptedTokenOf($pathValues['sa_id'] ?? '');
        }

        return $response;
    }

    /**
     * Issues a paginated list operation and returns one {@see Page} (§27.4 rule 4).
     *
     * `total` is read from the server's own count field, never from
     * `count($items)` — the two differ on every page but the last, and deriving one from
     * the other is how a client silently processes only the first page.
     *
     * @param string               $operation    Canonical name, for §19 labels.
     * @param string               $pathTemplate The `{placeholder}` form.
     * @param array<string,string> $pathValues   Substituted into the template.
     * @param array<string,mixed>  $query        Extra query parameters beyond paging.
     * @param callable(array<string,mixed>): mixed $decode Maps one raw item to its model.
     * @return Page<mixed>
     */
    public function sendPage(
        string $operation,
        string $pathTemplate,
        array $pathValues,
        array $query,
        PageRequest $page,
        callable $decode,
    ): Page {
        $generation = $page->session ?? $this->pinned ?? $this->session->requestGeneration();
        $decoded = $this->send($operation, 'GET', $pathTemplate, $pathValues, $query + $page->toQuery(), sessionPin: $page->session);

        $rawItems = $decoded['items'] ?? $decoded['data'] ?? [];
        $items = [];
        if (\is_array($rawItems)) {
            foreach ($rawItems as $item) {
                if (\is_array($item)) {
                    $items[] = $decode($item);
                }
            }
        }

        $total = $decoded['total'] ?? $decoded['total_count'] ?? null;

        return new Page($items, \is_int($total) ? $total : \count($items), $page, $generation);
    }

    /**
     * Walks every page of a paginated operation, yielding items one at a time.
     *
     * Stops once the rows received reach `total`, or on the first EMPTY page, per §27.4
     * rule 4 — NOT on the first short page. A
     * server is free to return fewer items than asked for (a filter applied after
     * paging, a deleted row) without that meaning the collection has ended, and treating
     * a short page as the end silently truncates the walk. The server also puts at most 200
     * rows on a page, so each request starts after the rows received, not after the limit.
     *
     * Stopping at `total` also ends the walk of a list that does not apply the offset, as
     * `organizations.list` did not.
     *
     * @param callable(PageRequest): Page<mixed> $fetch Fetches one page.
     * @return \Generator<int,mixed>
     */
    public static function walk(callable $fetch, ?PageRequest $start = null): \Generator
    {
        $request = $start ?? new PageRequest();
        while (true) {
            $page = $fetch($request);
            if ($page->isEmpty()) {
                return;
            }
            foreach ($page->items as $item) {
                yield $item;
            }
            if ($request->offset + \count($page->items) >= $page->total) {
                return;
            }
            // §9 rule 10: the listing stops once the session it started under is gone.
            $request = $page->nextRequest()->boundTo($page->session);
        }
    }

    /**
     * §27.4 rule 1: with no session there is no wire call at all.
     *
     * Checked before the request is built rather than left to the server's `401`, for
     * three reasons: it costs the caller nothing, it cannot be counted against a rate
     * limit, and the resulting message names the operation instead of arriving as a bare
     * transport failure.
     */
    private function requireSession(string $operation): void
    {
        if ($this->session->accessToken() === null) {
            throw new AuthError(sprintf(
                '%s: no active session — management operations require an authenticated '
                . 'caller (CONTRACT.md §27.4 rule 1)',
                $operation,
            ));
        }
    }

    /**
     * One attempt, wrapped in its §19 event pair.
     *
     * §19.2 rule 5 wants one pair per ATTEMPT, so a retried call can be told apart from a
     * single slow one; `$attempt` therefore comes from {@see RetryPolicy::execute()}
     * rather than being hard-coded to 1.
     *
     * @param array<string,mixed> $options
     */
    private function attempt(
        string $operation,
        string $method,
        string $pathTemplate,
        #[\SensitiveParameter]
        string $path,
        #[\SensitiveParameter]
        array $options,
        int $attempt,
        bool $raw,
    ): ResponseInterface {
        // Rule 11: the TEMPLATE, never $path — a metrics label carrying a user id is an
        // unbounded-cardinality series and, on this surface, a slow identifier leak.
        $this->telemetry->emit(new RequestStartEvent($operation, $method, $pathTemplate, $attempt));
        $started = microtime(true);

        try {
            $response = $this->http->request($method, $path, $options);
        } catch (\Throwable $e) {
            // Where the URL holds a token, or the answer is the caller's data, nothing of the
            // library's error is kept: its text quotes the URL (a Location it cannot parse
            // included) and its trace holds the request.
            $secret = $raw || ($options['axiam_once'] ?? false) === true;
            if ($e instanceof AuthError) {
                throw $secret ? new AuthError($e->getMessage(), null, $e->getReason()) : $e;
            }
            if (!$secret && !$e instanceof GuzzleException) {
                throw $e;
            }
            $this->finish($operation, $method, $pathTemplate, $attempt, null, $started, 'transport_error');

            throw $secret
                ? NetworkError::fromMessage(sprintf('%s: the transfer failed', $operation))
                : NetworkError::fromException($e, $operation);
        }

        $status = $response->getStatusCode();
        $this->finish(
            $operation,
            $method,
            $pathTemplate,
            $attempt,
            $status,
            $started,
            $status < 300 ? 'success' : 'error',
        );

        if ($status >= 300) {
            throw ManagementErrorMapper::fromResponse($response, $operation);
        }

        return $response;
    }

    /** Emits the closing §19 event for one attempt. */
    private function finish(
        string $operation,
        string $method,
        string $pathTemplate,
        int $attempt,
        ?int $status,
        float $started,
        string $outcome,
    ): void {
        $this->telemetry->emit(new RequestEndEvent(
            $operation,
            $method,
            $pathTemplate,
            $attempt,
            $status,
            (microtime(true) - $started) * 1000.0,
            $outcome,
        ));
    }

    /**
     * Builds the Guzzle options for one call.
     *
     * `http_errors` stays OFF: a non-2xx must reach {@see ManagementErrorMapper} so §27.4
     * rule 7 can classify it, and Guzzle's own exception would have collapsed `404`,
     * `409` and `422` into the same shape first.
     *
     * @param array<string,mixed>      $query
     * @param array<string,mixed>|null $body
     * @return array<string,mixed>
     */
    private function options(string $operation, #[\SensitiveParameter] array $query, ?array $body): array
    {
        $options = ['http_errors' => false];

        $clean = array_filter($query, static fn (mixed $v): bool => $v !== null);
        if ($clean !== []) {
            $options['query'] = $clean;
        }

        if ($body !== null) {
            $options['body'] = self::encodeBody($operation, $body);
            $options['headers'] = ['Content-Type' => 'application/json'];
        }

        return $options;
    }

    /**
     * Serializes a request body, revealing any {@see Sensitive} it carries (§27.5).
     *
     * This is where PHP's §27.5 story differs from its siblings, and the difference is in
     * PHP's favour. `Sensitive` implements `JsonSerializable` and returns `[SENSITIVE]`,
     * which is exactly right everywhere EXCEPT the one-time secret a §27 write must
     * actually send. Java reaches for a Jackson mixin and C# for converter precedence;
     * `json_encode` offers no such override, because `JsonSerializable` is consulted on
     * the instance and nothing outranks it.
     *
     * So the unwrapping is explicit: walk the body, replace each `Sensitive` with
     * {@see Sensitive::reveal()}, then encode. No precedence rule to remember, no way for
     * a serializer default to start shipping the literal `[SENSITIVE]` to the server as a
     * password, and the one place secrets are revealed is a named method you can grep for.
     *
     * Every §27 request body is a JSON object, and PHP's empty array is ambiguous: a sparse
     * update that names nothing (`new UpdateNotificationRuleRequest()`) would otherwise go out
     * as `[]`, which is not an object and is not "change nothing". It is sent as `{}`.
     *
     * @param array<string,mixed> $body
     */
    private static function encodeBody(string $operation, array $body): string
    {
        $json = $body === []
            ? '{}'
            : json_encode(self::reveal($body), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false) {
            throw NetworkError::fromMessage(sprintf(
                '%s: request body could not be encoded as JSON (%s)',
                $operation,
                json_last_error_msg(),
            ));
        }

        return $json;
    }

    /**
     * Recursively replaces every {@see Sensitive} with its revealed value.
     *
     * Recursive rather than top-level-only because a secret is not always a top-level
     * field: `{"credential": {"private_key": Sensitive}}` is a real §27 shape, and a
     * shallow unwrap would post the string `[SENSITIVE]` as somebody's key.
     */
    private static function reveal(mixed $value): mixed
    {
        if ($value instanceof Sensitive) {
            return $value->reveal();
        }

        if (\is_array($value)) {
            return array_map(static fn (mixed $item): mixed => self::reveal($item), $value);
        }

        return $value;
    }

    /**
     * Substitutes `{name}` placeholders, URL-encoding each value.
     *
     * Encoding matters: an identifier is caller-supplied, and a raw `/` or `?` in one
     * would silently retarget the request at a different route.
     *
     * @param array<string,string> $values
     */
    private static function substitute(string $template, #[\SensitiveParameter] array $values, string $operation): string
    {
        $path = $template;
        foreach ($values as $name => $value) {
            $segment = in_array($name, self::TEXT_PATH_PARAMETERS, true)
                ? PathSegment::encode($value, $operation)
                : PathSegment::uuid($value, $operation);
            $path = str_replace('{' . $name . '}', $segment, $path);
        }

        return $path;
    }

    /**
     * Decodes a success body, tolerating the 36 operations that return nothing.
     *
     * @return array<mixed>|null
     */
    private static function decode(ResponseInterface $response, string $operation): ?array
    {
        if ($response->getStatusCode() === 204) {
            return null;
        }

        $raw = (string) $response->getBody();
        if (trim($raw) === '') {
            return null;
        }

        $decoded = json_decode($raw, true);
        if (!\is_array($decoded)) {
            throw NetworkError::fromMessage(sprintf(
                '%s: expected a JSON object or array in the response body',
                $operation,
            ));
        }

        return $decoded;
    }
}
