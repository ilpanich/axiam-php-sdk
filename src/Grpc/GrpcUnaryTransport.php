<?php

declare(strict_types=1);

namespace Axiam\Sdk\Grpc;

use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\AuthzError;
use Axiam\Sdk\Core\AxiamException;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\Sensitive;

/**
 * Internal: the unary-RPC plumbing the three hand-written gRPC clients share
 * ({@see AuthzGrpcClient}, {@see UserInfoGrpcClient}, {@see TokenGrpcClient}).
 *
 * This is a trait rather than a base class on purpose: each client keeps its own
 * `extends \Grpc\BaseStub` (the Pitfall 4 / T-22-16 `extension_loaded('grpc')` invariant
 * is stated on the clients and must stay readable there), and a trait file is only
 * loaded once a client that uses it is.
 *
 * The using class owns the constructor (and therefore `parent::__construct()`), declares
 * `$tokenAccessor` and `$tenantId`, and names its service in {@see self::grpcServiceLabel()}
 * — the word that prefixes every error message (`authz`, `userinfo`, `token`).
 *
 * @internal
 */
trait GrpcUnaryTransport
{
    /** The service name prefixed to every `<label> gRPC call failed` message. */
    abstract private static function grpcServiceLabel(): string;

    /**
     * §6.1.4: the client identity (when configured) rides on the SAME strict-TLS
     * createSsl() factory used for server verification — presenting a client cert never
     * relaxes how the server is verified (§6.1.2). `$customCaPem = null` keeps the system
     * trust roots; a private key is revealed from Sensitive only here, at the point of use.
     *
     * @param array<string, mixed> $options Additional `\Grpc\BaseStub` options;
     *        `credentials` is always set here and cannot be overridden.
     *
     * @return array<string, mixed> The options to hand to `parent::__construct()`.
     */
    private static function channelOptions(
        ?string $customCaPem,
        ?string $clientCertPem,
        ?Sensitive $clientKey,
        array $options,
    ): array {
        $privateKey = $clientKey?->reveal();
        $credentials = \Grpc\ChannelCredentials::createSsl($customCaPem, $privateKey, $clientCertPem);

        return array_merge($options, [
            'credentials' => $credentials,
        ]);
    }

    /**
     * Builds a `(string): T` deserializer for the committed {@see \Axiam\Sdk\Grpc\Gen}
     * message stubs: `Google\Protobuf\Internal\Message` defines no static `decode()`, so
     * the callable instantiates the message and merges the wire bytes via
     * `mergeFromString()`.
     *
     * @template T of object
     *
     * @param class-string<T> $class
     *
     * @return callable(string): T
     */
    private static function decoder(string $class): callable
    {
        return static function (string $data) use ($class): object {
            $message = new $class();
            $message->mergeFromString($data);

            return $message;
        };
    }

    /**
     * Issues a unary RPC and unwraps its (response, status) pair, mapping a non-OK status to
     * the SDK's error taxonomy (§2).
     *
     * @template T of object
     *
     * @param string             $method      Fully-qualified RPC method path.
     * @param object             $argument    Request message.
     * @param callable(string): T $deserialize Decodes the response body into the message type
     *                                        this call returns — the parameter that binds `T`.
     *
     * @return T Decoded response message.
     */
    private function unary(string $method, object $argument, callable $deserialize): object
    {
        [$response, $status] = $this->_simpleRequest(
            $method,
            $argument,
            $deserialize,
            $this->metadata(),
        )->wait();

        if ($status->code !== \Grpc\STATUS_OK) {
            throw $this->mapStatus((int) $status->code, (string) ($status->details ?? 'gRPC call failed'));
        }

        return $response;
    }

    /**
     * §5: Authorization + x-tenant-id metadata on EVERY RPC. Without an access token the call is
     * not sent: the server refuses every gRPC call without a bearer token, mTLS included.
     *
     * @throws AuthError when `$tokenAccessor` yields no token.
     *
     * @return array<string, list<string>> gRPC metadata map (each header maps to a list of values).
     */
    private function metadata(): array
    {
        $token = ($this->tokenAccessor)();
        if (!\is_string($token) || $token === '') {
            throw new AuthError(sprintf('%s gRPC call not sent: no access token', self::grpcServiceLabel()));
        }

        return ['x-tenant-id' => [$this->tenantId], 'authorization' => ['Bearer ' . $token]];
    }

    /** CONTRACT.md §2 gRPC status -> error-type mapping. */
    private function mapStatus(int $code, string $details): AxiamException
    {
        $label = self::grpcServiceLabel();

        return match ($code) {
            \Grpc\STATUS_UNAUTHENTICATED => new AuthError(sprintf('%s gRPC call failed: unauthenticated — %s', $label, $details)),
            \Grpc\STATUS_PERMISSION_DENIED => new AuthzError(sprintf('%s gRPC call failed: permission denied — %s', $label, $details)),
            default => NetworkError::fromException(new \RuntimeException($details), $label . ' gRPC call failed'),
        };
    }
}
