<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tls;

/**
 * The answer of {@see \Axiam\Sdk\AxiamClient::postQuantumKexAvailable()} — CONTRACT.md §6.2
 * rule 4 (contract 1.70): one boolean per TLS transport this SDK ships, each saying whether
 * that transport will offer the hybrid key-exchange group `X25519MLKEM768` in this runtime,
 * as configured.
 *
 * `false` means the transport negotiates classical key exchange (X25519, P-256, …) and works
 * exactly as before; it never means a connection will fail. An answer the SDK cannot
 * establish is `false`.
 */
final class PostQuantumKexAvailability
{
    /**
     * @param bool $rest The REST transport (Guzzle over cURL) offers `X25519MLKEM768` first.
     * @param bool $grpc The gRPC transport (`ext-grpc`) offers it. Always `false` in this
     *                   release: `ext-grpc` exposes no key-exchange group setting, so the SDK
     *                   cannot establish what its bundled TLS stack offers.
     * @param bool $amqp The AMQP transport the SDK opens itself (the §22 reactor's `amqps://`
     *                   connection over PHP's OpenSSL streams) offers it.
     */
    public function __construct(
        public readonly bool $rest,
        public readonly bool $grpc,
        public readonly bool $amqp,
    ) {
    }

    /**
     * The same answer as a map keyed by transport name, for logging or a health endpoint.
     *
     * @return array{rest: bool, grpc: bool, amqp: bool}
     */
    public function toArray(): array
    {
        return ['rest' => $this->rest, 'grpc' => $this->grpc, 'amqp' => $this->amqp];
    }
}
