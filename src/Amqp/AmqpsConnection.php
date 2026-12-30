<?php

declare(strict_types=1);

namespace Axiam\Sdk\Amqp;

use Axiam\Sdk\Core\NetworkError;

use Axiam\Sdk\Reactor\AmqpLibReactorTransport;
use PhpAmqpLib\Connection\AbstractConnection;
use PhpAmqpLib\Connection\AMQPConnectionConfig;
use PhpAmqpLib\Connection\AMQPConnectionFactory;

/**
 * The one place the §8 event {@see Consumer} and the §8 {@see AmqpLibAuthzTransport} open a
 * broker connection (CONTRACT.md §8b, rules 1, 2, 4, 5 and 7).
 *
 * The URL is validated by {@see AmqpLibReactorTransport::parseAmqpsUrl()} BEFORE any socket is
 * opened: anything that is not `amqps://` — including `amqp://` on `localhost` — is refused with
 * an {@see \InvalidArgumentException}. Peer and peer-name verification are always on, there is no
 * option that turns them off, and a failed TLS connection is surfaced, never retried in clear.
 */
final class AmqpsConnection
{
    /**
     * Opens a TLS connection to the broker named by `$url`.
     *
     * @param string      $url       An `amqps://` URL. Anything else is refused (§8b rule 1).
     * @param string|null $caFile    PEM CA bundle to verify the broker against (§8b rule 2);
     *                               null uses the host's trust store.
     * @param int         $heartbeat AMQP heartbeat interval in seconds.
     *
     * @throws \InvalidArgumentException when `$url` is not an `amqps://` URL.
     */
    public static function open(#[\SensitiveParameter] string $url, ?string $caFile = null, int $heartbeat = 10): AbstractConnection
    {
        $config = self::config($url, $caFile, $heartbeat);

        try {
            return AMQPConnectionFactory::create($config);
        } catch (\Exception $e) {
            throw self::failure($e::class);
        }
    }

    /**
     * The connection configuration {@see self::open()} and
     * {@see AmqpLibReactorTransport::connect()} both use, without opening a socket.
     *
     * The crypto method is set explicitly to TLS 1.3 as a client (CONTRACT.md §6.3): a broker
     * that offers only TLS 1.2 or older fails the handshake. Left unset, php-amqplib's stream
     * layer falls back to `STREAM_CRYPTO_METHOD_ANY_CLIENT`, whose floor is whatever the
     * PHP/OpenSSL build allows (older protocol versions included) — so the floor is stated here,
     * on this connection's own stream context, and nothing can lower it.
     *
     * @throws \InvalidArgumentException when `$url` is not an `amqps://` URL.
     */
    public static function config(#[\SensitiveParameter] string $url, ?string $caFile = null, int $heartbeat = 10): AMQPConnectionConfig
    {
        $parts = AmqpLibReactorTransport::parseAmqpsUrl($url);

        $config = new AMQPConnectionConfig();
        $config->setIsSecure(true);
        $config->setHost($parts['host']);
        $config->setPort($parts['port']);
        $config->setUser($parts['user']);
        $config->setPassword($parts['pass']);
        $config->setVhost($parts['vhost']);
        $config->setHeartbeat($heartbeat);
        $config->setSslVerify(true);
        $config->setSslVerifyName(true);
        $config->setSslCryptoMethod(\STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
        if ($caFile !== null) {
            $config->setSslCaCert($caFile);
        }

        return $config;
    }

    /**
     * What a failed connection is reported as. The library's error names the broker and its
     * trace holds the password, so only its class name is passed here: no frame of the new
     * error holds the exception.
     *
     * @internal
     */
    public static function failure(string $class): NetworkError
    {
        $slash = strrpos($class, '\\');

        return NetworkError::fromMessage(sprintf(
            'axiam: failed to connect to the AMQP broker (%s)',
            $slash === false ? $class : substr($class, $slash + 1),
        ));
    }
}
