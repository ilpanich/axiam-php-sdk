<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\Amqp\AmqpLibAuthzTransport;
use Axiam\Sdk\Amqp\AmqpsConnection;
use Axiam\Sdk\Amqp\Consumer;
use Axiam\Sdk\Amqp\SignedEventType;
use PHPUnit\Framework\TestCase;

/**
 * CONTRACT.md §8b rules 1, 5 and 7 — the §8 event consumer (and the authz-requester transport
 * constructor) refuse anything but `amqps://`, BEFORE a socket is opened, loopback included
 * (rule 8). A listening socket stands in for a broker with a plaintext listener: it must never
 * see a connection.
 */
final class AmqpsEnforcementTest extends TestCase
{
    /**
     * @dataProvider plaintextUrls
     */
    public function testConsumerRefusesNonAmqpsUrlsWithoutOpeningASocket(string $scheme): void
    {
        $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $err);
        self::assertNotFalse($server, (string) $err);
        $port = (int) substr((string) strrchr((string) stream_socket_get_name($server, false), ':'), 1);

        $consumer = new Consumer('k', 'tenant', SignedEventType::cases()[0]);
        try {
            $consumer->consume("{$scheme}://dummyuser:dummypass@127.0.0.1:{$port}/", 'q', static fn (array $e): null => null);
            self::fail('a plaintext broker URL must be refused');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('amqps://', $e->getMessage());
        }

        // Nothing connected to the "broker": the refusal came before the socket.
        $accepted = @stream_socket_accept($server, 0.2);
        self::assertFalse($accepted, 'the consumer opened a connection despite refusing the URL');
        fclose($server);
    }

    /** @return array<string,array{string}> */
    public static function plaintextUrls(): array
    {
        return ['amqp' => ['amqp'], 'AMQP upper case' => ['AMQP'], 'http' => ['http'], 'tcp' => ['tcp']];
    }

    public function testConsumerRefusesAUrlWithNoScheme(): void
    {
        $consumer = new Consumer('k', 'tenant', SignedEventType::cases()[0]);
        $this->expectException(\InvalidArgumentException::class);
        $consumer->consume('broker.example:5671', 'q', static fn (array $e): null => null);
    }

    public function testAuthzTransportConstructorRefusesPlaintext(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/amqps/');
        AmqpLibAuthzTransport::connect('amqp://guest:guest@localhost:5672/');
    }

    public function testConsumerSignatureHasNoHostPortOrVerificationSkipParameter(): void
    {
        $params = array_map(
            static fn (\ReflectionParameter $p): string => $p->getName(),
            (new \ReflectionMethod(Consumer::class, 'consume'))->getParameters()
        );
        self::assertSame(['url', 'queue', 'handler', 'caFile'], $params);
    }

    public function testConnectionHelperRefusesPlaintext(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        AmqpsConnection::open('amqp://localhost:5672');
    }

    public function testWorkerScriptDoesNotOfferAPlaintextPort(): void
    {
        $src = (string) file_get_contents(__DIR__ . '/../bin/axiam-amqp-worker.php');
        self::assertStringNotContainsString('5672', $src);
        self::assertStringContainsString('AMQP_URL', $src);
    }

    /** Review N-d: the TLS floor is stated, not left to php-amqplib's ANY_CLIENT default. */
    public function testTheConnectionConfigPinsTlsOneTwoOrOneThree(): void
    {
        $config = AmqpsConnection::config('amqps://u:p@broker.example:5671/v', '/etc/ca.pem');

        self::assertSame(
            \STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | \STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
            $config->getSslCryptoMethod()
        );
        self::assertTrue($config->isSecure());
        self::assertTrue($config->getSslVerify());
        self::assertTrue($config->getSslVerifyName());
        self::assertSame('/etc/ca.pem', $config->getSslCaCert());
    }
}
