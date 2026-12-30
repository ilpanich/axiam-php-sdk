<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\Amqp\AmqpLibAuthzTransport;
use Axiam\Sdk\Amqp\AmqpsConnection;
use Axiam\Sdk\Reactor\AmqpLibReactorTransport;
use PHPUnit\Framework\TestCase;

/** An AMQP URL carries credentials, so no connection error repeats any of it. */
final class BrokerUrlInErrorsTest extends TestCase
{
    public function testNoConnectionErrorRepeatsTheUrl(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');
        $password = 'p' . bin2hex(random_bytes(4));
        $host = 'h' . bin2hex(random_bytes(4)) . '.invalid';
        $openers = [
            'consumer' => AmqpsConnection::open(...),
            'reactor' => AmqpLibReactorTransport::connect(...),
            'authz' => AmqpLibAuthzTransport::connect(...),
        ];
        $urls = [
            "amqps://user:{$password}@{$host}:5671",
            "amqp://user:{$password}@{$host}",
            "amqps://user:{$password}@{$host}:port",
        ];

        try {
            foreach ($openers as $name => $open) {
                foreach ($urls as $url) {
                    try {
                        @$open($url);
                        self::fail("{$name}: connected");
                    } catch (\Exception $e) {
                        for ($cause = $e; $cause !== null; $cause = $cause->getPrevious()) {
                            $strings = '';
                            foreach ($cause->getTrace() as $frame) {
                                // PHPUnit's own frames hold this test's data.
                                if (str_starts_with($frame['class'] ?? '', 'PHPUnit\\')) {
                                    continue;
                                }
                                $strings .= implode("\n", array_filter($frame['args'] ?? [], 'is_string'));
                            }
                            $seen = $cause->getMessage() . $strings;
                            self::assertFalse(str_contains($seen, $password), "{$name}: password in the error");
                            self::assertFalse(str_contains($seen, $host), "{$name}: host in the error");
                        }
                    }
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $previous);
        }
    }
}
