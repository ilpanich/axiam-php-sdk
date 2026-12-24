<?php

declare(strict_types=1);

// A plain-HTTP server that answers the first request of every connection and keeps it alive,
// then reads a second request on it and closes without a byte of reply - what a client sees
// when a server or proxy drops an idle keep-alive connection. Every request read is appended
// to the log file, so a re-send by the HTTP library is counted.

$log = $argv[1];
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if ($server === false) {
    exit(1);
}
fwrite(STDOUT, stream_socket_get_name($server, false) . "\n");

/** @var array<int, array{socket: resource, buffer: string, served: int}> $connections */
$connections = [];
$deadline = time() + 60;
while (time() < $deadline) {
    $read = [$server];
    foreach ($connections as $c) {
        $read[] = $c['socket'];
    }
    $write = $except = null;
    if (stream_select($read, $write, $except, 1) === 0) {
        continue;
    }
    foreach ($read as $socket) {
        if ($socket === $server) {
            $client = stream_socket_accept($server);
            if ($client !== false) {
                $connections[(int) $client] = ['socket' => $client, 'buffer' => '', 'served' => 0];
            }
            continue;
        }
        $id = (int) $socket;
        $chunk = fread($socket, 65536);
        if ($chunk === '' || $chunk === false) {
            fclose($socket);
            unset($connections[$id]);
            continue;
        }
        $buffer = $connections[$id]['buffer'] . $chunk;
        $end = strpos($buffer, "\r\n\r\n");
        $length = preg_match('/^content-length:\s*(\d+)/mi', $buffer, $m) === 1 ? (int) $m[1] : 0;
        if ($end === false || strlen($buffer) < $end + 4 + $length) {
            $connections[$id]['buffer'] = $buffer;
            continue;
        }
        [$method, $target] = explode(' ', $buffer, 3);
        file_put_contents($log, $method . ' ' . strtok($target, '?') . "\n", FILE_APPEND);
        if ($connections[$id]['served'] > 0) {
            fclose($socket);
            unset($connections[$id]);
            continue;
        }
        $body = '{"user":{"id":"a"},"allowed":true}';
        $claims = rtrim(strtr(base64_encode('{"tenant_id":"11111111-1111-4111-8111-111111111111","org_id":"22222222-2222-4222-8222-222222222222"}'), '+/', '-_'), '=');
        fwrite($socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            . "Set-Cookie: axiam_access=e30.{$claims}.sig; Path=/\r\nContent-Length: " . strlen($body)
            . "\r\nConnection: keep-alive\r\n\r\n" . $body);
        $connections[$id]['served'] = 1;
        $connections[$id]['buffer'] = '';
    }
}
