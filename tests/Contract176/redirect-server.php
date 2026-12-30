<?php

declare(strict_types=1);

// A test server: records each request, then redirects to AXIAM_TEST_TO if set.
file_put_contents((string) getenv('AXIAM_TEST_LOG'), $_SERVER['REQUEST_URI'] . "\n", FILE_APPEND);
$to = (string) getenv('AXIAM_TEST_TO');

if ($_SERVER['REQUEST_URI'] === '/api/v1/auth/login') {
    header('Set-Cookie: axiam_access=t0ken; Path=/');
    header('Content-Type: application/json');
    echo '{"user":{"id":"u"}}';
} elseif ($to !== '') {
    header('Location: ' . $to . $_SERVER['REQUEST_URI'], true, 302);
} else {
    echo '{}';
}
