<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tls;

/**
 * Post-quantum key exchange — CONTRACT.md §6.2 (contract 1.70).
 *
 * Works out, from the TLS stack actually loaded in this process, whether each transport this
 * SDK ships can offer the hybrid group `X25519MLKEM768` (ML-KEM-768 combined with X25519), and
 * builds the per-connection setting that makes the REST transport offer it first. Nothing
 * here performs network I/O, and nothing here touches process-global TLS state (rule 3): no
 * `OPENSSL_CONF`, no `openssl.cnf`, no `stream_context_set_default()`, no ini setting. The
 * REST setting is a cURL option on the SDK's own Guzzle clients only.
 *
 * - **REST** (Guzzle → cURL): offered when libcurl is 7.73.0 or later and its TLS backend is
 *   OpenSSL 3.5.0 or later. The SDK then sets `CURLOPT_SSL_EC_CURVES` to
 *   {@see self::CURL_GROUPS} on its own handles: `X25519MLKEM768` first, then
 *   `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` for a peer limited to the NIST curves, then the
 *   classical groups. A key share is sent for the first hybrid group and for X25519 only, so a
 *   classical-only server answers without a HelloRetryRequest. The list replaces a `Groups`
 *   directive of the host's `openssl.cnf` on these handles. Below that floor the option is not
 *   set at all and libcurl's default groups apply.
 * - **AMQP** (php-amqplib → PHP OpenSSL streams): PHP's stream layer has no client-side
 *   group setting, so this transport offers exactly what the OpenSSL library linked into
 *   `ext-openssl` offers by default. OpenSSL 3.5.0 and later offer `X25519MLKEM768` first by
 *   default; earlier releases have no ML-KEM.
 * - **gRPC** (`ext-grpc`): declines. `ext-grpc` exposes no key-exchange group setting on its
 *   channel credentials, so the SDK cannot establish what its bundled TLS stack offers.
 */
final class PostQuantumKex
{
    /** The IANA `NamedGroup` name of the hybrid group (codepoint `0x11EC`). */
    public const GROUP = 'X25519MLKEM768';

    /**
     * The OpenSSL 3.5+ group list the REST transport hands to `CURLOPT_SSL_EC_CURVES`, in the
     * client's order of preference (CONTRACT.md §6.2 rule 7): the three hybrid groups, then
     * X25519, P-256 and P-384, then the classical groups OpenSSL also offers by default, which
     * this list would otherwise drop. A `*` marks a group a key share is sent for; a `?` marks
     * one that is skipped where the loaded OpenSSL does not have it.
     */
    public const CURL_GROUPS = '*X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:*X25519:P-256:P-384'
        . ':?X448:?P-521:?ffdhe2048:?ffdhe3072';

    /** The first OpenSSL release with ML-KEM and the hybrid group. */
    public const MIN_OPENSSL = '3.5.0';

    /** The first libcurl release with `CURLOPT_SSL_EC_CURVES`. */
    public const MIN_LIBCURL = '7.73.0';

    /**
     * Not instantiable: a namespace for the detection functions.
     */
    private function __construct()
    {
    }

    /**
     * Whether the loaded libcurl will offer `X25519MLKEM768` once {@see self::curlOptions()}
     * is applied: libcurl ≥ {@see self::MIN_LIBCURL} with an OpenSSL ≥ {@see self::MIN_OPENSSL}
     * TLS backend. Any other backend (an older OpenSSL, LibreSSL, BoringSSL, AWS-LC, GnuTLS,
     * Schannel, …) answers `false`, and the SDK leaves libcurl's groups alone.
     *
     * @param string|null $sslVersion  cURL's `ssl_version` string (e.g. `OpenSSL/3.5.0`);
     *                                 `null` reads it from {@see curl_version()}. A parameter
     *                                 only so the parsing can be tested.
     * @param string|null $curlVersion libcurl's version (e.g. `8.14.1`); `null` reads it.
     */
    public static function curlOffersHybrid(?string $sslVersion = null, ?string $curlVersion = null): bool
    {
        if (!\defined('CURLOPT_SSL_EC_CURVES')) {
            return false;
        }
        if ($sslVersion === null || $curlVersion === null) {
            if (!\function_exists('curl_version')) {
                return false;
            }
            $info = curl_version();
            if (!\is_array($info)) {
                return false;
            }
            $sslVersion ??= (string) ($info['ssl_version'] ?? '');
            $curlVersion ??= (string) ($info['version'] ?? '');
        }
        if ($curlVersion === '' || version_compare($curlVersion, self::MIN_LIBCURL, '<')) {
            return false;
        }
        $openssl = self::activeCurlOpenSsl($sslVersion);

        return $openssl !== null && version_compare($openssl, self::MIN_OPENSSL, '>=');
    }

    /**
     * The cURL options the SDK's own Guzzle clients carry (as Guzzle's `curl` request option)
     * so that they offer `X25519MLKEM768` first: `[CURLOPT_SSL_EC_CURVES => CURL_GROUPS]`
     * where {@see self::curlOffersHybrid()} holds, otherwise `[]` — the group list is never
     * set on a backend that would reject it, so a handshake never fails because of it.
     *
     * @return array<int, string>
     */
    public static function curlOptions(): array
    {
        if (!self::curlOffersHybrid()) {
            return [];
        }

        return [(int) \constant('CURLOPT_SSL_EC_CURVES') => self::CURL_GROUPS];
    }

    /**
     * Whether a TLS connection made through PHP's own OpenSSL streams (the AMQP transport)
     * offers `X25519MLKEM768`: the OpenSSL library `ext-openssl` runs on is
     * {@see self::MIN_OPENSSL} or later, whose default group list puts the hybrid group first.
     *
     * The runtime library version is read from `ext-openssl`'s module information, falling
     * back to the version it was compiled against where that information is unavailable.
     * A `Groups` directive in the host's `openssl.cnf` overrides the library default; that file
     * is the operator's, and this SDK neither reads nor changes it.
     *
     * @param string|null $libraryVersion The OpenSSL version (e.g. `3.5.0`); `null` reads it
     *                                    from the loaded extension. A parameter only so the
     *                                    decision can be tested.
     */
    public static function streamsOfferHybrid(?string $libraryVersion = null): bool
    {
        $libraryVersion ??= self::extOpenSslLibraryVersion();

        return $libraryVersion !== null && version_compare($libraryVersion, self::MIN_OPENSSL, '>=');
    }

    /**
     * Whether the gRPC transport offers `X25519MLKEM768`: always `false`. `ext-grpc`'s
     * `ChannelCredentials::createSsl()` takes no key-exchange group setting and reports none,
     * so the SDK cannot configure the group or establish what the extension's bundled TLS
     * stack offers — and an answer it cannot establish is `false` (§6.2 rule 4).
     */
    public static function grpcOffersHybrid(): bool
    {
        return false;
    }

    /**
     * The OpenSSL version of the TLS backend libcurl actually uses, from its `ssl_version`
     * string, or `null` when that backend is not OpenSSL. A multi-SSL libcurl lists the
     * backends it was not told to use in parentheses; those are skipped.
     */
    private static function activeCurlOpenSsl(string $sslVersion): ?string
    {
        foreach (preg_split('/\s+/', trim($sslVersion)) ?: [] as $backend) {
            if ($backend === '' || str_starts_with($backend, '(')) {
                continue;
            }
            if (preg_match('#^OpenSSL/(\d+\.\d+\.\d+)#', $backend, $m) === 1) {
                return $m[1];
            }

            return null;
        }

        return null;
    }

    /**
     * The runtime OpenSSL version `ext-openssl` reports ("OpenSSL Library Version"), or the
     * compile-time one when module information cannot be read; `null` without `ext-openssl`
     * or when the library is not OpenSSL (LibreSSL reports a different name).
     */
    private static function extOpenSslLibraryVersion(): ?string
    {
        if (!\extension_loaded('openssl')) {
            return null;
        }
        static $cached = false;
        if ($cached !== false) {
            return $cached;
        }

        $text = null;
        if (\function_exists('phpinfo')) {
            ob_start();
            phpinfo(INFO_MODULES);
            $info = (string) ob_get_clean();
            $info = strip_tags($info);
            if (preg_match('/OpenSSL Library Version\s*(?:=>)?\s*([^\n]+)/', $info, $m) === 1) {
                $text = trim($m[1]);
            }
        }
        $text ??= \defined('OPENSSL_VERSION_TEXT') ? (string) OPENSSL_VERSION_TEXT : '';

        $cached = preg_match('/^OpenSSL (\d+\.\d+\.\d+)/', $text, $m) === 1 ? $m[1] : null;

        return $cached;
    }
}
