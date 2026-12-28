<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests;

use Axiam\Sdk\Opaque\FfiOpaqueNative;
use PHPUnit\Framework\TestCase;

/**
 * {@see FfiOpaqueNative} against a stub of the C ABI compiled for the test, so that what PHP FFI
 * does with the declared types is real. Skipped without `ext-ffi` or a C compiler.
 */
final class OpaqueFfiTest extends TestCase
{
    private const STUB = <<<'C'
        #include <stdint.h>
        #include <stddef.h>
        static int32_t calls = 0;
        /* Fails on the first call and succeeds after it, to show both answers. */
        const char *axiam_opaque_last_error(void) { return calls++ == 0 ? "stub failure" : NULL; }
        int32_t axiam_opaque_available(void) { return 1; }
        void axiam_opaque_string_free(char *p) {}
        void *axiam_opaque_ksf_argon2id(uint32_t a, uint32_t b, uint32_t c) { return NULL; }
        void *axiam_opaque_ksf_scrypt(uint8_t a, uint32_t b, uint32_t c) { return NULL; }
        void axiam_opaque_ksf_free(void *p) {}
        void *axiam_opaque_registration_start(const char *p, char **o) { return NULL; }
        char *axiam_opaque_registration_finish(void *s, const char *p, const char *r, const void *k, char **o) { return NULL; }
        void axiam_opaque_registration_free(void *p) {}
        void *axiam_opaque_login_start(const char *p, char **o) { return NULL; }
        char *axiam_opaque_login_finish(void *s, const char *p, const char *k2, const void *k, char **o, char **e) { return NULL; }
        void axiam_opaque_login_free(void *p) {}
        C;

    public function testLastErrorReturnsTheLibrarysText(): void
    {
        if (!\extension_loaded('ffi')) {
            self::markTestSkipped('ext-ffi is not loaded');
        }

        $base = tempnam(sys_get_temp_dir(), 'axiam-stub-');
        self::assertIsString($base);
        $source = $base . '.c';
        $library = $base . '.so';
        file_put_contents($source, self::STUB);

        try {
            exec(
                'cc -shared -fPIC -o ' . escapeshellarg($library) . ' ' . escapeshellarg($source) . ' 2>&1',
                $output,
                $status,
            );
            if ($status !== 0) {
                self::markTestSkipped('no C compiler: ' . implode(' ', $output));
            }

            $native = FfiOpaqueNative::open($library);
            self::assertNotNull($native);
            self::assertSame('stub failure', $native->lastError());
            self::assertSame('', $native->lastError());
        } finally {
            foreach ([$base, $source, $library] as $file) {
                if (is_file($file)) {
                    unlink($file);
                }
            }
        }
    }
}
