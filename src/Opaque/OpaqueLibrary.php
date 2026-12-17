<?php

declare(strict_types=1);

namespace Axiam\Sdk\Opaque;

use Axiam\Sdk\Core\NetworkError;

/**
 * Loads `libaxiam_opaque_ffi` once per process, memoizing failure as well as success.
 *
 * Two independent things can be absent, and both are normal:
 *
 *  - **`ext-ffi`.** Not guaranteed on any PHP runtime, and disabled outright on some shared
 *    hosts. A consumer whose tenant does not use OPAQUE should not be obliged to have it.
 *  - **The shared library.** A Rust `cdylib` published as a per-platform asset of the AXIAM
 *    release, not a Composer package — there is no cross-language registry to put it on.
 *
 * Either absence makes {@see Opaque::available()} report `false` rather than throwing, so an
 * application chooses the password path up front instead of discovering the gap mid-login.
 * Memoizing the failure matters as much as memoizing the success: retrying the load on every
 * login is a per-request filesystem walk for a file that is not going to appear.
 */
final class OpaqueLibrary
{
    /** Overrides the search: an absolute path to the shared library. A relative one is refused. */
    public const PATH_ENV = 'AXIAM_OPAQUE_LIBRARY';

    private static ?OpaqueNativeInterface $library = null;

    private static bool $attempted = false;

    private function __construct()
    {
    }

    /** The library, or `null` when it — or `ext-ffi` — is not present. */
    public static function load(): ?OpaqueNativeInterface
    {
        if (self::$attempted) {
            return self::$library;
        }

        self::$attempted = true;
        foreach (self::candidatePaths() as $path) {
            $native = FfiOpaqueNative::open($path);
            if ($native !== null && $native->available()) {
                self::$library = $native;

                return self::$library;
            }
        }

        return null;
    }

    /**
     * The exact strings {@see load()} may hand to `FFI::cdef`, in order, for this host.
     *
     * @return list<string>
     */
    public static function candidatePaths(): array
    {
        $override = getenv(self::PATH_ENV);

        $ldPath = getenv('LD_LIBRARY_PATH');

        return self::candidatePathsFor(
            \PHP_OS_FAMILY,
            \is_string($override) ? $override : null,
            \is_string($ldPath) ? $ldPath : null,
        );
    }

    /**
     * The candidate rule, with the platform injectable (SB-31, audit lead N26).
     *
     * `FFI::cdef` hands its argument to dlopen/LoadLibrary as-is. The environment variable wins
     * when set — the normal case for a container image carrying the artifact alongside the
     * application — but only as an absolute path: a relative one resolves against the working
     * directory, and is refused.
     *
     * Without it, Linux and the other ELF platforms keep the bare `libaxiam_opaque_ffi.so`: their
     * loader does not search the working directory, unless `LD_LIBRARY_PATH` (injected as
     * `$ldLibraryPath`, read at resolution time) has an empty or relative element, which the loader
     * reads against it; the bare name is then refused. (A relative `DT_RUNPATH` of the PHP binary is
     * the deployer's to avoid.) Darwin and Windows get no default at all. A
     * bare leaf name there is resolved by the platform loader's own search, which may consult the
     * working directory, and this package's directory belongs to Composer, where no installer puts
     * a native library. An empty list leaves OPAQUE unavailable with a message naming the variable.
     *
     * @param string      $osFamily a {@see \PHP_OS_FAMILY} value
     * @param string|null $override the value of {@see self::PATH_ENV}, or null when unset
     * @param string|null $ldLibraryPath the value of `LD_LIBRARY_PATH`, or null when unset
     *
     * @return list<string>
     */
    public static function candidatePathsFor(string $osFamily, ?string $override, ?string $ldLibraryPath = null): array
    {
        if ($override !== null && $override !== '') {
            return self::isAbsolute($override, $osFamily) ? [$override] : [];
        }

        if ($osFamily === 'Darwin' || $osFamily === 'Windows') {
            return [];
        }

        return self::ldLibraryPathIsSafe($ldLibraryPath) ? ['libaxiam_opaque_ffi.so'] : [];
    }

    /**
     * Whether every element of an `LD_LIBRARY_PATH` value is absolute. An empty element (`a::b`,
     * a leading or trailing `:`) is read as the working directory and a relative one resolves
     * against it. Unset or empty has no elements, which is safe.
     */
    public static function ldLibraryPathIsSafe(?string $value): bool
    {
        if ($value === null || $value === '') {
            return true;
        }
        foreach (explode(':', $value) as $element) {
            if (!str_starts_with($element, '/')) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether `$path` is absolute on `$osFamily`, judged without touching the host.
     *
     * On Windows only a drive-qualified (`C:\…`, `C:/…`) or UNC (`\\server\share\…`) path
     * counts: `\x.dll` is relative to the current drive and `C:x.dll` to that drive's current
     * directory.
     */
    private static function isAbsolute(string $path, string $osFamily): bool
    {
        if ($osFamily === 'Windows') {
            return preg_match('~^(?:[A-Za-z]:[\\\\/]|[\\\\/]{2})~', $path) === 1;
        }

        return str_starts_with($path, '/');
    }

    /**
     * The library, or a refusal naming the artifact.
     *
     * Never an {@see \Axiam\Sdk\Core\AuthError}: absent is a deployment fact, and reporting it as
     * a credential failure would send a user off to reset a password that works.
     */
    public static function require(): OpaqueNativeInterface
    {
        $library = self::load();
        if ($library !== null) {
            return $library;
        }

        $reason = \extension_loaded('ffi')
            ? 'the shared library `libaxiam_opaque_ffi` could not be loaded'
            : 'this PHP runtime has no ext-ffi';

        throw NetworkError::fromMessage(
            'OPAQUE is not available: ' . $reason . '. Enable ext-ffi if it is missing, then ' .
            'download the asset for your platform from the axiam release page and set ' .
            self::PATH_ENV . ' to its absolute path (required on macOS and Windows; on Linux the ' .
            'system library path also works unless LD_LIBRARY_PATH has an empty or relative ' .
            'element, which is refused: fix it or set ' . self::PATH_ENV . ').'
        );
    }

    /** Installs a binding, bypassing the loader. Test-only. */
    public static function setForTests(?OpaqueNativeInterface $stub): void
    {
        self::$library = $stub;
        self::$attempted = true;
    }

    /** Forgets the memoized load. Test-only. */
    public static function resetForTests(): void
    {
        self::$library = null;
        self::$attempted = false;
    }
}
