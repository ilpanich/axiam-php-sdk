<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract171;

use Axiam\Sdk\Management\Models;
use Axiam\Sdk\Management\ValidationError;
use Axiam\Sdk\Tests\Contract158\ManagementRouteTestCase;
use Axiam\Sdk\Tests\Fixtures\RoutedHandler;

/**
 * CONTRACT.md contract 1.71 (§34.15): `KeyAlgorithm` gains `EcdsaP384` and `EcdsaP521`.
 *
 * (b) `key_algorithm` decodes as an open enumeration on a `Certificate`, a list of them, a
 * `CaCertificate` and the two `Generated*` responses: the new values decode to their own cases,
 * an unrecognised one to `Unknown` with its text kept, and neither fails the response.
 * (c) a request builder sends the two new values as given, and refuses to send an `Unknown`
 * it decoded (§34.4 R-22). Everything runs on the SDK's real request path.
 */
final class EcdsaKeyAlgorithmTest extends ManagementRouteTestCase
{
    /**
     * @param array<string,mixed> $extra
     * @return array<string,mixed>
     */
    private static function certificate(string $keyAlgorithm, array $extra = []): array
    {
        return array_merge([
            'cert_type' => 'Server', 'created_at' => '2026-12-06T00:00:00Z', 'fingerprint' => 'example',
            'id' => self::uuid(), 'issuer_ca_id' => self::uuid(), 'key_algorithm' => $keyAlgorithm,
            'metadata' => [], 'not_after' => '2027-12-06T00:00:00Z', 'not_before' => '2026-12-06T00:00:00Z',
            'public_cert_pem' => 'example', 'status' => 'Active', 'subject' => 'example',
            'tenant_id' => self::TENANT_ID,
        ], $extra);
    }

    /**
     * @param array<string,mixed> $extra
     * @return array<string,mixed>
     */
    private static function caCertificate(string $keyAlgorithm, array $extra = []): array
    {
        return array_merge([
            'created_at' => '2026-12-06T00:00:00Z', 'fingerprint' => 'example', 'id' => self::uuid(),
            'key_algorithm' => $keyAlgorithm, 'not_after' => '2036-12-06T00:00:00Z',
            'not_before' => '2026-12-06T00:00:00Z', 'organization_id' => '11111111-1111-4111-8111-111111111111',
            'public_cert_pem' => 'example', 'status' => 'Active', 'subject' => 'example',
        ], $extra);
    }

    public function testCertificateDecodesBothNewValuesAndKeepsAnUnknownOne(): void
    {
        self::assertSame(Models\KeyAlgorithm::EcdsaP384, Models\Certificate::fromArray(self::certificate('EcdsaP384'))->keyAlgorithm);
        self::assertSame(Models\KeyAlgorithm::EcdsaP521, Models\Certificate::fromArray(self::certificate('EcdsaP521'))->keyAlgorithm);

        $unknown = Models\Certificate::fromArray(self::certificate('MlDsa65'));
        self::assertSame(Models\KeyAlgorithm::Unknown, $unknown->keyAlgorithm);
        self::assertSame('MlDsa65', $unknown->unknownEnumValue('key_algorithm'), 'the text is kept for messages');

        $known = Models\Certificate::fromArray(self::certificate('EcdsaP384'));
        self::assertNull($known->unknownEnumValue('key_algorithm'));
        self::assertSame('EcdsaP384', $known->toArray()['key_algorithm'], 'a known value round-trips');
    }

    public function testACertificateListWithNewAndUnknownValuesDecodesWhole(): void
    {
        $this->routes->on('GET', '/api/v1/certificates', RoutedHandler::json(200, [
            'items' => [
                self::certificate('EcdsaP384'),
                self::certificate('EcdsaP521'),
                self::certificate('SlhDsa128s'),
                self::certificate('Ed25519'),
            ],
            'total' => 4, 'offset' => 0, 'limit' => 50,
        ]));

        $page = $this->client()->management()->certificates()->listItems();

        self::assertCount(4, $page, 'one unrecognised value does not fail the page it is on');
        self::assertSame(
            [Models\KeyAlgorithm::EcdsaP384, Models\KeyAlgorithm::EcdsaP521, Models\KeyAlgorithm::Unknown, Models\KeyAlgorithm::Ed25519],
            array_map(static fn (Models\Certificate $c): Models\KeyAlgorithm => $c->keyAlgorithm, $page->items),
        );
        self::assertSame('SlhDsa128s', $page->items[2]->unknownEnumValue('key_algorithm'));
    }

    public function testCaAndGeneratedResponsesDecodeTheNewValues(): void
    {
        self::assertSame(Models\KeyAlgorithm::EcdsaP521, Models\CaCertificate::fromArray(self::caCertificate('EcdsaP521'))->keyAlgorithm);
        $ca = Models\CaCertificate::fromArray(self::caCertificate('Future'));
        self::assertSame(Models\KeyAlgorithm::Unknown, $ca->keyAlgorithm);
        self::assertSame('Future', $ca->unknownEnumValue('key_algorithm'));

        $generated = Models\GeneratedCertificate::fromArray(self::certificate('EcdsaP384', ['private_key_pem' => 'example']));
        self::assertSame(Models\KeyAlgorithm::EcdsaP384, $generated->keyAlgorithm);

        $generatedCa = Models\GeneratedCaCertificate::fromArray(self::caCertificate('EcdsaP521', ['private_key_pem' => 'example']));
        self::assertSame(Models\KeyAlgorithm::EcdsaP521, $generatedCa->keyAlgorithm);
    }

    public function testRequestBuildersSendTheNewValuesAsGiven(): void
    {
        $this->routes->on('POST', '/api/v1/certificates', RoutedHandler::json(201, self::certificate('EcdsaP384', ['private_key_pem' => 'example'])));
        $certificates = $this->client()->management()->certificates();

        foreach ([Models\KeyAlgorithm::EcdsaP384, Models\KeyAlgorithm::EcdsaP521] as $algorithm) {
            $certificates->generate(new Models\CreateCertificateRequest(
                certType: Models\CertificateType::Server,
                issuerCaId: self::uuid(),
                keyAlgorithm: $algorithm,
                subject: 'example',
                validityDays: 365,
            ));
        }

        $sent = $this->bodies('POST', '/api/v1/certificates');
        self::assertIsArray($sent[0]);
        self::assertIsArray($sent[1]);
        self::assertSame('EcdsaP384', $sent[0]['key_algorithm'] ?? null);
        self::assertSame('EcdsaP521', $sent[1]['key_algorithm'] ?? null);
    }

    public function testAnUnknownDecodedValueIsNeverSentBack(): void
    {
        $this->routes->on('POST', '/api/v1/certificates', RoutedHandler::json(201, self::certificate('EcdsaP384', ['private_key_pem' => 'example'])));
        $decoded = Models\Certificate::fromArray(self::certificate('MlDsa65'));

        try {
            $this->client()->management()->certificates()->generate(new Models\CreateCertificateRequest(
                certType: Models\CertificateType::Server,
                issuerCaId: self::uuid(),
                keyAlgorithm: $decoded->keyAlgorithm,
                subject: 'example',
                validityDays: 365,
            ));
            self::fail('an Unknown key algorithm must be refused before any request is made');
        } catch (ValidationError) {
            self::assertSame([], $this->routes->sent('POST', '/api/v1/certificates'), 'nothing reached the wire');
        }
    }
}
