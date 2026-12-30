<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract176;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Management\Models\AccountLockReport;
use Axiam\Sdk\Management\Models\DirectoryConfig;
use Axiam\Sdk\Management\Models\SetDirectoryConfig;
use Axiam\Sdk\Management\Models\UpdateDirectoryConfig;
use Axiam\Sdk\Management\ReadModifyWrite;
use Axiam\Sdk\Management\ValidationError;
use Axiam\Sdk\Session;
use Axiam\Sdk\Tests\Management\ManagementTestCase;

/** CONTRACT.md §34.20: the client side of AXIAM 1.9.0. */
final class ManagementContract176Test extends ManagementTestCase
{
    private const VIEW = [
        'kind' => 'a_later_kind', 'source' => 'a_later_source', 'subject' => 's',
        'html_body' => 'h', 'text_body' => 't', 'placeholders' => [], 'required_placeholders' => [],
    ];

    public function testAPathValueIsEncodedOnce(): void
    {
        $client = $this->signedInClient(200, self::VIEW);

        $client->emailTemplates()->getOrg('a/../b?c#d');

        self::assertStringEndsWith('/email-templates/a%2F..%2Fb%3Fc%23d', $this->lastRequest()->getUri()->getPath());
        self::assertSame('', $this->lastRequest()->getUri()->getQuery());
    }

    public function testAPathValueThatNamesAnotherRouteIsRefusedBeforeSending(): void
    {
        $client = $this->signedInClientNoResponse();
        $before = \count($this->requests);

        foreach (['', '.', '..'] as $value) {
            try {
                $client->emailTemplates()->getOrg($value);
                self::fail(sprintf('"%s" was accepted', $value));
            } catch (ValidationError) {
            }
            try {
                $client->umaReadResource(new Sensitive(bin2hex(random_bytes(8))), $value);
                self::fail(sprintf('uma: "%s" was accepted', $value));
            } catch (ValidationError) {
            }
        }

        self::assertCount($before, $this->requests);
    }

    public function testLinkDeletionGraceDays(): void
    {
        $update = (new UpdateDirectoryConfig(linkDeletionGraceDays: 0))->toArray();
        self::assertSame(0, $update['link_deletion_grace_days'] ?? null);

        $read = [
            'base_dn' => 'dc=x', 'bind_dn' => 'cn=y', 'enabled' => true, 'kind' => 'open_ldap', 'start_tls' => false,
            'url' => 'ldaps://directory.test', 'user_filter' => '(uid={username})',
        ];
        self::assertArrayNotHasKey('link_deletion_grace_days', SetDirectoryConfig::fromArray($read)->toArray());

        $full = $read + [
            'bind_secret_set' => true, 'created_at' => 'c', 'group_mappings' => [], 'group_member_attribute' => 'member',
            'group_nesting_depth' => 1, 'id' => self::ORG_ID, 'jit_provisioning' => false, 'sync_interval_secs' => 60,
            'tenant_id' => self::TENANT_ID, 'trust_anchors_pem' => [], 'updated_at' => 'u',
            'user_attribute_map' => ['display_name' => 'cn', 'email' => 'mail', 'external_id' => 'entryUUID', 'username' => 'uid'],
        ];
        $old = DirectoryConfig::fromArray($full);
        self::assertNull($old->linkDeletionGraceDays);
        self::assertArrayNotHasKey('link_deletion_grace_days', ReadModifyWrite::directoryConfig($old)->toArray());

        $seven = DirectoryConfig::fromArray($full + ['link_deletion_grace_days' => 7]);
        self::assertSame(7, ReadModifyWrite::directoryConfig($seven)->toArray()['link_deletion_grace_days'] ?? null);
    }

    public function testALockReportIsDumpedWithoutItsAddresses(): void
    {
        $address = static fn (): string => bin2hex(random_bytes(6)) . '@example.test';
        [$old, $new, $current, $first] = [$address(), $address(), $address(), $address()];
        $report = AccountLockReport::fromArray([
            'change_id' => 'c', 'changed_at' => 'a', 'id' => 'i', 'lock_incomplete' => false,
            'new_email' => $new, 'old_email' => $old, 'current_email' => $current,
            'previous_address_restored' => true, 'reported_at' => 'r', 'status' => 'open',
            'tenant_id' => 't', 'user_id' => 'u',
            'address_history' => [['changed_at' => 'a', 'new_email' => $old, 'old_email' => $first]],
        ]);

        $dumped = print_r($report, true) . print_r($report->addressHistory, true);
        foreach ([$old, $new, $current, $first] as $value) {
            self::assertFalse(str_contains($dumped, $value), 'an address is in debug output');
        }
        self::assertSame($new, $report->jsonSerialize()['new_email']);
    }

    public function testRotatingTheHeldAccountsSecretDropsItsToken(): void
    {
        [$client, $session, $account] = $this->holdingAServiceAccountToken();

        $client->serviceAccounts()->rotateSecret($account);

        self::assertNull($session->accessToken());
    }

    public function testRotatingAnotherAccountKeepsTheHeldToken(): void
    {
        [$client, $session] = $this->holdingAServiceAccountToken();

        $client->serviceAccounts()->rotateSecret(self::TENANT_ID);

        self::assertNotNull($session->accessToken());
    }

    /** @return array{AxiamClient, Session, string} */
    private function holdingAServiceAccountToken(): array
    {
        $account = '22222222-2222-4222-8222-222222222222';
        $client = $this->signedInClient(200, [
            'client_secret' => bin2hex(random_bytes(16)),
        ]);
        $session = (new \ReflectionProperty(AxiamClient::class, 'session'))->getValue($client);
        self::assertInstanceOf(Session::class, $session);
        $claims = rtrim(strtr(base64_encode((string) json_encode(['sub' => $account])), '+/', '-_'), '=');
        $session->beginSignIn()->adoptBearer(new Sensitive('e30.' . $claims . '.sig'));

        return [$client, $session, $account];
    }
}
