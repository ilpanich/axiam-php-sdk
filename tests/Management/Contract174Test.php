<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Management;

use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\AuthzError;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\Sensitive;
use Axiam\Sdk\Management\ConflictError;
use Axiam\Sdk\Management\Models\OidcAuthorizeRequest;
use Axiam\Sdk\Management\Models\OidcCallbackRequest;
use Axiam\Sdk\Management\Models\UnlockOutcome;
use Axiam\Sdk\Management\Models\UnlockRequest;
use Axiam\Sdk\Management\Models\UpdateUserRequest;
use Axiam\Sdk\Management\Models\UserRoleSource;
use Axiam\Sdk\Management\NotFoundError;
use GuzzleHttp\Psr7\Response;

/**
 * CONTRACT.md 1.74 (§27.16, §5.2 rule 4, §38): the hand-written and decode-level behaviour the
 * generated surface test does not reach. Sections follow the SDK work matrix's test list.
 */
final class Contract174Test extends ManagementTestCase
{
    private const UID = '33333333-3333-4333-8333-333333333333';
    private const LINK_ID = '44444444-4444-4444-8444-444444444444';
    private const CONFIG_ID = '55555555-5555-4555-8555-555555555555';

    /** Fixture secrets, generated per test so no credential-shaped literal is committed. */
    private string $password = '';
    private string $invitation = '';
    private string $code = '';

    protected function setUp(): void
    {
        $this->password = 'pw-' . bin2hex(random_bytes(8));
        $this->invitation = 'inv-' . bin2hex(random_bytes(8));
        $this->code = 'cd-' . bin2hex(random_bytes(8));
    }

    /** @return array<string,mixed> */
    private static function role(): array
    {
        return [
            'id' => self::UID, 'tenant_id' => self::UID, 'name' => 'admin', 'description' => 'd',
            'is_global' => true, 'created_at' => '2026-01-01T00:00:00Z', 'updated_at' => '2026-01-01T00:00:00Z',
        ];
    }

    /** @return array<string,mixed> */
    private static function link(): array
    {
        return [
            'id' => self::LINK_ID, 'federation_config_id' => self::CONFIG_ID, 'provider_name' => 'Google',
            'provider_kind' => 'quantum-idp', 'external_account' => 'a@example.test',
            'created_at' => '2026-01-01T00:00:00Z',
        ];
    }

    // ---- §27.16 (a): role sources -------------------------------------------------------

    public function testListRolesDecodesDirectGroupAndUnknownSources(): void
    {
        $client = $this->signedInClient(200, [
            ['role' => self::role(), 'source' => 'direct'],
            ['role' => self::role(), 'source' => 'group', 'group_id' => self::UID, 'group_name' => 'ops'],
            ['role' => self::role(), 'source' => 'group'],
            ['role' => self::role(), 'source' => 'inherited-from-mars'],
        ]);

        $rows = $client->users()->listRoles(self::UID);

        self::assertCount(4, $rows);
        self::assertSame(UserRoleSource::Direct, $rows[0]->source);
        self::assertNull($rows[0]->groupId);
        self::assertSame(UserRoleSource::Group, $rows[1]->source);
        self::assertSame(self::UID, $rows[1]->groupId);
        self::assertSame('ops', $rows[1]->groupName);
        self::assertSame(UserRoleSource::Group, $rows[2]->source);
        self::assertNull($rows[2]->groupId);
        self::assertNull($rows[2]->groupName);
        self::assertSame(UserRoleSource::Unknown, $rows[3]->source);
        self::assertSame('inherited-from-mars', $rows[3]->unknownEnumValue('source'));
    }

    // ---- §27.16 (b): users.update current_password -------------------------------------

    public function testUpdateSendsCurrentPasswordWhenGivenAndOmitsItOtherwise(): void
    {
        $user = [
            'id' => self::UID, 'tenant_id' => self::UID, 'username' => 'u', 'email' => 'n@example.test',
            'status' => 'Active', 'mfa_enabled' => false, 'email_verified' => true, 'failed_login_attempts' => 0, 'is_locked' => false, 'created_at' => '2026-01-01T00:00:00Z',
            'updated_at' => '2026-01-01T00:00:00Z', 'metadata' => (object) [],
        ];
        $client = $this->signedInWith(self::json(200, $user), self::json(200, $user));

        $request = new UpdateUserRequest(currentPassword: new Sensitive($this->password), email: 'n@example.test');
        $client->users()->update(self::UID, $request);
        self::assertSame(['current_password' => $this->password, 'email' => 'n@example.test'], $this->lastBody());

        $client->users()->update(self::UID, new UpdateUserRequest(email: 'n@example.test'));
        self::assertSame(['email' => 'n@example.test'], $this->lastBody());

        self::assertStringNotContainsString($this->password, (string) json_encode($request));
        self::assertStringNotContainsString($this->password, print_r($request, true));
        self::assertStringNotContainsString($this->password, var_export((string) json_encode($request), true));
    }

    // ---- §27.16 (d): step-up on delete_mfa_method / reset_mfa --------------------------

    public function testStepUpOperationsSendTheBodyOnlyWhenAPasswordIsGiven(): void
    {
        $client = $this->signedInWith(
            new Response(204),
            new Response(204),
            new Response(204),
            new Response(204),
        );
        $users = $client->users();

        $users->deleteMfaMethod(self::UID, self::LINK_ID, new Sensitive($this->password));
        self::assertSame('DELETE', $this->lastRequest()->getMethod());
        self::assertSame(['current_password' => $this->password], $this->lastBody());
        self::assertSame('application/json', $this->lastRequest()->getHeaderLine('Content-Type'));

        $users->deleteMfaMethod(self::UID, self::LINK_ID);
        self::assertSame('', (string) $this->lastRequest()->getBody());
        self::assertFalse($this->lastRequest()->hasHeader('Content-Type'));

        $users->resetMfa(self::UID, new Sensitive($this->password));
        self::assertSame('/api/v1/users/' . self::UID . '/reset-mfa', $this->lastRequest()->getUri()->getPath());
        self::assertSame(['current_password' => $this->password], $this->lastBody());

        $users->resetMfa(self::UID);
        self::assertSame('', (string) $this->lastRequest()->getBody());
        self::assertFalse($this->lastRequest()->hasHeader('Content-Type'));
    }

    // ---- §27.16 (f): the legacy OIDC link pair ------------------------------------------

    public function testOidcAuthorizeAndCallbackDecodeTheNewMembers(): void
    {
        $client = $this->signedInWith(
            self::json(200, ['state' => 'srv-state', 'url' => 'https://idp.test/auth']),
            self::json(200, [
                'external_account' => '****1234', 'federation_link_id' => self::LINK_ID,
                'newly_provisioned' => false, 'user_id' => self::UID,
            ]),
        );

        $authorize = new OidcAuthorizeRequest(
            self::CONFIG_ID,
            'n',
            'https://app.test/cb',
            new Sensitive($this->password),
        );
        $out = $client->federation()->oidcAuthorize($authorize);
        self::assertSame('srv-state', $out->state);
        self::assertSame($this->password, $this->lastBody()['current_password']);
        self::assertStringNotContainsString($this->password, (string) json_encode($authorize));

        $callback = $client->federation()->oidcCallback(
            new OidcCallbackRequest('c', self::CONFIG_ID, 'n', 'https://app.test/cb', 'srv-state'),
        );
        self::assertSame('****1234', $callback->externalAccount);
    }

    // ---- lock reports ---------------------------------------------------------------------

    public function testResolveLockReportSendsOutcomeAndDecodesOpenly(): void
    {
        $report = [
            'id' => self::UID, 'tenant_id' => self::UID, 'user_id' => self::UID, 'change_id' => self::UID,
            'old_email' => 'o@example.test', 'new_email' => 'n@example.test', 'changed_at' => '2026-01-01T00:00:00Z',
            'reported_at' => '2026-01-01T00:00:00Z', 'status' => 'archived-by-aliens',
            'previous_address_restored' => true, 'lock_incomplete' => false, 'outcome' => 'shrug',
        ];
        $client = $this->signedInClient(200, [
            'report' => $report, 'account_status' => 'Active', 'password_reset_sent' => true,
        ]);

        $out = $client->users()->resolveLockReport(
            self::UID,
            new UnlockRequest(UnlockOutcome::RestorePrevious, 'checked by phone'),
        );

        self::assertSame(
            ['outcome' => 'restore_previous', 'resolution_note' => 'checked by phone'],
            $this->lastBody(),
        );
        self::assertTrue($out->passwordResetSent);
        self::assertSame('archived-by-aliens', $out->report->unknownEnumValue('status'));
        self::assertSame('shrug', $out->report->unknownEnumValue('outcome'));
    }

    // ---- §5.2 rule 4: mfa_confirm / webauthn_register_finish ----------------------------

    public function testMfaConfirmSendsCurrentPasswordOnlyWhenGiven(): void
    {
        $client = $this->signedInWith(
            self::json(200, ['mfa_enabled' => true]),
            self::json(200, ['mfa_enabled' => true]),
        );

        self::assertTrue($client->mfaConfirm('123456'));
        self::assertSame(['totp_code' => '123456'], $this->lastBody());

        self::assertTrue($client->mfaConfirm('123456', new Sensitive($this->password)));
        self::assertSame(['totp_code' => '123456', 'current_password' => $this->password], $this->lastBody());
    }

    public function testWebauthnRegisterFinishSendsCurrentPasswordOnlyWhenGiven(): void
    {
        $credential = [
            'id' => self::UID, 'credential_id' => 'cid', 'name' => 'k', 'credential_type' => 'passkey',
            'created_at' => '2026-01-01T00:00:00Z',
        ];
        $client = $this->signedInWith(self::json(201, $credential), self::json(201, $credential));
        $response = '{"id":"cid","type":"public-key"}';

        $client->webauthnRegisterFinish(new Sensitive('state'), 'k', $response);
        self::assertArrayNotHasKey('current_password', $this->lastBody());

        $client->webauthnRegisterFinish(new Sensitive('state'), 'k', $response, new Sensitive($this->password));
        self::assertSame($this->password, $this->lastBody()['current_password']);
        self::assertSame(['id' => 'cid', 'type' => 'public-key'], $this->lastBody()['response']);
    }

    // ---- §38.5 ----------------------------------------------------------------------------

    public function testLinkRequestShapes(): void
    {
        $client = $this->signedInWith(
            self::json(200, ['links' => [], 'providers' => []]),
            self::json(200, ['authorize_url' => 'https://idp.test/a', 'state' => 's', 'expires_in_secs' => 600]),
            self::json(200, ['authorize_url' => 'https://idp.test/a', 'state' => 's', 'expires_in_secs' => 600]),
            self::json(200, ['link' => self::link(), 'already_linked' => false]),
            new Response(204),
        );

        $client->listMyProviderLinks();
        self::assertSame('GET', $this->lastRequest()->getMethod());
        self::assertSame('/api/v1/users/me/federation-links', $this->lastRequest()->getUri()->getPath());
        self::assertSame('', (string) $this->lastRequest()->getBody());

        $client->startProviderLink(self::CONFIG_ID, 'https://app.test/cb', new Sensitive($this->password));
        self::assertSame('POST', $this->lastRequest()->getMethod());
        self::assertSame('/api/v1/users/me/federation-links/start', $this->lastRequest()->getUri()->getPath());
        self::assertSame(
            ['federation_config_id' => self::CONFIG_ID, 'redirect_uri' => 'https://app.test/cb', 'current_password' => $this->password],
            $this->lastBody(),
        );

        $client->startProviderLink(
            self::CONFIG_ID,
            'https://app.test/cb',
            $this->password,
            new Sensitive($this->invitation),
        );
        self::assertSame($this->invitation, $this->lastBody()['invitation_token']);

        $client->completeProviderLink('s', new Sensitive($this->code));
        self::assertSame('/api/v1/users/me/federation-links/complete', $this->lastRequest()->getUri()->getPath());
        self::assertSame(['state' => 's', 'code' => $this->code], $this->lastBody());

        $client->unlinkProvider(self::LINK_ID, new Sensitive($this->password));
        self::assertSame('DELETE', $this->lastRequest()->getMethod());
        self::assertSame('/api/v1/users/me/federation-links/' . self::LINK_ID, $this->lastRequest()->getUri()->getPath());
        self::assertSame(['current_password' => $this->password], $this->lastBody());
        self::assertSame('application/json', $this->lastRequest()->getHeaderLine('Content-Type'));
    }

    public function testLinkStartAndCompleteShareTheCookieJar(): void
    {
        $client = $this->signedInWith(
            new Response(
                200,
                [
                    'Content-Type' => 'application/json',
                    'Set-Cookie' => '__Host-axiam_fed_bind=bindingvalue; Path=/; Secure; HttpOnly; SameSite=Lax',
                ],
                (string) json_encode(['authorize_url' => 'https://idp.test/a', 'state' => 's', 'expires_in_secs' => 600]),
            ),
            self::json(200, ['link' => self::link(), 'already_linked' => false]),
        );

        $client->startProviderLink(self::CONFIG_ID, 'https://app.test/cb', $this->password);
        $client->completeProviderLink('s', $this->code);

        self::assertStringContainsString(
            '__Host-axiam_fed_bind=bindingvalue',
            $this->lastRequest()->getHeaderLine('Cookie'),
        );
    }

    public function testLinkResultAndListAreDecoded(): void
    {
        $client = $this->signedInWith(
            self::json(200, ['link' => self::link(), 'already_linked' => false]),
            self::json(200, ['link' => self::link() + ['external_email' => 'a@example.test'], 'already_linked' => true]),
            self::json(200, [
                'links' => [self::link()],
                'providers' => [[
                    'id' => self::CONFIG_ID, 'provider_name' => 'X', 'provider_kind' => 'quantum-idp',
                    'protocol' => 'telepathy', 'linkable_in_browser' => true, 'linkable_with_native_token' => false,
                ]],
            ]),
        );

        $first = $client->completeProviderLink('s', 'c');
        self::assertFalse($first->alreadyLinked);
        self::assertSame('a@example.test', $first->link->externalAccount);
        self::assertNull($first->link->externalEmail);

        $second = $client->completeProviderLink('s', 'c');
        self::assertTrue($second->alreadyLinked);
        self::assertSame('a@example.test', $second->link->externalAccount);
        self::assertSame('a@example.test', $second->link->externalEmail);

        $listing = $client->listMyProviderLinks();
        self::assertSame('quantum-idp', $listing->links[0]->providerKind);
        self::assertSame('telepathy', $listing->providers[0]->protocol);
        self::assertTrue($listing->providers[0]->linkableInBrowser);
        self::assertFalse($listing->providers[0]->linkableWithNativeToken);
    }

    /** @return iterable<string,array{int,class-string<\Throwable>}> */
    public static function errorStatuses(): iterable
    {
        yield '400' => [400, NetworkError::class];
        yield '401' => [401, AuthError::class];
        yield '403' => [403, AuthzError::class];
        yield '404' => [404, NotFoundError::class];
        yield '409' => [409, ConflictError::class];
        yield '429' => [429, NetworkError::class];
    }

    /**
     * @dataProvider errorStatuses
     * @param class-string<\Throwable> $type
     */
    public function testLinkErrorsAreMappedOnceWithoutRetryOrRefresh(int $status, string $type): void
    {
        // Retry is ENABLED on this client and a second, successful answer is queued: were the
        // request re-sent (by a retry or a refresh), it would not throw and the count would be 2.
        $client = $this->signedInWith(
            self::json($status, ['message' => 'refused', 'error' => 'x']),
            self::json(200, ['link' => self::link(), 'already_linked' => false]),
        );
        $before = $this->requestCount();

        try {
            $client->completeProviderLink('s', $this->code);
            self::fail('expected ' . $type);
        } catch (\Throwable $e) {
            self::assertInstanceOf($type, $e);
            self::assertStringNotContainsString($this->code, $e->getMessage());
        }

        self::assertSame($before + 1, $this->requestCount());
    }

    public function testLinkOperationsRefuseWithoutASessionAndOnABadLinkId(): void
    {
        $client = new \Axiam\Sdk\AxiamClient(self::BASE_URL, self::TENANT);
        try {
            $client->listMyProviderLinks();
            self::fail('expected AuthError');
        } catch (AuthError) {
            self::addToAssertionCount(1);
        }

        $signed = $this->signedInClientNoResponse();
        $before = $this->requestCount();
        try {
            $signed->unlinkProvider('../x', $this->password);
            self::fail('expected NetworkError');
        } catch (NetworkError) {
            self::addToAssertionCount(1);
        }
        self::assertSame($before, $this->requestCount());
    }

    public function testLinkSecretsAreNotLogged(): void
    {
        $secrets = [$this->password, $this->invitation, $this->code];
        $logged = [];
        foreach ([200, 400, 401, 403, 404, 409, 429] as $status) {
            $client = $this->signedInWith($status === 200
                ? self::json(200, ['authorize_url' => 'https://idp.test/a', 'state' => 's', 'expires_in_secs' => 600])
                : self::json($status, ['message' => 'refused']));
            try {
                $result = $client->startProviderLink(
                    self::CONFIG_ID,
                    'https://app.test/cb',
                    new Sensitive($this->password),
                    new Sensitive($this->invitation),
                );
                $logged[] = print_r($result, true) . json_encode($result);
            } catch (\Throwable $e) {
                $logged[] = $e->getMessage() . print_r($e, true);
            }
            $logged[] = print_r(new Sensitive($this->code), true) . json_encode(new Sensitive($this->password));
        }

        $haystack = implode("\n", $logged);
        foreach ($secrets as $secret) {
            self::assertStringNotContainsString($secret, $haystack);
        }
    }
}
