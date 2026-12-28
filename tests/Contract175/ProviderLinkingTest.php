<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\Account\LinkProof;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Core\AuthError;
use Axiam\Sdk\Core\AuthzError;
use Axiam\Sdk\Core\NetworkError;
use Axiam\Sdk\Core\Sensitive;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/**
 * Contract 1.75, provider linking: confirming with a provider (§38), the choice of proof, and the
 * link offer a refused sign-in carries (§38.3).
 */
final class ProviderLinkingTest extends TestCase
{
    private const BASE_URL = 'https://axiam.test';
    private const LINKS = '/api/v1/users/me/federation-links';
    private const OFFERS = '/api/v1/auth/federation/link-offer';
    private const LINK_ID = '11111111-1111-4111-8111-111111111111';
    private const CONFIG_ID = '22222222-2222-4222-8222-222222222222';
    private const PASSWORD = 'current-password-secret';
    private const TOKEN = 'step-up-token-secret';
    private const CODE = 'provider-code-secret';
    private const OFFER = 'link-offer-secret';
    private const BINDING = '__Host-axiam_fed_bind=bind-1; Path=/; Secure; HttpOnly; SameSite=Lax';

    /** @var array<int,array<string,mixed>> */
    private array $history = [];

    private MockHandler $mock;

    private function client(Response ...$queue): AxiamClient
    {
        $this->history = [];
        $this->mock = new MockHandler($queue);
        $stack = HandlerStack::create($this->mock);
        $stack->push(Middleware::history($this->history));

        return new AxiamClient(
            self::BASE_URL,
            'acme',
            orgSlug: 'acme',
            transportHandler: $stack,
        );
    }

    private function signedIn(Response ...$queue): AxiamClient
    {
        $client = $this->client(self::loginResponse(), ...$queue);
        $client->login('ann@example.com', 'pw');
        $this->history = [];

        return $client;
    }

    private static function loginResponse(): Response
    {
        return new Response(
            200,
            ['Set-Cookie' => 'axiam_access=t0ken; Path=/', 'X-CSRF-Token' => 'csrf-1'],
            (string) json_encode(['user' => ['id' => self::LINK_ID]]),
        );
    }

    /** @param array<string,mixed> $body */
    private static function json(array $body, int $status = 200): Response
    {
        return new Response($status, ['Content-Type' => 'application/json'], (string) json_encode($body));
    }

    /** @return array<string,mixed> */
    private static function link(): array
    {
        return [
            'id' => self::LINK_ID, 'federation_config_id' => self::CONFIG_ID, 'provider_name' => 'Google',
            'provider_kind' => 'google', 'external_account' => 'ann@example.com',
            'created_at' => '2026-12-27T10:00:00Z',
        ];
    }

    private static function result(): Response
    {
        return self::json(['link' => self::link(), 'already_linked' => false]);
    }

    private static function start(): Response
    {
        return self::json(['authorize_url' => 'https://idp.example/a', 'state' => 'st', 'expires_in_secs' => 600]);
    }

    /** @return array<string,mixed> */
    private static function described(): array
    {
        return [
            'provider_name' => 'Google', 'provider_kind' => 'a_kind_added_later',
            'federation_config_id' => self::CONFIG_ID, 'external_account' => 'ann@example.com',
            'external_name' => 'Ann Example', 'email' => 'ann@example.com', 'org_slug' => 'acme',
            'tenant_slug' => 'acme', 'expires_in_secs' => 900,
        ];
    }

    private function path(int $index = -1): string
    {
        return $this->history[$index < 0 ? \count($this->history) + $index : $index]['request']->getUri()->getPath();
    }

    private function sent(int $index = -1): string
    {
        return (string) $this->history[$index < 0 ? \count($this->history) + $index : $index]['request']->getBody();
    }

    /** @return array<string,mixed> */
    private function body(int $index = -1): array
    {
        return (array) json_decode($this->sent($index), true);
    }

    public function testTheStepUpOperationsHaveTheirExactShapes(): void
    {
        $client = $this->signedIn(self::start(), self::json(['step_up_token' => self::TOKEN, 'expires_in_secs' => 300]));

        $started = $client->startProviderLinkStepUp(self::LINK_ID, 'https://app.test/cb?x=1');
        self::assertSame(self::LINKS . '/step-up/start', $this->path());
        self::assertSame(['link_id' => self::LINK_ID, 'redirect_uri' => 'https://app.test/cb?x=1'], $this->body());

        $done = $client->completeProviderLinkStepUp($started->state, new Sensitive(self::CODE));
        self::assertSame(self::LINKS . '/step-up/complete', $this->path());
        self::assertSame(['state' => 'st', 'code' => self::CODE], $this->body());
        self::assertSame(self::TOKEN, $done->stepUpToken->reveal());
        self::assertSame(300, $done->expiresInSecs);
        self::assertStringNotContainsString(self::TOKEN, print_r($done, true) . json_encode($done));
    }

    /** @return iterable<string, array{LinkProof, array<string,string>}> */
    public static function proofs(): iterable
    {
        yield 'password' => [LinkProof::password(self::PASSWORD), ['current_password' => self::PASSWORD]];
        yield 'sensitive password' => [LinkProof::password(new Sensitive(self::PASSWORD)), ['current_password' => self::PASSWORD]];
        yield 'step-up token' => [LinkProof::stepUpToken(self::TOKEN), ['step_up_token' => self::TOKEN]];
        yield 'sensitive token' => [LinkProof::stepUpToken(new Sensitive(self::TOKEN)), ['step_up_token' => self::TOKEN]];
    }

    /**
     * @dataProvider proofs
     *
     * @param array<string,string> $member
     */
    public function testAProofSendsExactlyOneMember(LinkProof $proof, array $member): void
    {
        $client = $this->signedIn(self::start(), self::start(), new Response(204), self::result(), self::result());

        $client->startProviderLinkWithProof(self::CONFIG_ID, 'https://a/cb', $proof);
        self::assertSame(self::LINKS . '/start', $this->path());
        self::assertSame(['federation_config_id' => self::CONFIG_ID, 'redirect_uri' => 'https://a/cb'] + $member, $this->body());

        $client->startProviderLinkWithProof(self::CONFIG_ID, 'https://a/cb', $proof, new Sensitive('invite'));
        self::assertSame('invite', $this->body()['invitation_token']);

        $client->unlinkProviderWithProof(self::LINK_ID, $proof);
        self::assertSame('DELETE', $this->history[2]['request']->getMethod());
        self::assertSame(self::LINKS . '/' . self::LINK_ID, $this->path());
        self::assertSame($member, $this->body());

        $accepted = $client->acceptProviderLinkOffer(new Sensitive(self::OFFER), $proof);
        self::assertSame(self::LINKS . '/offer/complete', $this->path());
        self::assertSame(['offer' => self::OFFER] + $member, $this->body());
        self::assertSame('ann@example.com', $accepted->link->externalAccount);

        $client->acceptProviderLinkOffer(self::OFFER);
        self::assertSame(['offer' => self::OFFER], $this->body());

        $rendered = print_r($proof, true) . var_export($proof, true) . json_encode($proof);
        self::assertStringNotContainsString(self::PASSWORD, $rendered);
        self::assertStringNotContainsString(self::TOKEN, $rendered);
        self::assertSame([], get_object_vars($proof), 'no public field');
    }

    public function testTheReleasedLinkOperationsSendTheSameBytes(): void
    {
        $client = $this->signedIn(self::start(), self::result(), new Response(204));

        $client->startProviderLink('f', 'https://a/cb', 'pw');
        self::assertSame('{"federation_config_id":"f","redirect_uri":"https:\/\/a\/cb","current_password":"pw"}', $this->sent());
        $client->completeProviderLink('s', 'c');
        self::assertSame('{"state":"s","code":"c"}', $this->sent());
        $client->unlinkProvider(self::LINK_ID, 'pw');
        self::assertSame('{"current_password":"pw"}', $this->sent());
    }

    public function testTheOfferIsDescribedAndDeclinedWithoutASession(): void
    {
        $bare = array_diff_key(self::described(), ['external_name' => 1, 'tenant_slug' => 1]);
        $client = $this->client(self::json(self::described()), new Response(204), self::json($bare));

        $offer = $client->getProviderLinkOffer(new Sensitive(self::OFFER));
        self::assertSame(self::OFFERS, $this->path());
        self::assertSame(['offer' => self::OFFER], $this->body());
        self::assertSame(
            ['Google', 'a_kind_added_later', self::CONFIG_ID, 'ann@example.com', 'Ann Example', 'ann@example.com', 'acme', 'acme', 900],
            array_values(get_object_vars($offer)),
        );

        $client->declineProviderLinkOffer(self::OFFER);
        self::assertSame(self::OFFERS . '/decline', $this->path());
        self::assertSame(['offer' => self::OFFER], $this->body());

        $offer = $client->getProviderLinkOffer(self::OFFER);
        self::assertNull($offer->externalName);
        self::assertNull($offer->tenantSlug);
    }

    public function testTheListingDecodesWithAndWithoutTheNewMembers(): void
    {
        $listing = static fn (array $link, array $more): Response => self::json(['links' => [$link], 'providers' => []] + $more);
        $client = $this->signedIn(
            $listing(self::link(), []),
            $listing(self::link() + ['can_step_up' => true], ['step_up' => 'provider', 'first_password' => 'reset_mail']),
            $listing(self::link() + ['can_step_up' => false], ['step_up' => 'a_method', 'first_password' => 'a_route']),
        );

        $old = $client->listMyProviderLinks();
        self::assertNull($old->stepUp);
        self::assertNull($old->firstPassword);
        self::assertNull($old->links[0]->canStepUp);
        $new = $client->listMyProviderLinks();
        self::assertSame(['provider', 'reset_mail', true], [$new->stepUp, $new->firstPassword, $new->links[0]->canStepUp]);
        $later = $client->listMyProviderLinks();
        self::assertSame(['a_method', 'a_route', false], [$later->stepUp, $later->firstPassword, $later->links[0]->canStepUp]);
    }

    /** @return array<string, \Closure(AxiamClient): mixed> */
    private static function operations(): array
    {
        return [
            'startProviderLinkStepUp' => static fn (AxiamClient $c) => $c->startProviderLinkStepUp(self::LINK_ID, 'https://a/cb'),
            'completeProviderLinkStepUp' => static fn (AxiamClient $c) => $c->completeProviderLinkStepUp('s', self::CODE),
            'startProviderLinkWithProof' => static fn (AxiamClient $c) => $c->startProviderLinkWithProof(self::CONFIG_ID, 'https://a/cb', LinkProof::password(self::PASSWORD)),
            'unlinkProviderWithProof' => static fn (AxiamClient $c) => $c->unlinkProviderWithProof(self::LINK_ID, LinkProof::stepUpToken(self::TOKEN)),
            'getProviderLinkOffer' => static fn (AxiamClient $c) => $c->getProviderLinkOffer(self::OFFER),
            'declineProviderLinkOffer' => static fn (AxiamClient $c) => $c->declineProviderLinkOffer(self::OFFER),
            'acceptProviderLinkOffer' => static fn (AxiamClient $c) => $c->acceptProviderLinkOffer(self::OFFER, LinkProof::password(self::PASSWORD)),
        ];
    }

    /** @return iterable<string, array{string, int, array<string,string>, class-string<\Throwable>}> */
    public static function refusals(): iterable
    {
        $cases = [
            '400' => [400, ['error' => 'validation_error', 'message' => 'bad'], NetworkError::class],
            '401' => [401, ['error' => 'authentication_failed', 'message' => 'no'], AuthError::class],
            'offer gone' => [401, ['error' => 'x', 'message' => 'gone', 'reason_code' => 'link_offer_invalid'], AuthError::class],
            'step-up required' => [403, ['error' => 'step_up_required', 'message' => 'Confirm.'], AuthzError::class],
            'password required' => [403, ['error' => 'step_up_required', 'message' => 'm', 'reason_code' => 'current_password'], AuthzError::class],
            'cannot prove' => [403, ['error' => 'step_up_unavailable', 'message' => 'm', 'reason_code' => 'provider_cannot_prove_sign_in'], AuthzError::class],
            'time missing' => [403, ['error' => 'step_up_unavailable', 'message' => 'm', 'reason_code' => 'sign_in_time_missing'], AuthzError::class],
            'too old' => [403, ['error' => 'step_up_unavailable', 'message' => 'm', 'reason_code' => 'sign_in_too_old'], AuthzError::class],
            '404' => [404, ['error' => 'not_found', 'message' => 'no'], AuthzError::class],
            'another account' => [409, ['error' => 'conflict', 'message' => 'm', 'reason_code' => 'signed_in_to_another_account'], AuthzError::class],
        ];
        foreach (array_keys(self::operations()) as $operation) {
            foreach ($cases as $label => [$status, $body, $type]) {
                yield "{$operation}, {$label}" => [$operation, $status, $body, $type];
            }
        }
    }

    /**
     * @dataProvider refusals
     *
     * @param array<string,string>     $body
     * @param class-string<\Throwable> $type
     */
    public function testARefusalIsRaisedOnceAndNamesItsReason(string $operation, int $status, array $body, string $type): void
    {
        // A second queued answer would be taken by a refresh or a replay.
        $client = $this->signedIn(self::json($body, $status), self::json([]));

        try {
            self::operations()[$operation]($client);
            self::fail('the call must throw');
        } catch (\Throwable $error) {
            self::assertInstanceOf($type, $error);
            self::assertCount(1, $this->history);
            if ($error instanceof AuthError || $error instanceof AuthzError) {
                self::assertSame($body['error'], $error->getErrorCode());
                self::assertSame($body['reason_code'] ?? null, $error->getReasonCode());
                self::assertSame($body['message'], $error->getServerMessage());
            }
            $rendered = $error->getMessage() . print_r($error, true) . $error->getTraceAsString();
            foreach ([self::PASSWORD, self::TOKEN, self::CODE, self::OFFER] as $secret) {
                self::assertStringNotContainsString($secret, $rendered);
            }
        }
    }

    /** §38.5 test 11. */
    public function testAnAccountWhoseLinksAProviderManages(): void
    {
        $refusal = ['error' => 'step_up_unavailable', 'message' => 'm', 'reason_code' => 'managed_by_provider'];
        $client = $this->signedIn(
            self::json(['links' => [], 'providers' => []]),
            self::json(['links' => [], 'providers' => [], 'managed' => true]),
            self::json($refusal, 403),
            self::json($refusal, 403),
            self::json($refusal, 403),
            self::start(),
        );
        self::assertFalse($client->listMyProviderLinks()->managed);
        self::assertTrue($client->listMyProviderLinks()->managed);

        foreach (['startProviderLinkWithProof', 'unlinkProviderWithProof', 'acceptProviderLinkOffer'] as $operation) {
            $before = \count($this->history);
            try {
                self::operations()[$operation]($client);
                self::fail('the call must throw');
            } catch (AuthzError $error) {
                self::assertSame('managed_by_provider', $error->getReasonCode(), $operation);
                self::assertSame('m', $error->getServerMessage());
            }
            self::assertCount($before + 1, $this->history);
        }

        // Nothing is refused locally: an administrator's invitation still works.
        $before = \count($this->history);
        $client->startProviderLink(self::CONFIG_ID, 'https://app.test/cb', self::PASSWORD, 'invitation');
        self::assertCount($before + 1, $this->history);
    }

    /** @return iterable<string, array{\Closure(AxiamClient): mixed}> */
    public static function signIns(): iterable
    {
        yield 'ssoComplete' => [static fn (AxiamClient $c) => $c->ssoComplete('s', 'c')];
        yield 'ssoCompleteOauth2' => [static fn (AxiamClient $c) => $c->ssoCompleteOauth2('s', 'c')];
        yield 'ssoCompleteHandoff' => [static fn (AxiamClient $c) => $c->ssoCompleteHandoff('c')];
    }

    /**
     * @dataProvider signIns
     *
     * @param \Closure(AxiamClient): mixed $signIn
     */
    public function testARefusedSignInCarriesTheLinkOffer(\Closure $signIn): void
    {
        $body = ['error' => 'conflict', 'message' => 'An account exists.', 'link_offer' => self::OFFER];
        $client = $this->client(self::json($body, 409), self::json(array_diff_key($body, ['link_offer' => 1]), 409));

        foreach ([self::OFFER, null] as $expected) {
            try {
                $signIn($client);
                self::fail('the sign-in must be refused');
            } catch (AuthzError $error) {
                self::assertSame($expected, $error->getLinkOffer()?->reveal());
                self::assertSame('An account exists.', $error->getServerMessage());
                self::assertStringNotContainsString(self::OFFER, $error->getMessage() . print_r($error, true));
            }
        }
        self::assertCount(2, $this->history);
    }

    public function testTheBindingCookieSurvivesTheSignInBetween(): void
    {
        $client = $this->client(
            new Response(200, ['Set-Cookie' => self::BINDING], (string) json_encode([
                'authorize_url' => 'https://idp.example/a', 'state' => 's', 'expires_in_secs' => 60,
            ])),
            self::json(['error' => 'conflict', 'message' => 'm', 'link_offer' => self::OFFER], 409),
            self::json(self::described()),
            self::loginResponse(),
            self::result(),
            new Response(204),
        );

        $client->ssoStart(federationConfigId: self::CONFIG_ID, redirectUri: 'https://a/cb');
        try {
            $client->ssoComplete('s', 'c');
            self::fail('the sign-in must be refused');
        } catch (AuthzError $error) {
            $offer = $error->getLinkOffer();
        }
        self::assertNotNull($offer);
        $client->getProviderLinkOffer($offer);
        $client->login('ann@example.com', 'pw');
        $client->acceptProviderLinkOffer($offer);
        $client->declineProviderLinkOffer($offer);

        foreach ([2, 4, 5] as $index) {
            self::assertStringContainsString('__Host-axiam_fed_bind=bind-1', $this->history[$index]['request']->getHeaderLine('Cookie'));
        }
        self::assertStringContainsString('axiam_access=t0ken', $this->history[4]['request']->getHeaderLine('Cookie'));
        self::assertSame('csrf-1', $this->history[4]['request']->getHeaderLine('X-CSRF-Token'));
    }
}
