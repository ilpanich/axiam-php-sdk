<?php

declare(strict_types=1);

namespace Axiam\Sdk\Tests\Contract175;

use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Symfony\AxiamAuthSubscriber;
use Axiam\Sdk\Symfony\AxiamVoter;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response as HttpResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\NullToken;
use Symfony\Component\Security\Core\Authorization\AccessDecisionManager;

/**
 * `access_control` is decided by the firewall, a `kernel.request` listener of priority 8. The
 * voter must see the signed-in user there, and the application's own login, which that same
 * listener handles, must still reach it.
 */
final class AccessControlTest extends TestCase
{
    private const RESOURCE = '55555555-5555-4555-8555-555555555555';
    private const TENANT = 'acme';

    private ?bool $granted = null;

    private bool $firewallReached = false;

    /** @return array{?HttpResponse, Request} what the kernel would answer, after the firewall */
    private function dispatch(Request $request, bool $firewallAnswers = false): array
    {
        $this->granted = null;
        $this->firewallReached = false;
        $client = new AxiamClient('https://api.test', self::TENANT, expectedAudience: 'app', transportHandler: function (RequestInterface $r) {
            $path = $r->getUri()->getPath();

            return Create::promiseFor(new Response(200, [], str_contains($path, 'jwks')
                ? (string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_jwks.json')
                : '{"allowed":true}'));
        });
        $requests = new RequestStack();
        $requests->push($request);
        $decisions = new AccessDecisionManager([new AxiamVoter($client, $requests)]);

        $dispatcher = new EventDispatcher();
        $dispatcher->addSubscriber(new AxiamAuthSubscriber($client, self::TENANT));
        $dispatcher->addListener(KernelEvents::REQUEST, function (RequestEvent $event) use ($decisions, $firewallAnswers): void {
            $this->firewallReached = true;
            if ($firewallAnswers) {
                $event->setResponse(new HttpResponse('logged in', 200));

                return;
            }
            $this->granted = $decisions->decide(new NullToken(), [self::RESOURCE . ':read']);
        }, 8);

        $event = new RequestEvent($this->createStub(HttpKernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
        $dispatcher->dispatch($event, KernelEvents::REQUEST);

        return [$event->getResponse(), $request];
    }

    private static function token(): string
    {
        $pair = json_decode((string) file_get_contents(__DIR__ . '/../Fixtures/ed25519_keypair.json'), true);
        $secret = (string) base64_decode(strtr($pair['secret_key_b64url'], '-_', '+/'), true);

        return \Firebase\JWT\JWT::encode(
            ['sub' => 'alice', 'tenant_id' => self::TENANT, 'aud' => 'app', 'iat' => time(), 'exp' => time() + 60],
            base64_encode($secret),
            'EdDSA',
            $pair['kid'],
            ['typ' => 'at+jwt'],
        );
    }

    public function testAccessControlSeesTheSignedInUser(): void
    {
        $request = Request::create('/admin');
        $request->headers->set('Authorization', 'Bearer ' . self::token());

        [$response] = $this->dispatch($request);

        self::assertTrue($this->granted);
        self::assertNull($response);
    }

    public function testARequestWithoutACredentialStillReachesTheApplicationsLogin(): void
    {
        [$response] = $this->dispatch(Request::create('/login', 'POST'), firewallAnswers: true);

        self::assertTrue($this->firewallReached);
        self::assertSame(200, $response?->getStatusCode());
    }

    public function testACookieWriteWithoutTheCsrfTokenHasNoUserForTheFirewall(): void
    {
        [$response, $request] = $this->dispatch(Request::create('/admin', 'POST', cookies: ['axiam_access' => self::token()]));

        self::assertFalse($this->granted);
        self::assertNull($request->attributes->get('axiam_user'));
        self::assertSame(403, $response?->getStatusCode());
    }

    public function testARequestWithoutACredentialIsStillRefused(): void
    {
        [$response] = $this->dispatch(Request::create('/admin'));

        self::assertFalse($this->granted);
        self::assertSame(401, $response?->getStatusCode());
    }
}
