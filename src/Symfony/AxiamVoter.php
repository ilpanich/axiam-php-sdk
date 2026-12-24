<?php

declare(strict_types=1);

namespace Axiam\Sdk\Symfony;

use Axiam\Sdk\Auth\IdentityClaims;
use Axiam\Sdk\AxiamClient;
use Axiam\Sdk\Management\ValidationError;

// D-01: the entire class definition is wrapped in a `class_exists` guard (mirrors the
// Laravel `AxiamServiceProvider`'s wrapper, defense-in-depth) so this file never fatals
// if `symfony/security-core` happens to be absent — a non-Symfony consumer of
// `axiam/axiam-sdk` never references this class by name, so PSR-4's lazy autoloading
// never even `require`s this file in that case.
if (class_exists(\Symfony\Component\Security\Core\Authorization\Voter\Voter::class)) {
    /**
     * Symfony authorization voter (D-02, CONTRACT.md §1/§10): asks AXIAM whether the request's
     * **signed-in user** (the `axiam_user` that {@see AxiamAuthSubscriber} set) may act on a
     * resource. With no user it denies without a call; it never asks about the application's
     * own account. That account makes the request, so its role must grant `authz:check_as`.
     * The server (default-deny, deny-override) is the authoritative decision-maker.
     *
     * It answers about that user only. Asked about another named user
     * (`isGrantedForUser()`, or a token that is not the current one and holds somebody else),
     * it denies without a call. A token's user is the request's own when its identifier is the
     * AXIAM user id or that of the current token's user.
     *
     * **Whose answer it is:** the identity in the AXIAM token of the request, not whoever the
     * application itself has signed in; the current Symfony token's user is taken to be that
     * identity. An application must not combine its own login of one person with the AXIAM
     * token of another: the answer would be the token holder's, given for the signed-in one.
     *
     * `supports()` matches any `resource:action`-shaped attribute. The part before the `:` is
     * the resource's UUID, as in
     * `is_granted('7d1f0c3a-9b2e-4f61-8a45-2c9d6e0b1a77:read')`; a name such as
     * `documents:read` is never granted. Symfony's own
     * `AccessDeniedException` (thrown by `denyAccessUnlessGranted()`/`#[IsGranted]` on a
     * denied vote) is what a real Symfony app turns into a 403 response via its
     * `AccessDeniedHandlerInterface` — this class only ever returns the boolean vote,
     * never builds an HTTP response itself.
     *
     * MUST be manually registered (Pitfall 5): tag this class `security.voter` in the
     * consuming app's own `config/services.yaml` — see `examples/symfony_app/`.
     *
     * @extends \Symfony\Component\Security\Core\Authorization\Voter\Voter<string, mixed>
     */
    final class AxiamVoter extends \Symfony\Component\Security\Core\Authorization\Voter\Voter
    {
        /**
         * @param AxiamClient $client The client the checks are made with.
         * @param \Symfony\Component\HttpFoundation\RequestStack|null $requests Where the
         *        signed-in user is read from. Required: {@see AxiamBundle} supplies it to a
         *        declared voter.
         * @param \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface|null $tokens
         *        Where the application's current token is read from, to tell the request's own
         *        Symfony user from another one. {@see AxiamBundle} supplies it to a declared
         *        voter. Without it, only a token with no user, or with a user whose identifier
         *        is the AXIAM user id, is answered.
         *
         * @throws ValidationError When `$requests` is null.
         */
        public function __construct(
            private readonly AxiamClient $client,
            private readonly ?\Symfony\Component\HttpFoundation\RequestStack $requests = null,
            private readonly ?\Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface $tokens = null,
        ) {
            if ($requests === null) {
                throw new ValidationError(
                    'AxiamVoter: no identity source, so there is no signed-in user to ask about; register '
                    . "AxiamBundle or set \$requests: '@request_stack'",
                );
            }
        }

        protected function supports(string $attribute, mixed $subject): bool
        {
            return str_contains($attribute, ':');
        }

        protected function voteOnAttribute(
            string $attribute,
            mixed $subject,
            \Symfony\Component\Security\Core\Authentication\Token\TokenInterface $token,
            ?\Symfony\Component\Security\Core\Authorization\Voter\Vote $vote = null,
        ): bool {
            [$resource, $action] = explode(':', $attribute, 2);

            // AxiamClient::checkAccess() takes (action, resource) (CONTRACT.md §1, SDK-Q09).
            // A UMA permission token is held to its own list first (§11.2 rule 12).
            $user = $this->requests?->getCurrentRequest()?->attributes->get('axiam_user');
            $userId = IdentityClaims::userId($user);

            return $userId !== null
                && $this->isAboutRequestUser($token, $userId)
                && IdentityClaims::permits((array) $user, $action, $resource)
                && $this->client->checkAccess($action, $resource, null, $userId);
        }

        /** Whether `$token` asks about the request's own user, whose AXIAM id is `$userId`. */
        private function isAboutRequestUser(
            \Symfony\Component\Security\Core\Authentication\Token\TokenInterface $token,
            string $userId,
        ): bool {
            $asked = $token->getUser();
            if ($asked === null) {
                return true; // nobody is named
            }
            $current = $this->tokens?->getToken();
            if ($token === $current) {
                return true;
            }
            $identifier = $asked->getUserIdentifier();

            return $identifier === $userId || $identifier === $current?->getUser()?->getUserIdentifier();
        }
    }
}
