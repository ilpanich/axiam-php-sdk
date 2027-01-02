<?php

declare(strict_types=1);

namespace Axiam\Sdk\Core;

/**
 * A change to the caller's own account needs a proof of a second factor (CONTRACT.md §2,
 * contract 1.77): `403` with `error` `step_up_required` and `reason_code` `second_factor`.
 *
 * The caller stays signed in. Ask the person for a proof and repeat the operation with an
 * {@see \Axiam\Sdk\Account\FactorProof} **and** the password or step-up token: the refusal
 * came before either was checked or spent.
 */
final class SecondFactorRequired extends AuthzError
{
}
