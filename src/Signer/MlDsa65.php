<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Signer;

use ParagonIE\PQCrypto\Compat;

final readonly class MlDsa65 extends MlDsa
{
    public function __construct()
    {
        parent::__construct(
            id: 'ML-DSA-65',
            signingKeyBytes: Compat::MLDSA65_SIGNINGKEY_BYTES,
            verificationKeyBytes: Compat::MLDSA65_VERIFYINGKEY_BYTES,
            signatureBytes: Compat::MLDSA65_SIGNATURE_BYTES,
            sign: Compat::mldsa65_sign(...),
            verify: Compat::mldsa65_verify(...),
        );
    }
}
