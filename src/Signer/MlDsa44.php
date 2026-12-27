<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Signer;

use ParagonIE\PQCrypto\Compat;

final readonly class MlDsa44 extends MlDsa
{
    public function __construct()
    {
        parent::__construct(
            id: 'ML-DSA-44',
            signingKeyBytes: Compat::MLDSA44_SIGNINGKEY_BYTES,
            verificationKeyBytes: Compat::MLDSA44_VERIFYINGKEY_BYTES,
            signatureBytes: Compat::MLDSA44_SIGNATURE_BYTES,
            sign: Compat::mldsa44_sign(...),
            verify: Compat::mldsa44_verify(...),
        );
    }
}
