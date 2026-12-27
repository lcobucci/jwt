<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Signer;

use ParagonIE\PQCrypto\Compat;

final readonly class MlDsa87 extends MlDsa
{
    public function __construct()
    {
        parent::__construct(
            id: 'ML-DSA-87',
            signingKeyBytes: Compat::MLDSA87_SIGNINGKEY_BYTES,
            verificationKeyBytes: Compat::MLDSA87_VERIFYINGKEY_BYTES,
            signatureBytes: Compat::MLDSA87_SIGNATURE_BYTES,
            sign: Compat::mldsa87_sign(...),
            verify: Compat::mldsa87_verify(...),
        );
    }
}
