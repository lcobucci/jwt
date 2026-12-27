<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Signer;

use Closure;
use Lcobucci\JWT\Signer;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use ParagonIE\PQCrypto\SignatureInterface;
use Random\RandomException;

use function assert;
use function strlen;

abstract readonly class MlDsa implements Signer
{
    /**
     * @param non-empty-string                            $id
     * @param positive-int                                $signingKeyBytes
     * @param positive-int                                $verificationKeyBytes
     * @param positive-int                                $signatureBytes
     * @param Closure(string, string): SignatureInterface $sign
     * @param Closure(string, string, string): bool       $verify
     */
    protected function __construct(
        private string $id,
        private int $signingKeyBytes,
        private int $verificationKeyBytes,
        private int $signatureBytes,
        private Closure $sign,
        private Closure $verify,
    ) {
    }

    final public function algorithmId(): string
    {
        return $this->id;
    }

    /** @throws CannotSignPayload */
    final public function sign(string $payload, Key $key): string
    {
        $seed = $key->contents();
        $this->checkKeyLength($this->signingKeyBytes, strlen($seed));

        try {
            $signature = ($this->sign)($seed, $payload)->bytes();
            assert($signature !== '');

            return $signature;
        } catch (MLDSAInternalException | RandomException $error) {
            throw new CannotSignPayload('Unable to sign the payload using ' . $this->id, previous: $error);
        }
    }

    final public function verify(string $expected, string $payload, Key $key): bool
    {
        if (strlen($expected) !== $this->signatureBytes) {
            return false;
        }

        $publicKey = $key->contents();
        $this->checkKeyLength($this->verificationKeyBytes, strlen($publicKey));

        try {
            return ($this->verify)($publicKey, $expected, $payload);
        } catch (MLDSAInternalException) {
            // A signature of the correct length can still have a malformed encoding.
            return false;
        }
    }

    /**
     * @param positive-int $expected
     * @param positive-int $actual
     *
     * @throws InvalidKeyProvided
     */
    private function checkKeyLength(int $expected, int $actual): void
    {
        if ($actual !== $expected) {
            throw InvalidKeyProvided::incompatibleKeyLength($expected * 8, $actual * 8);
        }
    }
}
