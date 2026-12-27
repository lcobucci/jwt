<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Tests;

use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Encoding\MicrosecondBasedDateConversion;
use Lcobucci\JWT\Encoding\UnifyAudience;
use Lcobucci\JWT\Signer\CannotSignPayload;
use Lcobucci\JWT\Signer\InvalidKeyProvided;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\MlDsa;
use Lcobucci\JWT\Signer\MlDsa44;
use Lcobucci\JWT\Signer\MlDsa65;
use Lcobucci\JWT\Signer\MlDsa87;
use Lcobucci\JWT\SodiumBase64Polyfill;
use Lcobucci\JWT\Token;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\Validator;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;
use ParagonIE\PQCrypto\Exception\PQCryptoCompatException;
use PHPUnit\Framework\Attributes as PHPUnit;
use PHPUnit\Framework\TestCase;
use Random\RandomException;

use function explode;
use function file_get_contents;
use function str_repeat;
use function strlen;
use function trim;

#[PHPUnit\CoversClass(MlDsa::class)]
#[PHPUnit\CoversClass(MlDsa44::class)]
#[PHPUnit\CoversClass(MlDsa65::class)]
#[PHPUnit\CoversClass(MlDsa87::class)]
#[PHPUnit\CoversClass(InvalidKeyProvided::class)]
#[PHPUnit\CoversClass(CannotSignPayload::class)]
#[PHPUnit\UsesClass(Configuration::class)]
#[PHPUnit\UsesClass(JoseEncoder::class)]
#[PHPUnit\UsesClass(ChainedFormatter::class)]
#[PHPUnit\UsesClass(MicrosecondBasedDateConversion::class)]
#[PHPUnit\UsesClass(UnifyAudience::class)]
#[PHPUnit\UsesClass(Token\Builder::class)]
#[PHPUnit\UsesClass(Token\Parser::class)]
#[PHPUnit\UsesClass(Token\Plain::class)]
#[PHPUnit\UsesClass(Token\DataSet::class)]
#[PHPUnit\UsesClass(Token\Signature::class)]
#[PHPUnit\UsesClass(InMemory::class)]
#[PHPUnit\UsesClass(SodiumBase64Polyfill::class)]
#[PHPUnit\UsesClass(Validator::class)]
#[PHPUnit\UsesClass(SignedWith::class)]
final class MlDsaTokenTest extends TestCase
{
    /** @return iterable<string, array{class-string<MlDsa>, positive-int}> */
    public static function algorithms(): iterable
    {
        yield 'ML-DSA-44' => [MlDsa44::class, 2420];
        yield 'ML-DSA-65' => [MlDsa65::class, 3309];
        yield 'ML-DSA-87' => [MlDsa87::class, 4627];
    }

    /**
     * @param class-string<MlDsa> $signerClass
     *
     * @throws MLDSAInternalException
     * @throws PQCryptoCompatException
     */
    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('algorithms')]
    public function canIssueAndValidateTokens(string $signerClass, int $signatureBytes): void
    {
        $signer    = new $signerClass();
        $algorithm = $this->dataName();
        self::assertSame($algorithm, $signer->algorithmId());

        $config = Configuration::forAsymmetricSigner(
            $signer,
            InMemory::plainText(str_repeat("\0", 32)),
            $this->rfcVerificationKey(),
        );

        $issued = $config->builder()->identifiedBy('123')->getToken($signer, $config->signingKey());
        $parsed = $config->parser()->parse($issued->toString());

        self::assertSame($algorithm, $parsed->headers()->get('alg'));
        self::assertSame($signatureBytes, strlen($issued->signature()->hash()));
        self::assertTrue($config->validator()->validate($parsed, new SignedWith($signer, $config->verificationKey())));
    }

    /**
     * @see https://www.rfc-editor.org/rfc/rfc9964#appendix-A.1
     *
     * @param class-string<MlDsa> $signerClass
     * @param positive-int        $signatureBytes
     *
     * @throws MLDSAInternalException
     * @throws PQCryptoCompatException
     */
    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('algorithms')]
    public function verifiesPublishedJwsExamples(string $signerClass, int $signatureBytes): void
    {
        $signer = new $signerClass();
        $key    = $this->rfcVerificationKey();
        $jws    = file_get_contents(__DIR__ . '/_keys/ml-dsa/' . $this->dataName() . '.jws');
        self::assertIsString($jws);

        [$header, $payload, $encodedSignature] = explode('.', trim($jws));

        $input     = $header . '.' . $payload;
        $signature = new JoseEncoder()->base64UrlDecode($encodedSignature);
        self::assertNotSame('', $signature);
        self::assertSame($signatureBytes, strlen($signature));

        self::assertTrue($signer->verify($signature, $input, $key));
        self::assertFalse($signer->verify($signature, $input . 'x', $key));

        self::assertFalse($signer->verify(str_repeat('a', $signatureBytes), $input, $key));

        $signature[0] = $signature[0] ^ "\x01";
        self::assertFalse($signer->verify($signature, $input, $key));
    }

    /**
     * @param class-string<MlDsa> $signerClass
     * @param int<2, max>         $signatureBytes
     */
    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('algorithms')]
    public function rejectsMalformedSignaturesBeforeLoadingTheKey(string $signerClass, int $signatureBytes): void
    {
        $signer = new $signerClass();
        $key    = InMemory::plainText('invalid');

        self::assertFalse($signer->verify(str_repeat('a', $signatureBytes - 1), 'testing', $key));
        self::assertFalse($signer->verify(str_repeat('a', $signatureBytes + 1), 'testing', $key));
    }

    #[PHPUnit\Test]
    public function signingRequiresASeedOfExactly32Bytes(): void
    {
        $this->expectException(InvalidKeyProvided::class);
        $this->expectExceptionMessageIsOrContains('different than 256 bits, 264 bits provided');

        new MlDsa44()->sign('testing', InMemory::plainText(str_repeat('a', 33)));
    }

    #[PHPUnit\Test]
    #[PHPUnit\TestWith([new RandomException()])]
    #[PHPUnit\TestWith([new MLDSAInternalException()])]
    public function reportsSigningFailuresAsCannotSignPayload(MLDSAInternalException|RandomException $error): void
    {
        $signer = new readonly class ($error) extends MlDsa {
            public function __construct(MLDSAInternalException|RandomException $error)
            {
                parent::__construct(
                    id: 'ML-DSA-44',
                    signingKeyBytes: 32,
                    verificationKeyBytes: 1312,
                    signatureBytes: 2420,
                    sign: static fn (): never => throw $error,
                    verify: Compat::mldsa44_verify(...),
                );
            }
        };

        try {
            $void = $signer->sign('testing', InMemory::plainText(str_repeat('a', 32)));
            self::fail('Signing should have failed');
        } catch (CannotSignPayload $failure) {
            self::assertSame('Unable to sign the payload using ML-DSA-44', $failure->getMessage());
            self::assertSame($error, $failure->getPrevious());
        }
    }

    /**
     * @throws MLDSAInternalException
     * @throws PQCryptoCompatException
     */
    #[PHPUnit\Test]
    public function verificationRejectsAKeyForADifferentParameterSet(): void
    {
        $key = Compat::mldsa87_seed_keypair(str_repeat('a', 32))['verificationKey']->bytes();
        self::assertNotSame('', $key);

        $this->expectException(InvalidKeyProvided::class);
        $this->expectExceptionMessageIsOrContains('different than 15616 bits, 20736 bits provided');

        new MlDsa65()->verify(str_repeat('a', 3309), 'testing', InMemory::plainText($key));
    }

    /**
     * @throws MLDSAInternalException
     * @throws PQCryptoCompatException
     */
    #[PHPUnit\Test]
    public function verificationFailsWithAnUnrelatedKeyOfTheCorrectSize(): void
    {
        $signer    = new MlDsa44();
        $signature = $signer->sign('testing', InMemory::plainText(str_repeat('a', 32)));
        $key       = Compat::mldsa44_seed_keypair(str_repeat('b', 32))['verificationKey']->bytes();
        self::assertNotSame('', $key);

        self::assertFalse($signer->verify($signature, 'testing', InMemory::plainText($key)));
    }

    /**
     * @throws MLDSAInternalException
     * @throws PQCryptoCompatException
     */
    private function rfcVerificationKey(): InMemory
    {
        // All three examples in RFC 9964 Appendix A.1 use an all-zero seed.
        $seed = str_repeat("\0", 32);
        $pair = match ($this->dataName()) {
            'ML-DSA-44' => Compat::mldsa44_seed_keypair($seed),
            'ML-DSA-65' => Compat::mldsa65_seed_keypair($seed),
            'ML-DSA-87' => Compat::mldsa87_seed_keypair($seed),
            default     => self::fail('Unknown ML-DSA test vector'),
        };

        $key = $pair['verificationKey']->bytes();
        self::assertNotSame('', $key);

        return InMemory::plainText($key);
    }
}
