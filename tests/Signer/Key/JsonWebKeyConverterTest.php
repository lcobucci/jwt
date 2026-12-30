<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Tests\Signer\Key;

use Lcobucci\JWT\Encoding\CannotDecodeContent;
use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Ecdsa;
use Lcobucci\JWT\Signer\Eddsa;
use Lcobucci\JWT\Signer\InvalidKeyProvided;
use Lcobucci\JWT\Signer\Key;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Key\JsonWebKeyConverter;
use Lcobucci\JWT\Signer\OpenSSL;
use Lcobucci\JWT\Signer\Rsa;
use Lcobucci\JWT\SodiumBase64Polyfill;
use Lcobucci\JWT\Tests\Keys;
use PHPUnit\Framework\Attributes as PHPUnit;
use PHPUnit\Framework\TestCase;

use function array_diff_key;
use function assert;
use function explode;
use function is_array;
use function openssl_pkey_get_details;
use function openssl_pkey_get_public;
use function str_pad;
use function str_repeat;

use const STR_PAD_LEFT;

#[PHPUnit\CoversClass(InMemory::class)]
#[PHPUnit\CoversClass(InvalidKeyProvided::class)]
#[PHPUnit\CoversClass(JsonWebKeyConverter::class)]
#[PHPUnit\UsesClass(CannotDecodeContent::class)]
#[PHPUnit\UsesClass(Ecdsa::class)]
#[PHPUnit\UsesClass(Ecdsa\MultibyteStringConverter::class)]
#[PHPUnit\UsesClass(Ecdsa\Sha256::class)]
#[PHPUnit\UsesClass(Ecdsa\Sha512::class)]
#[PHPUnit\UsesClass(Eddsa::class)]
#[PHPUnit\UsesClass(OpenSSL::class)]
#[PHPUnit\UsesClass(Rsa::class)]
#[PHPUnit\UsesClass(Rsa\Sha256::class)]
#[PHPUnit\UsesClass(SodiumBase64Polyfill::class)]
final class JsonWebKeyConverterTest extends TestCase
{
    use Keys;

    private const array EC_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
        'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
    ];

    /**
     * @param array<string, string> $jwk
     * @param non-empty-string      $token
     */
    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('publishedTokens')]
    public function convertedKeysShouldVerifyPublishedTokens(Signer $signer, array $jwk, string $token): void
    {
        [$headers, $claims, $signature] = explode('.', $token);

        $key       = InMemory::jsonWebKey($jwk);
        $signature = SodiumBase64Polyfill::base642bin(
            $signature,
            SodiumBase64Polyfill::SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING,
        );

        assert($signature !== '');

        self::assertTrue($signer->verify($signature, $headers . '.' . $claims, $key));
        self::assertFalse($signer->verify($signature, $headers . '.' . $claims . 'a', $key));
        self::assertSame('', $key->passphrase());
    }

    /** @return iterable<string, array{Signer, array<string, string>, non-empty-string}> */
    public static function publishedTokens(): iterable
    {
        yield 'RFC 7515, appendix A.2' => [
            new Rsa\Sha256(),
            [
                'kty' => 'RSA',
                'n' => 'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-'
                    . 'Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-'
                    . 'pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-'
                    . 'bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQ'
                    . 'Y4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-'
                    . 'DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ',
                'e' => 'AQAB',
            ],
            'eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh'
                . '0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB'
                . '__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-'
                . '0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLg'
                . 'rnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO'
                . '--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6L'
                . 'bgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw',
        ];

        yield 'RFC 7515, appendix A.3' => [
            new Ecdsa\Sha256(),
            [
                'kty' => 'EC',
                'crv' => 'P-256',
                'x' => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
                'y' => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
            ],
            'eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh'
                . '0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6'
                . '-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q',
        ];

        yield 'RFC 7515, appendix A.4' => [
            new Ecdsa\Sha512(),
            [
                'kty' => 'EC',
                'crv' => 'P-521',
                'x' => 'AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9'
                    . 'tsz4qUxcWceqwQGk',
                'y' => 'ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-'
                    . 'x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2',
            ],
            'eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA.AdwMgeerwtHoh-'
                . 'l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7X'
                . 'dtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW'
                . '9ERBXukOXolLzeO_Jn',
        ];

        yield 'RFC 8037, appendix A.4' => [
            new Eddsa(),
            [
                'kty' => 'OKP',
                'crv' => 'Ed25519',
                'x' => '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
            ],
            'eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0J'
                . 'zlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg',
        ];
    }

    #[PHPUnit\Test]
    public function rsaKeysShouldBeConvertedToTheSameContentsAsOpenssl(): void
    {
        foreach (['public', 'encrypted-public', 'public_short'] as $name) {
            $details = self::details(static::$rsaKeys[$name]);

            self::assertSame(
                $details['key'],
                self::rsaKey($details['rsa']['n'], $details['rsa']['e'])->contents(),
            );
        }
    }

    #[PHPUnit\Test]
    #[PHPUnit\TestWith(['public1', 'P-256', 32])]
    #[PHPUnit\TestWith(['public2', 'P-256', 32])]
    #[PHPUnit\TestWith(['public_ec384', 'P-384', 48])]
    #[PHPUnit\TestWith(['public_ec512', 'P-521', 66])]
    #[PHPUnit\TestWith(['public2_ec512', 'P-521', 66])]
    #[PHPUnit\TestWith(['public_secp256k1', 'secp256k1', 32])]
    #[PHPUnit\TestWith(['public2_secp256k1', 'secp256k1', 32])]
    public function ecKeysShouldBeConvertedToTheSameContentsAsOpenssl(string $name, string $curve, int $size): void
    {
        $details = self::details(static::$ecdsaKeys[$name]);
        $key     = InMemory::jsonWebKey([
            'kty' => 'EC',
            'crv' => $curve,
            // OpenSSL doesn't include the leading zeros of the coordinates
            'x' => self::encode(str_pad($details['ec']['x'], $size, "\x00", STR_PAD_LEFT)),
            'y' => self::encode(str_pad($details['ec']['y'], $size, "\x00", STR_PAD_LEFT)),
        ]);

        self::assertSame($details['key'], $key->contents());
    }

    #[PHPUnit\Test]
    public function ed25519KeysShouldBeConvertedToRawBytes(): void
    {
        $contents = static::$eddsaKeys['public1']->contents();
        $key      = InMemory::jsonWebKey(['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::encode($contents)]);

        self::assertSame($contents, $key->contents());
    }

    /**
     * The length of DER-encoded values takes more bytes as they get bigger, and the first bit of integers is their sign
     *
     * @param positive-int $size
     */
    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('integerSizes')]
    public function rsaIntegersOfAnySizeShouldBeReadableByOpenssl(int $size, string $firstByte): void
    {
        $modulus = $firstByte . str_repeat("\xab", $size - 1);
        $details = self::details(self::rsaKey($modulus, "\x01\x00\x01"));

        self::assertSame($modulus, $details['rsa']['n']);
        self::assertSame("\x01\x00\x01", $details['rsa']['e']);
        self::assertSame($details['key'], self::rsaKey($modulus, "\x01\x00\x01")->contents());
    }

    /** @return iterable<string, array{positive-int, non-empty-string}> */
    public static function integerSizes(): iterable
    {
        foreach ([64, 100, 126, 127, 128, 129, 254, 255, 256, 257, 512, 1024] as $size) {
            yield $size . ' bytes, first bit not set' => [$size, "\x7f"];
            yield $size . ' bytes, first bit set' => [$size, "\x80"];
        }
    }

    #[PHPUnit\Test]
    public function leadingZerosOfRsaIntegersShouldBeIgnored(): void
    {
        $modulus = str_repeat("\xab", 256);

        self::assertSame(
            self::rsaKey($modulus, "\x03")->contents(),
            self::rsaKey("\x00\x00" . $modulus, "\x00\x03")->contents(),
        );
    }

    #[PHPUnit\Test]
    public function rsaExponentWithOnlyTheFirstBitSetShouldBeReadableByOpenssl(): void
    {
        $key     = self::rsaKey(str_repeat("\xab", 256), "\x80");
        $details = self::details($key);

        self::assertSame("\x80", $details['rsa']['e']);
        self::assertSame($details['key'], $key->contents());
    }

    #[PHPUnit\Test]
    public function otherMembersShouldBeIgnored(): void
    {
        $jwk = self::EC_JWK + [
            'd' => 'jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI',
            'kid' => 'testing',
            'key_ops' => ['sign', 'verify'],
        ];

        self::assertSame(
            InMemory::jsonWebKey(self::EC_JWK)->contents(),
            InMemory::jsonWebKey($jwk)->contents(),
        );
    }

    #[PHPUnit\Test]
    public function pointsOutsideOfTheCurveShouldBeRejectedWhenVerifying(): void
    {
        $key = InMemory::jsonWebKey(['y' => self::EC_JWK['x']] + self::EC_JWK);

        $this->expectException(InvalidKeyProvided::class);
        $this->expectExceptionMessageIsOrContains('It was not possible to parse your key');

        (new Ecdsa\Sha256())->verify(str_repeat('a', 64), 'testing', $key);
    }

    #[PHPUnit\Test]
    public function convertedKeysShouldNotBeUsedToSign(): void
    {
        $this->expectException(InvalidKeyProvided::class);
        $this->expectExceptionMessageIsOrContains('It was not possible to parse your key');

        (new Ecdsa\Sha256())->sign('testing', InMemory::jsonWebKey(self::EC_JWK));
    }

    #[PHPUnit\Test]
    public function exceptionShouldBeRaisedWhenInvalidBase64CharsAreUsed(): void
    {
        $this->expectException(CannotDecodeContent::class);

        InMemory::jsonWebKey(['x' => 'ááá'] + self::EC_JWK);
    }

    /** @param array<mixed> $jwk */
    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('invalidKeys')]
    public function exceptionShouldBeRaisedWhenKeyIsInvalid(array $jwk, string $reason): void
    {
        $this->expectExceptionObject(
            new InvalidKeyProvided('The JSON Web Key provided cannot be used: ' . $reason),
        );

        InMemory::jsonWebKey($jwk);
    }

    /** @return iterable<string, array{array<mixed>, non-empty-string}> */
    public static function invalidKeys(): iterable
    {
        $rsa     = ['kty' => 'RSA', 'n' => self::encode(str_repeat("\xab", 256)), 'e' => 'AQAB'];
        $ed25519 = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => self::encode(str_repeat('a', 32))];

        yield 'empty' => [[], '"kty" must be a non-empty string'];
        yield 'invalid type' => [['kty' => 1], '"kty" must be a non-empty string'];
        yield 'symmetric' => [['kty' => 'oct', 'k' => 'dGVzdGluZw'], 'type "oct" is not supported'];

        yield 'RSA without modulus' => [array_diff_key($rsa, ['n' => 1]), '"n" must be a non-empty string'];
        yield 'RSA without exponent' => [array_diff_key($rsa, ['e' => 1]), '"e" must be a non-empty string'];
        yield 'RSA with empty exponent' => [['e' => ''] + $rsa, '"e" must be a non-empty string'];
        yield 'RSA with invalid exponent' => [['e' => 65537] + $rsa, '"e" must be a non-empty string'];

        yield 'EC without curve' => [array_diff_key(self::EC_JWK, ['crv' => 1]), '"crv" must be a non-empty string'];
        yield 'EC with unknown curve' => [['crv' => 'P-192'] + self::EC_JWK, 'curve "P-192" is not supported'];
        yield 'EC without X' => [array_diff_key(self::EC_JWK, ['x' => 1]), '"x" must be a non-empty string'];
        yield 'EC without Y' => [array_diff_key(self::EC_JWK, ['y' => 1]), '"y" must be a non-empty string'];

        yield 'EC with short X' => [
            [
                'x' => self::encode(str_repeat('a', 31)),
            ] + self::EC_JWK,
            '"x" must have 32 bytes, 31 bytes provided',
        ];

        yield 'EC with long Y' => [
            [
                'y' => self::encode(str_repeat('a', 33)),
            ] + self::EC_JWK,
            '"y" must have 32 bytes, 33 bytes provided',
        ];

        yield 'OKP with other curve' => [['crv' => 'Ed448'] + $ed25519, 'curve "Ed448" is not supported'];
        yield 'OKP without X' => [array_diff_key($ed25519, ['x' => 1]), '"x" must be a non-empty string'];

        yield 'OKP with short X' => [
            [
                'x' => self::encode(str_repeat('a', 31)),
            ] + $ed25519,
            '"x" must have 32 bytes, 31 bytes provided',
        ];
    }

    private static function rsaKey(string $modulus, string $exponent): InMemory
    {
        return InMemory::jsonWebKey(
            ['kty' => 'RSA', 'n' => self::encode($modulus), 'e' => self::encode($exponent)],
        );
    }

    private static function encode(string $value): string
    {
        return SodiumBase64Polyfill::bin2base64(
            $value,
            SodiumBase64Polyfill::SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING,
        );
    }

    /** @return array{key: string, rsa: array{n: string, e: string}, ec: array{x: string, y: string}} */
    private static function details(Key $key): array
    {
        $publicKey = openssl_pkey_get_public($key->contents());
        assert($publicKey !== false);

        $details = openssl_pkey_get_details($publicKey);
        assert(is_array($details));

        return $details; // @phpstan-ignore return.type
    }
}
