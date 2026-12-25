<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Signer\Key;

use Lcobucci\JWT\Encoding\CannotDecodeContent;
use Lcobucci\JWT\Signer\InvalidKeyProvided;
use Lcobucci\JWT\SodiumBase64Polyfill;
use SensitiveParameter;

use function base64_encode;
use function chr;
use function chunk_split;
use function hex2bin;
use function is_string;
use function ltrim;
use function pack;
use function strlen;

use const SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES;

/**
 * Converts public JSON Web Keys to the contents that signers expect: PEM for OpenSSL and raw bytes for Sodium
 *
 * @internal
 */
final readonly class JsonWebKeyConverter
{
    /** Coordinate size (in bytes) and everything that comes before the coordinates in a DER-encoded public key */
    private const array EC_CURVES = [
        'P-256'     => [32, '3059301306072a8648ce3d020106082a8648ce3d03010703420004'],
        'P-384'     => [48, '3076301006072a8648ce3d020106052b8104002203620004'],
        'P-521'     => [66, '30819b301006072a8648ce3d020106052b810400230381860004'],
        'secp256k1' => [32, '3056301006072a8648ce3d020106052b8104000a03420004'],
    ];

    private const string RSA_ALGORITHM = '300d06092a864886f70d0101010500';

    private const string ASN1_INTEGER    = "\x02";
    private const string ASN1_BIT_STRING = "\x03";
    private const string ASN1_SEQUENCE   = "\x30";

    /**
     * @param array<mixed> $jwk
     *
     * @return non-empty-string
     *
     * @throws CannotDecodeContent
     * @throws InvalidKeyProvided
     */
    public static function toKeyContents(
        #[SensitiveParameter]
        array $jwk,
    ): string {
        $type = self::member($jwk, 'kty');

        return match ($type) {
            'RSA' => self::convertRsa($jwk),
            'EC' => self::convertEc($jwk),
            'OKP' => self::convertOkp($jwk),
            default => throw InvalidKeyProvided::invalidJsonWebKey('type "' . $type . '" is not supported'),
        };
    }

    /**
     * @param array<mixed> $jwk
     *
     * @return non-empty-string
     */
    private static function convertRsa(
        #[SensitiveParameter]
        array $jwk,
    ): string {
        $publicKey = self::asn1(
            self::ASN1_SEQUENCE,
            self::asn1Integer(self::decodedMember($jwk, 'n'))
            . self::asn1Integer(self::decodedMember($jwk, 'e')),
        );

        return self::pem(
            self::asn1(
                self::ASN1_SEQUENCE,
                hex2bin(self::RSA_ALGORITHM) . self::asn1(self::ASN1_BIT_STRING, "\x00" . $publicKey),
            ),
        );
    }

    /**
     * @param array<mixed> $jwk
     *
     * @return non-empty-string
     */
    private static function convertEc(
        #[SensitiveParameter]
        array $jwk,
    ): string {
        $curve = self::member($jwk, 'crv');

        [$size, $prefix] = self::EC_CURVES[$curve] ?? throw InvalidKeyProvided::invalidJsonWebKey(
            'curve "' . $curve . '" is not supported',
        );

        return self::pem(
            hex2bin($prefix)
            . self::decodedMember($jwk, 'x', $size)
            . self::decodedMember($jwk, 'y', $size),
        );
    }

    /**
     * @param array<mixed> $jwk
     *
     * @return non-empty-string
     */
    private static function convertOkp(
        #[SensitiveParameter]
        array $jwk,
    ): string {
        $curve = self::member($jwk, 'crv');

        if ($curve !== 'Ed25519') {
            throw InvalidKeyProvided::invalidJsonWebKey('curve "' . $curve . '" is not supported');
        }

        return self::decodedMember($jwk, 'x', SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
    }

    /**
     * @param array<mixed> $jwk
     *
     * @return non-empty-string
     */
    private static function member(
        #[SensitiveParameter]
        array $jwk,
        string $name,
    ): string {
        $value = $jwk[$name] ?? null;

        if (! is_string($value) || $value === '') {
            throw InvalidKeyProvided::invalidJsonWebKey('"' . $name . '" must be a non-empty string');
        }

        return $value;
    }

    /**
     * @param array<mixed> $jwk
     *
     * @return non-empty-string
     */
    private static function decodedMember(
        #[SensitiveParameter]
        array $jwk,
        string $name,
        ?int $expectedSize = null,
    ): string {
        $value = SodiumBase64Polyfill::base642bin(
            self::member($jwk, $name),
            SodiumBase64Polyfill::SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING,
        );

        if ($expectedSize !== null && strlen($value) !== $expectedSize) {
            throw InvalidKeyProvided::invalidJsonWebKey(
                '"' . $name . '" must have ' . $expectedSize . ' bytes, ' . strlen($value) . ' bytes provided',
            );
        }

        return $value;
    }

    private static function asn1Integer(string $value): string
    {
        $value = ltrim($value, "\x00");

        // Integers are signed in ASN.1, a leading zero is needed when the first bit is set
        if ($value >= "\x80") {
            $value = "\x00" . $value;
        }

        return self::asn1(self::ASN1_INTEGER, $value);
    }

    private static function asn1(string $type, string $value): string
    {
        $length = strlen($value);

        if ($length < 128) {
            return $type . chr($length) . $value;
        }

        $lengthBytes = ltrim(pack('N', $length), "\x00");

        return $type . chr(0x80 | strlen($lengthBytes)) . $lengthBytes . $value;
    }

    /** @return non-empty-string */
    private static function pem(string $der): string
    {
        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($der), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }
}
