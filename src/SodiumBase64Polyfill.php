<?php
declare(strict_types=1);

namespace Lcobucci\JWT;

use Lcobucci\JWT\Encoding\CannotDecodeContent;
use SodiumException;

use function base64_encode;
use function chr;
use function function_exists;
use function intdiv;
use function ord;
use function rtrim;
use function sodium_base642bin;
use function sodium_bin2base64;
use function strlen;
use function strtr;

/** @internal */
final readonly class SodiumBase64Polyfill
{
    public const int SODIUM_BASE64_VARIANT_ORIGINAL            = 1;
    public const int SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING = 3;
    public const int SODIUM_BASE64_VARIANT_URLSAFE             = 5;
    public const int SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING  = 7;

    /** @return ($decoded is non-empty-string ? non-empty-string : string) */
    public static function bin2base64(string $decoded, int $variant): string
    {
        if (! function_exists('sodium_bin2base64')) {
            return self::bin2base64Fallback($decoded, $variant); // @codeCoverageIgnore
        }

        return sodium_bin2base64($decoded, $variant);
    }

    /** @return ($decoded is non-empty-string ? non-empty-string : string) */
    public static function bin2base64Fallback(string $decoded, int $variant): string
    {
        $encoded = base64_encode($decoded);

        if (
            $variant === self::SODIUM_BASE64_VARIANT_URLSAFE
            || $variant === self::SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING
        ) {
            $encoded = strtr($encoded, '+/', '-_');
        }

        if (
            $variant === self::SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING
            || $variant === self::SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING
        ) {
            $encoded = rtrim($encoded, '=');
        }

        return $encoded;
    }

    /**
     * @return ($encoded is non-empty-string ? non-empty-string : string)
     *
     * @throws CannotDecodeContent
     */
    public static function base642bin(string $encoded, int $variant): string
    {
        if (! function_exists('sodium_base642bin')) {
            return self::base642binFallback($encoded, $variant); // @codeCoverageIgnore
        }

        try {
            return sodium_base642bin($encoded, $variant, '');
        } catch (SodiumException) {
            throw CannotDecodeContent::invalidBase64String();
        }
    }

    /**
     * @return ($encoded is non-empty-string ? non-empty-string : string)
     *
     * @throws CannotDecodeContent
     */
    public static function base642binFallback(string $encoded, int $variant): string
    {
        $urlSafe   = $variant === self::SODIUM_BASE64_VARIANT_URLSAFE
            || $variant === self::SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING;
        $noPadding = $variant === self::SODIUM_BASE64_VARIANT_ORIGINAL_NO_PADDING
            || $variant === self::SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING;

        $decoded  = '';
        $length   = strlen($encoded);
        $position = 0;
        $bits     = 0;
        $bitCount = 0;

        while ($position < $length) {
            $value = self::base64CharToByte($encoded[$position], $urlSafe);

            if ($value === null) {
                break;
            }

            $bits      = (($bits << 6) | $value) & 0xFFF;
            $bitCount += 6;

            if ($bitCount >= 8) {
                $bitCount -= 8;
                $decoded  .= chr(($bits >> $bitCount) & 0xFF);
            }

            $position++;
        }

        // The bits left over after the last full octet must be zero, otherwise the
        // content is not a canonical base64 string.
        $remainingBits = (1 << $bitCount) - 1;

        if ($bitCount > 4 || ($bits & $remainingBits) !== 0) {
            throw CannotDecodeContent::invalidBase64String();
        }

        if (! $noPadding) {
            $padding = intdiv($bitCount, 2);

            while ($padding > 0) {
                if ($position >= $length || $encoded[$position] !== '=') {
                    throw CannotDecodeContent::invalidBase64String();
                }

                $padding--;
                $position++;
            }
        }

        if ($position !== $length) {
            throw CannotDecodeContent::invalidBase64String();
        }

        return $decoded;
    }

    private static function base64CharToByte(string $char, bool $urlSafe): ?int
    {
        return match (true) {
            $char >= 'A' && $char <= 'Z' => ord($char) - ord('A'),
            $char >= 'a' && $char <= 'z' => ord($char) - ord('a') + 26,
            $char >= '0' && $char <= '9' => ord($char) - ord('0') + 52,
            $urlSafe && $char === '-' => 62,
            $urlSafe && $char === '_' => 63,
            ! $urlSafe && $char === '+' => 62,
            ! $urlSafe && $char === '/' => 63,
            default => null,
        };
    }
}
