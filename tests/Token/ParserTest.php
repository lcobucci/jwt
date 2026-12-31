<?php
declare(strict_types=1);

namespace Lcobucci\JWT\Tests\Token;

use DateTimeImmutable;
use Lcobucci\JWT\Decoder;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\SodiumBase64Polyfill;
use Lcobucci\JWT\Token\DataSet;
use Lcobucci\JWT\Token\InvalidTokenStructure;
use Lcobucci\JWT\Token\Parser;
use Lcobucci\JWT\Token\Plain;
use Lcobucci\JWT\Token\RegisteredClaims;
use Lcobucci\JWT\Token\Signature;
use Lcobucci\JWT\Token\UnsupportedHeaderFound;
use PHPUnit\Framework\Attributes as PHPUnit;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;

use function memory_get_peak_usage;
use function memory_get_usage;
use function memory_reset_peak_usage;
use function str_repeat;

#[PHPUnit\CoversClass(Parser::class)]
#[PHPUnit\CoversClass(InvalidTokenStructure::class)]
#[PHPUnit\CoversClass(UnsupportedHeaderFound::class)]
#[PHPUnit\UsesClass(Plain::class)]
#[PHPUnit\UsesClass(DataSet::class)]
#[PHPUnit\UsesClass(Signature::class)]
#[PHPUnit\UsesClass(JoseEncoder::class)]
#[PHPUnit\UsesClass(SodiumBase64Polyfill::class)]
final class ParserTest extends TestCase
{
    protected Decoder&MockObject $decoder;

    #[PHPUnit\Before]
    public function createDependencies(): void
    {
        $this->decoder = $this->createMock(Decoder::class);
    }

    private function createParser(): Parser
    {
        return new Parser($this->decoder);
    }

    private function parseWithAudience(string $audience): Plain
    {
        $encoder = new JoseEncoder();
        $jwt     = $encoder->base64UrlEncode('{"alg":"HS256"}') . '.'
            . $encoder->base64UrlEncode('{"aud":' . $audience . '}') . '.'
            . $encoder->base64UrlEncode('signature');
        $token   = (new Parser($encoder))->parse($jwt);
        self::assertInstanceOf(Plain::class, $token);

        return $token;
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenTokenDoesNotHaveThreeParts(): void
    {
        $this->decoder->expects($this->never())->method(self::anything());

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('The JWT string must have two dots');

        $parser->parse('.');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenTokenHasMoreThanThreeParts(): void
    {
        $this->decoder->expects($this->never())->method(self::anything());

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('The JWT string must have two dots');

        $parser->parse('a.b.c.d');
    }

    #[PHPUnit\Test]
    public function parseMustNotAllocateMemoryForEachExtraSeparator(): void
    {
        $this->decoder->expects($this->never())->method(self::anything());

        $parser = $this->createParser();
        $length = 1_000_000;
        $jwt    = str_repeat('.', $length);

        memory_reset_peak_usage();
        $initialUsage = memory_get_usage();

        try {
            $parser->parse($jwt);
            self::fail('The token should have been rejected');
        } catch (InvalidTokenStructure) {
            self::assertLessThan(4 * $length, memory_get_peak_usage() - $initialUsage);
        }
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenTokenDoesNotHaveHeaders(): void
    {
        $this->decoder->expects($this->never())->method(self::anything());

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('The JWT string is missing the Header part');

        $parser->parse('.b.c');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenTokenDoesNotHaveClaims(): void
    {
        $this->decoder->expects($this->never())->method(self::anything());

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('The JWT string is missing the Claim part');

        $parser->parse('a..c');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenTokenDoesNotHaveSignature(): void
    {
        $this->decoder->expects($this->never())->method(self::anything());

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('The JWT string is missing the Signature part');

        $parser->parse('a.b.');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenHeaderCannotBeDecoded(): void
    {
        $this->decoder
            ->expects($this->once())
            ->method('base64UrlDecode')
            ->with('a')
            ->willReturn('b');

        $this->decoder
            ->expects($this->once())
            ->method('jsonDecode')
            ->with('b')
            ->willThrowException(new RuntimeException('Nope'));

        $parser = $this->createParser();

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageIsOrContains('Nope');

        $parser->parse('a.b.c');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenDealingWithNonArrayHeaders(): void
    {
        $this->decoder->expects($this->once())
            ->method('jsonDecode')
                      ->willReturn('A very invalid header');

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('headers must be an array');

        $parser->parse('a.a.a');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenDealingWithHeadersThatHaveEmptyStringKeys(): void
    {
        $this->decoder->expects($this->once())
            ->method('jsonDecode')
            ->willReturn(['' => 'foo']);

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('headers must be an array');

        $parser->parse('a.a.a');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenDealingWithHeadersThatHaveIntegerKeys(): void
    {
        $this->decoder->expects($this->once())
            ->method('jsonDecode')
                      ->willReturn(['HS256']);

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('headers must be an array');

        $parser->parse('a.a.a');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenHeaderIsFromAnEncryptedToken(): void
    {
        $this->decoder->expects($this->once())
            ->method('jsonDecode')
            ->willReturn(['enc' => 'AAA']);

        $parser = $this->createParser();

        $this->expectException(UnsupportedHeaderFound::class);
        $this->expectExceptionMessageIsOrContains('Encryption is not supported yet');

        $parser->parse('a.a.a');
    }

    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('criticalHeaders')]
    public function parseMustRaiseExceptionWhenHeaderHasCriticalExtensions(mixed $critical): void
    {
        $this->decoder->expects($this->once())
            ->method('jsonDecode')
            ->willReturn(['typ' => 'JWT', 'crit' => $critical, 'urn:example:bound-to' => 'device-1']);

        $parser = $this->createParser();

        $this->expectException(UnsupportedHeaderFound::class);
        $this->expectExceptionMessageIsOrContains('Critical header extensions are not supported');

        $parser->parse('a.a.a');
    }

    /** @return iterable<string, array{mixed}> */
    public static function criticalHeaders(): iterable
    {
        yield 'unknown extension' => [['urn:example:bound-to']];
        yield 'extension absent from the header' => [['urn:example:missing']];
        yield 'empty list' => [[]];
        yield 'not a list' => ['urn:example:bound-to'];
        yield 'null' => [null];
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenDealingWithNonArrayClaims(): void
    {
        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnOnConsecutiveCalls(['typ' => 'JWT'], 'A very invalid claim set');

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('claims must be an array');

        $parser->parse('a.a.a');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenDealingWithClaimsThatHaveEmptyStringKeys(): void
    {
        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnOnConsecutiveCalls(['typ' => 'JWT'], ['' => 'foo']);

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('claims must be an array');

        $parser->parse('a.a.a');
    }

    #[PHPUnit\Test]
    public function parseMustRaiseExceptionWhenDealingWithClaimsThatHaveIntegerKeys(): void
    {
        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnOnConsecutiveCalls(['typ' => 'JWT'], ['a', 'b']);

        $parser = $this->createParser();

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('claims must be an array');

        $parser->parse('a.a.a');
    }

    #[PHPUnit\Test]
    public function parseMustReturnAnUnsecuredTokenWhenSignatureIsNotInformed(): void
    {
        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'none']],
                ['b_dec', [RegisteredClaims::AUDIENCE => 'test']],
            ]);

        $parser = $this->createParser();
        $token  = $parser->parse('a.b.c');

        self::assertInstanceOf(Plain::class, $token);

        $headers   = new DataSet(['typ' => 'JWT', 'alg' => 'none'], 'a');
        $claims    = new DataSet([RegisteredClaims::AUDIENCE => ['test']], 'b');
        $signature = new Signature('c_dec', 'c');

        self::assertEquals($headers, $token->headers());
        self::assertEquals($claims, $token->claims());
        self::assertEquals($signature, $token->signature());
    }

    #[PHPUnit\Test]
    public function parseMustConfigureTypeToJWTWhenItIsMissing(): void
    {
        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['alg' => 'none']],
                ['b_dec', [RegisteredClaims::AUDIENCE => 'test']],
            ]);

        $parser = $this->createParser();
        $token  = $parser->parse('a.b.c');

        self::assertInstanceOf(Plain::class, $token);

        $headers   = new DataSet(['typ' => 'JWT', 'alg' => 'none'], 'a');
        $claims    = new DataSet([RegisteredClaims::AUDIENCE => ['test']], 'b');
        $signature = new Signature('c_dec', 'c');

        self::assertEquals($headers, $token->headers());
        self::assertEquals($claims, $token->claims());
        self::assertEquals($signature, $token->signature());
    }

    #[PHPUnit\Test]
    public function parseMustNotChangeTypeWhenItIsConfigured(): void
    {
        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWS', 'alg' => 'none']],
                ['b_dec', [RegisteredClaims::AUDIENCE => 'test']],
            ]);

        $parser = $this->createParser();
        $token  = $parser->parse('a.b.c');

        self::assertInstanceOf(Plain::class, $token);

        $headers   = new DataSet(['typ' => 'JWS', 'alg' => 'none'], 'a');
        $claims    = new DataSet([RegisteredClaims::AUDIENCE => ['test']], 'b');
        $signature = new Signature('c_dec', 'c');

        self::assertEquals($headers, $token->headers());
        self::assertEquals($claims, $token->claims());
        self::assertEquals($signature, $token->signature());
    }

    #[PHPUnit\Test]
    public function parseShouldReplicateClaimValueOnHeaderWhenNeeded(): void
    {
        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'none', RegisteredClaims::AUDIENCE => 'test']],
                ['b_dec', [RegisteredClaims::AUDIENCE => 'test']],
            ]);

        $parser = $this->createParser();
        $token  = $parser->parse('a.b.c');

        self::assertInstanceOf(Plain::class, $token);

        $headers   = new DataSet(['typ' => 'JWT', 'alg' => 'none', RegisteredClaims::AUDIENCE => 'test'], 'a');
        $claims    = new DataSet([RegisteredClaims::AUDIENCE => ['test']], 'b');
        $signature = new Signature('c_dec', 'c');

        self::assertEquals($headers, $token->headers());
        self::assertEquals($claims, $token->claims());
        self::assertEquals($signature, $token->signature());
    }

    #[PHPUnit\Test]
    public function parseMustReturnANonSignedTokenWhenSignatureAlgorithmIsMissing(): void
    {
        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT']],
                ['b_dec', [RegisteredClaims::AUDIENCE => 'test']],
            ]);

        $parser = $this->createParser();
        $token  = $parser->parse('a.b.c');

        self::assertInstanceOf(Plain::class, $token);

        $headers   = new DataSet(['typ' => 'JWT'], 'a');
        $claims    = new DataSet([RegisteredClaims::AUDIENCE => ['test']], 'b');
        $signature = new Signature('c_dec', 'c');

        self::assertEquals($headers, $token->headers());
        self::assertEquals($claims, $token->claims());
        self::assertEquals($signature, $token->signature());
    }

    #[PHPUnit\Test]
    public function parseMustReturnANonSignedTokenWhenSignatureAlgorithmIsNone(): void
    {
        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'none']],
                ['b_dec', [RegisteredClaims::AUDIENCE => 'test']],
            ]);

        $parser = $this->createParser();
        $token  = $parser->parse('a.b.c');

        self::assertInstanceOf(Plain::class, $token);

        $headers   = new DataSet(['typ' => 'JWT', 'alg' => 'none'], 'a');
        $claims    = new DataSet([RegisteredClaims::AUDIENCE => ['test']], 'b');
        $signature = new Signature('c_dec', 'c');

        self::assertEquals($headers, $token->headers());
        self::assertEquals($claims, $token->claims());
        self::assertEquals($signature, $token->signature());
    }

    #[PHPUnit\Test]
    public function parseMustReturnASignedTokenWhenSignatureIsInformed(): void
    {
        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'HS256']],
                ['b_dec', [RegisteredClaims::AUDIENCE => 'test']],
            ]);

        $parser = $this->createParser();
        $token  = $parser->parse('a.b.c');

        self::assertInstanceOf(Plain::class, $token);

        $headers   = new DataSet(['typ' => 'JWT', 'alg' => 'HS256'], 'a');
        $claims    = new DataSet([RegisteredClaims::AUDIENCE => ['test']], 'b');
        $signature = new Signature('c_dec', 'c');

        self::assertEquals($headers, $token->headers());
        self::assertEquals($claims, $token->claims());
        self::assertEquals($signature, $token->signature());
    }

    /** @param string[] $expected */
    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('validAudiences')]
    public function parseMustNormalizeValidAudiences(string $audience, array $expected): void
    {
        $this->decoder->expects($this->never())->method(self::anything());

        $token = $this->parseWithAudience($audience);

        self::assertSame($expected, $token->claims()->get(RegisteredClaims::AUDIENCE));
    }

    /** @return iterable<string, array{string, string[]}> */
    public static function validAudiences(): iterable
    {
        yield 'string' => ['"api.example.com"', ['api.example.com']];
        yield 'list' => ['["api.example.com","other.example.com"]', ['api.example.com', 'other.example.com']];
    }

    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('invalidAudiences')]
    public function parseMustRejectInvalidAudiences(string $audience): void
    {
        $this->decoder->expects($this->never())->method(self::anything());
        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('The audience claim must be a string or an array of strings');

        $this->parseWithAudience($audience);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidAudiences(): iterable
    {
        yield 'object' => ['{"unexpected":"api.example.com"}'];
        yield 'null' => ['null'];
        yield 'integer' => ['10'];
        yield 'list containing an integer' => ['[10]'];
    }

    #[PHPUnit\Test]
    public function parseMustConvertDateClaimsToObjects(): void
    {
        $data = [
            RegisteredClaims::ISSUED_AT => 1486930663,
            RegisteredClaims::EXPIRATION_TIME => 1486930757.023055,
        ];

        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'HS256']],
                ['b_dec', $data],
            ]);

        $token = $this->createParser()->parse('a.b.c');
        self::assertInstanceOf(Plain::class, $token);

        $claims = $token->claims();

        self::assertEquals(
            DateTimeImmutable::createFromFormat('U', '1486930663'),
            $claims->get(RegisteredClaims::ISSUED_AT),
        );

        self::assertEquals(
            DateTimeImmutable::createFromFormat('U.u', '1486930757.023055'),
            $claims->get(RegisteredClaims::EXPIRATION_TIME),
        );
    }

    #[PHPUnit\Test]
    public function parseMustConvertStringDates(): void
    {
        $data = [RegisteredClaims::NOT_BEFORE => '1486930757.000000'];

        $this->decoder->expects($this->exactly(3))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
                ['c', 'c_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'HS256']],
                ['b_dec', $data],
            ]);

        $token = $this->createParser()->parse('a.b.c');
        self::assertInstanceOf(Plain::class, $token);

        $claims = $token->claims();

        self::assertEquals(
            DateTimeImmutable::createFromFormat('U.u', '1486930757.000000'),
            $claims->get(RegisteredClaims::NOT_BEFORE),
        );
    }

    #[PHPUnit\Test]
    public function parseShouldRaiseExceptionOnInvalidDate(): void
    {
        $data = [RegisteredClaims::ISSUED_AT => '14/10/2018 10:50:10.10 UTC'];

        $this->decoder->expects($this->exactly(2))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'HS256']],
                ['b_dec', $data],
            ]);

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains(
            'Value is not in the allowed date format: 14/10/2018 10:50:10.10 UTC',
        );
        $this->createParser()->parse('a.b.c');
    }

    #[PHPUnit\Test]
    public function parseShouldRaiseExceptionOnTimestampBeyondDateTimeImmutableRange(): void
    {
        $data = [RegisteredClaims::ISSUED_AT => -10000000000 ** 5];

        $this->decoder->expects($this->exactly(2))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'HS256']],
                ['b_dec', $data],
            ]);

        $this->expectException(InvalidTokenStructure::class);
        $this->createParser()->parse('a.b.c');
    }

    #[PHPUnit\Test]
    #[PHPUnit\DataProvider('nonNumericDateClaims')]
    public function parseShouldRaiseInvalidTokenStructureWhenDateClaimIsNotNumeric(mixed $value): void
    {
        $data = [RegisteredClaims::ISSUED_AT => $value];

        $this->decoder->expects($this->exactly(2))
            ->method('base64UrlDecode')
            ->willReturnMap([
                ['a', 'a_dec'],
                ['b', 'b_dec'],
            ]);

        $this->decoder->expects($this->exactly(2))
            ->method('jsonDecode')
            ->willReturnMap([
                ['a_dec', ['typ' => 'JWT', 'alg' => 'HS256']],
                ['b_dec', $data],
            ]);

        $this->expectException(InvalidTokenStructure::class);
        $this->expectExceptionMessageIsOrContains('Value is not in the allowed date format');

        $this->createParser()->parse('a.b.c');
    }

    /** @return iterable<string, array{mixed}> */
    public static function nonNumericDateClaims(): iterable
    {
        yield 'null' => [null];
        yield 'boolean true' => [true];
        yield 'boolean false' => [false];
        yield 'list' => [[2021, 10, 10]];
        yield 'associative array (JSON object)' => [['year' => 2021]];
    }
}
