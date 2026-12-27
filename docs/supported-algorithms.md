# Supported Algorithms

This library supports signing and verifying tokens with both symmetric and asymmetric algorithms.
Encryption is not yet supported.

Each algorithm will produce signature with different length.
If you have constraints regarding the length of the issued tokens, choose the algorithms that generate shorter output (`HS256`, `RS256`, `ES256`, and `BLAKE2B`).

## Symmetric algorithms

Symmetric algorithms perform signature creation and verification using the very same key/secret.
They're usually recommended for scenarios where these operations are handled by the very same component.

| Name      | Description        | Class                              | Key length req. |
|-----------|--------------------|------------------------------------|-----------------|
| `HS256`   | HMAC using SHA-256 | `\Lcobucci\JWT\Signer\Hmac\Sha256` | `>= 256 bits`   |
| `HS384`   | HMAC using SHA-384 | `\Lcobucci\JWT\Signer\Hmac\Sha384` | `>= 384 bits`   |
| `HS512`   | HMAC using SHA-512 | `\Lcobucci\JWT\Signer\Hmac\Sha512` | `>= 512 bits`   |
| `BLAKE2B` | Blake2b keyed Hash | `\Lcobucci\JWT\Signer\Blake2b`     | `>= 256 bits`   |

!!! Warning
    Although `BLAKE2B` is fantastic due to its performance, it's not [JWT standard] and won't necessarily be offered by other libraries.

## Asymmetric algorithms

Asymmetric algorithms perform signature creation with private/secret keys and verification with public keys.
They're usually recommended for scenarios where creation is handled by a component and verification by many others.

| Name     | Description                        | Class                                | Key length req. |
|----------|------------------------------------|--------------------------------------|-----------------|
| `ES256`  | ECDSA using P-256 and SHA-256      | `\Lcobucci\JWT\Signer\Ecdsa\Sha256`  | `== 256 bits`   |
| `ES384`  | ECDSA using P-384 and SHA-384      | `\Lcobucci\JWT\Signer\Ecdsa\Sha384`  | `== 384 bits`   |
| `ES512`  | ECDSA using P-521 and SHA-512      | `\Lcobucci\JWT\Signer\Ecdsa\Sha512`  | `== 521 bits`   |
| `RS256`  | RSASSA-PKCS1-v1_5 using SHA-256    | `\Lcobucci\JWT\Signer\Rsa\Sha256`    | `>= 2048 bits`  |
| `RS384`  | RSASSA-PKCS1-v1_5 using SHA-384    | `\Lcobucci\JWT\Signer\Rsa\Sha384`    | `>= 2048 bits`  |
| `RS512`  | RSASSA-PKCS1-v1_5 using SHA-512    | `\Lcobucci\JWT\Signer\Rsa\Sha512`    | `>= 2048 bits`  |
| `EdDSA`  | EdDSA signature algorithms         | `\Lcobucci\JWT\Signer\Eddsa`         | `>= 256 bits`   |
| `ES256K` | ECDSA using secp256k1 and SHA-256  | `\Lcobucci\JWT\Signer\Ecdsa\Sha256K` | `== 256 bits`   |

!!! Note
`ES256K` uses the secp256k1 ("Koblitz") curve, commonly used in blockchain ecosystems, as defined by [RFC 8812].
Unlike `ES256`, keys for `ES256K` must explicitly use the `secp256k1` curve; a `P-256` key won't be accepted even though it has the same bit length.

The following algorithms are implemented in a separate package `lcobucci/jwt-rsassa-pss` in order to keep dependencies low in the main package.
Please see the installation instructions in the [RSASSA-PSS readme].

| Name    | Description                     | Class                                | Key length req. |
|---------|---------------------------------|--------------------------------------|-----------------|
| `PS256` | RSASSA-PSS using SHA-256        | `\Lcobucci\JWT\Signer\RsaPss\Sha256` | `>= 2048 bits`  |
| `PS384` | RSASSA-PSS using SHA-384        | `\Lcobucci\JWT\Signer\RsaPss\Sha384` | `>= 2048 bits`  |
| `PS512` | RSASSA-PSS using SHA-512        | `\Lcobucci\JWT\Signer\RsaPss\Sha512` | `>= 2048 bits`  |

### ML-DSA

The [RFC 9964] signers use [pqcrypto_compat], which requires 64-bit PHP.
The package uses the native `pqcrypto` extension when available and falls back to PHP otherwise.

| Name        | Class                              | Public key  | Signature   |
|-------------|------------------------------------|-------------|-------------|
| `ML-DSA-44` | `\Lcobucci\JWT\Signer\MlDsa44`     | 1,312 bytes | 2,420 bytes |
| `ML-DSA-65` | `\Lcobucci\JWT\Signer\MlDsa65`     | 1,952 bytes | 3,309 bytes |
| `ML-DSA-87` | `\Lcobucci\JWT\Signer\MlDsa87`     | 2,592 bytes | 4,627 bytes |

Generate a separate key pair for each algorithm and keep the seed secret.
For example, generate an ML-DSA-65 key pair and configure the signer as follows.

```php
use Lcobucci\JWT\Configuration;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\MlDsa65;
use ParagonIE\PQCrypto\Compat;

['signingKey' => $private, 'verificationKey' => $public] = Compat::mldsa65_keygen();

$config = Configuration::forAsymmetricSigner(
    new MlDsa65(),
    InMemory::plainText($private->bytes()),
    InMemory::plainText($public->bytes()),
);
```

The table lists raw sizes. Base64url encoding adds about a third to the signature size. 

Check the size limits on any HTTP headers or cookies that will carry your tokens.
Of these options, only ML-DSA-44 might fit in a 4 KiB cookie.

## `none` algorithm

The `none` algorithm as described by [JWT standard] is intentionally not implemented and not supported.
The risk of misusing it is too high, and even where other means guarantee the token validity a symmetric algorithm
shouldn't represent a computational bottleneck with modern hardware.


[JWT standard]: https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms
[RSASSA-PSS readme]: https://github.com/lcobucci/jwt-rsassa-pss
[RFC 8812]: https://www.rfc-editor.org/rfc/rfc8812
[RFC 9964]: https://www.rfc-editor.org/rfc/rfc9964#section-5
[pqcrypto_compat]: https://github.com/paragonie/pqcrypto_compat
