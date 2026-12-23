# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## p256-rattle

[p256-rattle](https://github.com/jiayaoqijia/p256-rattle/tree/4e7228af839fcf79f6dfa78d1a72acbc0143d337) at commit
`4e7228af839fcf79f6dfa78d1a72acbc0143d337`, by the same author, under GPL-3.0. Its `field` and `weierstrass` come from
evm-rattle, and its code for keys from k256-rattle, by the same author.

| Files here | From there | Changes |
|:--|:--|:--|
| `field` | `field` | Six digits instead of four, `Limbs` reads and writes 48 bytes and tests bits, `Field::new` finds its constants by doubling, and the certificates in `specs/Lemmas/Primes.antt` are those of P-384's p |
| `weierstrass` | `weierstrass` | Multiples of 384 binary digits, and the tests of P-384 |
| `p384/src/lib.rt`, `p384/src/points.rt`, `p384/src/ecdsa.rt` | `p256/src` | The constants of P-384, sizes of 48 bytes, and in `ecdsa.rt` DER, `verify` and the reading of short hashes, which are new |
| `p384/specs/Lib.antt` | `p256/specs/Lib.antt` | The curve and the sizes. `der_signature`, `valid_message` and what they use are new |
| `p384/proofs`, `p384/specs/Lemmas` | `p256/proofs`, `p256/specs/Lemmas` | Adapted to this curve. `p384/proofs/Hashes.antt` is new |
| `tests`, `bench`, `example` | the same | Adapted to this curve, with new kinds of cases for DER and messages |

The package `word` of p256-rattle is not here. `field` has the product of Peter L. Montgomery, *Modular multiplication
without trial division* (1985), and its proof that p is a prime uses H. C. Pocklington's criterion (1914).

## openssl-rattle

[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/331dda2e6a51fffd98bdea25e8156dcd8d9fd769) at commit
`331dda2e6a51fffd98bdea25e8156dcd8d9fd769`, by the same author, under GPL-3.0.

| Files here | From there | Changes |
|:--|:--|:--|
| `sha512` | `crypto/sha512` | None |

That code is a port of OpenSSL's, copyright The OpenSSL Project Authors, under the [Apache License
2.0](licenses/openssl/LICENSE).

## The Rust crate `p384`

[`p384`](https://crates.io/crates/p384) 0.14.0 is copyright (c) 2020-2026 RustCrypto Developers, under the [Apache
License 2.0](licenses/p384/LICENSE-APACHE) or the [MIT license](licenses/p384/LICENSE-MIT). The names of the types and
functions in `p384/src/ecdsa.rt` are the crate's, and so is its choice of what DER it reads. The code is new.
`tests/oracle` and `bench/rust` depend on the crate, and `cargo` downloads it.

## Standards

`p384/specs/Lib.antt` and `weierstrass/specs/Lib.antt` write the rules of [FIPS
186-5](https://doi.org/10.6028/NIST.FIPS.186-5) and [SP 800-186](https://doi.org/10.6028/NIST.SP.800-186), of [SEC
1](https://www.secg.org/sec1-v2.pdf) and [SEC 2](https://www.secg.org/sec2-v2.pdf), version 2.0, by Certicom Research,
and of ITU-T X.690 for DER. `sha512/specs/Fips.antt` writes FIPS 180-4. The key and the signature in `example` and
`bench` are from [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html), section A.2.6.

## Wycheproof

`tests/oracle` reads the tests of [Wycheproof](https://github.com/C2SP/wycheproof), which are under the Apache License
2.0, from the crate [`wycheproof`](https://crates.io/crates/wycheproof) 0.6.0. `cargo` downloads it, and nothing of it
is in this repository.

## The random numbers of the tests

`tests/oracle/src/main.rs` has SplitMix64, by Sebastiano Vigna, which is in the public domain.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
