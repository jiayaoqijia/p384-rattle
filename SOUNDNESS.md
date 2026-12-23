# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**`verify_prehash` accepts a signature exactly if it is valid** by the definition in
[`p384/specs/Lib.antt`](p384/specs/Lib.antt), which follows FIPS 186-5, section 6.4.2, and SEC 1, version 2.0, section
4.1.4. **`verify` does the same for SHA-384 of the message**, by the definition of FIPS 180-4 in
[`sha512/specs/Fips.antt`](sha512/specs/Fips.antt). That holds for every key, every message or hash and every
signature.

**Reading a key gives the point that its bytes stand for**, and refuses all other bytes: other lengths, other first
bytes, coordinates of p or more, points off the curve, an x that no point has, and the one byte that stands for
infinity.

**Reading a signature in DER gives r and s exactly for strict DER**: a SEQUENCE of two INTEGERs, with lengths in one
byte, nothing after it, INTEGERs that aren't empty or negative and have no 00 in front that isn't needed, of at most 48
bytes without it, and from 1 to n - 1. Everything else is refused. Reading 96 bytes gives r and s exactly if both are
from 1 to n - 1.

**Every `VerifyingKey` is a point of the curve, and the r and s of every `Signature` are from 1 to n - 1.**

**p is a prime**, so what the code computes as a power is the inverse and the square root modulo p.

**They never panic, and always end.**

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- There is no `unsafe` here. No crate calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an
  axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Is adding points associative, and is k P the sum of k times P? | It is well known, and not proved. The definition says how k P is computed: by doubling and adding along 384 binary digits |
| Has G the order n, and has the curve n points? Is n a prime? | The same. Nothing here divides modulo n but by the power that the definition names |
| Is a signature accepted that was made with the secret key? | It follows from the facts above. The test has thousands of them, and Wycheproof's |
| Is it hard to forge a signature? | That is what people believe of the curve. The proofs are about what is computed |
| Does the definition say what the standards say? | That is for a reader to judge. The test runs known signatures and Wycheproof's |
| Is the time independent of the data? | No. All of it is public here |
| Does it behave as the Rust crate does? | 24,013 cases give the same results, but for [keys that start with 05](README.md#what-differs-from-the-rust-crate). The contracts say nothing of the crate |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## Where the definition departs from the standards

- **It leaves out a test of the public key.** SEC 1, section 3.2.2.1, step 4, tests that n Q is infinity. The standard
  asks for it only where the cofactor isn't 1. The cofactor of P-384 is 1, since n counts all points. That count isn't
  proved here.
- **It reads no infinity as a key.** Section 2.3.4 has one byte 00 for it, and section 3.2.2.1 refuses it as a key.
- **A signature has 96 bytes**, r and then s, or is in DER. FIPS 186-5 speaks of the two numbers only.
- **The hash** may have any length. FIPS 186-5, section 6.4.2, step 3, takes its first 384 bits, or all if there are
  fewer, and asks for a hash of at least 384 bits; the Rust crate and this library take shorter ones too. The number may
  be n or more, and is then reduced modulo n, as it is in the standard.

## What the proofs rest on

- **The definition.** `p384/specs/Lib.antt` has the curve, keys and signatures, and `weierstrass/specs/Lib.antt`,
  `field/specs/Lib.antt` and `sha512/specs/Fips.antt` have the rules for points, for numbers modulo p and for SHA-384.
  In each, `Lemmas` can be skipped.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new, and no person has read its kernel line by line.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions of Rattle**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **Constants.** The compiler works out those that call a function, such as p and n. Proofs see only the value that
  comes out, and compare it with the definition's.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only if
every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There should be
none.
