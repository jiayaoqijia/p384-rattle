<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">p384-rattle</h1>

<p align="center">
  <strong>Verifying ECDSA signatures on P-384, proved correct</strong>
  <br />
  A part of the Rust crate <a href="https://crates.io/crates/p384"><code>p384</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20p384%200.14.0-24%2C013%20cases-blue" alt="tested against p384 0.14.0: 24,013 cases" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://crates.io/crates/p384"><img src="https://img.shields.io/badge/port%20of-p384-dea584?logo=rust&amp;logoColor=white" alt="port of: p384" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and nobody has
> audited this code for security. The interface may change without notice.

> [!IMPORTANT]
> **Proved:** reading a key gives exactly the point that SEC 1 reads, and never infinity or a point off the curve.
> `Signature::from_der` reads exactly the strict DER of a SEQUENCE of two INTEGERs and nothing after it, and
> `from_slice` exactly 96 bytes; both give r and s only from 1 to n - 1. `verify` and `verify_prehash` say yes exactly
> for the signatures that FIPS 186-5, section 6.4.2, accepts, with SHA-384 for a message. That p is a prime is proved.
>
> **Not proved:** that adding points is associative, and that the curve has n points. The definition says how k P is
> computed, by doubling and adding along the 384 binary digits of k. That a signature made with a secret key is
> accepted rests on those two facts, which are well known, and is only [tested](#tests), with Wycheproof's vectors.
>
> **Missing:** signing, secret keys and ECDH. The Rust crate signs in constant time, and this code doesn't run in
> constant time, so it has none of that. See [what is missing](#what-is-missing).
>
> **Limits:** nothing here runs in constant time, which is fine for the public data of verifying only. Verifying takes
> about as long as in the Rust crate, but reading a key of 97 bytes takes [five to eight times as long](#benchmarks).

P-384, also called secp384r1, is the curve of many certificate authorities on the web, of the CNSA suite and of
government systems. This library reads a public key and a signature from bytes, and says whether the signature belongs
to a message or a hash. A wrong yes lets a forger in, and a wrong no locks somebody out. The contract says that the
answer is yes exactly if the rules of [FIPS 186-5](https://doi.org/10.6028/NIST.FIPS.186-5), section 6.4.2, say so, and
each build proves it for every key, message and signature.

```rust
/// Whether these bytes are a key, a message and a signature in DER that go together. The key is then a point of the
/// curve, by the lemma `decoded-on-curve` of the library.
#[total]
pub fn accepts(key: &[u8], message: &[u8], der: &[u8]) -> bool
    ensures {
        result ≡ true
          → (Q : _) × (rs : _) × (decode key.now ≡ Some Q) × IsOn curve Q × (der_signature der.now ≡ Some rs)
            × (valid_message message.now rs.0 rs.1 Q ≡ true)
    }
{
    let key = match VerifyingKey::from_sec1_bytes(key) {
        Ok(key) => key,
        Err(_) => return false,
    };
    match Signature::from_der(der) {
        Ok(signature) => key.verify(message, &signature).is_ok(),
        Err(_) => false,
    }
}
```

| Claim | Basis |
|:--|:--|
| `verify` and `verify_prehash` accept exactly the signatures that [the definition](p384/specs/Lib.antt) calls valid | **Proved**, for every key, message, hash and signature |
| Reading a key or a signature, also in DER, accepts exactly the bytes that the definition accepts | **Proved**, for all bytes |
| Every `VerifyingKey` is a point of the curve, and the r and s of every `Signature` are from 1 to n - 1 | **Proved** |
| A signature that was made with the secret key is accepted | **Tested**, not proved |
| It is hard to make one without the secret key | **Not proved.** That is what people believe of the curve |
| The results are those of the Rust crate and of Wycheproof | **Tested**, in 24,013 cases |
| How fast it is beside the Rust crate. See [below](#benchmarks) | **Measured**, on one machine |

**Related work.** Others verify signatures on P-384 in Rattle too:

- [bigthonk/exograph](https://github.com/bigthonk/exograph/tree/162e34d50f76616238addf59a754b911c4396687/rattle/rt/crates/exo_ecdsa)
  does it for P-256 and P-384 and from DER, with exact contracts after FIPS 186-5. They assume that p is a prime.
- [apenugon/rattle-seeds](https://github.com/apenugon/rattle-seeds/tree/93962b78623c50eece71e7803cc2682968bd0d36/ecdsa)
  has both curves and DER. Most of its contracts are about the arithmetic of limbs.
- [oddurs/curdle](https://github.com/oddurs/curdle/tree/0bae322137ed03f594b7536656d1c9bf7f74d449/bigint) has both curves
  and DER as well. We saw no contract there that says which signatures are accepted.

No code comes from these three. This one has the interface of the Rust crate, proves that p is a prime, and was tested
against the crate.

## Features

- **Proved against the standard**: [one file](p384/specs/Lib.antt) defines keys, signatures in 96 bytes and in DER, and
  valid signatures, with the section numbers of FIPS 186-5, SEC 1 and X.690.
- **The whole way down**: the arithmetic modulo p and n, inverses, square roots, the formulas for points and SHA-384 are
  proved too, and so is that p is a prime.
- **Types that keep their promise.** A `VerifyingKey` is always a point of the curve and never infinity, and the r and s
  of a `Signature` are always from 1 to n - 1.
- **Keys in 49 or 97 bytes**, read and written, and **signatures in DER**, as certificates have them.
- **No `panic`, no `unsafe`** and no axiom, and every call ends.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3, [Bazelisk](https://bazel.build/install/bazelisk) installed as `bazel`,
and for the comparison with the Rust crate, Rust 1.85 or newer. Rattle has no package manager and no binary release, so
its compiler is built from source first. That takes four to six hours, needs [rustup](https://rustup.rs) and 32 GiB of
memory, and is done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with, beside this repository
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)

# This repository: check every proof, and run the example
git clone https://github.com/jiayaoqijia/p384-rattle.git
cd p384-rattle
bazel build //...
bazel run //example

# Write the test cases with the Rust crate, which needs Rust 1.85 or newer, and replay them with the proved program
(cd tests/oracle && cargo run --release -- ../vectors/p384.txt)
bazel run //tests/vector_test -- $PWD/tests/vectors/p384.txt
```

The first build also checks the proofs of Rattle's standard library. On a machine with 32 cores that others were using
too, the whole block below `cd p384-rattle` took 17 minutes for a fresh clone, and most of that was the standard
library.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "p384_rattle")
local_path_override(module_name = "p384_rattle", path = "../p384-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@p384_rattle//p384",
    ],
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. This is the heart of the
definition, from [`p384/specs/Lib.antt`](p384/specs/Lib.antt). `over n e s` is e / s modulo n, and `multiple` is a
multiple of a point, from [`weierstrass/specs/Lib.antt`](weierstrass/specs/Lib.antt):

```
signed_point e r s Q = add curve (multiple curve 384 (over n e s) G) (multiple curve 384 (over n r s) Q)

has_x infinity _ = false
has_x (affine x _) r = eqb (x % n) r

in_range k = ltb 0 k && ltb k n

valid e r s Q = in_range r && in_range s && has_x (signed_point e r s Q) r

hash_number hash = of_big_endian (take 48 hash)

valid_message message r s Q = valid (hash_number (sha384 message)) r s Q
```

`verify_prehash` gives `Ok` if `valid` is true for the number of the hash and `Err` if it is false, and `verify` does
the same with `valid_message`. `sha384` is the definition of FIPS 180-4, in [`sha512/specs`](sha512/specs/Fips.antt).

A signature in DER is read by one definition, `der_signature`, which gives the pair or nothing:

```
der_signature bytes =
  let lr = byte_at 3 bytes in
  let ls = byte_at (5 + lr) bytes in
  cond (eqb (tag bytes) 48 && eqb (byte_at 1 bytes) (length bytes - 2) && ltb (byte_at 1 bytes) 128
      && eqb (byte_at 2 bytes) 2 && ltb lr 128 && eqb (byte_at (4 + lr) bytes) 2 && ltb ls 128
      && eqb (6 + lr + ls) (length bytes))
    (both (sized (magnitude (take lr (drop 4 bytes)))) (sized (magnitude (take ls (drop (6 + lr) bytes)))))
    none
```

`magnitude` takes the digits of a nonnegative INTEGER, with no 00 in front that isn't needed, `sized` asks for at most
48 of them, and `both` for r and s from 1 to n - 1.

```mermaid
flowchart LR
    src["<b>p384/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>p384/specs</b><br/>the standards' rules"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>p384/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Function | Promise |
|:--|:--|
| `VerifyingKey::from_sec1_bytes` | `Ok` with the point that the bytes stand for by SEC 1, section 2.3.4, and `Err` exactly if there is none. That is 49 bytes from 02 or 03, or 97 from 04 |
| `to_sec1_bytes`, `to_uncompressed_bytes` | The 49 and the 97 bytes of section 2.3.3 |
| `Signature::from_der` | `Ok` with r and s exactly if the bytes are the DER of `der_signature`, and `Err` otherwise |
| `Signature::from_bytes`, `from_slice` | `Ok` with r and s exactly if there are 96 bytes and both numbers are from 1 to n - 1, and `Err` otherwise |
| `Signature::to_bytes` | r and s in 48 bytes each |
| `normalize_s` | The same r, and the smaller one of s and n - s |
| `verify_prehash` | `Ok` exactly if the signature is valid for the hash by FIPS 186-5, section 6.4.2 |
| `verify` | `Ok` exactly if it is valid for SHA-384 of the message |

Nothing panics, and every call ends. Each `Ok` and each `Err` is said: the error has no details, so a contract with both
says all that the function does.

### What is not proved

- **That adding points is associative.** So k P is the point that doubling and adding gives, and that it is P + .. + P,
  k times, isn't proved.
- **That the curve has n points.** SEC 1 tests that n Q is infinity for a public key Q, unless the cofactor is 1, as it
  is here since n counts all points. So the code leaves the test out, and the count isn't proved. Nothing needs n to be
  a prime, so that isn't proved either: e / s is defined by the power that the code computes.
- **That what a secret key signs is accepted.** It follows from the two above. The test replays signatures by the Rust
  crate and by Wycheproof.
- **That nobody can forge a signature.** The proofs are about what is computed.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definition and the contracts.** A proof shows that the code does what they say, not that they say what you want.
  They are the part to review: the ones in [`p384/src/ecdsa.rt`](p384/src/ecdsa.rt), the
  [definition](p384/specs/Lib.antt), and the [rules for points](weierstrass/specs/Lib.antt).
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the standard
  library, and the model of the processor and of Linux. Rattle's [threat
  model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that it
  has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how long a call takes or what can be learnt from its timing. A program can still end
because it has no stack or heap left.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

| Lines, without comments, blank ones and tests | Code | Contracts and definitions | Proofs |
|:--|--:|--:|--:|
| `p384` | 288 | 169 | 404 |
| `weierstrass` and `field`, from p256-rattle | 546 | 244 | 2,476 |
| `sha512`, from openssl-rattle | 276 | 182 | 1,086 |

The curve and the field come from p256-rattle, and were widened from four digits of 64 bits to six. New here are that
widening, the proof that p is a prime, signatures in DER, `verify` with SHA-384, and the reading of short hashes.

## Design

```mermaid
flowchart LR
    key["key<br/>49 or 97 bytes"] --> q["<b>Q</b><br/>a point of the curve"]
    sig["signature<br/>DER or 96 bytes"] --> rs["<b>r, s</b><br/>from 1 to n - 1"]
    msg["message"] --> sha["SHA-384"]
    sha --> e["<b>e</b>"]
    hash["hash"] --> e
    q --> sum["<b>(e / s) G + (r / s) Q</b>"]
    rs --> sum
    e --> sum
    sum --> test{"x % n = r?"}
    test -- "yes" --> ok["Ok"]
    test -- "no, or infinity" --> err["Err"]
    classDef step fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class q,rs,e,sum,sha step
    class ok good
    class err bad
```

- **Numbers** have six digits of 64 bits, in Montgomery's form. The same code serves p and n.
- **Points** are in Jacobian coordinates, so only the end of a multiple needs an inverse.
- **Multiples** go through the 384 binary digits with one doubling for each, as the definition does. Windows, a table
  for G or one pass for both multiples would be faster, but proving them right needs the group law.
- **Inverses and square roots** are powers, by Fermat's little theorem. That p is a prime is proved by a chain of
  Pocklington's certificates, in [`field/specs/Lemmas/Primes.antt`](field/specs/Lemmas/Primes.antt).
- **DER** is read in one pass, with the one-byte lengths that every valid signature on this curve has.

## API

| Part | Available |
|:--|:--|
| `p384::ecdsa::VerifyingKey` | `from_sec1_bytes`, `to_sec1_bytes` (49 bytes), `to_uncompressed_bytes` (97 bytes), `verify`, `verify_prehash`, `Clone`, `Copy` |
| `p384::ecdsa::Signature` | `from_der`, `from_bytes`, `from_slice`, `to_bytes`, `normalize_s`, `Clone`, `Copy` |
| `p384::ecdsa::Error` | It has no details, as in the Rust crate |

### What is missing

- **Signing, secret keys, random keys and ECDH.** The crate signs with RFC 6979 in constant time. This library's
  arithmetic branches on its numbers, which is fine for public ones only, so it has nothing that touches a secret.
- **`to_der`**, and other forms of keys: PEM, PKCS #8, SPKI and JWK. Take the 49 or 97 bytes of the key out first.
- **Hashes other than SHA-384** for `verify`. Hash the message yourself, and give the hash to `verify_prehash`.
- **Arithmetic on points and scalars** as a public interface, and hashing to the curve.
- A `no_std` build.

### What differs from the Rust crate

- **Keys that start with 05.** The Rust crate also reads 49 bytes with 05 in front, for a point without the parity of
  its y. SEC 1 doesn't have that form, and this library refuses it.
- **`to_sec1_bytes`** gives an array of 49 bytes, where the crate gives a `Box<[u8]>`. `to_uncompressed_bytes` stands
  for `to_sec1_point(false)`.
- **`verify`** is a method of its own, where the crate has the trait `Verifier`.

As in the crate, a signature with a high s is accepted, so there are two signatures for each one: (r, s) and (r, n - s).
If a signature is a name for something, call `normalize_s` first and compare. A hash of more than 48 bytes counts with
its first 48, and a shorter one is the number that it spells. FIPS 186-5 asks for a hash of at least 384 bits here; the
crate and this library take shorter ones too.

## Use it with an AI model

[`skills/p384-rattle`](skills/p384-rattle/SKILL.md) is a skill for Claude Code and other tools that read [Agent
Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function promises,
and how to use that in a proof. In Claude Code:

```
/plugin marketplace add jiayaoqijia/p384-rattle
/plugin install p384-rattle@p384-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/p384-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Read a P-384 key and a DER signature from a certificate, and prove that the program says yes only for a valid one.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`p384/src`](p384/src) | Keys, signatures and verifying, with their contracts |
| [`p384/specs`](p384/specs) | The definition, after FIPS 186-5, SEC 1 and X.690 |
| [`p384/proofs`](p384/proofs) | The proofs |
| [`weierstrass`](weierstrass) | Points of curves y² = x³ + a x + b, and the rules for adding them |
| [`field`](field) | Numbers of 384 bits modulo an odd number, in Montgomery's form, and the proof that p is a prime |
| [`sha512`](sha512) | SHA-384 and SHA-512, proved against FIPS 180-4 |
| [`example`](example) | A small program with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes test cases with the Rust crate |
| [`tests/vector_test`](tests/vector_test) | The proved program that replays them |
| [`bench`](bench) | The benchmarks, here and in Rust |

## Tests

The proved program replays 24,013 cases, and compares each with what the Rust crate 0.14.0 gave. 5,288 of their
signatures are valid. Among them are 2,327 signatures from [Wycheproof](https://github.com/C2SP/wycheproof) for P-384,
with SHA-384, SHA-256 and SHA-512, whose verdicts are those of the file too. 1,479 of them are in DER, and each of those
is read by both libraries and compared. The rest are 1,000 signatures by the crate, each also with n - s, in DER and in
DER with a byte changed, cut off, added or put in, and with a bit changed in the key, the hash or the signature; 300
messages hashed by `verify`; r and s near 0, n / 2, n and p; INTEGERs in DER that are empty, negative, of 48 and 49
bytes, with zeros in front and with lengths in the long form; hashes of every length up to 140 bytes; and signatures
that are chosen so that the last sum adds a point to itself, to its negative or to infinity, or so that its x is n or
more. For keys there are all first bytes, every length up to 102, coordinates of p and more, and points off the curve.
The package's own tests add signatures by Python's integers. The [quickstart](#quickstart) has the commands.

<details>
<summary><b>Nineteen planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time:

- a short key with an x of p or more is taken
- a long key off the curve is taken
- a short key gives the other y
- a short key is written with the wrong first byte
- a long key is written with y before x
- an s of 0 is taken
- an r of n is taken
- `from_slice` reads s one byte too early
- `from_der` always gives `Err`
- bytes after the DER are taken
- a DER INTEGER loses its first byte
- of a long hash the first 47 bytes count
- `verify` doesn't hash the message
- `verify_prehash` always gives `Err`
- the x of the result isn't reduced modulo n
- the two multipliers are swapped
- the constant b of the curve is one too large
- a multiple stops one bit short
- `normalize_s` changes a low s

For each, a contract stayed open or a proof failed over the wrong value. Four more were refused as well, but they aren't
listed: there the build stopped because a proof names a step that the bug had renamed, or a fact of another shape,
and that alone says nothing about a contract.

</details>

## Benchmarks

One call, and the lower the better. `Rust` is `p384` 0.14.0, compiled by rustc 1.97 with LTO. Rattle always assumes an
x86-64-v3 processor, and the last column lets rustc assume it too.

| Call | This library | Rust | Rust with AVX2 and BMI2 |
|:--|--:|--:|--:|
| `verify_prehash` | **1.07 ms** | 1.68 ms | 1.09 ms |
| `verify`, 6 bytes | **1.06 ms** | 1.61 ms | 1.09 ms |
| `from_sec1_bytes`, 97 bytes | 6.04 µs | 1.17 µs | **0.77 µs** |
| `from_sec1_bytes`, 49 bytes | **38.3 µs** | 80.6 µs | 47.2 µs |
| `Signature::from_der` | **50 ns** | 230 ns | 160 ns |

Verifying takes about as long here as in the Rust crate with the same processor, and less than in the crate without.
The crate's arithmetic is written for secrets too, and is meant to take the same time for all numbers. This library's
isn't, and may branch on them. Reading a long key is slower here, because each call works out the constants of
Montgomery's form for p again, by doubling.

These are the best of many runs on a shared cloud machine (Intel Xeon at 2.2 GHz) where other work was running, so small
differences mean little. `bazel run //bench` and `cargo run --release` in `bench/rust` time the same source.

## FAQ

### Can I use it to verify certificates?

It has the step with the curve, and reads the signature in DER as a certificate has it. The certificate's format around
it, the key's SPKI and the trust in the key are up to you.

### Why does it accept a high s?

FIPS 186-5 and the Rust crate do for this curve. Bitcoin and Ethereum refuse it on theirs.

### Does the time tell something?

Everything that it works on is public when a signature is verified. The time does depend on it.

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `p384` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None is
listed here. Read the contracts in `src` and the definitions in `specs`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //p384:p384.dev` is faster than a build and lists the goals that
are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine before
it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/p384-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

p384-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study, change and
share it. If you distribute a program that contains it, that program has to be under a compatible license, with its
source.

The curve, the field and much of the code for keys come from
[p256-rattle](https://github.com/jiayaoqijia/p256-rattle/tree/4e7228af839fcf79f6dfa78d1a72acbc0143d337), by the same
author and under the same license, and were widened to 384 bits. SHA-384 comes from
[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/331dda2e6a51fffd98bdea25e8156dcd8d9fd769), by the
same author, which ports OpenSSL's code under the Apache License 2.0.

The interface follows [`p384`](https://crates.io/crates/p384), copyright (c) 2020-2026 RustCrypto Developers, which is
under the Apache-2.0 or MIT license, as you choose. Its authors have no part in this port.
[THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
