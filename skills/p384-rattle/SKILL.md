---
name: p384-rattle
description: "Use p384-rattle, proved verification of ECDSA signatures on the curve P-384 (secp384r1, ES384) for Rattle. Use when Rattle code (.rt files) checks such signatures, in DER as certificates have them or as 96 bytes, reads such public keys, hashes a message with SHA-384 to verify it, when porting Rust code that verifies with the `p384` crate, or when a proof has to say that a signature is valid. It has no signing, no secret keys and no ECDH."
license: GPL-3.0-only
---

# p384-rattle

Verifying ECDSA signatures on P-384, with the names of the Rust crate `p384`. The contracts are proved, so your own
proofs can build on them. **It only verifies.** If the task needs signing or ECDH, say so to the user, and don't build
it on this code: nothing here runs in constant time.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `p384-rattle`. If there is none, clone `https://github.com/jiayaoqijia/p384-rattle.git` beside
   the project.
2. Add the lines below to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.
3. Add `"@p384_rattle//p384"` to the `deps` of the target in `BUILD.bazel`, beside `"@rattle//library/std"`. To name
   `IsOn` or `Point` in a contract, add `"@p384_rattle//weierstrass"` too.

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "p384_rattle")
local_path_override(module_name = "p384_rattle", path = "../p384-rattle")
```

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Call it

```rattle
use p384::ecdsa::{Error, Signature, VerifyingKey};

let key = VerifyingKey::from_sec1_bytes(bytes)?;          // 49 bytes from 02 or 03, or 97 from 04
let signature = Signature::from_der(der)?;                // strict DER, as in certificates
let signature = Signature::from_slice(rs)?;               // or r and s, 96 bytes
key.verify(message, &signature)?;                         // Ok(()) if it is valid for SHA-384 of the message
key.verify_prehash(&hash, &signature)?;                   // Ok(()) if it is valid for this hash
let short: [u8; 49] = key.to_sec1_bytes();
let low = signature.normalize_s();                        // of (r, s) and (r, n - s), the one with the lower s
```

- **`verify` hashes with SHA-384.** For another hash, hash the message yourself and call `verify_prehash`. Of a hash
  longer than 48 bytes, the first 48 count.
- **DER is strict.** Lengths in the long form, INTEGERs with a 00 in front that isn't needed, negative ones and bytes
  after the SEQUENCE are refused, as in the Rust crate.
- **A high s is accepted**, so two signatures fit each one. Use `normalize_s` before a signature serves as a name.
- **`Err` has no reason**, and stands for bytes that are no key, no signature, or a signature that isn't valid.
- **Look at the result.** `verify` gives a `Result`, and `let _ =` throws the answer away.

## Prove with it

In a contract, a `VerifyingKey` is a `Point` and a `Signature` is the pair (r, s). `Rattle.p384.specs` has the words:

| Word | Meaning |
|:--|:--|
| `decode bytes` | `Some` of the public key, or `None` |
| `der_signature bytes` | `Some (r, s)` for strict DER, or `None` |
| `signature bytes`, `signature_slice bytes` | `Some (r, s)` of 96 bytes, or `None` |
| `hash_number hash` | The number e of the hash |
| `valid e r s Q` | Whether (r, s) is a signature of e for the key Q |
| `valid_message message r s Q` | The same for SHA-384 of the message |
| `compressed Q`, `uncompressed Q` | The bytes of a key |

```rattle
ghost { from Rattle.p384.specs use curve, decode, der_signature, valid_message };
ghost { from Rattle.weierstrass.specs use IsOn };

#[total]
pub fn accepts(key: &[u8], message: &[u8], der: &[u8]) -> bool
    ensures {
        result ≡ true
          → (Q : _) × (rs : _) × (decode key.now ≡ Some Q) × IsOn curve Q × (der_signature der.now ≡ Some rs)
            × (valid_message message.now rs.0 rs.1 Q ≡ true)
    }
```

[`example`](../../example) has its body. Its proof adds the lemma `decoded-on-curve` of
`Rattle.p384.specs.Lemmas.Keys` to the default tactic, which says that a key that `decode` gives is a point of the
curve. No lemma says that a signature made with the secret key is valid, since that needs the group law, which isn't
proved here.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which can take half an hour.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
