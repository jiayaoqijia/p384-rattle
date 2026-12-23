// Copyright 2026 The p384-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Writes cases for the vector test, with the answers of the Rust crate `p384` 0.14.0. The choice of cases follows the
//! oracle of p256-rattle.
//!
//! A case is a line `KIND WORD … = WORD …`. Before the `=` are the arguments, and after it is what comes out. A word
//! is a list of bytes in hexadecimal digits, and `-` is an empty one. A flag is `00` or `01`. The kinds are:
//!
//! - `k`: the bytes of a public key, and the key in 49 bytes and in 97. There is nothing if it is none.
//! - `v`: a public key, a hash and a signature of 96 bytes, and whether the first can be read, whether the last can be
//!   read, and whether the signature is one
//! - `m`: the same with a message, which is hashed with SHA-384, instead of the hash
//! - `s`: the bytes of a signature, and those of the one with a low s. There is nothing if it is none.
//! - `d`: the bytes of a signature in DER, and the signature in 96 bytes. There is nothing if it is none.
//!
//! It checks on the way that Wycheproof gives the same answers. For one kind of input the port differs on purpose: the
//! crate also reads 49 bytes that start with 05, which SEC 1 doesn't have. The file says that they are no key, and this
//! program counts how many of them the crate accepts.

use p384::ecdsa::signature::Verifier;
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::elliptic_curve::PrimeField;
use p384::elliptic_curve::ops::Reduce;
use p384::elliptic_curve::point::AffineCoordinates;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{ProjectivePoint, PublicKey, Scalar, U384};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io::Write;
use wycheproof::{TestResult, ecdsa};

const ORDER: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];
const PRIME: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

struct Random {
    state: u64,
}

impl Random {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

impl Random {
    fn word(&mut self) -> [u8; 48] {
        self.bytes(48).try_into().unwrap()
    }

    fn scalar(&mut self) -> Scalar {
        number(&self.word())
    }

    fn hash(&mut self) -> [u8; 48] {
        match self.below(16) {
            0 => [0; 48],
            1 => [255; 48],
            2 => near(&ORDER, self.below(9) as i32 - 4),
            _ => self.word(),
        }
    }
}

struct Cases {
    file: std::io::BufWriter<std::fs::File>,
    count: usize,
    valid: usize,
}

fn word(bytes: &[u8]) -> String {
    if bytes.is_empty() { "-".to_string() } else { bytes.iter().map(|b| format!("{b:02x}")).collect() }
}

impl Cases {
    fn write(&mut self, kind: char, arguments: &[&[u8]], results: &[Vec<u8>]) {
        let left: Vec<String> = arguments.iter().map(|it| word(it)).collect();
        let right: Vec<String> = results.iter().map(|it| word(it)).collect();
        writeln!(self.file, "{kind} {} = {}", left.join(" "), right.join(" ")).unwrap();
        self.count += 1;
    }
}

/// 48 bytes as a number modulo the order
fn number(bytes: &[u8; 48]) -> Scalar {
    <Scalar as Reduce<U384>>::reduce(&U384::from_be_slice(bytes))
}

/// This number with a small one added, modulo 2^384
fn near(bytes: &[u8; 48], by: i32) -> [u8; 48] {
    let mut result = *bytes;
    let mut carry = by;
    for byte in result.iter_mut().rev() {
        let sum = i32::from(*byte) + carry;
        *byte = sum.rem_euclid(256) as u8;
        carry = sum.div_euclid(256);
    }
    result
}

/// Half of the order, rounded down, and numbers near it
fn half_order(by: i32) -> [u8; 48] {
    let mut half = [0; 48];
    let mut bit = 0;
    for (to, from) in half.iter_mut().zip(ORDER) {
        *to = from >> 1 | bit << 7;
        bit = from & 1;
    }
    near(&half, by)
}

fn flag(it: bool) -> Vec<u8> {
    vec![it as u8]
}

fn pair(r: &Scalar, s: &Scalar) -> Vec<u8> {
    [r.to_repr(), s.to_repr()].concat()
}

fn short(point: ProjectivePoint) -> Vec<u8> {
    PublicKey::from_affine(point.to_affine()).unwrap().to_sec1_point(true).as_bytes().to_vec()
}

fn long(point: ProjectivePoint) -> Vec<u8> {
    PublicKey::from_affine(point.to_affine()).unwrap().to_sec1_point(false).as_bytes().to_vec()
}

fn g(k: &Scalar) -> ProjectivePoint {
    ProjectivePoint::GENERATOR * k
}

/// The x of a point, modulo the order
fn r_of(point: ProjectivePoint) -> Scalar {
    number(&point.to_affine().x().into())
}

impl Cases {
    /// Whether the crate accepts it
    fn key(&mut self, bytes: &[u8]) -> bool {
        let key = VerifyingKey::from_sec1_bytes(bytes);
        let accepted = key.is_ok();
        let all = match key {
            Ok(key) if bytes[0] != 5 => {
                vec![key.to_sec1_point(true).as_bytes().to_vec(), key.to_sec1_point(false).as_bytes().to_vec()]
            }
            _ => vec![],
        };
        self.write('k', &[bytes], &all);
        accepted
    }

    /// Whether the crate accepts it
    fn verify(&mut self, public: &[u8], hash: &[u8], signature: &[u8]) -> bool {
        let key = VerifyingKey::from_sec1_bytes(public).ok();
        let read = Signature::from_slice(signature).ok();
        let valid = match (&key, &read) {
            (Some(key), Some(read)) => key.verify_prehash(hash, read).is_ok(),
            _ => false,
        };
        self.write('v', &[public, hash, signature], &[flag(key.is_some()), flag(read.is_some()), flag(valid)]);
        self.valid += valid as usize;
        valid
    }

    /// Whether the crate accepts it, for a message that it hashes
    fn verify_message(&mut self, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let key = VerifyingKey::from_sec1_bytes(public).ok();
        let read = Signature::from_slice(signature).ok();
        let valid = match (&key, &read) {
            (Some(key), Some(read)) => key.verify(message, read).is_ok(),
            _ => false,
        };
        self.write('m', &[public, message, signature], &[flag(key.is_some()), flag(read.is_some()), flag(valid)]);
        self.valid += valid as usize;
        valid
    }

    /// The signature in 96 bytes, if the crate reads it
    fn der(&mut self, bytes: &[u8]) -> Option<Vec<u8>> {
        let read = Signature::from_der(bytes).ok().map(|it| it.to_bytes().to_vec());
        let all = match &read {
            Some(it) => vec![it.clone()],
            None => vec![],
        };
        self.write('d', &[bytes], &all);
        read
    }

    fn signature(&mut self, bytes: &[u8]) {
        let all = match Signature::from_slice(bytes) {
            Ok(it) => vec![it.to_bytes().to_vec(), it.normalize_s().to_bytes().to_vec()],
            Err(_) => vec![],
        };
        self.write('s', &[bytes], &all);
    }
}

fn keys(cases: &mut Cases, random: &mut Random) {
    // Every first byte, and every length up to 102
    let good = g(&random.scalar());
    let (whole, half) = (long(good), short(good));
    let mut compact = 0;
    for first in 0..=255 {
        for bytes in [&whole, &half] {
            let mut bytes = bytes.clone();
            bytes[0] = first;
            cases.key(&bytes);
        }
    }
    for length in 0..=102 {
        for first in [0, 2, 3, 4] {
            let mut bytes: Vec<u8> = whole.iter().copied().cycle().take(length).collect();
            if length > 0 {
                bytes[0] = first;
            }
            cases.key(&bytes);
        }
    }
    // Coordinates near 0 and p: some x below 40 are on the curve, and p + x would be the same points.
    for base in [[0; 48], PRIME] {
        for by in -40..=40 {
            let x = near(&base, by);
            for first in [2, 3, 5] {
                let taken = cases.key(&[&[first][..], &x].concat());
                compact += (first == 5 && taken) as usize;
            }
            for y in [[0; 48], near(&PRIME, 1), x] {
                cases.key(&[&[4][..], &x, &y].concat());
            }
            if let Ok(key) = VerifyingKey::from_sec1_bytes(&[&[2][..], &x].concat()) {
                let bytes = key.to_sec1_point(false).as_bytes().to_vec();
                assert!(cases.key(&bytes));
                let large = [&[4][..], &near(&PRIME, by), &bytes[49..]].concat();
                assert!(by < 0 || base == PRIME || !cases.key(&large));
            }
        }
    }
    println!("The crate reads {compact} of 243 points of 49 bytes that start with 05.");
    for _ in 0..1000 {
        let x = random.word();
        for first in [2, 3] {
            cases.key(&[&[first][..], &x].concat());
        }
        let mut bytes = long(g(&random.scalar()));
        assert!(cases.key(&bytes));
        bytes[1 + random.below(96)] ^= 1 << random.below(8);
        cases.key(&bytes);
    }
}

fn signatures(cases: &mut Cases, random: &mut Random) {
    for _ in 0..1000 {
        let (d, hash) = (random.scalar(), random.hash());
        let signing = SigningKey::from_slice(&d.to_repr()).unwrap();
        let (signature, _) = signing.sign_prehash_recoverable(&hash);
        let bytes = signature.to_bytes().to_vec();
        let (r, s) = signature.split_scalars();
        let public = if random.below(2) == 0 { short(g(&d)) } else { long(g(&d)) };
        assert!(cases.verify(&public, &hash, &bytes));
        let other = pair(&r, &-*s);
        assert!(cases.verify(&public, &hash, &other));
        cases.signature(&bytes);
        cases.signature(&other);
        let der = signature.to_der();
        assert!(cases.der(der.as_bytes()).is_some());
        let mut wrong = der.as_bytes().to_vec();
        let at = random.below(wrong.len());
        match random.below(4) {
            0 => wrong[at] ^= 1 << random.below(8),
            1 => wrong.truncate(at),
            2 => wrong.push(random.next() as u8),
            _ => wrong.insert(at, random.next() as u8),
        }
        cases.der(&wrong);
        // With one wrong bit in the signature, in the hash and in the key
        let mut wrong = bytes.clone();
        wrong[random.below(96)] ^= 1 << random.below(8);
        assert!(!cases.verify(&public, &hash, &wrong));
        let mut wrong = hash;
        wrong[random.below(48)] ^= 1 << random.below(8);
        cases.verify(&public, &wrong, &bytes);
        let mut wrong = public.clone();
        wrong[random.below(49)] ^= 1;
        cases.verify(&wrong, &hash, &bytes);
    }
    // r and s at the ends of their range, and other lengths
    let (public, hash) = (short(g(&random.scalar())), random.word());
    let edges: Vec<[u8; 48]> = [[0; 48], ORDER, PRIME]
        .iter()
        .flat_map(|base| (-2..=2).map(|by| near(base, by)))
        .chain((-3..=3).map(half_order))
        .collect();
    for r in &edges {
        for s in &edges {
            let bytes = [&r[..], s].concat();
            cases.signature(&bytes);
            cases.verify(&public, &hash, &bytes);
        }
    }
    for length in 0..=194 {
        let bytes: Vec<u8> = (0..length).map(|_| 1 + (random.next() % 100) as u8).collect();
        cases.signature(&bytes);
        cases.verify(&public, &hash, &bytes);
    }
    // Hashes of other lengths: only the first 48 bytes of a longer one count.
    for length in 0..=140 {
        let hash = random.bytes(length);
        let d = random.scalar();
        let mut e = [0; 48];
        if length < 48 {
            e[48 - length..].copy_from_slice(&hash);
        } else {
            e.copy_from_slice(&hash[..48]);
        }
        let k = random.scalar();
        let r = r_of(g(&k));
        let s = (number(&e) + r * d) * k.invert().unwrap();
        assert!(cases.verify(&short(g(&d)), &hash, &pair(&r, &s)));
    }
}

/// Messages, which are hashed with SHA-384, and signatures in DER that are written in other ways
fn messages(cases: &mut Cases, random: &mut Random) {
    for length in 0..300 {
        let d = random.scalar();
        let signing = SigningKey::from_slice(&d.to_repr()).unwrap();
        let message = random.bytes(length);
        let (signature, _) = signing.sign_prehash_recoverable(&Sha384::digest(&message));
        let bytes = signature.to_bytes().to_vec();
        let public = if random.below(2) == 0 { short(g(&d)) } else { long(g(&d)) };
        assert!(cases.verify_message(&public, &message, &bytes));
        let mut wrong = message.clone();
        wrong.push(random.next() as u8);
        assert!(!cases.verify_message(&public, &wrong, &bytes));
    }
    // Small r and s, also of 48 and 49 bytes, with zeros in front, with long forms of lengths, and negative
    let integers: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        vec![1],
        vec![0x7f],
        vec![0x80],
        vec![0, 0x80],
        vec![0, 0x7f],
        vec![0, 0, 0x80],
        ORDER.to_vec(),
        [&[0][..], &ORDER].concat(),
        near(&ORDER, -1).to_vec(),
        [&[0][..], &near(&ORDER, -1)].concat(),
        [&[0][..], &near(&ORDER, -1)[1..]].concat(),
        [&[1][..], &ORDER].concat(),
        [&[0, 0][..], &ORDER].concat(),
        half_order(0).to_vec(),
        [&[0][..], &half_order(0)].concat(),
    ];
    for r in &integers {
        for s in &integers {
            let mut content = vec![2, r.len() as u8];
            content.extend_from_slice(r);
            content.push(2);
            content.push(s.len() as u8);
            content.extend_from_slice(s);
            let short_form = [&[0x30, content.len() as u8][..], &content].concat();
            cases.der(&short_form);
            cases.der(&[&[0x30, 0x81, content.len() as u8][..], &content].concat());
            let mut long_r = vec![0x30, content.len() as u8 + 1, 2, 0x81, r.len() as u8];
            long_r.extend_from_slice(r);
            long_r.extend_from_slice(&content[2 + r.len()..]);
            cases.der(&long_r);
            for tag in [0x31, 0x10, 0x30 | 0x80] {
                let mut other = short_form.clone();
                other[0] = tag;
                cases.der(&other);
            }
        }
    }
    for length in 0..=110 {
        let mut bytes: Vec<u8> = (0..length).map(|_| random.next() as u8).collect();
        if length > 1 {
            bytes[0] = 0x30;
            bytes[1] = (length - 2) as u8;
        }
        cases.der(&bytes);
    }
}

/// Signatures that are chosen so that adding (e / s) G and (r / s) Q takes a special case
fn special(cases: &mut Cases, random: &mut Random) {
    for _ in 0..300 {
        // Two points that are the same: with e = r d, and R = k G for s = 2 r d / k
        let (d, k) = (random.scalar(), random.scalar());
        let public = short(g(&d));
        let r = r_of(g(&k));
        let e = r * d;
        let s = (e + e) * k.invert().unwrap();
        assert!(cases.verify(&public, &e.to_repr(), &pair(&r, &s)));
        // Two points that are opposite: with e = - r d, so that R is infinity
        assert!(!cases.verify(&public, &(-e).to_repr(), &pair(&r, &s)));
        // One of the two is infinity: e = 0, also as the order itself
        let s = r * d * k.invert().unwrap();
        assert!(cases.verify(&public, &[0; 48], &pair(&r, &s)));
        assert!(cases.verify(&public, &ORDER, &pair(&r, &-s)));
    }
    // Points whose x is the order or more, so that r is less than x
    let mut wrapped = 0;
    while wrapped < 200 {
        let mut r = [0; 48];
        r[random.below(12) + 25..].fill_with(|| random.next() as u8);
        let mut x = [0; 48];
        let mut carry = 0;
        for i in (0..48).rev() {
            let sum = r[i] as u32 + ORDER[i] as u32 + carry;
            x[i] = sum as u8;
            carry = sum >> 8;
        }
        let Ok(point) = PublicKey::from_sec1_bytes(&[&[2][..], &x].concat()) else { continue };
        let (r, s, hash) = (number(&r), random.scalar(), random.hash());
        let q = (point.to_projective() * s - g(&number(&hash))) * r.invert().unwrap();
        assert!(cases.verify(&short(q), &hash, &pair(&r, &s)));
        wrapped += 1;
    }
}

fn of_wycheproof(cases: &mut Cases) {
    let (mut asked, mut in_der) = (0, 0);
    for name in [
        ecdsa::TestName::EcdsaSecp384r1Sha384P1363,
        ecdsa::TestName::EcdsaSecp384r1Sha512P1363,
        ecdsa::TestName::EcdsaSecp384r1Webcrypto,
        ecdsa::TestName::EcdsaSecp384r1Sha384,
        ecdsa::TestName::EcdsaSecp384r1Sha256,
        ecdsa::TestName::EcdsaSecp384r1Sha512,
    ] {
        let is_der = matches!(
            name,
            ecdsa::TestName::EcdsaSecp384r1Sha384
            | ecdsa::TestName::EcdsaSecp384r1Sha256
            | ecdsa::TestName::EcdsaSecp384r1Sha512
        );
        for group in ecdsa::TestSet::load(name).unwrap().test_groups {
            let public: &[u8] = group.key.key.as_ref();
            for test in group.tests {
                let bytes = if is_der {
                    in_der += 1;
                    match cases.der(&test.sig) {
                        Some(it) => it,
                        None => {
                            assert!(test.result == TestResult::Invalid, "{}", test.comment);
                            asked += 1;
                            continue;
                        }
                    }
                } else {
                    test.sig.to_vec()
                };
                let valid = match name {
                    ecdsa::TestName::EcdsaSecp384r1Sha256 => cases.verify(public, &Sha256::digest(&*test.msg), &bytes),
                    ecdsa::TestName::EcdsaSecp384r1Sha512 | ecdsa::TestName::EcdsaSecp384r1Sha512P1363 => {
                        cases.verify(public, &Sha512::digest(&*test.msg), &bytes)
                    }
                    _ => {
                        let by_hash = cases.verify(public, &Sha384::digest(&*test.msg), &bytes);
                        assert_eq!(by_hash, cases.verify_message(public, &test.msg, &bytes));
                        by_hash
                    }
                };
                assert_eq!(valid, test.result != TestResult::Invalid, "{}", test.comment);
                asked += 1;
            }
        }
    }
    println!("Wycheproof: {asked} signatures, {in_der} of them in DER");
}

fn main() {
    let path = std::env::args().nth(1).expect("name the file to write");
    if let Some(folder) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(folder).unwrap();
    }
    let file = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    let mut cases = Cases { file, count: 0, valid: 0 };
    let mut random = Random { state: 20261223 };
    keys(&mut cases, &mut random);
    signatures(&mut cases, &mut random);
    messages(&mut cases, &mut random);
    special(&mut cases, &mut random);
    of_wycheproof(&mut cases);
    println!("{} cases in {}, and {} of their signatures are valid", cases.count, path, cases.valid);
}
