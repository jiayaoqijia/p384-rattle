// Copyright 2026 The p384-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Reads the file named on the command line, which tests/oracle wrote, and compares each answer. The first lines of
// tests/oracle say how to read it.

use p384::ecdsa::{Signature, VerifyingKey};

// Flags: whether the key can be read, whether the signature can be read, and whether it is one of the key
fn verified(out: &mut Vec<u8>, words: &Vec<Vec<u8>>, hashed: bool) {
    let key = VerifyingKey::from_sec1_bytes(&words[0]);
    let signature = Signature::from_slice(&words[2]);
    put_flag(out, key.is_ok());
    put_flag(out, signature.is_ok());
    match (key, signature) {
        (Ok(key), Ok(signature)) => {
            let valid = if hashed {
                key.verify(&words[1], &signature).is_ok()
            } else {
                key.verify_prehash(&words[1], &signature).is_ok()
            };
            put_flag(out, valid)
        }
        _ => put_flag(out, false),
    }
}

// What this library gives for a case.
fn answer(kind: u8, words: &Vec<Vec<u8>>) -> Vec<u8> {
    let mut list = Vec::new();
    let out = &mut list;
    if kind == b'k' {
        if let Ok(key) = VerifyingKey::from_sec1_bytes(&words[0]) {
            put(out, &key.to_sec1_bytes());
            put(out, &key.to_uncompressed_bytes());
        }
    } else if kind == b's' {
        if let Ok(it) = Signature::from_slice(&words[0]) {
            put(out, &it.to_bytes());
            put(out, &it.normalize_s().to_bytes());
        }
    } else if kind == b'd' {
        if let Ok(it) = Signature::from_der(&words[0]) {
            put(out, &it.to_bytes());
        }
    } else {
        verified(out, words, kind == b'm');
    }
    list
}

// The bytes that a word of the file spells in hexadecimal digits. `-` is none.
fn bytes(word: &[u8]) -> Vec<u8> {
    let mut list = Vec::new();
    let mut i = 0;
    while i + 1 < word.len() {
        list.push(digit(word[i]) * 16 + digit(word[i + 1]));
        i += 2;
    }
    list
}

fn digit(c: u8) -> u8 {
    if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
}

// Writes bytes as the file does.
fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    if !out.is_empty() {
        out.push(b' ');
    }
    if bytes.is_empty() {
        out.push(b'-');
    }
    for &b in bytes {
        out.push(b"0123456789abcdef"[(b / 16) as usize]);
        out.push(b"0123456789abcdef"[(b % 16) as usize]);
    }
}

fn put_flag(out: &mut Vec<u8>, flag: bool) {
    put(out, &[flag as u8]);
}

fn main() {
    let mut passed = 0;
    let mut failed = 0;
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(_) => {
            println!("cannot read {}", path);
            std::process::exit(2);
        }
    };
    let mut from = 0;
    while from < data.len() {
        let start = from;
        let kind = data[from];
        let mut words: Vec<Vec<u8>> = Vec::new();
        from += 2;
        while data[from] != b'=' {
            let first = from;
            while data[from] != b' ' {
                from += 1;
            }
            words.push(bytes(&data[first..from]));
            from += 1;
        }
        let first = from + 2;
        while data[from] != b'\n' {
            from += 1;
        }
        let out = answer(kind, &words);
        if out.as_slice() == &data[first..from] {
            passed += 1;
        } else {
            failed += 1;
            println!("wrong: the case at byte {}", start);
        }
        from += 1;
    }
    println!("vector_test: {} passed, {} failed", passed, failed);
    if failed != 0 || passed == 0 {
        std::process::exit(1);
    }
}
