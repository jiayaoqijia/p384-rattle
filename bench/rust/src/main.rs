// Copyright 2026 The p384-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

use p384::ecdsa::{Signature, VerifyingKey};

pub mod names {
    pub use p384::ecdsa::signature::Verifier;
    pub use p384::ecdsa::signature::hazmat::PrehashVerifier;
}

#[path = "../../src/times.rs"]
mod times;

fn main() {
    times::all();
}
