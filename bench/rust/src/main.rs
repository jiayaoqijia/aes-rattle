// Copyright 2026 The aes-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// The benchmark of bench/src, with the Rust crates `aes` 0.9.4, `ctr` 0.10.1 and `cbc` 0.2.1. It prints the same
// lines.

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::consts::U16;
use aes::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, BlockSizeUser, InnerIvInit, KeyInit,
    StreamCipher,
};
use aes::{Aes128, Aes256};
use std::hint::black_box;
use std::time::Instant;

fn random(len: usize) -> Vec<u8> {
    let mut data: Vec<u8> = Vec::new();
    let mut state: u64 = 20261223;
    for _ in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        data.push((state >> 56) as u8);
    }
    data
}

fn report(name: &str, size: &str, best: u64, len: usize, rounds: usize) {
    let tenths = best * 10 / rounds as u64;
    let speed = (len * rounds) as u64 * 1000 / best;
    println!("{:<22} {:<8} {:>9}.{} ns {:>4}.{:03} GB/s", name, size, tenths / 10, tenths % 10, speed / 1000, speed % 1000);
}

const RUNS: usize = 9;

fn time(rounds: usize, mut f: impl FnMut()) -> u64 {
    let mut best = u64::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        for _ in 0..rounds {
            f();
        }
        best = best.min(start.elapsed().as_nanos() as u64);
    }
    best
}

fn ciphers<C>(name: &str, cipher: C)
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + BlockSizeUser<BlockSize = U16> + KeyInit + Clone,
{
    let iv = [7u8; 16];
    let mut block = aes::Block::default();
    let best = time(200000, || cipher.encrypt_block(black_box(&mut block)));
    report(&format!("{} encrypt_block", name), "16 B", best, 16, 200000);

    for (size, len, rounds) in [("1 KiB", 1024, 4000), ("1 MiB", 1048576, 4)] {
        let data = random(len);
        let mut blocks: Vec<aes::Block> = data.chunks(16).map(|c| aes::Block::try_from(c).unwrap()).collect();
        let best = time(rounds, || cipher.encrypt_blocks(black_box(&mut blocks)));
        report(&format!("{} encrypt_blocks", name), size, best, len, rounds);
        let best = time(rounds, || cipher.decrypt_blocks(black_box(&mut blocks)));
        report(&format!("{} decrypt_blocks", name), size, best, len, rounds);
        let mut buf = data.clone();
        let best = time(rounds, || {
            let mut c = ctr::Ctr128BE::<C>::from_core(ctr::CtrCore::inner_iv_init(cipher.clone(), &iv.into()));
            c.apply_keystream(black_box(&mut buf));
        });
        report(&format!("{} Ctr128BE", name), size, best, len, rounds);
        let best = time(rounds, || {
            black_box(cbc::Encryptor::<C>::inner_iv_init(cipher.clone(), &iv.into()).encrypt_padded_vec::<Pkcs7>(black_box(&data)));
        });
        report(&format!("{} cbc encrypt_vec", name), size, best, len, rounds);
        let sealed = cbc::Encryptor::<C>::inner_iv_init(cipher.clone(), &iv.into()).encrypt_padded_vec::<Pkcs7>(&data);
        let best = time(rounds, || {
            let _ = black_box(cbc::Decryptor::<C>::inner_iv_init(cipher.clone(), &iv.into()).decrypt_padded_vec::<Pkcs7>(black_box(&sealed)));
        });
        report(&format!("{} cbc decrypt_vec", name), size, best, len, rounds);
    }
}

fn main() {
    let k = random(32);
    ciphers("Aes128", Aes128::new_from_slice(&k[..16]).unwrap());
    ciphers("Aes256", Aes256::new_from_slice(&k).unwrap());
}
