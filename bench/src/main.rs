// Copyright 2026 The aes-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times AES, CTR and CBC. bench/rust times the same things with the Rust crates, and prints the same lines.

use aes::{Aes128, Aes256, BlockDecrypt, BlockEncrypt};
use cbc::{Decryptor, Encryptor};
use ctr::Ctr128BE;
use std::hint::black_box;
use std::time::Instant;

fn random(len: usize) -> Vec<u8> {
    let mut data: Vec<u8> = Vec::new();
    let mut state: u64 = 20261223;
    let mut i = 0;
    while i < len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        data.push((state >> 56) as u8);
        i += 1;
    }
    data
}

// `best` is the time of all rounds together.
fn report(name: &str, size: &str, best: u64, len: usize, rounds: usize) {
    let tenths = best * 10 / rounds as u64;
    let speed = (len * rounds) as u64 * 1000 / best;
    println!("{:<22} {:<8} {:>9}.{} ns {:>4}.{:03} GB/s", name, size, tenths / 10, tenths % 10, speed / 1000, speed % 1000);
}

const RUNS: usize = 9;

fn key_of(len: usize) -> Vec<u8> {
    random(len)
}

fn ciphers<C: BlockEncrypt + BlockDecrypt>(name: &str, cipher: C) {
    let iv = [7u8; 16];
    let mut block = [0u8; 16];
    let rounds = 200000;
    let mut best = u64::MAX;
    let mut r = 0;
    while r < RUNS {
        let start = Instant::now();
        let mut i = 0;
        while i < rounds {
            cipher.encrypt_block(black_box(&mut block));
            i += 1;
        }
        best = if (start.elapsed().as_nanos() as u64) < best { start.elapsed().as_nanos() as u64 } else { best };
        r += 1;
    }
    report(&format!("{} encrypt_block", name), "16 B", best, 16, rounds);

    let sizes: [(&str, usize, usize); 2] = [("1 KiB", 1024, 4000), ("1 MiB", 1048576, 4)];
    let mut s = 0;
    while s < 2 {
        let (size, len, rounds) = sizes[s];
        let data = random(len);
        let mut blocks: Vec<[u8; 16]> = Vec::new();
        let mut at = 0;
        while at < len {
            let mut b = [0u8; 16];
            let mut j = 0;
            while j < 16 {
                b[j] = data[at + j];
                j += 1;
            }
            blocks.push(b);
            at += 16;
        }

        let mut best = u64::MAX;
        let mut r = 0;
        while r < RUNS {
            let start = Instant::now();
            let mut i = 0;
            while i < rounds {
                cipher.encrypt_blocks(black_box(blocks.as_mut_slice()));
                i += 1;
            }
            let t = start.elapsed().as_nanos() as u64;
            best = if t < best { t } else { best };
            r += 1;
        }
        report(&format!("{} encrypt_blocks", name), size, best, len, rounds);

        let mut best = u64::MAX;
        let mut r = 0;
        while r < RUNS {
            let start = Instant::now();
            let mut i = 0;
            while i < rounds {
                cipher.decrypt_blocks(black_box(blocks.as_mut_slice()));
                i += 1;
            }
            let t = start.elapsed().as_nanos() as u64;
            best = if t < best { t } else { best };
            r += 1;
        }
        report(&format!("{} decrypt_blocks", name), size, best, len, rounds);

        let mut buf = data.clone();
        let mut best = u64::MAX;
        let mut r = 0;
        while r < RUNS {
            let start = Instant::now();
            let mut i = 0;
            while i < rounds {
                let mut c = Ctr128BE::<C>::inner_iv_init(cipher, &iv);
                let _ = black_box(c.try_apply_keystream(black_box(buf.as_mut_slice())));
                i += 1;
            }
            let t = start.elapsed().as_nanos() as u64;
            best = if t < best { t } else { best };
            r += 1;
        }
        report(&format!("{} Ctr128BE", name), size, best, len, rounds);

        let mut best = u64::MAX;
        let mut r = 0;
        while r < RUNS {
            let start = Instant::now();
            let mut i = 0;
            while i < rounds {
                black_box(Encryptor::<C>::inner_iv_init(cipher, &iv).encrypt_padded_vec(black_box(data.as_slice())));
                i += 1;
            }
            let t = start.elapsed().as_nanos() as u64;
            best = if t < best { t } else { best };
            r += 1;
        }
        report(&format!("{} cbc encrypt_vec", name), size, best, len, rounds);

        let sealed = Encryptor::<C>::inner_iv_init(cipher, &iv).encrypt_padded_vec(data.as_slice());
        let mut best = u64::MAX;
        let mut r = 0;
        while r < RUNS {
            let start = Instant::now();
            let mut i = 0;
            while i < rounds {
                let _ = black_box(Decryptor::<C>::inner_iv_init(cipher, &iv).decrypt_padded_vec(black_box(sealed.as_slice())));
                i += 1;
            }
            let t = start.elapsed().as_nanos() as u64;
            best = if t < best { t } else { best };
            r += 1;
        }
        report(&format!("{} cbc decrypt_vec", name), size, best, len, rounds);
        s += 1;
    }
}

fn main() {
    let k = key_of(32);
    ciphers("Aes128", Aes128::new_from_slice(&k[..16]).unwrap());
    ciphers("Aes256", Aes256::new_from_slice(&k).unwrap());
}
