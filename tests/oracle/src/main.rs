// Copyright 2026 The aes-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Writes cases for the vector test, with the answers of the Rust crates `aes` 0.9.4, `ctr` 0.10.1 and `cbc` 0.2.1.
//!
//! A case is a line `KIND KEY A B C INPUT OUTPUT`, with all numbers in base 10. INPUT and OUTPUT are numbers of
//! bytes: those of the input follow the line, then those of the output, and then a line break. The input starts with
//! a key of KEY bytes, 16, 24 or 32. A status byte is 0 for `Ok` and 1 for an error. The kinds are:
//!
//! - `b`: the rest of the input is blocks. A is 0 for `AesN`, 1 for `AesNEnc` and `AesNDec`. The output is the blocks
//!   encrypted, then the blocks decrypted, each by `encrypt_blocks` and `decrypt_blocks`.
//! - `s`: CTR. A is the flavor, 0 to 5 in the order 32BE, 32LE, 64BE, 64LE, 128BE, 128LE. B is a seed for the
//!   pieces, and C a position to seek to first. The input goes on with 16 bytes of IV and then the text. Each piece
//!   is applied with `try_apply_keystream`, `try_apply_keystream_b2b` into a second buffer of zeros, or
//!   `try_write_keystream`, as the seed picks. The output is the status of the seek, the status of each piece, the
//!   text, the second buffer, and the status and value of `try_current_pos::<u64>`, as 8 bytes, low first.
//! - `c`: CBC `encrypt_padded_vec`. The input goes on with 16 bytes of IV and the text; the output is the cipher text.
//! - `p`: CBC `encrypt_padded::<Pkcs7>` on a buffer of the rest of the input, with A as the length of the message.
//!   The output is the status, the buffer and, as 8 bytes, the length of what came back.
//! - `e`: CBC `encrypt_padded_b2b::<Pkcs7>`. After the IV come A bytes of message and then the output buffer. The
//!   output is as for `p`.
//! - `d`: CBC `decrypt_padded_vec::<Pkcs7>`. After the IV comes the cipher text. The output is the status and the
//!   text that came back.
//! - `q`: CBC `decrypt_padded::<Pkcs7>` in place, of the rest of the input after the IV. The output is the status, the
//!   buffer and the length that came back.
//! - `r`: CBC `decrypt_padded_b2b::<Pkcs7>`. After the IV come A bytes of cipher text and then the output buffer. The
//!   output is as for `q`.

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher,
    StreamCipherSeek,
};
use aes::{Aes128, Aes128Dec, Aes128Enc, Aes192, Aes192Dec, Aes192Enc, Aes256, Aes256Dec, Aes256Enc};
use std::io::Write;

/// The generator of both programs: SplitMix64.
pub struct Random {
    pub state: u64,
}

impl Random {
    pub fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

struct Out {
    out: std::io::BufWriter<std::fs::File>,
    count: usize,
}

impl Out {
    fn case(&mut self, kind: char, key: usize, a: u64, b: u64, c: u64, input: &[u8], output: &[u8]) {
        write!(self.out, "{} {} {} {} {} {} {}\n", kind, key, a, b, c, input.len(), output.len()).unwrap();
        self.out.write_all(input).unwrap();
        self.out.write_all(output).unwrap();
        self.out.write_all(b"\n").unwrap();
        self.count += 1;
    }
}

fn status<T, E>(r: &Result<T, E>) -> u8 {
    if r.is_ok() { 0 } else { 1 }
}

fn blocks<E: BlockCipherEncrypt + KeyInit + aes::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>, D: BlockCipherDecrypt + KeyInit + aes::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>>(key: &[u8], data: &[u8]) -> Vec<u8> {
    let e = E::new_from_slice(key).unwrap();
    let d = D::new_from_slice(key).unwrap();
    let mut enc: Vec<aes::Block> = data.chunks(16).map(|c| aes::Block::try_from(c).unwrap()).collect();
    let mut dec = enc.clone();
    e.encrypt_blocks(&mut enc);
    d.decrypt_blocks(&mut dec);
    let mut out = Vec::new();
    for b in enc.iter().chain(dec.iter()) {
        out.extend_from_slice(b.as_slice());
    }
    out
}

fn stream<S: KeyIvInit + StreamCipher + StreamCipherSeek>(key: &[u8], iv: &[u8], seed: u64, pos: u64, text: &[u8]) -> Vec<u8> {
    let mut s = S::new_from_slices(key, iv).unwrap();
    let mut out = vec![status(&s.try_seek(pos))];
    let mut data = text.to_vec();
    let mut other = vec![0u8; text.len()];
    let mut random = Random { state: seed };
    let mut at = 0;
    while at < data.len() {
        let len = random.below(40).min(data.len() - at);
        let op = random.below(3);
        let r = match op {
            0 => s.try_apply_keystream(&mut data[at..at + len]),
            1 => s.try_apply_keystream_b2b(&text[at..at + len], &mut other[at..at + len]),
            _ => s.try_write_keystream(&mut data[at..at + len]),
        };
        out.push(status(&r));
        at += len.max(1);
    }
    out.extend_from_slice(&data);
    out.extend_from_slice(&other);
    let p: Result<u64, _> = s.try_current_pos();
    out.push(status(&p));
    out.extend_from_slice(&p.unwrap_or(0).to_le_bytes());
    out
}

fn ctr_case(flavor: u64, key: &[u8], iv: &[u8], seed: u64, pos: u64, text: &[u8]) -> Vec<u8> {
    macro_rules! go {
        ($f:ident) => {
            match key.len() {
                16 => stream::<ctr::$f<Aes128>>(key, iv, seed, pos, text),
                24 => stream::<ctr::$f<Aes192>>(key, iv, seed, pos, text),
                _ => stream::<ctr::$f<Aes256>>(key, iv, seed, pos, text),
            }
        };
    }
    match flavor {
        0 => go!(Ctr32BE),
        1 => go!(Ctr32LE),
        2 => go!(Ctr64BE),
        3 => go!(Ctr64LE),
        4 => go!(Ctr128BE),
        _ => go!(Ctr128LE),
    }
}

macro_rules! with_cipher {
    ($key:expr, $c:ident, $body:expr) => {
        match $key.len() {
            16 => { type $c = Aes128; $body }
            24 => { type $c = Aes192; $body }
            _ => { type $c = Aes256; $body }
        }
    };
}

fn encrypt_vec(key: &[u8], iv: &[u8], msg: &[u8]) -> Vec<u8> {
    with_cipher!(key, C, cbc::Encryptor::<C>::new_from_slices(key, iv).unwrap().encrypt_padded_vec::<Pkcs7>(msg))
}

fn encrypt_in(key: &[u8], iv: &[u8], buf: &[u8], msg_len: usize) -> Vec<u8> {
    let mut b = buf.to_vec();
    let n = with_cipher!(key, C, cbc::Encryptor::<C>::new_from_slices(key, iv).unwrap()
        .encrypt_padded::<Pkcs7>(&mut b, msg_len).map(|s| s.len()));
    let mut out = vec![if n.is_ok() { 0 } else { 1 }];
    out.extend_from_slice(&b);
    out.extend_from_slice(&(n.unwrap_or(0) as u64).to_le_bytes());
    out
}

fn encrypt_b2b(key: &[u8], iv: &[u8], msg: &[u8], room: &[u8]) -> Vec<u8> {
    let mut b = room.to_vec();
    let n = with_cipher!(key, C, cbc::Encryptor::<C>::new_from_slices(key, iv).unwrap()
        .encrypt_padded_b2b::<Pkcs7>(msg, &mut b).map(|s| s.len()));
    let mut out = vec![if n.is_ok() { 0 } else { 1 }];
    out.extend_from_slice(&b);
    out.extend_from_slice(&(n.unwrap_or(0) as u64).to_le_bytes());
    out
}

fn decrypt_vec(key: &[u8], iv: &[u8], ct: &[u8]) -> Vec<u8> {
    let r = with_cipher!(key, C, cbc::Decryptor::<C>::new_from_slices(key, iv).unwrap().decrypt_padded_vec::<Pkcs7>(ct));
    let mut out = vec![status(&r)];
    out.extend_from_slice(&r.unwrap_or_default());
    out
}

fn decrypt_in(key: &[u8], iv: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut b = ct.to_vec();
    let n = with_cipher!(key, C, cbc::Decryptor::<C>::new_from_slices(key, iv).unwrap()
        .decrypt_padded::<Pkcs7>(&mut b).map(|s| s.len()));
    let mut out = vec![if n.is_ok() { 0 } else { 1 }];
    out.extend_from_slice(&b);
    out.extend_from_slice(&(n.unwrap_or(0) as u64).to_le_bytes());
    out
}

fn decrypt_b2b(key: &[u8], iv: &[u8], ct: &[u8], room: &[u8]) -> Vec<u8> {
    let mut b = room.to_vec();
    let n = with_cipher!(key, C, cbc::Decryptor::<C>::new_from_slices(key, iv).unwrap()
        .decrypt_padded_b2b::<Pkcs7>(ct, &mut b).map(|s| s.len()));
    let mut out = vec![if n.is_ok() { 0 } else { 1 }];
    out.extend_from_slice(&b);
    out.extend_from_slice(&(n.unwrap_or(0) as u64).to_le_bytes());
    out
}

// A cipher text to decrypt: an encryption of a random text, sometimes changed, cut or of a random length.
fn sealed(random: &mut Random, key: &[u8], iv: &[u8]) -> Vec<u8> {
    let msg_len = random.below(70);
    let msg = random.bytes(msg_len);
    let mut ct = encrypt_vec(key, iv, &msg);
    match random.below(6) {
        0 => {
            let at = random.below(ct.len());
            ct[at] ^= 1 << random.below(8);
        }
        1 => ct.truncate(ct.len() - 1 - random.below(ct.len().min(17) - 1)),
        2 => {
            let n = 16 * random.below(4);
            ct = random.bytes(n);
        }
        _ => {}
    }
    ct
}

fn main() {
    let path = std::env::args().nth(1).expect("the path of the file to write");
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir).unwrap();
    }
    let file = std::fs::File::create(&path).unwrap();
    let mut out = Out { out: std::io::BufWriter::new(file), count: 0 };
    let mut random = Random { state: 0x5eed_ae5 };
    let sizes = [16usize, 24, 32];
    for round in 0..400 {
        let k = sizes[round % 3];
        let key = random.bytes(k);
        let iv = random.bytes(16);

        // Blocks.
        let family = random.below(2) as u64;
        let n = 16 * random.below(20);
        let data = random.bytes(n);
        let answer = match (k, family) {
            (16, 0) => blocks::<Aes128, Aes128>(&key, &data),
            (16, _) => blocks::<Aes128Enc, Aes128Dec>(&key, &data),
            (24, 0) => blocks::<Aes192, Aes192>(&key, &data),
            (24, _) => blocks::<Aes192Enc, Aes192Dec>(&key, &data),
            (_, 0) => blocks::<Aes256, Aes256>(&key, &data),
            (_, _) => blocks::<Aes256Enc, Aes256Dec>(&key, &data),
        };
        out.case('b', k, family, 0, 0, &[&key[..], &data].concat(), &answer);

        // Counter mode, from the start, from a random place, and near the end of a 32-bit counter's stream.
        let flavor = (round % 6) as u64;
        let seed = random.next() >> 1;
        let n = random.below(700);
        let text = random.bytes(n);
        let pos = match random.below(4) {
            0 => 0,
            1 => random.next() % 100_000,
            2 => 16 * 0xffff_ffff - random.below(80) as u64 + random.below(20) as u64,
            _ => random.next(),
        };
        let input = [&key[..], &iv, &text].concat();
        let answer = ctr_case(flavor, &key, &iv, seed, pos, &text);
        out.case('s', k, flavor, seed, pos, &input, &answer);

        // Chaining, padded.
        let n = random.below(100);
        let msg = random.bytes(n);
        out.case('c', k, 0, 0, 0, &[&key[..], &iv, &msg].concat(), &encrypt_vec(&key, &iv, &msg));
        let room = random.below(120);
        let buf = random.bytes(room);
        let msg_len = random.below(room + 20);
        out.case('p', k, msg_len as u64, 0, 0, &[&key[..], &iv, &buf].concat(), &encrypt_in(&key, &iv, &buf, msg_len));
        let room = random.below(120);
        let out_buf = random.bytes(room);
        out.case('e', k, msg.len() as u64, 0, 0, &[&key[..], &iv, &msg, &out_buf].concat(),
            &encrypt_b2b(&key, &iv, &msg, &out_buf));
        let ct = sealed(&mut random, &key, &iv);
        out.case('d', k, 0, 0, 0, &[&key[..], &iv, &ct].concat(), &decrypt_vec(&key, &iv, &ct));
        let ct = sealed(&mut random, &key, &iv);
        out.case('q', k, 0, 0, 0, &[&key[..], &iv, &ct].concat(), &decrypt_in(&key, &iv, &ct));
        let ct = sealed(&mut random, &key, &iv);
        let room = ct.len() + random.below(40) - 10.min(ct.len());
        let out_buf = random.bytes(room);
        out.case('r', k, ct.len() as u64, 0, 0, &[&key[..], &iv, &ct, &out_buf].concat(),
            &decrypt_b2b(&key, &iv, &ct, &out_buf));
    }
    out.out.flush().unwrap();
    eprintln!("{} cases", out.count);
}
