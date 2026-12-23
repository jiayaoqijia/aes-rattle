// Copyright 2026 The aes-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Reads the file named on the command line, which tests/oracle wrote, and compares each answer. The first lines of
// tests/oracle say how to read it.

use aes::{
    Aes128, Aes128Dec, Aes128Enc, Aes192, Aes192Dec, Aes192Enc, Aes256, Aes256Dec, Aes256Enc, BlockDecrypt,
    BlockEncrypt,
};
use cbc::{Decryptor, Encryptor};
use ctr::{Ctr, Flavor};

// The generator of tests/oracle.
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
}

// The number at `from`, and where the next one starts.
fn number(data: &[u8], from: usize) -> (u64, usize) {
    let mut i = from;
    let mut value: u64 = 0;
    while i < data.len() && data[i] != b' ' && data[i] != b'\n' {
        value = value * 10 + (data[i] - b'0') as u64;
        i += 1;
    }
    (value, i + 1)
}

fn append(list: &mut Vec<u8>, bytes: &[u8]) {
    let mut i = 0;
    while i < bytes.len() {
        list.push(bytes[i]);
        i += 1;
    }
}

fn append_u64(list: &mut Vec<u8>, value: u64) {
    let mut i = 0;
    while i < 8 {
        list.push((value >> (8 * i)) as u8);
        i += 1;
    }
}

fn status<T, E>(r: &Result<T, E>) -> u8 {
    if r.is_ok() { 0 } else { 1 }
}

fn min(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

fn max(a: usize, b: usize) -> usize {
    if a < b { b } else { a }
}

fn iv_of(bytes: &[u8]) -> [u8; 16] {
    let mut iv = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        iv[i] = bytes[i];
        i += 1;
    }
    iv
}

fn blocks<E: BlockEncrypt, D: BlockDecrypt>(e: E, d: D, data: &[u8]) -> Vec<u8> {
    let mut enc: Vec<[u8; 16]> = Vec::new();
    let mut at = 0;
    while at < data.len() {
        enc.push(iv_of(&data[at..]));
        at += 16;
    }
    let mut dec = enc.clone();
    e.encrypt_blocks(enc.as_mut_slice());
    d.decrypt_blocks(dec.as_mut_slice());
    let mut out = Vec::new();
    let mut i = 0;
    while i < enc.len() {
        append(&mut out, &enc[i]);
        i += 1;
    }
    let mut i = 0;
    while i < dec.len() {
        append(&mut out, &dec[i]);
        i += 1;
    }
    out
}

fn stream<C: BlockEncrypt, F: Flavor>(cipher: C, iv: &[u8; 16], seed: u64, pos: u64, text: &[u8]) -> Vec<u8> {
    let mut s: Ctr<C, F> = Ctr::inner_iv_init(cipher, iv);
    let mut out = Vec::new();
    out.push(status(&s.try_seek(pos)));
    let mut data = text.to_vec();
    let mut other = vec![0u8; text.len()];
    let mut random = Random { state: seed };
    let mut at = 0;
    while at < data.len() {
        let len = min(random.below(40), data.len() - at);
        let op = random.below(3);
        let r = if op == 0 {
            s.try_apply_keystream(&mut data[at..at + len])
        } else if op == 1 {
            s.try_apply_keystream_b2b(&text[at..at + len], &mut other[at..at + len])
        } else {
            s.try_write_keystream(&mut data[at..at + len])
        };
        out.push(status(&r));
        at += max(len, 1);
    }
    append(&mut out, &data);
    append(&mut out, &other);
    let p = s.try_current_pos();
    out.push(status(&p));
    append_u64(&mut out, match p {
        Ok(v) => v,
        Err(_) => 0,
    });
    out
}

fn stream_flavor<C: BlockEncrypt>(flavor: u64, cipher: C, iv: &[u8; 16], seed: u64, pos: u64, text: &[u8]) -> Vec<u8> {
    if flavor == 0 {
        stream::<C, ctr::flavors::Ctr32BE>(cipher, iv, seed, pos, text)
    } else if flavor == 1 {
        stream::<C, ctr::flavors::Ctr32LE>(cipher, iv, seed, pos, text)
    } else if flavor == 2 {
        stream::<C, ctr::flavors::Ctr64BE>(cipher, iv, seed, pos, text)
    } else if flavor == 3 {
        stream::<C, ctr::flavors::Ctr64LE>(cipher, iv, seed, pos, text)
    } else if flavor == 4 {
        stream::<C, ctr::flavors::Ctr128BE>(cipher, iv, seed, pos, text)
    } else {
        stream::<C, ctr::flavors::Ctr128LE>(cipher, iv, seed, pos, text)
    }
}

// Status, the buffer, and the length that came back.
fn finish(ok: bool, buf: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(if ok { 0 } else { 1 });
    append(&mut out, buf);
    append_u64(&mut out, n as u64);
    out
}

// The modes of a cipher that both encrypts and decrypts.
fn modes<C: BlockEncrypt + BlockDecrypt>(cipher: C, kind: u8, a: usize, iv: &[u8; 16], rest: &[u8]) -> Vec<u8> {
    if kind == b'c' {
        return Encryptor::inner_iv_init(cipher, iv).encrypt_padded_vec(rest);
    }
    if kind == b'p' {
        let mut buf = rest.to_vec();
        let r = Encryptor::inner_iv_init(cipher, iv).encrypt_padded(buf.as_mut_slice(), a);
        let (ok, n) = match r {
            Ok(s) => (true, s.len()),
            Err(_) => (false, 0),
        };
        return finish(ok, &buf, n);
    }
    if kind == b'e' {
        let mut buf = rest[a..].to_vec();
        let r = Encryptor::inner_iv_init(cipher, iv).encrypt_padded_b2b(&rest[..a], buf.as_mut_slice());
        let (ok, n) = match r {
            Ok(s) => (true, s.len()),
            Err(_) => (false, 0),
        };
        return finish(ok, &buf, n);
    }
    if kind == b'd' {
        let r = Decryptor::inner_iv_init(cipher, iv).decrypt_padded_vec(rest);
        let mut out = Vec::new();
        match r {
            Ok(text) => {
                out.push(0);
                append(&mut out, &text);
            }
            Err(_) => out.push(1),
        }
        return out;
    }
    if kind == b'q' {
        let mut buf = rest.to_vec();
        let r = Decryptor::inner_iv_init(cipher, iv).decrypt_padded(buf.as_mut_slice());
        let (ok, n) = match r {
            Ok(s) => (true, s.len()),
            Err(_) => (false, 0),
        };
        return finish(ok, &buf, n);
    }
    let mut buf = rest[a..].to_vec();
    let r = Decryptor::inner_iv_init(cipher, iv).decrypt_padded_b2b(&rest[..a], buf.as_mut_slice());
    let (ok, n) = match r {
        Ok(s) => (true, s.len()),
        Err(_) => (false, 0),
    };
    finish(ok, &buf, n)
}

fn answer(kind: u8, size: usize, a: u64, b: u64, c: u64, input: &[u8]) -> Vec<u8> {
    let key = &input[..size];
    let rest = &input[size..];
    if kind == b'b' {
        if size == 16 && a == 0 {
            return blocks(Aes128::new_from_slice(key).unwrap(), Aes128::new_from_slice(key).unwrap(), rest);
        }
        if size == 16 {
            return blocks(Aes128Enc::new_from_slice(key).unwrap(), Aes128Dec::new_from_slice(key).unwrap(), rest);
        }
        if size == 24 && a == 0 {
            return blocks(Aes192::new_from_slice(key).unwrap(), Aes192::new_from_slice(key).unwrap(), rest);
        }
        if size == 24 {
            return blocks(Aes192Enc::new_from_slice(key).unwrap(), Aes192Dec::new_from_slice(key).unwrap(), rest);
        }
        if a == 0 {
            return blocks(Aes256::new_from_slice(key).unwrap(), Aes256::new_from_slice(key).unwrap(), rest);
        }
        return blocks(Aes256Enc::new_from_slice(key).unwrap(), Aes256Dec::new_from_slice(key).unwrap(), rest);
    }
    let iv = iv_of(rest);
    let rest = &rest[16..];
    if kind == b's' {
        if size == 16 {
            return stream_flavor(a, Aes128Enc::new_from_slice(key).unwrap(), &iv, b, c, rest);
        }
        if size == 24 {
            return stream_flavor(a, Aes192Enc::new_from_slice(key).unwrap(), &iv, b, c, rest);
        }
        return stream_flavor(a, Aes256Enc::new_from_slice(key).unwrap(), &iv, b, c, rest);
    }
    if size == 16 {
        return modes(Aes128::new_from_slice(key).unwrap(), kind, a as usize, &iv, rest);
    }
    if size == 24 {
        return modes(Aes192::new_from_slice(key).unwrap(), kind, a as usize, &iv, rest);
    }
    modes(Aes256::new_from_slice(key).unwrap(), kind, a as usize, &iv, rest)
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
        let kind = data[from];
        let (size, next) = number(&data, from + 2);
        let (a, next) = number(&data, next);
        let (b, next) = number(&data, next);
        let (c, next) = number(&data, next);
        let (input, next) = number(&data, next);
        let (output, begin) = number(&data, next);
        let middle = begin + input as usize;
        let stop = middle + output as usize;
        let got = answer(kind, size as usize, a, b, c, &data[begin..middle]);
        if got.as_slice() == &data[middle..stop] {
            passed += 1;
        } else {
            failed += 1;
            if failed <= 20 {
                println!("wrong: the case at byte {} ({})", from, kind as char);
            }
        }
        from = stop + 1;
    }
    println!("vector_test: {} passed, {} failed", passed, failed);
    if failed != 0 || passed < 2 {
        std::process::exit(1);
    }
}
