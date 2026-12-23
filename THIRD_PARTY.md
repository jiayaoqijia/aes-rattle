# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## openssl-rattle

`aes_core`, `aes_sixteen` and `aes_ctr` are copied, with their proofs, from
[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/331dda2e6a51fffd98bdea25e8156dcd8d9fd769) at commit
`331dda2`, where they are `crypto/aes_core`, `crypto/aes_sixteen` and `crypto/aes_ctr`. They follow OpenSSL's
`crypto/aes/aes_core.c`, the half for `OPENSSL_AES_CONST_TIME`, and `crypto/modes/ctr128.c`. Copyright The OpenSSL
Project Authors, under the [Apache License 2.0](licenses/openssl/LICENSE); the changes made for Rattle are under the
GPL-3.0.

These were changed here:

- The `deps` of each `BUILD.bazel` name the packages of this repository.
- `aes_core/proofs/Inverse.antt` moved to `aes_core/specs/Lemmas/Inverse.antt`, so that other packages may cite the
  theorem that `decrypt` undoes `encrypt`. Added to it: that the key schedule gives round keys of 16 bytes for every
  key of 16, 24 or 32 bytes, the theorem `decrypt-encrypt` for every such key, and `encrypt-block`, that encrypting a
  block gives a block. Some of its lemmas were made `pub`, for `aes_sixteen`.
- `aes_sixteen` decrypts as well: `AES_decrypt16`, with `aes_sixteen/src/inverse.rt` and
  `aes_sixteen/proofs/Decrypt.antt`, is new here. It reuses the S-box and MIXCOLUMNS, and takes `add`, `double` and
  `turn2` of `steps.rt`, which were made `pub(crate)`.

`aes_sixteen` keeps 16 blocks bit by bit in vectors, after Emilia Käsper and Peter Schwabe, "Faster and Timing-Attack
Resistant AES-GCM", 2009, and has the S-box of 115 gates of Joan Boyar and René Peralta, "[A new combinational logic
minimization technique with applications to cryptology](https://eprint.iacr.org/2009/191)", 2010.

## The Rust crates `aes`, `ctr`, `cbc` and `block-padding`

Copyright (c) 2018-2025 The RustCrypto Project Developers and Artyom Pavlov, under the MIT or Apache-2.0 license, as
you choose: [aes](licenses/aes), [ctr](licenses/ctr), [cbc](licenses/cbc), [block-padding](licenses/block-padding).

| Files | Follow |
|:--|:--|
| `aes/src` | The interface of `aes` 0.9.4: the nine types, `new`, `new_from_slice`, the methods of `BlockCipherEncrypt` and `BlockCipherDecrypt` of `cipher` 0.5, the conversions between the types, and the messages of `Debug` |
| `ctr/src` | The interface of `ctr` 0.10.1 and of the stream methods of `cipher` 0.5: the six flavors, how each adds the block number to the first block, how many blocks each allows, `try_seek` and `try_current_pos` |
| `cbc/src` | The interface of `cbc` 0.2.1, and the padding of `Pkcs7` in `block-padding` 0.4.2, with its errors and their messages |

`tests/oracle` and `bench/rust` depend on the crates, and `cargo` downloads them. No copy of them is in this
repository.

## The standards

`aes_core/specs/Fips.antt` was written from [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), and
`aes_ctr/specs/Nist.antt` from [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final), which are in the public
domain in the United States. The blocks that `example` checks come from those two. The padding of
`cbc/specs/Mode.antt` is that of [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652), section 6.3. No text is copied
from these.

## Parts of other ports

The pages, the frame of the tests and of the benchmark, and the files under `.github` follow those of
[base64ct-rattle](https://github.com/jiayaoqijia/base64ct-rattle), which is under the same license and has the same
authors.

## The random numbers of the tests

`tests/oracle/src/main.rs` and `tests/vector_test/src/main.rs` have SplitMix64, by Sebastiano Vigna, which is in the
public domain.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
