<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">aes-rattle</h1>

<p align="center">
  <strong>AES, CTR and CBC without tables or branches on secrets, proved to be FIPS 197</strong>
  <br />
  The Rust crates <a href="https://github.com/RustCrypto/block-ciphers/tree/master/aes"><code>aes</code></a>,
  <a href="https://github.com/RustCrypto/block-modes/tree/master/ctr"><code>ctr</code></a> and
  <a href="https://github.com/RustCrypto/block-modes/tree/master/cbc"><code>cbc</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20the%20Rust%20crates-3%2C200%20cases-blue" alt="tested against the Rust crates: 3,200 cases" /></a>
  <img src="https://img.shields.io/badge/constant%20time-not%20proved-orange" alt="constant time: not proved" />
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/RustCrypto/block-ciphers/tree/master/aes"><img src="https://img.shields.io/badge/port%20of-aes%2C%20ctr%2C%20cbc-dea584?logo=rust&amp;logoColor=white" alt="port of: aes, ctr, cbc" /></a>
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
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and
> nobody has audited this code for security. The interface may change without notice.

> [!CAUTION]
> **CBC: never tell a stranger whether the padding was good.** A program that answers one way for a bad padding and
> another for a bad message, or that takes longer for one of them, lets whoever sends it texts decrypt any cipher text,
> a byte at a time. This is the padding oracle attack. Check a MAC over the cipher text before you decrypt, and give
> one error for every failure. Neither CTR nor CBC tells you whether a text was changed: for new code, use an
> authenticated mode such as the AES-GCM of [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle).

> [!IMPORTANT]
> - **Proved, for every key and input:** each block is `encrypt` or `decrypt` of FIPS 197, written out in AnTT, for
>   keys of 16, 24 and 32 bytes, and decryption undoes encryption. Counter mode adds exactly the key stream of its
>   flavor, in any pieces, from any place `try_seek` moves to, and gives an error exactly when the stream is too
>   short. CBC chains the blocks, pads by PKCS #7, takes the padding off exactly when it is good, and gives back the
>   text that was encrypted. Errors come in the crates' order and change nothing, but for one, which the contract
>   names.
> - **Only tested:** that these are the results of the Rust crates: 3,200 cases agree. The messages of the errors.
> - **Missing:** AES-NI and every other instruction for AES, the generic traits of `cipher` (`KeyInit`, `KeyIvInit`,
>   `StreamCipher`, `BlockModeEncrypt` and the rest), paddings other than PKCS #7, `zeroize`, and a `no_std` build.
> - **Limits:** constant time is not proved, nor measured. The source has no branch, early end, table lookup or memory
>   address that depends on a key, a block or a text, but the compiler and the processor decide what runs. Without
>   AES-NI the port is **5 to 8 times slower than the Rust crate with AES-NI** for CTR, for CBC decryption and for many
>   blocks either way, and **about 25 times slower** for one block and for CBC encryption, which must go a block at a
>   time ([Benchmarks](#benchmarks)).

AES encrypts a block of 16 bytes with a key of 16, 24 or 32 bytes, and modes such as CTR and CBC make a cipher of it
for messages of any length. The RustCrypto crates `aes`, `ctr` and `cbc` are the usual ones in Rust. This port has
their types and methods, built from the proved AES of [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle):
OpenSSL's constant-time AES for one block, and a bitsliced AES that encrypts 16 blocks at once in vectors. It is proved
that each block is the AES of the standard, that decryption undoes encryption, that counter mode adds the key stream
the crate defines, and that CBC decryption gives back the padded text.

```rust
use aes::{Aes128, BlockDecrypt, BlockEncrypt};
use cbc::{Decryptor, Encryptor};
use ctr::Ctr128BE;

let cipher = Aes128::new(&key);
let mut block = plain;
cipher.encrypt_block(&mut block);                    // FIPS 197
cipher.decrypt_block(&mut block);
assert!(block == plain);

let mut stream = Ctr128BE::<Aes128>::inner_iv_init(cipher, &counter);
stream.try_apply_keystream(&mut data[..5]).unwrap(); // in pieces of any length
stream.try_apply_keystream(&mut data[5..]).unwrap();
stream.try_seek(0).unwrap();

let sealed = Encryptor::inner_iv_init(cipher, &iv).encrypt_padded_vec(msg);
let back = Decryptor::inner_iv_init(cipher, &iv).decrypt_padded_vec(&sealed);
assert!(back == Ok(msg.to_vec()));
```

| Claim | Basis |
|:--|:--|
| Every block that is encrypted or decrypted is that of FIPS 197, for every key and block, also 16 at a time | **Proved** |
| Decryption undoes encryption | **Proved**, from the definitions alone |
| CTR adds the key stream of its flavor, in any pieces, after any seek; errors come exactly when the stream is too short | **Proved** |
| CBC with PKCS #7 gives back the text that was encrypted, and takes only good padding | **Proved** |
| No function panics, every call ends, and no memory is read or written that shouldn't be | **Proved** |
| It gives the same results as the Rust crates in 3,200 cases | **Tested** |
| No branch, table lookup or address depends on a key or the data | **No claim**: the source is written that way, and nothing checks the machine code |

## Features

- **All nine types** of `aes`: `Aes128`, `Aes192` and `Aes256`, which encrypt and decrypt, and the halves `Aes128Enc`,
  `Aes128Dec` and so on, with the conversions of the crate between them.
- **One block or many**, in place or into another buffer, both ways. `encrypt_blocks` and `decrypt_blocks` take 16
  blocks at a time through the bitsliced code, and so do `encrypt_block` and `decrypt_block`, beside 15 blocks of
  zeros, which is 2.5 times faster than the code for one block.
- **The six counter flavors** of `ctr`: `Ctr32BE`, `Ctr32LE`, `Ctr64BE`, `Ctr64LE`, `Ctr128BE` and `Ctr128LE`, with
  `try_seek`, `try_current_pos` and `check_remaining`. CTR encrypts 16 counter blocks at a time.
- **CBC with PKCS #7**, as `block-padding` 0.4 does it: in place, buffer to buffer, or into a `Vec`, and one block at a
  time without padding. Decryption takes 16 blocks at once, since each needs only the cipher block before it. The
  check of a padding looks at all 16 bytes of the last block, whatever they are.
- **Theorems for callers**: decryption undoes encryption, a key stream in pieces is the stream at once, and CBC gives
  back the text. [`example`](example) proves a function with the last.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3 and [Bazelisk](https://bazel.build/install/bazelisk), installed as
`bazel`. Rattle has no package manager and no binary release, so build its compiler from source first. That takes four
to six hours, needs [rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more. The tests and the benchmarks in Rust need Rust 1.85 or newer, for the crates.

All of it, from Rattle to the benchmarks. Clone Rattle, build it, get this repository beside it, check every proof,
and run the tests:

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)

# This repository, beside it
git clone https://github.com/jiayaoqijia/aes-rattle.git
cd aes-rattle
bazel build //...
bazel run //example

# Write the test cases with the Rust crates, and replay them with the proved program
(cd tests/oracle && cargo run --release -- ../vectors/aes.txt)
bazel run //tests/vector_test -- $PWD/tests/vectors/aes.txt

# Compare the speed with the Rust crates: with AES-NI, with AVX2 too, and without AES-NI
bazel run //bench
(cd bench/rust && cargo run --release)
(cd bench/rust && RUSTFLAGS="-C target-feature=+avx2" cargo run --release --target-dir target-avx2)
(cd bench/rust && RUSTFLAGS='--cfg aes_backend="soft"' cargo run --release --target-dir target-soft)
```

The first build also checks the proofs of Rattle's standard library, which took about 25 minutes here. This library's
own proofs take about ten minutes more on 8 cores.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "aes_rattle")
local_path_override(module_name = "aes_rattle", path = "../aes-rattle")
```

and depend on the libraries in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@aes_rattle//aes",
        "@aes_rattle//ctr",
        "@aes_rattle//cbc",
    ],
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The definitions that the
contracts rest on are short. AES is in [`aes_core/specs/Fips.antt`](aes_core/specs/Fips.antt), as FIPS 197 writes it:

```
cipher Nr w input = add_round_key w Nr (shift_rows (sub_bytes (rounds w (Nr - 1) input)))
encrypt key block = cipher (Nr key) (schedule key) block
decrypt key block = inv_cipher (Nr key) (schedule key) block
```

The key stream of CTR is in [`ctr/specs/Counter.antt`](ctr/specs/Counter.antt). Block `j` of the stream is the
cipher of the first block with `j` added to its counter, in the flavor's width (32, 64 or 128 bits) and byte order:

```
counter bits big iv j = iv with its counter field plus j, modulo 2^bits
keystream E bits big iv pos n = the n bytes from byte pos of E (counter … 0) ++ E (counter … 1) ++ …
fits bits pos n = pos + n ≤ 16 * (2^bits - 1)
```

CBC and its padding are in [`cbc/specs/Mode.antt`](cbc/specs/Mode.antt):

```
chain E iv (n + 1) X = E (take 16 X ⊕ iv) ++ chain E (E (take 16 X ⊕ iv)) n (drop 16 X)
unchain D iv (n + 1) Y = (D (take 16 Y) ⊕ iv) ++ unchain D (take 16 Y) n (drop 16 Y)
pad m = m ++ replicate k k, where k = 16 - length m % 16
well_padded P = 16 ≤ length P, and the last byte k is 1 to 16, and the last k bytes are k
```

```mermaid
flowchart LR
    src["<b>aes, ctr, cbc</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>specs</b><br/>FIPS 197, the key stream,<br/>the chaining"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>proofs</b><br/>answers to the goals"] --> antt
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
| `new`, `new_from_slice` | The cipher of the key. `new_from_slice` gives `InvalidLength` for a key of another length |
| `encrypt_block`, `decrypt_block`, `_b2b` | `encrypt key block` and `decrypt key block`. `decrypt_block` also says that it gives back `p` for a block that is `encrypt key p` |
| `encrypt_blocks`, `decrypt_blocks` | The list of those, in place |
| `encrypt_blocks_b2b`, `decrypt_blocks_b2b` | The same into `out`, or `NotEqualError` if the lengths differ, with `out` as it was |
| `Ctr::try_apply_keystream`, `try_write_keystream`, `try_apply_keystream_b2b` | If `fits`, the text plus `keystream` from the position, or the stream itself, and the position moves on by the length. Otherwise an error, and nothing changes. `_b2b` first checks that the lengths agree |
| `Ctr::apply_keystream`, `seek` | The same, for a caller that proves that the stream is long enough |
| `Ctr::try_seek`, `try_current_pos` | Move to byte `pos` if `pos ≤ 16 * (2^bits - 1)`, and else an error; the position if it fits in a `u64` |
| `Encryptor::encrypt_padded`, `_b2b`, `_vec` | `chain` of `pad` of the text, or `PadError` if there is no room, with the buffer as it was |
| `Decryptor::decrypt_padded`, `_b2b`, `_vec` | `unchain` of the cipher text, and the text without its padding if `well_padded`; `UnpadError` if it is no whole number of blocks, or the padding is bad |
| `encrypt_block`, `decrypt_block` of the modes | One block chained, and the state moves on |

The libraries are marked `#![total]`: no function panics, and every call ends. The theorems for callers are under
`specs/Lemmas`:

| Lemma | Says |
|:--|:--|
| `decrypt-encrypt key p` ([aes](aes/specs/Lemmas/Inverse.antt)) | `decrypt key (encrypt key p) ≡ p` for every key of 16, 24 or 32 bytes and every block |
| `encrypt-block key p` | `encrypt key p` is a block |
| `pieces E bits big iv p a b` ([ctr](ctr/specs/Lemmas/Pieces.antt)) | The stream added to `a ++ b` is the stream added to `a`, then to `b` from where `a` ended |
| `decrypt-encrypt-padded key iv m` ([cbc](cbc/specs/Lemmas/RoundTrip.antt)) | Unchaining `chain` of `pad m` gives `pad m`, its padding is good, and taking it off gives `m` |

[`example`](example) uses `decrypt-encrypt-padded` to prove that a function which encrypts and decrypts with CBC always
gives back its text.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definitions and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: the contracts in `aes/src`, `ctr/src` and `cbc/src`, and the definitions above.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat
  model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how long a call takes or what can be learnt from its timing, and nothing about padding
oracles, which depend on what a program tells others. A program can still end because it has no stack or heap left.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones. The parts from openssl-rattle came with their proofs; the lemma that a key of
any size gives round keys, which `decrypt-encrypt` needs, is new, and so is the inverse cipher on 16 blocks.

| Part | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| `aes`, `ctr` and `cbc`, new here | 1,308 | 381 | 1,580 |
| The inverse cipher on 16 blocks, new here in `aes_sixteen` | 91 | 28 | 282 |
| `aes_core`, `aes_sixteen` and `aes_ctr`, from openssl-rattle | 755 | 408 | 3,708 |

Most of the new proof is about places in buffers: that 16 blocks packed into 256 bytes come back in their places, that
the key stream left over from one call is the start of the next, and that the padding is read where it was written.
The inverse cipher was short to prove, since it reuses the S-box and MIXCOLUMNS of encryption, which were proved
already: one check over the 256 bytes, and one over each entry of the inverse matrix.

## Design

**One block.** `aes_core` is the half of OpenSSL's `aes_core.c` for `OPENSSL_AES_CONST_TIME`: the S-box is computed
from the inverse in GF(2^8), on eight bytes at once in a 64-bit word, and no table is read. Its key schedule gives the
round keys.

**Sixteen blocks.** `aes_sixteen` keeps 256 bytes bit by bit, in 8 vectors of 32 bytes: vector `k` has bit `k` of
every byte. The S-box is then a fixed row of 115 `^` and `&` on whole vectors, and the rows and columns move by
shuffles. CTR uses it for 16 counter blocks at a time, `encrypt_blocks` and `decrypt_blocks` for 16 blocks at a time,
and `encrypt_block` and `decrypt_block` with one block and 15 blocks of zeros, since that is still 2.5 times as fast as
the code for one.

**Sixteen blocks back.** The inverse cipher takes the round keys of encryption from the last to the first, as
INVCIPHER of FIPS 197 does. INVSUBBYTES is the S-box between two copies of the inverse A⁻¹ of its affine map:
A⁻¹ (S (A⁻¹ y)) is (A⁻¹ y)⁻¹, 18 more gates on each side of the 115. INVMIXCOLUMNS is MIXCOLUMNS after a cheaper step,
which adds 4 • (a + c) to the bytes a and c of each column, and 4 • (b + d) to b and d. INVSHIFTROWS is a shuffle.

```mermaid
flowchart LR
    k["key"] --> s["<b>key schedule</b><br/>aes_core"]
    s --> p["<b>planes</b><br/>round keys, bit by bit"]
    p --> six["<b>16 blocks</b><br/>aes_sixteen:<br/>encrypt_block, encrypt_blocks,<br/>CTR"]
    p --> back["<b>16 blocks back</b><br/>aes_sixteen:<br/>decrypt_block, decrypt_blocks"]
    six --> cbce["CBC encryption"]
    back --> cbcd["CBC decryption"]
    classDef step fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    class s,p,six,back step
```

**Counter mode.** A `Ctr` keeps its cipher, its first counter block, how many blocks it has used, and the bytes of the
last block that are not used yet. A call uses those first, then 16 blocks at a time, then single blocks, and keeps
what is left of the last one. The contract sees only the position in bytes, so pieces of any length are the same as
one call.

**Padding.** `check_padding` reads the last byte `k`, then looks at all 16 bytes of the last block, joining with `|`
whether each that should be `k` is not, and answers once, at the end. It has no early end, whatever the bytes are.

**Errors.** The crates' checks are made in their order, and before anything is written, so an error leaves every
buffer and state as it was. The one exception is the crates' too: after a bad padding, the buffer of `decrypt_padded`
and the output of `decrypt_padded_b2b` hold the decrypted blocks.

## API

| Part | Available |
|:--|:--|
| Ciphers | `Aes128`, `Aes192`, `Aes256`, `Aes128Enc` to `Aes256Enc`, `Aes128Dec` to `Aes256Dec`, with `new`, `new_from_slice`, `key_size`, `block_size`, `Clone`, `Copy`, `Debug`, and `From` of `Aes128Enc` into `Aes128` and `Aes128Dec`, and so on |
| `BlockEncrypt` | `encrypt_block`, `encrypt_block_b2b`, `encrypt_blocks`, `encrypt_blocks_b2b`, `encrypt_sixteen` |
| `BlockDecrypt` | `decrypt_block`, `decrypt_block_b2b`, `decrypt_blocks`, `decrypt_blocks_b2b`, `decrypt_sixteen` |
| `ctr` | `Ctr32BE`, `Ctr32LE`, `Ctr64BE`, `Ctr64LE`, `Ctr128BE`, `Ctr128LE`, with `inner_iv_init`, `check_remaining`, `try_apply_keystream`, `apply_keystream`, `try_apply_keystream_b2b`, `try_write_keystream`, `try_seek`, `seek`, `try_current_pos`, `get_core`, `Clone`, `Debug` |
| `cbc` | `Encryptor` and `Decryptor`, with `inner_iv_init`, `iv_state`, `set_iv`, `encrypt_block` or `decrypt_block`, `encrypt_padded`, `encrypt_padded_b2b`, `encrypt_padded_vec`, `decrypt_padded`, `decrypt_padded_b2b`, `decrypt_padded_vec`, `Clone`, `Debug` |
| Errors | `InvalidLength`, `NotEqualError`, `StreamCipherError`, `OverflowError`, `PadError`, `UnpadError`, with `Debug`, `Display`, `PartialEq` and `std::error::Error` |

Blocks are `[u8; 16]` and keys `[u8; 16]`, `[u8; 24]` or `[u8; 32]`, where the crates use the arrays of `hybrid-array`.
A mode takes its cipher by value, as `inner_iv_init` does in the crates; to make one from a key, call `new` on the
cipher first.

### What is missing

- AES-NI, VAES and the instructions of other processors, which the crate picks at run time.
- The traits of `cipher` 0.5 as traits: `KeyInit`, `KeyIvInit`, `InnerIvInit`, `StreamCipher`, `StreamCipherSeek`,
  `BlockModeEncrypt`, `BlockModeDecrypt` and the rest, and `try_current_pos` into other integer types than `u64`.
- The paddings `ZeroPadding`, `Iso7816`, `AnsiX923` and `NoPadding`, and the `inout` methods.
- `zeroize`, and a `no_std` build.
- A proof about time. See the box at the top.

## Use it with an AI model

[`skills/aes-rattle`](skills/aes-rattle/SKILL.md) is a skill for Claude Code and other tools that read [Agent
Skills](https://agentskills.io). It tells the model how to add the libraries to a project, which mode to choose, what
each function promises, and how to use that in a proof. In Claude Code:

```
/plugin marketplace add jiayaoqijia/aes-rattle
/plugin install aes-rattle@aes-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/aes-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Encrypt a file in CTR mode with AES-256, in pieces of 4 KiB, and prove that decrypting it in other pieces gives the
> file back.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`aes`](aes) | The nine cipher types and the two traits, with their contracts |
| [`ctr`](ctr) | Counter mode, with the definition of the key stream and `pieces` |
| [`cbc`](cbc) | Cipher block chaining and PKCS #7, with their definition and the round trip |
| [`aes_core`](aes_core) | AES for one block and FIPS 197 in AnTT, from openssl-rattle |
| [`aes_sixteen`](aes_sixteen) | AES for 16 blocks, bit by bit, from openssl-rattle |
| [`aes_ctr`](aes_ctr) | Counter mode of NIST SP 800-38A, from openssl-rattle; `ctr` uses its `add` |
| [`example`](example) | A small program with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes test cases with the Rust crates |
| [`tests/vector_test`](tests/vector_test) | The proved program that replays them |
| [`bench`](bench) | The benchmarks, here and in Rust |

## Tests

The proved program replays 3,200 cases and compares each with what the Rust crates `aes` 0.9.4, `ctr` 0.10.1 and
`cbc` 0.2.1 gave. Each of 400 rounds takes a random key of 16, 24 and 32 bytes in turn, and a random first block:

- up to 19 random blocks, encrypted and decrypted with the whole cipher or with its two halves;
- a text of up to 699 bytes in counter mode, in each of the six flavors in turn, after a seek to the start, to a
  random place, to near the end of a 32-bit counter's stream, or to a random 64-bit position, in random pieces that
  are applied in place, buffer to buffer, or written as the bare stream; then the status of each piece, the text, the
  other buffer and `try_current_pos`;
- CBC: a text of up to 99 bytes padded and encrypted into a `Vec`, in place in a buffer of random size and with a
  random length of the message, and into a buffer of random size; then cipher texts decrypted into a `Vec`, in place
  and into a buffer of random size, of which half are spoilt: a bit changed, the end cut off, or random blocks.

Every status, every buffer after the call and every length agree. The [quickstart](#quickstart) has the commands.
[`example`](example) checks the vectors of FIPS 197 for AES-128 and AES-256 and of NIST SP 800-38A for CTR and CBC.

<details>
<summary><b>Twenty-three planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time:

- `Aes128::new_from_slice` takes keys longer than 16 bytes
- `Aes256::new_from_slice` refuses every key
- `Aes128::decrypt_block` encrypts
- `Ctr32BE` reads its counter one byte too early
- CTR takes the key stream to have one block more than it has
- CTR counts 15 blocks for each 16 that it encrypts at once
- `try_seek` keeps one byte too few of the block it lands in
- `try_current_pos` forgets the bytes of the block that are left
- `try_apply_keystream` refuses every slice
- `encrypt_padded_vec` pads a whole block with zeros
- CBC takes a last byte of 0 as good padding
- CBC doesn't check the first byte of the padding
- `encrypt_padded` writes past a buffer with room for the text but not the padding
- `decrypt_padded_b2b` takes an output one block too short
- `decrypt_padded_vec` refuses every text
- `encrypt_blocks` takes a group of 16 when only 15 blocks are left
- `encrypt_blocks_b2b` takes an output longer than the input
- the inverse of the S-box's affine map forgets bit 0 of its constant
- INVSHIFTROWS turns row 1 the wrong way
- INVMIXCOLUMNS adds 2 • (a + c) where it should add 4 • (a + c)
- the inverse cipher takes the round keys in the order of encryption
- CBC decryption of 16 blocks chains each to the plain block before it
- `decrypt_padded` refuses a text of an odd number of blocks

Each time the build stopped with a goal that was open or false for some value, and made no executable. Bugs that the
build refused only because a proof no longer fit the code aren't counted.

</details>

## Benchmarks

One call, and the lower the better. `Rust` is the crates compiled by rustc 1.97 with LTO, which pick AES-NI at run
time on this processor, an Intel Xeon at 2.2 GHz. Rattle always assumes a processor with AVX2, and the next column
lets rustc assume it too. `Rust, soft` is the crate's own code without AES-NI (`--cfg aes_backend="soft"`), its
fixsliced AES. Each figure is the best of three runs of nine.

| Cipher | Call | Length | This port | Rust | Rust with AVX2 | Rust, soft | Port ÷ Rust | Port ÷ soft |
|:--|:--|:--|--:|--:|--:|--:|--:|--:|
| Aes128 | `encrypt_block` | 16 B | 444 ns | 17.6 ns | 17.6 ns | 470 ns | 25× | 0.95× |
| Aes128 | `encrypt_blocks` | 1 MiB | 1.85 ms | 245 µs | 238 µs | 7.72 ms | 8× | 0.24× |
| Aes128 | `decrypt_blocks` | 1 MiB | 2.00 ms | 247 µs | 247 µs | 8.48 ms | 8× | 0.24× |
| Aes128 | `Ctr128BE` | 1 MiB | 1.9 ms | 342 µs | 311 µs | 7.86 ms | 6× | 0.24× |
| Aes128 | `encrypt_padded_vec` | 1 MiB | 29.8 ms | 1.22 ms | 1.22 ms | 31.5 ms | 24× | 0.94× |
| Aes128 | `decrypt_padded_vec` | 1 MiB | 2.14 ms | 400 µs | 576 µs | 8.72 ms | 5× | 0.25× |
| Aes256 | `encrypt_block` | 16 B | 606 ns | 23.6 ns | 23.6 ns | 732 ns | 26× | 0.83× |
| Aes256 | `encrypt_blocks` | 1 MiB | 2.51 ms | 345 µs | 344 µs | 10.2 ms | 7× | 0.25× |
| Aes256 | `decrypt_blocks` | 1 MiB | 2.72 ms | 345 µs | 344 µs | 11.4 ms | 8× | 0.24× |
| Aes256 | `Ctr128BE` | 1 MiB | 2.57 ms | 439 µs | 421 µs | 10.3 ms | 6× | 0.25× |
| Aes256 | `encrypt_padded_vec` | 1 MiB | 40.7 ms | 1.62 ms | 1.62 ms | 43 ms | 25× | 0.95× |
| Aes256 | `decrypt_padded_vec` | 1 MiB | 2.86 ms | 496 µs | 687 µs | 11.8 ms | 6× | 0.24× |

**How much slower than AES-NI.** CTR, `encrypt_blocks`, `decrypt_blocks` and CBC decryption take 16 blocks at once,
and are 5 to 8 times slower than the crate with AES-NI, and four times faster than the crate's own code without it.
One block, and CBC encryption, which must go a block at a time, are about 25 times slower than with AES-NI, and as fast
as the crate's code without it. Prefer CTR, where speed matters. Times for 1 KiB are in the same ratios.

## FAQ

**Is it constant time?** Not proved. The source has no branch, early end, table lookup or memory address on a key, a
block or a text, but the compiler and the processor decide what runs. If that matters, check the machine code of your
build and measure it.

**Why does a bad padding still change my buffer?** Decryption writes the blocks first and then looks at the padding,
so that the time doesn't depend on where the padding is bad. The contract says what the buffer holds then. Throw it
away, and don't show it to anyone.

**Can I tell a user that the padding was bad?** Not a user who sent the cipher text. See the box at the top.

**Why are the modes generic, when only AES is here?** Any type with `BlockEncrypt` or `BlockDecrypt` can be used, as in
the crates, and the contracts speak of its key. The only such types are those of AES.

**Which of the crates' advisories does this rule out?** RustSec lists none for `aes`, `ctr`, `cbc`, `block-padding` or
`cipher`.

## Security

Please report security bugs [privately on GitHub](https://github.com/jiayaoqijia/aes-rattle/security/advisories/new)
and not in a public issue. [SECURITY.md](SECURITY.md) says more.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and propose a change.

## License and credits

GPL-3.0-only, see [LICENSE](LICENSE). The interface is that of the Rust crates
[`aes`](https://github.com/RustCrypto/block-ciphers/tree/master/aes),
[`ctr`](https://github.com/RustCrypto/block-modes/tree/master/ctr),
[`cbc`](https://github.com/RustCrypto/block-modes/tree/master/cbc) and
[`block-padding`](https://github.com/RustCrypto/utils/tree/master/block-padding) by the RustCrypto developers, under MIT
or Apache-2.0, whose notices are in [`licenses`](licenses). AES for one and for 16 blocks is from
[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle), after OpenSSL, under the Apache License 2.0.
[THIRD_PARTY.md](THIRD_PARTY.md) has the details.
