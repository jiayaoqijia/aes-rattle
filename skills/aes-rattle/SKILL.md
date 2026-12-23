---
name: aes-rattle
description: "Use aes-rattle, proved AES-128, AES-192 and AES-256 for Rattle, with counter mode (CTR) and cipher block chaining (CBC) with PKCS #7 padding, in the style of the RustCrypto crates aes, ctr and cbc. Use when Rattle code (.rt files) encrypts or decrypts blocks or messages with AES, when porting Rust code that uses the `aes`, `ctr` or `cbc` crates, or when a proof has to say what a cipher text stands for."
license: GPL-3.0-only
---

# aes-rattle

AES as in FIPS 197, one block or many, in the types `Aes128`, `Aes192`, `Aes256` and their halves `Aes128Enc`,
`Aes128Dec` and so on. Counter mode in six flavors, `Ctr32BE` to `Ctr128LE`, and CBC with PKCS #7 padding. The
contracts are proved, so your own proofs can build on them. Constant time is **not** proved: the source has no branch,
early end or address that depends on a key or the data, but nothing checks the machine code. There is no AES-NI, so it
is 5 to 8 times slower than the Rust crate on a processor that has it for CTR, CBC decryption and many blocks, and
about 25 times slower for one block and CBC encryption.

## Choose the mode

- For new code, prefer an authenticated mode, such as AES-GCM in
  [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle). Neither CTR nor CBC says whether a text was changed.
- **CBC: never let a stranger learn whether the padding was good.** A server that answers differently, or in another
  time, for a bad padding lets an attacker decrypt any text, a byte at a time. Check a MAC over the cipher text before
  you decrypt, and give one error for every failure.
- CTR: never use the same key and first counter block twice. A flavor's counter has room for `2^bits - 1` blocks; past
  that the `try_` methods give an error.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `aes-rattle`. If there is none, clone `https://github.com/jiayaoqijia/aes-rattle.git` beside
   the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "aes_rattle")
   local_path_override(module_name = "aes_rattle", path = "../aes-rattle")
   ```

3. Add `"@aes_rattle//aes"`, and `"@aes_rattle//ctr"` or `"@aes_rattle//cbc"`, to the `deps` of the target in
   `BUILD.bazel`, beside `"@rattle//library/std"`. To cite the definitions in proofs, add `"@aes_rattle//aes_core"` too.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Call it

```rattle
use aes::{Aes128, Aes256, BlockDecrypt, BlockEncrypt};
use cbc::{Decryptor, Encryptor};
use ctr::Ctr128BE;

let cipher = Aes256::new(&key);                                  // key: [u8; 32]
let other = Aes128::new_from_slice(&bytes)?;                     // Err(InvalidLength) unless 16 bytes
cipher.encrypt_block(&mut block);                                // block: [u8; 16]
cipher.decrypt_block(&mut block);

let mut stream = Ctr128BE::<Aes256>::inner_iv_init(cipher, &iv);
stream.try_apply_keystream(&mut data)?;                          // in any pieces
stream.try_seek(0)?;                                             // back to the start

let sealed = Encryptor::inner_iv_init(cipher, &iv).encrypt_padded_vec(msg);
let back = Decryptor::inner_iv_init(cipher, &iv).decrypt_padded_vec(&sealed);   // Ok(msg) or Err(UnpadError)
```

- **Errors change nothing**, except one: `decrypt_padded` and `decrypt_padded_b2b` leave the buffer decrypted when the
  padding is bad. Don't read it, and don't show it.
- `encrypt_padded` and `encrypt_padded_b2b` give `PadError` if the buffer has no room for the text and its padding,
  which is always 1 to 16 bytes: a text of 16 bytes takes 32.
- `try_apply_keystream_b2b` first checks that the two slices are as long, then that the stream has room.
- A `Ctr` is not `Copy`, but the ciphers are: making a `Ctr`, `Encryptor` or `Decryptor` copies the key schedule.

## Prove with it

A cipher is seen as its key, a list of bytes; in a generic contract, the key of `C` is `C-BlockEncrypt.key c` or
`C-BlockDecrypt.key c`. `Rattle.aes_core.specs` has `encrypt key block` and `decrypt key block`, and `Block b` (16
bytes). `Rattle.ctr.specs` has `keystream E bits big iv pos n`: the `n` bytes of the stream from byte `pos`, and
`fits bits pos n`. `Rattle.cbc.specs` has `chain E iv n text`, `unchain D iv n text`, `pad m`, `well_padded p` and
`pad_len p`. `sum a b` (bytewise XOR) is in `Rattle.aes_core.specs.Fips`.

| Lemma | Says |
|:--|:--|
| `aes`: `decrypt-encrypt key p k b` | `decrypt key (encrypt key p) ≡ p`, for a `Key key` and a `Block p` |
| `aes`: `encrypt-block key p k b` | `Block (encrypt key p)` |
| `ctr`: `pieces E bits big iv p a b` | The stream applied to `a ++ b` is that applied to `a`, then to `b` from where `a` ended |
| `cbc`: `decrypt-encrypt-padded key iv m k b bytes` | Chaining `pad m` and unchaining it gives `pad m`, its padding is good, and taking it off gives `m` |

They are in `Rattle.aes.specs.Lemmas.Inverse`, `Rattle.ctr.specs.Lemmas` and `Rattle.cbc.specs.Lemmas`. `Key k` is a
length of 16, 24 or 32 with every item below 256; `Bytes m` says that each item is below 256.
[`example/proofs/Lib.antt`](../../example/proofs/Lib.antt) proves with `decrypt-encrypt-padded` that a function which
encrypts and decrypts with CBC gives back its text.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
