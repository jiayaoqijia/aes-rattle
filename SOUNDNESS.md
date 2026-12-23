# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Each block is AES of FIPS 197.** For every key of 16, 24 or 32 bytes and every block, `encrypt_block` gives
`encrypt key block` and `decrypt_block` gives `decrypt key block`, as
[`aes_core/specs/Fips.antt`](aes_core/specs/Fips.antt) defines them: the key schedule, `SubBytes`, `ShiftRows`,
`MixColumns`, `AddRoundKey` and their inverses. The methods on many blocks give the list of those, and
`encrypt_sixteen` and `decrypt_sixteen`, which counter mode and CBC decryption use, give the same for 16 blocks at once,
though they compute them bit by bit in vectors. Single blocks, too, go through that code, beside 15 blocks of zeros.
The inverse S-box of that code is the S-box between two affine maps, which a proof checks on all 256 bytes against
INVSBOX of the standard, and its INVMIXCOLUMNS is MIXCOLUMNS after another step, which a proof checks entry by entry of
the matrix.

**Decryption undoes encryption.** [`aes_core/specs/Lemmas/Inverse.antt`](aes_core/specs/Lemmas/Inverse.antt) proves
`decrypt key (encrypt key p) ≡ p` for every key of 16, 24 or 32 bytes and every block, from the definitions alone. The
contract of each `decrypt_block` carries it.

**Counter mode adds the key stream.** For each of the six flavors, `try_apply_keystream` adds to a slice the next bytes
of the stream that [`ctr/specs/Counter.antt`](ctr/specs/Counter.antt) defines: block `j` of the stream is the cipher of
the first block with `j` added to its counter, in the flavor's width and byte order. The cipher's position moves on by
the slice's length, so a text applied in any pieces gives what it gives at once, which
[`ctr/specs/Lemmas`](ctr/specs/Lemmas/Pieces.antt) proves as `pieces`. `try_seek` moves to any byte that the stream has,
and `try_current_pos` gives the position. Each `try_` method gives an error, and changes nothing, exactly when the
stream is too short.

**CBC chains the blocks, and the padding is PKCS #7.** `encrypt_padded` and the others give `chain` of
[`cbc/specs/Mode.antt`](cbc/specs/Mode.antt) of the padded text, and the decryptors give `unchain` and take the padding
off exactly when `well_padded` holds. [`cbc/specs/Lemmas`](cbc/specs/Lemmas/RoundTrip.antt) proves that decrypting what
was padded and encrypted gives back the text, for every key, first block and text.

**Errors are the crate's, in its order**, and change nothing but in one case: after a bad padding, `decrypt_padded` and
`decrypt_padded_b2b` leave the buffer decrypted. Their contracts say so.

**No function panics, and every call ends.** Each library is marked `#![total]`.

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate has `unsafe`, calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Does the time depend on the key or the data? | **Nothing is proved or measured.** The source has no branch, early end or memory address that depends on them, and no table lookup: the S-box is computed. But nothing checks the machine code, and the compiler may add branches |
| Can a padding error be used against me? | The proofs don't say. Whether the padding was good must never be told to anyone who sent the text, nor shown by the time an answer takes. `check_padding` looks at all 16 bytes whatever they are |
| Is a cipher text authentic? | Neither mode says. Check a MAC, or use an authenticated mode |
| Is an error's message right? | It has no contract. The messages are those of the crates |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved. There is no AES-NI |
| Does it behave as the Rust crates do? | 3,200 cases give the same results. The contracts say nothing of the crates |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definitions.** `Fips.antt` is about 190 lines. It defines the S-box as FIPS 197 does, by the inverse in
  GF(2^8) and an affine map, and the proof checker compares it with the table of the standard for all 256 bytes. The key stream is about 40 lines, and the chaining and padding
  about 60.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.
- The last check used Bazel's disk cache from earlier builds.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
