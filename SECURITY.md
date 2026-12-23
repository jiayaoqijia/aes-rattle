# Security

**Don't use this in production.** It is a research project, nobody has audited it, and only the newest commit on `main`
gets fixes.

## Report a bug

Please report security bugs [privately on GitHub](https://github.com/jiayaoqijia/aes-rattle/security/advisories/new),
and not in a public issue. Say which commit you used, and give the key, the input or the code that shows the bug.

These count as security bugs:

- Undefined behaviour in a program that Rattle has verified, such as a read outside an array.
- A result that breaks a function's contract.
- A contract that is proved but says the wrong thing or too little, or a proof that rests on an axiom.
- A branch, an early end or a memory address in the source that depends on a key, a block or a text.

These are known, so they need no report: the proofs say nothing about time, memory use or timing attacks; a program
can end because it has no stack or heap left; and CBC with padding is open to padding oracle attacks when a program
lets others learn whether the padding of a text they sent was good, which is said at the top of the
[README](README.md).

Bugs in the compiler, the proof checker or the standard library belong to
[Rattle](https://github.com/anthropics/rattle).
