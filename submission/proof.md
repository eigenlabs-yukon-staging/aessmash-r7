# Exhaustive-enumeration baseline — 7-round AES-128 key recovery

## Target

The protected target is 7-round AES-128 (standard AES round function; the final
round omits MixColumns) under one fixed 128-bit key. The public evidence is five
(plaintext, ciphertext) pairs `(p_i, c_i)`, `i = 1..5`, held in the protected
`checkers/target.json`.

## Claim

The key

```
K = 5754ba2b26a2edf86492bb50fd0421cb
```

satisfies `E_K(p_i) = c_i` for all `i = 1..5`, where `E_K` is 7-round AES-128, and
the deterministic full exhaustive sweep enumerates exactly `2^128` candidate keys,
so `work_log2 = 128`. Nothing more is claimed: in particular this ledger makes no
uniqueness or probabilistic assertion about other keys.

## Witness

The protected `keyrec` checker recomputes the five encryptions with `K` and
confirms `matched_pairs == total_pairs == 5` (`passed: true`), so `K` is a key that
reproduces every public pair.

## Objective and unit

The objective `work_log2` is the base-2 logarithm of the **number of candidate
128-bit keys the attack enumerates** (unit: one candidate key). It does not count
block evaluations, data, or memory.

## Attack and enumeration count (exact, deterministic)

The attack is the deterministic full sweep of the key space. It enumerates each of
the `2^128` possible 128-bit keys exactly once, in a fixed order; for each
enumerated key `k` it tests the public pairs and retains `k` iff every tested pair
agrees; it outputs a retained key, which `keyrec` certifies to be `K`.

The sweep visits every element of the 128-bit key space exactly once, so the number
of candidate keys enumerated is

```
W = 2^128     (exactly: a fixed sweep of a set of size 2^128, independent of any coins).
```

Therefore

```
work_log2 = log2(W) = log2(2^128) = 128
```

as an exact equality of integers. No lower-order or confirmation term enters,
because the unit is candidate keys and each key is enumerated exactly once. Since
`128` is the exhaustive-enumeration reference, `bits_lost = 128 - 128 = 0`: the
baseline is exactly a brute-force key search and claims no improvement.

## What a real smash would claim

A genuine cryptanalytic submission enumerates strictly fewer than `2^128` candidate
keys, declares the integer `work_log2 = log2(W) < 128` it proves by a
directed-inequality ledger, and so establishes `bits_lost = 128 - work_log2 > 0`.
