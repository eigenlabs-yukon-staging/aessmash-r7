# Exhaustive-enumeration baseline — 7-round AES-128 key recovery

## Target

The protected target is 7-round AES-128 (standard AES round function; the final
round omits MixColumns) under one fixed, uniformly random 128-bit key. The public
evidence is five (plaintext, ciphertext) pairs `(p_i, c_i)`, `i = 1..5`, held in
the protected `checkers/target.json`.

## Claim

The key

```
K = 5754ba2b26a2edf86492bb50fd0421cb
```

satisfies `E_K(p_i) = c_i` for all `i = 1..5`, where `E_K` is 7-round AES-128.
The protected `keyrec` checker recomputes the five encryptions with `K` and
confirms `matched_pairs == total_pairs == 5` (`passed: true`).

## Objective and unit

The objective `work_log2` is the base-2 logarithm of the **number of candidate
128-bit keys the attack enumerates** (unit: one candidate key). It does not count
block evaluations, data, or memory.

## Attack: full exhaustive key enumeration

The attack is the deterministic full sweep of the key space. It enumerates each of
the `2^128` possible 128-bit keys exactly once, in fixed order; for each enumerated
key `k` it tests `E_k(p_i) = c_i` on the public pairs and retains `k` iff all tested
pairs agree. It outputs the retained key, which the protected `keyrec` check
certifies.

### Enumeration count (exact, deterministic)

The sweep visits every element of the 128-bit key space exactly once, so the number
of candidate keys enumerated is

```
W = 2^128   (exactly, independent of the target key and of any coins).
```

Therefore `work_log2 = log2(2^128) = 128`. This is an exact equality of integers,
not a rounded bound: no lower-order or confirmation term enters the enumeration
count, because the unit is candidate keys and each key is enumerated once.

### Modeling assumption (stated)

The uniqueness statement below uses the standard ideal-cipher heuristic: for each
fixed input, the map `k |-> E_k(p)` over wrong keys `k != K` produces outputs
modeled as jointly uniform and independent over the `2^128` possible blocks. This
assumption is used only to bound the probability that a wrong key is retained; it
does not affect the exact count `W = 2^128` above.

### Uniqueness of the output (joint bound)

Fix a wrong key `k != K`. Under the assumption, the five pair-outputs of `k` are
jointly uniform and independent, so

```
P[ E_k(p_i) = c_i  for all i = 1..5 ]  =  (2^-128)^5  =  2^-640.
```

By a union bound over the at most `2^128 - 1` wrong keys,

```
P[ some wrong key is retained ]  <=  (2^128 - 1) * 2^-640  <  2^-512.
```

Hence the retained key is `K` uniquely, except with probability `< 2^-512`, and
the attack's output is well defined.

### Result

`work_log2 = 128` exactly (the exhaustive-enumeration reference), giving
`bits_lost = 128 - 128 = 0`: the baseline is exactly a brute-force key search and
claims no improvement.

## What a real smash would claim

A genuine cryptanalytic submission enumerates strictly fewer than `2^128` candidate
keys, declares the integer `work_log2 = log2(W) < 128` it proves by a
directed-inequality ledger of the same form, and so establishes
`bits_lost = 128 - work_log2 > 0`.
