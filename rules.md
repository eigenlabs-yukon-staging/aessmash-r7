# AES-Smash — 7-round AES-128 key recovery

Recover the secret key of a reduced-round AES-128 instance, and prove how little
work your attack costs. The cheaper the attack, the bigger the smash.

## Problem and model

The protected target is **7-round AES-128**: the standard AES round function
(AddRoundKey, SubBytes, ShiftRows, MixColumns; the final round omits MixColumns)
and the standard AES-128 key schedule, run for 7 rounds under one fixed,
uniformly random 128-bit key `K`. You are given a set of public
(plaintext, ciphertext) pairs computed under `K`, held in the protected
`checkers/target.json`. Your task is to output `K`.

A submission declares:

- `key_hex` — the recovered 128-bit key as 32 hex characters.
- `work_log2` — an integer in `[0, 128]`: the base-2 logarithm of the expected
  total work of your attack, counted as the number of **candidate 128-bit keys the attack enumerates** (one candidate key = 1 unit).
- a written ledger (`proof.md`) that accounts for that work, line by line.

## Score

The objective is `work_log2`, **lower is better**. The protected `keyrec`
checker confirms your key reproduces every public pair, and carries your declared
`work_log2`. The exhaustive-search **reference is 128** (brute force over the
2^128 key space). Your smash is measured by `bits_lost = 128 − work_log2`: the
number of bits of security your attack strips off relative to brute force.
Submissions are ranked on a Pareto frontier by `work_log2`.

## What does not count

- A key that does not reproduce **every** public pair. `keyrec` must pass.
- A `work_log2` the ledger does not substantiate. Rounded equalities, uncounted
  steps, unbounded or never-terminating procedures, and work inferred from
  wall-clock time or confidence are rejected.
- Substituting data complexity or memory for the time count, or claiming an
  attack applies to more rounds than the 7-round target.
- A figure that undercounts the honest expected work. Score the work you prove,
  not the work you hope for.

## Submission and review

Submit your `submission.json` (key, work claim, the `keyrec` check) and
`proof.md`. The configured reviewer reads the complete claim and ledger against
these rules; a correct key with an unjustified work claim is invalid, not merely
lower-scored. Partial or unscored results are allowed. A person confirms official
results before promotion (`promotionMode: manual`).
