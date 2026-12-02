# -*- coding: utf-8 -*-
# Protected AES-Smash key-recovery checker.
# Reads a JSON object {"key_hex": "<32 hex chars>"} on stdin.
# Verifies the candidate key reproduces every public (plaintext, ciphertext)
# pair in target.json under reduced-round AES-128, and prints a JSON result on
# stdout. Standard library only; no network, no imports of sibling modules.
import json
import os
import sys

# ---- minimal standard AES-128 with reduced-round support -------------------
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r & 0xff


def _key_expansion(key):
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _encrypt_block(key, pt, rounds):
    w = _key_expansion(key)
    s = [[pt[r + 4 * c] for c in range(4)] for r in range(4)]
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[c][r]
    for rnd in range(1, rounds):
        for r in range(4):
            for c in range(4):
                s[r][c] = SBOX[s[r][c]]
        for r in range(1, 4):
            s[r] = s[r][r:] + s[r][:r]
        for c in range(4):
            a = [s[r][c] for r in range(4)]
            s[0][c] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
            s[1][c] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
            s[2][c] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
            s[3][c] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[rnd * 4 + c][r]
    for r in range(4):
        for c in range(4):
            s[r][c] = SBOX[s[r][c]]
    for r in range(1, 4):
        s[r] = s[r][r:] + s[r][:r]
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[rounds * 4 + c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))


def main():
    reference = 128
    fail = {"passed": False, "work_log2": reference, "bits_lost": 0,
            "matched_pairs": 0, "total_pairs": 0, "rounds": 0}
    try:
        data = json.load(sys.stdin)
    except Exception:
        print(json.dumps(fail))
        return
    key_hex = data.get("key_hex", "")
    claimed = data.get("work_log2", None)
    # The hosted sandbox runs this file as /snapshot/entrypoint.py and mounts the
    # declared data files at /snapshot/files/<root-relative path>. Local runs keep
    # target.json beside this file. Search the known locations.
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        "/snapshot/files/checkers/target.json",
        os.path.join(here, "files", "checkers", "target.json"),
        os.path.join(here, "target.json"),
        os.path.join(os.getcwd(), "checkers", "target.json"),
        os.path.join(os.getcwd(), "target.json"),
    ]
    target = None
    for path in candidates:
        try:
            with open(path, "r", encoding="utf-8") as f:
                target = json.load(f)
            break
        except (OSError, ValueError):
            continue
    if target is None:
        print(json.dumps(fail))
        return
    rounds = int(target["rounds"])
    reference = int(target.get("reference_work_log2", 128))
    pairs = target["pairs"]
    total = len(pairs)

    # The declared work must be an integer in [0, reference]; higher means no
    # improvement over exhaustive key search, lower is a bigger smash.
    work_ok = isinstance(claimed, int) and not isinstance(claimed, bool) and 0 <= claimed <= reference
    key_ok = isinstance(key_hex, str) and len(key_hex) == 32
    matched = 0
    if key_ok:
        try:
            key = bytes.fromhex(key_hex)
        except ValueError:
            key_ok = False
    if key_ok and len(key) == 16:
        for pair in pairs:
            pt = bytes.fromhex(pair["pt"])
            ct = bytes.fromhex(pair["ct"])
            if _encrypt_block(key, pt, rounds) == ct:
                matched += 1
    key_recovered = key_ok and total > 0 and matched == total
    passed = bool(key_recovered and work_ok)
    work_log2 = claimed if work_ok else reference
    print(json.dumps({
        "passed": passed,
        "work_log2": work_log2,
        "bits_lost": (reference - work_log2) if passed else 0,
        "matched_pairs": matched,
        "total_pairs": total,
        "rounds": rounds,
    }))


if __name__ == "__main__":
    main()
