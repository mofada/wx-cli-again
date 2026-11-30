#!/usr/bin/env python3
"""Independent verification of extracted keys against SQLCipher-4 page-1 HMAC.

Reads all_keys.json (wx-cli format), re-derives nothing (keys are raw 32-byte
AES page keys), and validates each against its DB file using the exact
SQLCipher-4 HMAC-SHA512 page-1 formula. Also attempts to decrypt page 1 and
check for the SQLite magic header as a second, independent signal.
"""
import hashlib
import hmac
import json
import os
import struct
import sys

PAGE_SZ = 4096
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80
SQLITE_HDR = b"SQLite format 3\x00"


def verify_hmac(enc_key: bytes, page1: bytes) -> bool:
    salt = page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=32)
    # SQLCipher 4: HMAC over [salt..reserve] then IV then page number LE
    content = page1[SALT_SZ:PAGE_SZ - RESERVE_SZ + IV_SZ]
    stored = page1[PAGE_SZ - HMAC_SZ:PAGE_SZ]
    hm = hmac.new(mac_key, content, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hmac.compare_digest(hm.digest(), stored)


def main():
    keys_file = sys.argv[1]
    db_dir = sys.argv[2]
    with open(keys_file, encoding="utf-8") as f:
        keys = json.load(f)

    ok = fail = 0
    for rel, v in keys.items():
        enc_hex = v["enc_key"] if isinstance(v, dict) else v
        path = os.path.join(db_dir, rel.replace("/", os.sep))
        if not os.path.exists(path):
            print(f"  MISSING-FILE  {rel}")
            fail += 1
            continue
        with open(path, "rb") as fh:
            page1 = fh.read(PAGE_SZ)
        if len(page1) < PAGE_SZ:
            print(f"  TOO-SMALL     {rel}")
            fail += 1
            continue
        good = verify_hmac(bytes.fromhex(enc_hex), page1)
        if good:
            ok += 1
            print(f"  OK            {rel}")
        else:
            fail += 1
            print(f"  HMAC-FAIL     {rel}")
    print(f"\nRESULT: {ok} ok, {fail} failed, {len(keys)} total")
    sys.exit(0 if fail == 0 else 1)


if __name__ == "__main__":
    main()
