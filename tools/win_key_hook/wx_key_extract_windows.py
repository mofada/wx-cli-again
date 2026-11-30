#!/usr/bin/env python3
"""wx-cli Windows key extractor for WeChat 4.x (incl. 4.1.10+/4.2.x).

Fills the gap in wx-cli's Windows scanner: wx-cli's `wx init` only does the
old `x'<key><salt>'` raw-key memory scan, which WeChat removed in 4.1.10+.
This tool instead does a **passive, read-only** runtime scan of WCDB's
`Config.Cipher` object (ReadProcessMemory, no code injection, no admin needed
for same-user WeChat), derives each DB's 32-byte AES page key, verifies every
key against the SQLCipher-4 page-1 HMAC, and writes the result directly into
wx-cli's `all_keys.json` + `config.json` format.

The Config.Cipher scan algorithm is adapted from TANGandXUE/wcdb-key-tool
(https://github.com/TANGandXUE/wcdb-key-tool), verified working on WeChat
4.2.1.10 (25/26 DBs; the one miss is the optional migrate/unspportmsg.db).

Usage:
    python wx_key_extract_windows.py                 # auto-detect db_storage + write next to config
    python wx_key_extract_windows.py --db-dir DIR    # explicit db_storage
    python wx_key_extract_windows.py --out-dir DIR   # where to write all_keys.json + config.json
    python wx_key_extract_windows.py --json-only     # print JSON to stdout, write nothing

No third-party packages required (uses ctypes + stdlib only).
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import glob
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
IV_SZ = 16
HMAC_SZ = 64
RESERVE_SZ = 80
SQLITE_HDR = b"SQLite format 3\x00"

# WCDB cipher-config anchor string and the XOR mask that decodes the adjacent blob.
WINDOWS_CONFIG_CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
WINDOWS_CONFIG_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b450048844c2448488944254048584c24"
)
WINDOWS_MAX_USER_ADDRESS = 0x0000_8000_0000_0000
WINDOWS_CONFIG_BLOB_MAX = 1024
WINDOWS_CONFIG_LITERAL_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")
_HEX_RE = re.compile(rb"x'([0-9a-fA-F]{64,192})'")


# ---------------------------------------------------------------------------
# SQLCipher-4 verification (page-1 HMAC), independent of any tool.
# ---------------------------------------------------------------------------

def verify_enc_key(enc_key: bytes, db_page1: bytes) -> bool:
    salt = db_page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
    content = db_page1[SALT_SZ:PAGE_SZ - RESERVE_SZ + IV_SZ]
    stored = db_page1[PAGE_SZ - HMAC_SZ:PAGE_SZ]
    hm = hmac.new(mac_key, content, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return hmac.compare_digest(hm.digest(), stored)


def collect_db_files(db_dir: str) -> tuple[list, dict]:
    db_files = []
    salt_to_dbs = {}
    for root, _dirs, files in os.walk(db_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            path = os.path.join(root, name)
            if os.path.getsize(path) < PAGE_SZ:
                continue
            with open(path, "rb") as f:
                page1 = f.read(PAGE_SZ)
            rel = os.path.relpath(path, db_dir)
            salt = page1[:SALT_SZ].hex()
            db_files.append((rel, path, os.path.getsize(path), salt, page1))
            salt_to_dbs.setdefault(salt, []).append(rel)
    return db_files, salt_to_dbs


# ---------------------------------------------------------------------------
# WeChat process discovery.
# ---------------------------------------------------------------------------

def get_wechat_pids() -> list[tuple[int, int]]:
    r = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
        capture_output=True, text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    pids = []
    for line in r.stdout.strip().split("\n"):
        if not line.strip():
            continue
        p = line.strip('"').split('","')
        if len(p) >= 5:
            pid = int(p[1])
            mem = int(p[4].replace(",", "").replace(" K", "").strip() or "0")
            pids.append((pid, mem))
    if not pids:
        raise RuntimeError("Weixin.exe 未运行")
    pids.sort(key=lambda x: x[1], reverse=True)
    for pid, mem in pids:
        print(f"[+] Weixin.exe PID={pid} ({mem // 1024}MB)")
    return pids


# ---------------------------------------------------------------------------
# Process memory access (ctypes, read-only).
# ---------------------------------------------------------------------------

kernel32 = ctypes.WinDLL("kernel32")
MEM_COMMIT = 0x1000
READABLE = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_uint64), ("AllocationBase", ctypes.c_uint64),
        ("AllocationProtect", wt.DWORD), ("_pad1", wt.DWORD),
        ("RegionSize", ctypes.c_uint64), ("State", wt.DWORD),
        ("Protect", wt.DWORD), ("Type", wt.DWORD), ("_pad2", wt.DWORD),
    ]


def read_mem(h, addr, sz):
    buf = ctypes.create_string_buffer(sz)
    n = ctypes.c_size_t(0)
    if kernel32.ReadProcessMemory(h, ctypes.c_uint64(addr), buf, sz, ctypes.byref(n)):
        return buf.raw[: n.value]
    return None


def enum_regions(h):
    regs = []
    addr = 0
    mbi = MBI()
    while addr < 0x7FFFFFFFFFFF:
        if kernel32.VirtualQueryEx(h, ctypes.c_uint64(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if mbi.State == MEM_COMMIT and mbi.Protect in READABLE and 0 < mbi.RegionSize < 500 * 1024 * 1024:
            regs.append((mbi.BaseAddress, mbi.RegionSize))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regs


def iter_region_chunks(regions, read_region, chunk_size=2 * 1024 * 1024, overlap=0):
    for base, size in regions:
        offset = 0
        tail = b""
        tail_base = base
        while offset < size:
            cur = min(chunk_size, size - offset)
            chunk = read_region(base + offset, cur) or b""
            data_base = tail_base if tail else base + offset
            data = tail + chunk
            if data:
                yield data_base, data
                if overlap:
                    tail = data[-overlap:]
                    tail_base = data_base + max(0, len(data) - len(tail))
                else:
                    tail = b""
                    tail_base = base + offset + cur
            else:
                tail = b""
                tail_base = base + offset + cur
            offset += cur


def find_bytes_in_regions(regions, read_region, needle):
    addrs = set()
    overlap = max(0, len(needle) - 1)
    for data_base, haystack in iter_region_chunks(regions, read_region, overlap=overlap):
        pos = haystack.find(needle)
        while pos >= 0:
            addrs.add(data_base + pos)
            pos = haystack.find(needle, pos + 1)
    return addrs


def xor_repeat(data, mask):
    return bytes(v ^ mask[i % len(mask)] for i, v in enumerate(data))


def u64_from(data, off):
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, off)[0]


def probable_32_byte_key(data):
    return len(data) == KEY_SZ and len(set(data)) >= 15 and data not in (b"\x00" * KEY_SZ, b"\xff" * KEY_SZ)


def config_key_candidates(blob):
    if not blob or len(blob) > WINDOWS_CONFIG_BLOB_MAX:
        return []
    decoded = xor_repeat(blob, WINDOWS_CONFIG_XOR_MASK)
    out = []
    seen = set()
    for m in WINDOWS_CONFIG_LITERAL_RE.finditer(decoded):
        run = m.group(1).decode("ascii").lower()
        starts = [0]
        if len(run) > 96:
            starts.extend(range(0, len(run) - 63, 32))
            starts.append(len(run) - 64)
        for start in dict.fromkeys(starts):
            if start < 0 or start + 64 > len(run):
                continue
            enc_hex = run[start:start + 64]
            try:
                enc = bytes.fromhex(enc_hex)
            except ValueError:
                continue
            if not probable_32_byte_key(enc):
                continue
            salt = run[start + 64:start + 96] if start + 96 <= len(run) else None
            item = (enc_hex, salt)
            if item not in seen:
                seen.add(item)
                out.append(item)
    return out


def scan_config_cipher(pid, regions, read_region, read_m, db_files, salt_to_dbs, key_map, remaining):
    needle_addrs = find_bytes_in_regions(regions, read_region, WINDOWS_CONFIG_CIPHER_NAME)
    if not needle_addrs:
        return 0
    pair_patterns = [
        struct.pack("<Q", a) + struct.pack("<Q", len(WINDOWS_CONFIG_CIPHER_NAME))
        for a in needle_addrs
    ]
    seen_config_ptrs = set()
    seen_candidates = set()
    matched = 0
    for base, data in iter_region_chunks(regions, read_region, overlap=0x80):
        if not remaining:
            break
        for pattern in pair_patterns:
            pos = data.find(pattern)
            while pos >= 0:
                qaddr = base + pos
                node = read_m(qaddr - 0x10, 0x50)
                if not node or len(node) < 0x40:
                    pos = data.find(pattern, pos + 1)
                    continue
                if u64_from(node, 0x10) not in needle_addrs or u64_from(node, 0x18) != len(WINDOWS_CONFIG_CIPHER_NAME):
                    pos = data.find(pattern, pos + 1)
                    continue
                config_ptr = u64_from(node, 0x28)
                if not (0x10000 <= config_ptr < WINDOWS_MAX_USER_ADDRESS):
                    pos = data.find(pattern, pos + 1)
                    continue
                seen_config_ptrs.add(config_ptr)
                obj = read_m(config_ptr + 0x88, 0x28)
                if not obj or len(obj) < 0x18:
                    pos = data.find(pattern, pos + 1)
                    continue
                data_ptr = u64_from(obj, 0x8)
                data_len = u64_from(obj, 0x10)
                if not (0 < data_len <= WINDOWS_CONFIG_BLOB_MAX and 0x10000 <= data_ptr < WINDOWS_MAX_USER_ADDRESS):
                    pos = data.find(pattern, pos + 1)
                    continue
                blob = read_m(data_ptr, int(data_len))
                if not blob or len(blob) != data_len:
                    pos = data.find(pattern, pos + 1)
                    continue
                for enc_hex, salt_hex in config_key_candidates(blob):
                    if (enc_hex, salt_hex) in seen_candidates:
                        continue
                    seen_candidates.add((enc_hex, salt_hex))
                    enc = bytes.fromhex(enc_hex)
                    target = [salt_hex] if salt_hex in remaining else list(remaining)
                    for s in target:
                        if s not in remaining:
                            continue
                        for _rel, _p, _sz, dbs, page1 in db_files:
                            if dbs == s and verify_enc_key(enc, page1):
                                key_map[s] = enc_hex
                                remaining.discard(s)
                                matched += 1
                                break
                pos = data.find(pattern, pos + 1)
    return matched


def legacy_raw_key_scan(pid, regions, read_region, db_files, salt_to_dbs, key_map, remaining):
    for base, size in regions:
        if not remaining:
            break
        data = read_region(base, size)
        if not data:
            continue
        for m in _HEX_RE.finditer(data):
            hex_str = m.group(1).decode()
            if len(hex_str) < 96:
                continue
            enc_hex, salt_hex = hex_str[:64], hex_str[64:96]
            if salt_hex not in remaining:
                continue
            enc = bytes.fromhex(enc_hex)
            for _rel, _p, _sz, s, page1 in db_files:
                if s == salt_hex and verify_enc_key(enc, page1):
                    key_map[salt_hex] = enc_hex
                    remaining.discard(salt_hex)
                    break


# ---------------------------------------------------------------------------
# db_storage auto-detection (mirrors wx-cli config.rs logic).
# ---------------------------------------------------------------------------

def auto_detect_db_dir():
    appdata = os.environ.get("APPDATA", "")
    config_dir = os.path.join(appdata, "Tencent", "xwechat", "config")
    if not os.path.isdir(config_dir):
        return None
    data_roots = []
    for ini in glob.glob(os.path.join(config_dir, "*.ini")):
        content = None
        for enc in ("utf-8", "gbk"):
            try:
                with open(ini, "r", encoding=enc) as f:
                    content = f.read(1024).strip()
                break
            except UnicodeDecodeError:
                continue
        if content and os.path.isdir(content):
            data_roots.append(content)
    candidates = []
    for root in data_roots:
        for m in glob.glob(os.path.join(root, "xwechat_files", "*", "db_storage")):
            if os.path.isdir(m) and m not in candidates:
                candidates.append(m)
    return candidates[0] if candidates else None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="wx-cli Windows key extractor (WeChat 4.x)")
    ap.add_argument("--db-dir", help="db_storage directory (default: auto-detect)")
    ap.add_argument("--out-dir", help="directory to write all_keys.json + config.json")
    ap.add_argument("--json-only", action="store_true", help="print JSON to stdout, write nothing")
    args = ap.parse_args()

    db_dir = args.db_dir or auto_detect_db_dir()
    if not db_dir:
        print("[ERROR] 未能自动检测 db_storage，请用 --db-dir 指定")
        sys.exit(1)
    db_dir = os.path.abspath(db_dir)
    print(f"[*] db_storage: {db_dir}")

    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        print(f"[ERROR] {db_dir} 下没有可解密的 .db 文件")
        sys.exit(1)
    print(f"找到 {len(db_files)} 个数据库, {len(salt_to_dbs)} 个不同 salt")

    pids = get_wechat_pids()
    key_map = {}
    remaining = set(salt_to_dbs.keys())

    for pid, _mem in pids:
        h = kernel32.OpenProcess(0x0010 | 0x0400, False, pid)
        if not h:
            print(f"[WARN] 无法打开 PID={pid}，跳过（如需请以管理员运行）")
            continue
        try:
            regions = enum_regions(h)
            n = scan_config_cipher(
                pid, regions,
                lambda base, size, _h=h: read_mem(_h, base, size),
                lambda addr, size, _h=h: read_mem(_h, addr, size),
                db_files, salt_to_dbs, key_map, remaining,
            )
            print(f"[+] PID={pid} Config.Cipher 扫描命中 {n} 个新 salt")
        finally:
            kernel32.CloseHandle(h)
        if not remaining:
            break

    # Fall back to legacy raw-key scan for any DBs still missing.
    if remaining:
        print("[INFO] 仍有未命中 salt，回退 legacy raw-key 扫描…")
        for pid, _mem in pids:
            h = kernel32.OpenProcess(0x0010 | 0x0400, False, pid)
            if not h:
                continue
            try:
                regions = enum_regions(h)
                legacy_raw_key_scan(
                    pid, regions,
                    lambda base, size, _h=h: read_mem(_h, base, size),
                    db_files, salt_to_dbs, key_map, remaining,
                )
            finally:
                kernel32.CloseHandle(h)
            if not remaining:
                break

    if not key_map:
        print("[ERROR] 未能提取到任何密钥")
        sys.exit(1)

    # Build wx-cli format: { "rel/path": { "enc_key": "<64hex>" } }
    result = {}
    for rel, _p, _sz, salt, _page1 in db_files:
        if salt in key_map:
            result[rel.replace("\\", "/")] = {"enc_key": key_map[salt]}

    summary = []
    for rel, _p, _sz, salt, _page1 in db_files:
        mark = "OK" if salt in key_map else "MISSING"
        summary.append((mark, rel.replace("\\", "/"), salt))
    for mark, rel, salt in summary:
        print(f"  {mark:<7} {rel}  (salt={salt[:8]}…)")

    if args.json_only:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return

    out_dir = args.out_dir or os.path.dirname(os.path.abspath(sys.argv[0]))
    os.makedirs(out_dir, exist_ok=True)
    keys_path = os.path.join(out_dir, "all_keys.json")
    cfg_path = os.path.join(out_dir, "config.json")
    with open(keys_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    cfg = {
        "db_dir": db_dir,
        "keys_file": "all_keys.json",
        "decrypted_dir": "decrypted",
        "wechat_process": "Weixin.exe",
    }
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    print(f"\n密钥已写入: {keys_path} ({len(result)} 个)")
    print(f"配置已写入: {cfg_path}")


if __name__ == "__main__":
    main()
