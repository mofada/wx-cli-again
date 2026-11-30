#!/usr/bin/env python3
"""Static recon of Weixin.dll to locate WCDB cipher-config anchors.

Reads the DLL file directly (no injection, no admin, no running WeChat needed)
and reports file offsets (RVAs) of the strings that identify the DB key setup
function. These anchors are the first step to deriving a hook RVA for a given
WeChat version.

Usage:
    python recon.py [path-to-Weixin.dll]
"""
import mmap
import sys

ANCHORS = [
    b"com.Tencent.WCDB.Config.Cipher",
    b"WCDB.Config.Cipher",
    b"Config.Cipher",
    b"MMV1",
    b"setCipherKey",
    b"setCipherKeyWithoutUpdate",
    b"cipherConfig",
    b"CipherConfig",
    b"sqlite3_key",
    b"PBKDF2",
]


def search_narrow(mm, needle):
    hits = []
    start = 0
    while True:
        i = mm.find(needle, start)
        if i == -1:
            break
        hits.append(i)
        start = i + 1
    return hits


def search_wide(mm, needle):
    """Search UTF-16LE encoding of a string."""
    wide = needle.decode("latin-1").encode("utf-16-le")
    hits = []
    start = 0
    while True:
        i = mm.find(wide, start)
        if i == -1:
            break
        hits.append(i)
        start = i + 2
    return hits


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else r"D:\Program Files\Weixin\4.2.1.10\Weixin.dll"
    with open(path, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        size = mm.size()
        print(f"file: {path}")
        print(f"size: {size} bytes ({size/1024/1024:.1f} MB)\n")
        for a in ANCHORS:
            narrow = search_narrow(mm, a)
            wide = search_wide(mm, a)
            print(f"=== {a!r}  (narrow={len(narrow)}, utf16={len(wide)}) ===")
            for o in narrow[:12]:
                print(f"    RVA 0x{o:08X} (file offset {o})")
            for o in wide[:12]:
                print(f"    RVA 0x{o:08X} (utf16le)")
            if not narrow and not wide:
                print("    (not found)")
            print()
        mm.close()


if __name__ == "__main__":
    main()
