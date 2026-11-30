/// Windows WeChat 进程内存密钥扫描器
///
/// 两条互补的**只读**提取路径（都只用 OpenProcess + ReadProcessMemory，不注入代码）：
/// 1. **WCDB Config.Cipher 运行时扫描**（微信 4.1.10+ / 4.2.x 主路径）：
///    定位 `com.Tencent.WCDB.Config.Cipher` 字符串对象，顺藤摸瓜读其相邻 blob，
///    经固定 XOR mask 解码出 `x'<64hex_key><32hex_salt>'` 字面量，取出 32-byte AES key。
/// 2. **老式 raw-key 内存扫描**（微信 4.0.x ~ 4.1.9.x）：直接搜
///    `x'<64hex_key><32hex_salt>'` 字符串。
///
/// 两者产出的候选 key 统一交给 `match_key_hexes` 用 SQLCipher-4 page-1 HMAC 校验。
/// Config.Cipher 算法适配自 TANGandXUE/wcdb-key-tool，在微信 4.2.1.10 实测 25/26 命中。
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::path::Path;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32First, Process32Next, PROCESSENTRY32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use super::{
    collect_db_salts, decode_key_hex, is_writable_readable_page, match_key_hexes, scan_key_patterns,
    unique_key_hexes, KeyEntry, MAX_PATTERN_BYTES,
};

const CHUNK_SIZE: usize = 2 * 1024 * 1024;

// ── WCDB Config.Cipher 运行时扫描常量 ────────────────────────────────────
const CONFIG_CIPHER_NAME: &[u8] = b"com.Tencent.WCDB.Config.Cipher";
const CONFIG_XOR_MASK: [u8; 32] = [
    0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48,
    0x8b, 0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48, 0x89, 0x44, 0x25, 0x40, 0x48, 0x58,
    0x4c, 0x24,
];
const CONFIG_BLOB_MAX: usize = 1024;
const MAX_USER_ADDRESS: u64 = 0x0000_8000_0000_0000;

// ── Windows PAGE_* base protections（与 WinNT.h 一致） ────────────────────
const WIN_PAGE_READONLY: u32 = 0x02;
const WIN_PAGE_READWRITE: u32 = 0x04;
const WIN_PAGE_WRITECOPY: u32 = 0x08;
const WIN_PAGE_EXECUTE: u32 = 0x10;
const WIN_PAGE_EXECUTE_READ: u32 = 0x20;
const WIN_PAGE_EXECUTE_READWRITE: u32 = 0x40;
const WIN_PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
const WIN_PAGE_GUARD: u32 = 0x100;
const WIN_PAGE_NOCACHE: u32 = 0x200;
const WIN_PAGE_WRITECOMBINE: u32 = 0x400;

/// 枚举所有 Weixin.exe 进程 PID。
fn find_wechat_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    // SAFETY: CreateToolhelp32Snapshot 标准 Windows API
    let snap = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(s) => s,
        Err(_) => return pids,
    };
    let mut entry = PROCESSENTRY32 {
        dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
        ..Default::default()
    };
    // SAFETY: Process32First/Process32Next 标准快照遍历
    unsafe {
        if Process32First(snap, &mut entry).is_ok() {
            loop {
                let name =
                    std::ffi::CStr::from_ptr(entry.szExeFile.as_ptr() as *const i8).to_string_lossy();
                if name.eq_ignore_ascii_case("Weixin.exe") {
                    pids.push(entry.th32ProcessID);
                }
                if Process32Next(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    pids
}

/// 打开进程句柄；失败返回 None（由调用方决定跳过还是报错）。
fn open_process(pid: u32) -> Option<HANDLE> {
    // SAFETY: OpenProcess 请求读取权限
    unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid).ok() }
}

/// 读取目标进程内存；失败/部分失败返回 None 或截断后的缓冲。
fn read_process_memory(process: HANDLE, addr: usize, size: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; size];
    let mut bytes_read: usize = 0;
    // SAFETY: ReadProcessMemory 读取目标进程内存
    let ok = unsafe {
        ReadProcessMemory(
            process,
            addr as *const _,
            buf.as_mut_ptr() as *mut _,
            size,
            Some(&mut bytes_read),
        )
        .is_ok()
    };
    if ok && bytes_read > 0 {
        buf.truncate(bytes_read);
        Some(buf)
    } else {
        None
    }
}

/// 判断 Windows 页面保护是否可读（剥离 GUARD/NOCACHE/WRITECOMBINE 后比 base）。
fn is_readable_page(protect: u32) -> bool {
    let base = protect & !(WIN_PAGE_GUARD | WIN_PAGE_NOCACHE | WIN_PAGE_WRITECOMBINE);
    matches!(
        base,
        WIN_PAGE_READONLY
            | WIN_PAGE_READWRITE
            | WIN_PAGE_WRITECOPY
            | WIN_PAGE_EXECUTE
            | WIN_PAGE_EXECUTE_READ
            | WIN_PAGE_EXECUTE_READWRITE
            | WIN_PAGE_EXECUTE_WRITECOPY
    )
}

/// 枚举已提交的可读内存区域（含只读 .rdata，Config.Cipher 字符串对象所在处）。
fn enum_readable_regions(process: HANDLE) -> Vec<(usize, usize)> {
    let mut regions = Vec::new();
    let mut addr: usize = 0;
    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: VirtualQueryEx 枚举进程内存区域
        let ret = unsafe {
            VirtualQueryEx(
                process,
                Some(addr as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 {
            break;
        }
        let region_size = mbi.RegionSize;
        let base = mbi.BaseAddress as usize;
        if mbi.State == MEM_COMMIT
            && is_readable_page(mbi.Protect.0)
            && region_size > 0
            && region_size < 500 * 1024 * 1024
        {
            regions.push((base, region_size));
        }
        addr = base.saturating_add(region_size);
        if addr == 0 {
            break;
        }
    }
    regions
}

/// 按 CHUNK_SIZE 分块遍历可读区域，`overlap` 保证跨块边界的短模式不丢失。
fn for_each_chunk(
    process: HANDLE,
    regions: &[(usize, usize)],
    overlap: usize,
    mut f: impl FnMut(usize, &[u8]),
) {
    for &(base, size) in regions {
        let mut offset = 0usize;
        while offset < size {
            let chunk_size = std::cmp::min(CHUNK_SIZE, size - offset);
            let addr = base + offset;
            if let Some(buf) = read_process_memory(process, addr, chunk_size) {
                f(addr, &buf);
            }
            if chunk_size > overlap {
                offset += chunk_size - overlap;
            } else {
                offset += chunk_size;
            }
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn u64_from(buf: &[u8], off: usize) -> u64 {
    if off + 8 > buf.len() {
        return 0;
    }
    let bytes: [u8; 8] = buf[off..off + 8].try_into().unwrap_or([0u8; 8]);
    u64::from_le_bytes(bytes)
}

fn xor_repeat(data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ CONFIG_XOR_MASK[i % CONFIG_XOR_MASK.len()])
        .collect()
}

/// 过滤明显不是密钥的 32-byte 值（全零/全 FF/低熵）。
fn probable_key_hex(hex: &str) -> bool {
    let Some(key) = decode_key_hex(hex) else {
        return false;
    };
    if key == [0u8; 32] || key == [0xffu8; 32] {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0u32;
    for &b in &key {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
    }
    distinct >= 15
}

/// 从 Config.Cipher blob（XOR 解码后）提取候选 `(key_hex, salt_hex?)`。
///
/// blob 经 `xor_repeat` 解码后含 `x'<64hex_key><32hex_salt>'` 字面量；每个
/// 字面量按多个对齐窗口切片出 64-hex key（salt 若存在则一并带出）。
fn config_key_candidates(blob: &[u8]) -> Vec<(String, Option<String>)> {
    let decoded = xor_repeat(blob);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0usize;
    while i + 1 < decoded.len() {
        if (decoded[i] != b'x' && decoded[i] != b'X') || decoded[i + 1] != b'\'' {
            i += 1;
            continue;
        }
        let hex_start = i + 2;
        let mut j = hex_start;
        while j < decoded.len() && (j - hex_start) < 192 && decoded[j].is_ascii_hexdigit() {
            j += 1;
        }
        let run_len = j - hex_start;
        if run_len < 64 || j >= decoded.len() || decoded[j] != b'\'' {
            i += 1;
            continue;
        }
        let run_hex: String = decoded[hex_start..j]
            .iter()
            .map(|&b| (b as char).to_ascii_lowercase())
            .collect();
        let mut starts: Vec<usize> = vec![0];
        if run_hex.len() > 96 {
            let mut s = 0usize;
            while s < run_hex.len() - 63 {
                starts.push(s);
                s += 32;
            }
            starts.push(run_hex.len() - 64);
        }
        let mut seen_start = HashSet::new();
        for start in starts {
            if !seen_start.insert(start) || start + 64 > run_hex.len() {
                continue;
            }
            let enc_key_hex = &run_hex[start..start + 64];
            if !probable_key_hex(enc_key_hex) {
                continue;
            }
            let salt = if start + 96 <= run_hex.len() {
                Some(run_hex[start + 64..start + 96].to_string())
            } else {
                None
            };
            let item = (enc_key_hex.to_string(), salt);
            if seen.insert(item.clone()) {
                out.push(item);
            }
        }
        i = j + 1;
    }
    out
}

/// 在进程内存中定位 `com.Tencent.WCDB.Config.Cipher` 字符串的所有地址。
fn find_needle_addresses(process: HANDLE, regions: &[(usize, usize)]) -> Vec<usize> {
    let mut addrs = Vec::new();
    let overlap = CONFIG_CIPHER_NAME.len().saturating_sub(1);
    for_each_chunk(process, regions, overlap, |base, data| {
        let mut pos = find_bytes(data, CONFIG_CIPHER_NAME);
        while let Some(p) = pos {
            addrs.push(base + p);
            pos = find_bytes(&data[p + 1..], CONFIG_CIPHER_NAME).map(|x| x + p + 1);
        }
    });
    // 跨块 overlap 可能重复命中同一地址，去重后再构造配对模式
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}

/// WCDB Config.Cipher 运行时扫描：返回去重后的 32-byte key（64-hex）。
///
/// 返回本进程新增到 `out` 的候选数。
fn scan_config_cipher_keys(process: HANDLE, out: &mut Vec<String>) -> usize {
    let regions = enum_readable_regions(process);
    if regions.is_empty() {
        return 0;
    }
    let needle_addrs = find_needle_addresses(process, &regions);
    if needle_addrs.is_empty() {
        return 0;
    }

    // 字符串对象的内存形态：<指针 u64><长度 u64>，长度 = CONFIG_CIPHER_NAME.len()。
    let mut patterns: Vec<[u8; 16]> = Vec::with_capacity(needle_addrs.len());
    for &a in &needle_addrs {
        let mut p = [0u8; 16];
        p[..8].copy_from_slice(&(a as u64).to_le_bytes());
        p[8..].copy_from_slice(&(CONFIG_CIPHER_NAME.len() as u64).to_le_bytes());
        patterns.push(p);
    }

    let mut keys: HashSet<String> = HashSet::new();
    let mut seen_candidates: HashSet<(String, Option<String>)> = HashSet::new();

    for_each_chunk(process, &regions, 0x80, |base, data| {
        for pat in &patterns {
            let mut pos = find_bytes(data, pat);
            while let Some(p) = pos {
                let qaddr = base + p;
                if qaddr >= 0x10 {
                    if let Some(node) = read_process_memory(process, qaddr - 0x10, 0x50) {
                        if node.len() >= 0x40 {
                            let node_ptr = u64_from(&node, 0x10);
                            let node_len = u64_from(&node, 0x18);
                            if needle_addrs.contains(&(node_ptr as usize))
                                && node_len == CONFIG_CIPHER_NAME.len() as u64
                            {
                                let config_ptr = u64_from(&node, 0x28);
                                if config_ptr >= 0x10000 && config_ptr < MAX_USER_ADDRESS {
                                    if let Some(obj) =
                                        read_process_memory(process, (config_ptr + 0x88) as usize, 0x28)
                                    {
                                        if obj.len() >= 0x18 {
                                            let data_ptr = u64_from(&obj, 0x8);
                                            let data_len = u64_from(&obj, 0x10);
                                            if data_len > 0
                                                && data_len <= CONFIG_BLOB_MAX as u64
                                                && data_ptr >= 0x10000
                                                && data_ptr < MAX_USER_ADDRESS
                                            {
                                                if let Some(blob) =
                                                    read_process_memory(process, data_ptr as usize, data_len as usize)
                                                {
                                                    if blob.len() == data_len as usize {
                                                        for (k, s) in config_key_candidates(&blob) {
                                                            if seen_candidates.insert((k.clone(), s)) {
                                                                keys.insert(k);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                pos = find_bytes(&data[p + 1..], pat).map(|x| x + p + 1);
            }
        }
    });

    let before = out.len();
    for k in keys {
        if !out.contains(&k) {
            out.push(k);
        }
    }
    out.len() - before
}

/// 扫描进程内存：老式 `x'<64hex_key><32hex_salt>'` raw-key 字符串（4.0.x ~ 4.1.9.x）。
fn scan_memory(process: HANDLE) -> Result<Vec<(String, String)>> {
    let mut results: Vec<(String, String)> = Vec::new();
    let mut addr: usize = 0;

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: VirtualQueryEx 枚举进程内存区域
        let ret = unsafe {
            VirtualQueryEx(
                process,
                Some(addr as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 {
            break;
        }

        let region_size = mbi.RegionSize;
        let base = mbi.BaseAddress as usize;

        if mbi.State == MEM_COMMIT && is_writable_readable_page(mbi.Protect.0) {
            scan_region(process, base, region_size, &mut results);
        }

        addr = base.saturating_add(region_size);
        if addr == 0 {
            break;
        }
    }

    Ok(results)
}

fn scan_region(process: HANDLE, base: usize, size: usize, results: &mut Vec<(String, String)>) {
    let overlap = MAX_PATTERN_BYTES;
    let mut offset = 0usize;

    loop {
        if offset >= size {
            break;
        }
        let chunk_size = std::cmp::min(CHUNK_SIZE, size - offset);
        let addr = base + offset;
        let mut buf = vec![0u8; chunk_size];
        let mut bytes_read: usize = 0;

        // SAFETY: ReadProcessMemory 读取目标进程内存
        let ok = unsafe {
            ReadProcessMemory(
                process,
                addr as *const _,
                buf.as_mut_ptr() as *mut _,
                chunk_size,
                Some(&mut bytes_read),
            )
            .is_ok()
        };

        if ok && bytes_read > 0 {
            buf.truncate(bytes_read);
            search_pattern(&buf, results);
        }

        if chunk_size > overlap {
            offset += chunk_size - overlap;
        } else {
            offset += chunk_size;
        }
    }
}

fn search_pattern(buf: &[u8], results: &mut Vec<(String, String)>) {
    scan_key_patterns(buf, results);
}

pub fn scan_keys(db_dir: &Path) -> Result<Vec<KeyEntry>> {
    let pids = find_wechat_pids();
    if pids.is_empty() {
        bail!("找不到 Weixin.exe 进程，请确认微信正在运行");
    }

    let db_salts = collect_db_salts(db_dir);
    eprintln!("找到 {} 个加密数据库", db_salts.len());

    // ── Phase 1: WCDB Config.Cipher 运行时扫描（微信 4.1.10+ / 4.2.x） ──
    let mut config_keys: Vec<String> = Vec::new();
    for &pid in &pids {
        eprintln!("WeChat PID: {}", pid);
        let Some(process) = open_process(pid) else {
            eprintln!("  无法打开进程，跳过（可尝试以管理员身份运行）");
            continue;
        };
        let added = scan_config_cipher_keys(process, &mut config_keys);
        eprintln!(
            "  Config.Cipher 扫描: 累计 {} 个候选 key（本进程新增 {}）",
            config_keys.len(),
            added
        );
        // SAFETY: 关闭进程句柄
        unsafe {
            let _ = CloseHandle(process);
        }
    }

    // 去重
    let mut seen = HashSet::new();
    config_keys.retain(|k| seen.insert(k.clone()));

    let mut all_key_hexes = config_keys.clone();
    let mut raw_keys: Vec<(String, String)> = Vec::new();
    let mut entries = match_key_hexes(db_dir, &all_key_hexes, &raw_keys, &db_salts);

    // ── Phase 2: 老式 raw-key 内存扫描（微信 4.0.x ~ 4.1.9.x） ──
    if entries.len() < db_salts.len() {
        eprintln!(
            "Config.Cipher 覆盖 {}/{}，回退老式 x'hex' 内存扫描…",
            entries.len(),
            db_salts.len()
        );
        for &pid in &pids {
            let Some(process) = open_process(pid) else {
                continue;
            };
            if let Ok(mut k) = scan_memory(process) {
                raw_keys.append(&mut k);
            }
            // SAFETY: 关闭进程句柄
            unsafe {
                let _ = CloseHandle(process);
            }
        }
        for k in unique_key_hexes(&raw_keys) {
            if !all_key_hexes.iter().any(|x| x == &k) {
                all_key_hexes.push(k);
            }
        }
        entries = match_key_hexes(db_dir, &all_key_hexes, &raw_keys, &db_salts);
    }

    eprintln!(
        "匹配到 {}/{} 个数据库密钥（候选 key {} 个）",
        entries.len(),
        db_salts.len(),
        all_key_hexes.len()
    );
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_key_candidates_decodes_xor_blob() {
        let key_bytes: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
        let key: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let salt = "cd".repeat(16);
        let literal = format!("x'{key}{salt}'");
        let blob = xor_repeat(literal.as_bytes());
        let cands = config_key_candidates(&blob);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].0, key);
        assert_eq!(cands[0].1.as_deref(), Some(salt.as_str()));
    }

    #[test]
    fn config_key_candidates_rejects_low_entropy_key() {
        // "aa".repeat(32) → 只有 1 个不同字节，应被 probable_key_hex 过滤掉
        let literal = format!("x'{}'", "aa".repeat(32));
        let blob = xor_repeat(literal.as_bytes());
        assert!(config_key_candidates(&blob).is_empty());
    }
}
