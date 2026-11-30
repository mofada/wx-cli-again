# wx-cli 微信 4.x（含 4.2.1.10）Windows 密钥提取指南

## 背景：为什么 `wx init` 会得到「0 个候选密钥」

`wx-cli` 的 Windows 扫描器（`src/scanner/windows.rs`）只实现了**老式 raw-key 内存扫描**：
在 `Weixin.exe` 进程内存里找 `x'<64位key><32位salt>'` 这样的十六进制字符串。

微信的密钥缓存机制经历过三次变迁（见 wxlocal 的
[WECHAT_4.1.13_RESEARCH.md](https://raw.githubusercontent.com/NinjaSln-labs/wxlocal/main/docs/WECHAT_4.1.13_RESEARCH.md)）：

| 阶段 | 版本 | 内存形态 | 被动扫描 |
|---|---|---|---|
| A | 4.0.x ~ 4.1.9.x | `x'<key><salt>'` 字符串 | ✅ 有效 |
| B | 4.1.1+（Linux/macOS 更早） | 32 字节 passphrase（Config.Cipher 可扫） | ⚠️ 需 PBKDF2 |
| C | **4.1.10+** | enc_key 即用即弃 | ❌ 老式扫描无效 |

你本机是 **Weixin 4.2.1.10**，属于阶段 C，所以 `wx init` / `wx key extract`
永远得到 0 候选。`sudo` 那条命令是 macOS/Linux 专用（Windows 没有 sudo，且
LLDB hook 只实现给了 macOS）。

## 解决方案：被动 Config.Cipher 扫描（只读、无注入）

WCDB 在运行时仍把 `com.Tencent.WCDB.Config.Cipher` 配置对象留在进程内存里，
其相邻 blob（经固定 XOR mask 解码）包含各 DB 的 32 字节 AES key。用
`ReadProcessMemory` 只读扫描该对象即可拿到 key——**与 wx-cli 原本的内存扫描
风险等同（只读，不注入代码，同用户微信无需管理员）**。

已在 **WeChat 4.2.1.10** 实测：**25/26** DB 全部提取并通过 SQLCipher-4 HMAC
独立验证。唯一未命中的是 `migrate/unspportmsg.db`（8KB 旁路库，wx-cli 判定
为「可选缺失」，不影响聊天/session/contact）。

## 一键提取（推荐）

本目录下 `wx_key_extract_windows.py` 是**零第三方依赖**（仅 ctypes + 标准库）
的独立脚本，产出直接就是 wx-cli 的 `all_keys.json` + `config.json` 格式：

```powershell
cd E:\WebStorm\wx-cli-again\tools\win_key_hook

# 自动检测 db_storage，写入脚本所在目录
python wx_key_extract_windows.py

# 或显式指定目录 / 输出目录
python wx_key_extract_windows.py `
  --db-dir "E:\Data\WeChat Files\xwechat_files\wxid_m9av2dchn62v22_c5d6\db_storage" `
  --out-dir "E:\WebStorm\wx-cli-again\target\release"

# 只打印 JSON，不写文件
python wx_key_extract_windows.py --json-only
```

然后把生成的 `all_keys.json` 和 `config.json` 放到 `wx.exe` 所在目录
（`target\release\`），即可直接 `wx sessions` / `wx history`。

> 说明：脚本核心算法改编自
> [TANGandXUE/wcdb-key-tool](https://github.com/TANGandXUE/wcdb-key-tool)
> （MIT），独立 HMAC 验证由 `verify_keys.py` 完成。若想用原版工具，等价命令：
>
> ```powershell
> python wcdb_key_tool_windows.py extract --db-dir "<db_storage>" --output all_keys.json
> ```
>
> 但原版输出格式与本目录 `wx_key_extract_windows.py` 略有差异（含 `salt`/`size_mb`
> 字段与 `_db_dir`），脚本已做了格式对齐。

## 验证与收尾

```powershell
# 独立验证（对 SQLCipher-4 page-1 HMAC 逐库校验）
python verify_keys.py "E:\WebStorm\wx-cli-again\target\release\all_keys.json" `
  "E:\Data\WeChat Files\xwechat_files\wxid_m9av2dchn62v22_c5d6\db_storage"

# 用 wx-cli 实测
wx key list
wx sessions --limit 5
wx history "<某个会话名>" --limit 3
```

## 各命令现在的结果

- `wx key list` → 25 个密钥，关键分片齐全，仅 `migrate/unspportmsg.db` 可选缺失。
- `wx sessions` / `wx history` → 正常返回真实数据。
- `wx doctor` → 还有两条「✗」，但都是**误报/无关紧要**，见下。

### `wx doctor` 两个红项说明

1. **「WeChat 进程 未运行」—— 是 bug，已修复。** `src/cli/doctor.rs` 的
   `find_wechat_pid()` 原本调用 `pgrep -x WeChat`（Unix 专用命令，且进程名
   应为 `Weixin.exe`）。已改为 Toolhelp32 枚举 `Weixin.exe`（与
   `scanner/windows.rs` 一致）。此修复需要重新 `cargo build --release` 才生效；
   本机 Rust 工具链在当前会话不可见，需在你自己的 WebStorm/终端里编译。
2. **「daemon socket 未运行」—— 正常。** 首次查询会自动启动 daemon
   （`wx sessions` 已经这样做了，见 stderr 的「启动 wx-daemon...」）。

## 关键备忘

- **key 与账号绑定、跨微信小版本稳定**：提取一次后，微信升级到 4.1.14/4.2.x
  通常仍可用（加密参数 4.x 未变），除非微信换加密方案。
- **多进程**：微信 4.2 有多个 `Weixin.exe`（主进程 + 子进程）。扫描器自动挑内存
  占用最大的那个（实测只有主进程 PID 命中 25 个 salt，其余 0 个），无需手动指定。
- **冷分片**：`message_N.db` 若以后新增（例如打开很久没看的会话触发新分片），
  同一 passphrase/key 体系仍适用；缺哪个跑一次 `wx_key_extract_windows.py` 即可。
- **风险**：本方案是只读内存读取，风险低于 Frida/DLL 注入/调试器附加，但读取
  微信数据仍属违反用户协议的行为，仅限读取自己的数据。
