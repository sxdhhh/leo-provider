#!/usr/bin/env python3
"""模拟 Agent2API 的 prepare_pack 校验，确证 zip 能被装。

规则来源（desktop-tauri/src-tauri/server/src/server/core/plugin_host/install.rs）：

  validate_manifest():
    1. require_wasm        entry 里必须有 wasm32-unknown-unknown
    2. protocol 匹配        必须是宿主支持的协议版本
    3. providers 非空
    4. provider.id 非保留   BUILTIN_SUBSCRIPTION_IDS 只有 5 个 subscription 类
    5. entry 非空
    6. entry 路径合法       相对路径、不含 ..、不以 / 或 \\ 开头、第 2 字符不是 :

  verify_signature():
    pack.json 没 signature 字段 → SignatureState::Unsigned（允许安装）
    有 signature 但 key_id 不在内置公钥表 → Invalid（拒绝）

  wasm::manifest::read():
    entry 含 wasm32-unknown-unknown → 必须有 wasm.json，且 ≤ 32 KiB
"""
import json
import sys
import zipfile

ZIP = sys.argv[1] if len(sys.argv) > 1 else "dist/leo-provider-0.1.0-wasm32-unknown-unknown.zip"
TARGET = "wasm32-unknown-unknown"
HOST_PROTOCOL = 1
RESERVED = {
    "claude-subscription",
    "codex-subscription",
    "chatgpt-subscription",
    "copilot-subscription",
    "gemini-subscription",
}
MAX_WASM_JSON = 32 * 1024

fail = 0


def check(cond, text):
    global fail
    if not cond:
        fail += 1
    print(f"  [{'PASS' if cond else 'FAIL'}] {text}")


print(f"=== 模拟 prepare_pack 校验 ===")
print(f"包: {ZIP}")
print()

try:
    zf = zipfile.ZipFile(ZIP)
except Exception as e:
    sys.exit(f"打不开 zip: {e}")

names = zf.namelist()
print("包内条目:")
for n in names:
    print(f"    {n}")
print()

# ── 结构：必须全在根，不能有目录 ──
dirs = [n for n in names if n.endswith("/")]
check(not dirs, "没有目录条目（文件必须平铺在包根）")
if dirs:
    print(f"        多余目录: {dirs}")

check("pack.json" in names, "根目录有 pack.json")
check("wasm.json" in names, "根目录有 wasm.json")

if "pack.json" not in names:
    sys.exit("缺 pack.json，无法继续")

pack = json.loads(zf.read("pack.json"))

print()
print("validate_manifest")
entry_map = pack.get("entry") or {}
check(TARGET in entry_map, f"entry 含 {TARGET}（require_wasm）")
check(pack.get("protocol") == HOST_PROTOCOL,
      f"protocol = {pack.get('protocol')}（宿主 {HOST_PROTOCOL}）")

providers = pack.get("providers") or []
check(bool(providers), "providers 非空")
reserved_hit = [p["id"] for p in providers if p.get("id") in RESERVED]
check(not reserved_hit, "provider.id 不是保留身份")
if reserved_hit:
    print(f"        命中保留: {reserved_hit}")

check(bool(entry_map), "entry 非空")

if TARGET in entry_map:
    entry = entry_map[TARGET]
    ok_path = (
        not entry.startswith("/")
        and not entry.startswith("\\")
        and len(entry) < 2 or (len(entry) >= 2 and entry[1] != ":")
    )
    ok_path = ok_path and not any(p == ".." for p in entry.replace("\\", "/").split("/"))
    ok_path = ok_path and not entry.startswith("/")
    check(ok_path, f"entry 路径合法（{entry}）")
    check(entry in names, f"entry 指向的文件在包里（{entry}）")

print()
print("wasm::manifest::read")
if TARGET in entry_map:
    check("wasm.json" in names, "Wasm 插件有 wasm.json")
    if "wasm.json" in names:
        raw = zf.read("wasm.json")
        check(len(raw) <= MAX_WASM_JSON,
              f"wasm.json ≤ 32 KiB（实际 {len(raw)} 字节）")
        wm = json.loads(raw)
        check(wm.get("abi") == 1, f"wasm.json abi = {wm.get('abi')}")
        check(bool(wm.get("origins")), "wasm.json 声明了 origins")
        wild = [o for o in wm.get("origins", []) if "*" in o]
        check(not wild, "origins 无通配符")

print()
print("verify_signature")
sig = pack.get("signature")
if sig is None:
    check(True, "pack.json 无 signature → Unsigned（允许安装）")
else:
    print(f"        有 signature: key_id={sig.get('key_id')}")
    check(False, "有签名但需确认 key_id 在内置公钥表里")

print()
print("资源引用完整性")
if TARGET in entry_map and entry_map[TARGET] in names:
    wasm_bytes = zf.read(entry_map[TARGET])
    check(wasm_bytes[:4] == b"\x00asm", "入口是合法 wasm（magic 00 61 73 6d）")
    check(len(wasm_bytes) <= 16 * 1024 * 1024,
          f"wasm ≤ 16 MiB（实际 {len(wasm_bytes)} 字节）")
    for sym in (b"a2a_abi_version", b"a2a_alloc", b"a2a_call"):
        check(sym in wasm_bytes, f"导出符号 {sym.decode()}")

print()
if fail == 0:
    print("=== 全部通过：这个包能被文件安装通道接受 ===")
else:
    print(f"=== {fail} 项未通过 ===")
    sys.exit(1)