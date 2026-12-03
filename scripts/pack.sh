#!/usr/bin/env bash
# 打包成 Agent2API 规范的 zip。
#
# 产物名格式（必须严格匹配，否则后台巡检不认）：
#   {id}-{version}-wasm32-unknown-unknown.zip
#
# 包内结构：
#   pack.json
#   wasm.json
#   *.wasm
#
# 同时生成 .sha256 供 Release 附带。

set -euo pipefail

cd "$(dirname "$0")/.."

ID=$(python3 -c "import json;print(json.load(open('pack.json'))['id'])")
VERSION=$(python3 -c "import json;print(json.load(open('pack.json'))['version'])")
WASM_NAME=$(python3 -c "
import re
name = open('Cargo.toml').read()
m = re.search(r'^name\s*=\s*\"([^\"]+)\"', name, re.M)
print(m.group(1).replace('-', '_'))
")

TARGET_DIR="target/wasm32-unknown-unknown/release"
WASM="${TARGET_DIR}/${WASM_NAME}.wasm"
OUT="${ID}-${VERSION}-wasm32-unknown-unknown"

echo "=== 编译 ==="
cargo build --release --target wasm32-unknown-unknown

if [ ! -f "$WASM" ]; then
  echo "找不到产物: $WASM" >&2
  exit 1
fi

SIZE=$(stat -c%s "$WASM")
echo "wasm 大小: ${SIZE} 字节"

# 规范上限：.wasm <= 16 MiB，ZIP <= 24 MiB
if [ "$SIZE" -gt 16777216 ]; then
  echo "wasm 超过 16 MiB 上限" >&2
  exit 1
fi

echo "=== 校验清单 ==="
python3 - <<'PY'
import json, sys

pack = json.load(open('pack.json'))
wasm = json.load(open('wasm.json'))

# pack.json 必填
for key in ['id', 'name', 'version', 'protocol', 'providers']:
    if key not in pack:
        sys.exit(f'pack.json 缺少 {key}')
if pack['protocol'] != 1:
    sys.exit('protocol 必须是 1')

# wasm.json 必填
for key in ['abi', 'requires', 'origins', 'memory_mib', 'concurrency']:
    if key not in wasm:
        sys.exit(f'wasm.json 缺少 {key}')
if wasm['abi'] != 1:
    sys.exit('abi 必须是 1')

# origins 不得有通配符
for origin in wasm['origins']:
    if '*' in origin:
        sys.exit(f'origins 不允许通配符: {origin}')
    if not origin.startswith('https://'):
        sys.exit(f'origins 必须是精确 https 域名: {origin}')

# verified 必须是布尔
if not isinstance(wasm.get('verified'), bool):
    sys.exit('verified 必须是布尔值')

print(f'清单校验通过：{len(pack["providers"])} 个 provider，'
      f'{len(wasm["origins"])} 个 origin')
PY

echo "=== 打包 ==="
rm -rf "dist/$OUT" "dist/${OUT}.zip" "dist/${OUT}.zip.sha256"
mkdir -p "dist/$OUT"

cp pack.json "dist/$OUT/"
cp wasm.json "dist/$OUT/"
cp "$WASM" "dist/$OUT/"

# 可选：带上 README 与许可证
[ -f README.md ] && cp README.md "dist/$OUT/"
[ -f LICENSE ] && cp LICENSE "dist/$OUT/"

cd dist
zip -q -r "${OUT}.zip" "$OUT"
sha256sum "${OUT}.zip" | awk '{print $1}' > "${OUT}.zip.sha256"

ZIP_SIZE=$(stat -c%s "${OUT}.zip")
echo
echo "=== 完成 ==="
echo "  包    : dist/${OUT}.zip"
echo "  大小  : ${ZIP_SIZE} 字节"
echo "  sha256: $(cat "${OUT}.zip.sha256")"
echo
echo "安装方式：Agent2API → 插件 → 更多操作 → 从文件安装"
echo "发布方式：作为 Release 资产上传，文件名不要改"