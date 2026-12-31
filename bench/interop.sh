#!/usr/bin/env bash
# g7z 互操作性验证：g7z 写 -> 官方 7-Zip 读，以及 官方 7-Zip 写 -> g7z 读。
# 用法: ./bench/interop.sh [g7z 可执行文件路径]
# 需要环境中有 7z（p7zip-full）。
#
# 说明：官方 7-Zip 对 tar.gz/tar.bz2 等是两层结构（先剥压缩层得到 .tar，
# 再解 tar），g7z 是单层流式（一次解出 tar 内容）。这里对官方侧做
# 两层展开后再比对内容。
set -uo pipefail

G7Z="${1:-./g7z}"
G7Z="$(cd "$(dirname "$G7Z")" && pwd)/$(basename "$G7Z")"

if ! command -v 7z >/dev/null 2>&1; then
  echo "跳过: 未找到 7z（请安装 p7zip-full）" >&2
  exit 0
fi
if [[ ! -x "$G7Z" ]]; then
  echo "错误: g7z 不可执行: $G7Z" >&2
  exit 1
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()  { echo "  ✅ $1"; PASS=$((PASS+1)); }
bad() { echo "  ❌ $1"; FAIL=$((FAIL+1)); }

# ---- 准备语料：覆盖文本/二进制/空文件/空格名/Unicode 名/深层目录 ----
SRC="$WORK/src"
mkdir -p "$SRC/dir with space/子目录" "$SRC/deep/a/b/c"
printf 'hello g7z interoperability\n' > "$SRC/plain.txt"
printf '重复内容 %.0s' {1..500} > "$SRC/repeat.txt"
head -c 65536 /dev/urandom > "$SRC/random.bin"
: > "$SRC/empty.txt"
echo x > "$SRC/dir with space/文件 名.txt"
echo y > "$SRC/dir with space/子目录/日本語.txt"
echo z > "$SRC/deep/a/b/c/deep.txt"
printf '#!/bin/sh\necho hi\n' > "$SRC/run.sh"; chmod +x "$SRC/run.sh"

# same_tree 递归比较两个目录树的内容（忽略目录本身的存在）
same_tree() {
  local a="$1" b="$2"
  [[ -d "$a" && -d "$b" ]] || return 1
  diff -r "$a" "$b" >/dev/null 2>&1
}

# extract_official 用官方 7z 解开归档；若产物仍是 tar（tar.gz 这类
# 两层结构），再解一层，最终得到文件树目录。
extract_official() {
  local archive="$1" dest="$2"
  mkdir -p "$dest"
  7z x "$archive" -o"$dest" -y >/dev/null 2>&1 || return 1
  # 若解出的是单个 .tar，继续展开
  local tarfile
  tarfile=$(find "$dest" -maxdepth 1 -name '*.tar' -type f | head -1)
  if [[ -n "$tarfile" ]]; then
    mkdir -p "$dest/_inner"
    7z x "$tarfile" -o"$dest/_inner" -y >/dev/null 2>&1 || return 1
    return 0
  fi
  return 0
}

# find_payload 在解出的目录里定位实际的负载目录（官方常带一层顶层目录）
find_payload() {
  local root="$1"
  for cand in "$root/src" "$root/_inner/src" "$root/_inner"; do
    [[ -d "$cand" ]] && { echo "$cand"; return 0; }
  done
  # 兜底：找第一个含 plain.txt 的目录
  find "$root" -name plain.txt -printf '%h\n' 2>/dev/null | head -1
}

echo "== 1. g7z 写 -> 官方 7z 读 =="
# 这些格式官方 7-Zip 23.01 不支持（zstd/lz4/brotli 为 7-Zip 24+ 或
# 其他工具的扩展格式），单独用 g7z 自身做往返校验。
for fmt in 7z zip tar cpio; do
  A="$WORK/g7z.$fmt"
  if ! "$G7Z" a "$A" "$SRC" >/dev/null 2>&1; then
    bad "$fmt: g7z 创建失败"; continue
  fi
  if ! 7z t "$A" >/dev/null 2>&1; then
    bad "$fmt: 官方 7z 校验失败"; continue
  fi
  OUT="$WORK/x_$fmt"
  if extract_official "$A" "$OUT" && PAY=$(find_payload "$OUT") && same_tree "$SRC" "$PAY"; then
    ok "$fmt: 官方 7z 可读且内容一致"
  else
    bad "$fmt: 官方解压后内容不一致"
  fi
done

echo "== 1b. g7z 写 -> 官方 7z 读（两层压缩流）=="
for fmt in tar.gz tar.bz2 tar.xz; do
  A="$WORK/g7z.$fmt"
  if ! "$G7Z" a "$A" "$SRC" >/dev/null 2>&1; then
    bad "$fmt: g7z 创建失败"; continue
  fi
  if ! 7z t "$A" >/dev/null 2>&1; then
    bad "$fmt: 官方 7z 校验失败"; continue
  fi
  OUT="$WORK/x_$fmt"
  if extract_official "$A" "$OUT" && PAY=$(find_payload "$OUT") && same_tree "$SRC" "$PAY"; then
    ok "$fmt: 官方 7z 可读且内容一致"
  else
    bad "$fmt: 官方解压后内容不一致"
  fi
done

echo "== 1c. g7z 独有能力: 现代压缩格式（官方 23.01 不支持）=="
for fmt in tar.zst tar.lz4 tar.br tar.bz3 cpio.zst; do
  A="$WORK/g7z.$fmt"
  if ! "$G7Z" a "$A" "$SRC" >/dev/null 2>&1; then
    bad "$fmt: g7z 创建失败"; continue
  fi
  OUT="$WORK/x_$fmt"; mkdir -p "$OUT"
  if "$G7Z" x "$A" -o"$OUT" >/dev/null 2>&1 && same_tree "$SRC" "$OUT/src"; then
    ok "$fmt: g7z 往返一致"
  else
    bad "$fmt: g7z 往返不一致"
  fi
done

echo "== 2. 官方 7z 写 -> g7z 读 =="
for fmt in 7z zip tar; do
  A="$WORK/off.$fmt"
  if ! 7z a "$A" "$SRC" -mx5 >/dev/null 2>&1; then
    bad "$fmt: 官方创建失败"; continue
  fi
  OUT="$WORK/g_$fmt"; mkdir -p "$OUT"
  if "$G7Z" x "$A" -o"$OUT" >/dev/null 2>&1; then
    PAY=$(find_payload "$OUT")
    if same_tree "$SRC" "$PAY"; then
      ok "$fmt: g7z 可读且内容一致"
    else
      bad "$fmt: g7z 解压后内容不一致"
    fi
  else
    bad "$fmt: g7z 解压失败"
  fi
done

echo "== 3. 加密归档互操作 =="
for fmt in 7z zip; do
  A="$WORK/enc.$fmt"
  PW="TestPw123!"
  if ! "$G7Z" a "$A" "$SRC" -p"$PW" >/dev/null 2>&1; then
    bad "$fmt 加密: g7z 创建失败"; continue
  fi
  if 7z t "$A" -p"$PW" >/dev/null 2>&1; then
    ok "$fmt 加密: 官方 7z 可读"
  else
    bad "$fmt 加密: 官方 7z 校验失败"
  fi
done

echo "== 4. 头部加密 (-mhe) =="
A="$WORK/mhe.7z"
if "$G7Z" a "$A" "$SRC" -pTestPw123 -mhe >/dev/null 2>&1 \
   && 7z t "$A" -pTestPw123 >/dev/null 2>&1; then
  ok "7z -mhe: 官方 7z 可读"
else
  bad "7z -mhe: 官方 7z 校验失败"
fi

echo "== 5. 完整性检测: CRC 被篡改时必须报错 =="
python3 - "$WORK" <<'EOF'
import struct, sys, zipfile
work = sys.argv[1]
p = work + '/tamper.zip'
with zipfile.ZipFile(p, 'w', zipfile.ZIP_STORED) as z:
    z.writestr('data.bin', b'A' * 4096)
d = bytearray(open(p, 'rb').read())
struct.pack_into('<I', d, 14, struct.unpack_from('<I', d, 14)[0] ^ 0xDEADBEEF)
open(p, 'wb').write(bytes(d))
EOF
# 注意: 不用 `| grep -q`，因为 grep -q 提前退出会让上游收到 SIGPIPE，
# 在 pipefail 下导致整条管道返回非零，误判为"未检出"。这里捕获输出再匹配。
TAMPER_OUT=$("$G7Z" t "$WORK/tamper.zip" 2>&1 || true)
if [[ "$TAMPER_OUT" == *"CRC"* ]]; then
  ok "CRC 篡改: g7z t 已检出"
else
  bad "CRC 篡改: g7z t 未检出（应报错）"
fi
echo "== 6. 目录穿越防护 (zip slip) =="
python3 - "$WORK" <<'EOF'
import sys, zipfile
work = sys.argv[1]
with zipfile.ZipFile(work + '/evil.zip', 'w') as z:
    z.writestr('../../../../tmp/g7z_pwned.txt', 'PWNED')
EOF
rm -f /tmp/g7z_pwned.txt
OUT="$WORK/evilout"; mkdir -p "$OUT"
"$G7Z" x "$WORK/evil.zip" -o"$OUT" >/dev/null 2>&1
if [[ ! -f /tmp/g7z_pwned.txt ]]; then
  ok "zip slip: 未逃逸出输出目录"
else
  bad "zip slip: 文件被写到输出目录之外"
  rm -f /tmp/g7z_pwned.txt
fi

echo
echo "结果: 通过 $PASS, 失败 $FAIL"
[[ $FAIL -eq 0 ]]
