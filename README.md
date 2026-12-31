# g7z — 类 7-Zip 的多格式压缩工具（Go）

[![CI](https://github.com/marsfans/g7z/actions/workflows/test.yml/badge.svg)](https://github.com/marsfans/g7z/actions/workflows/test.yml)
[![Release](https://github.com/marsfans/g7z/actions/workflows/release.yml/badge.svg)](https://github.com/marsfans/g7z/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/go-1.27%2B-blue)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

单文件二进制，无运行时依赖。压缩/解压格式覆盖 7z、zip、rar、tar 系、cpio 系，
以及 gz/bz2/bz3/xz/zst/lz4/br/lzma/sz 等单文件流，并支持 ISO 9660、CAB、WIM 容器。

库：cobra + pflag + viper + lipgloss/termenv + pterm；
压缩：ulikunitz/xz（LZMA2/LZMA）、klauspost/compress（zstd/gzip/deflate/snappy）、dsnet/compress（bzip2）、pierrec/lz4、andybalholm/brotli、yeka/zip（AES zip）、内置 bz3 子包（bzip3 纯 Go 移植，LGPLv3，产物与官方逐字节一致）、内置 cpio 子包（newc 读写 + crc 只读）；
读取：bodgit/sevenzip（7z）、nwaples/rardecode（rar）；RAR5 写入为内置 rarpack 包（固实 / E8E9 过滤 / AES-256 加密 / 头部加密）。

## 安装

```bash
# 从源码
go install github.com/marsfans/g7z@latest

# 或下载预编译二进制（见 Releases）
# g7z-linux-amd64 / g7z-linux-arm64 / g7z-windows-amd64.exe / g7z-darwin-arm64 ...
```

需要 Go 1.27 或更高版本构建。

## 命令（与 7z 一致）

| 命令 | 作用 |
|---|---|
| `a` | 压缩 |
| `x` | 解压（保留路径） |
| `e` | 解压到同一目录 |
| `l` | 列出内容 |
| `t` | 测试完整性 |
| `h` | 文件哈希 crc32/md5/sha1/sha256/sha512 |
| `i` | 支持的格式 |
| `config` / `config init` | 查看配置 / 生成配置文件 |

## 示例

```bash
g7z a backup.7z ./docs ./src -mx9 -p          # 交互输入密码，AES-256
g7z a site.tar.zst /var/www -mmt8
g7z a logs.zip *.log -pSecret -x "*.tmp"
g7z a big.iso.xz big.iso                       # 单文件压缩
g7z x backup.7z -oout -pSecret -aoa            # 覆盖已存在文件
g7z e backup.7z -oflat "*.jpg"                 # 只解压 jpg，不保留路径
g7z l archive.rar
g7z t backup.7z -pSecret
g7z h -scrcSHA256 file.iso
```

## 格式

写入：7z zip rar tar tar.gz tar.bz2 tar.bz3 tar.xz tar.zst tar.lz4 tar.br tar.lzma tar.sz cpio cpio.gz cpio.bz2 cpio.bz3 cpio.xz cpio.zst cpio.lz4 cpio.br cpio.lzma cpio.sz iso cab wim gz bz2 bz3 xz zst lz4 br lzma sz

读取：以上全部 + rar（RAR4/RAR5、加密、分卷）；7z/zip/rar 读写 AES-256，zip 读 ZipCrypto；

格式按文件头魔数识别，不依赖扩展名。

## 7z 风格参数

`-mx0..9` 级别、`-mmtN` 线程、`-ms=64m|off` 固实块、`-md=64m` LZMA2 字典大小（7z/xz；对 bz3 为块大小，覆盖默认值）、`-mm=deflate|store|zstd|xz` zip 压缩方法、`-mhe` 头部加密（7z / rar + 密码）、`-bcj=off|on|auto|x86|arm64` BCJ 过滤器（默认 off；`on`/`auto` 按可执行文件头自动判别 x86 与 ARM64）、`-p` / `-pPASS` 密码、`-oDIR` 输出目录、`-tFMT` 格式、`-aoa/-aos/-aou` 覆盖/跳过/重命名、`-y` 全部覆盖、`-x 通配符` 排除。

## 配置

`g7z config init` 生成 `g7z.yaml`（查找顺序：`--config`、`$G7Z_CONFIG`、`./g7z.yaml`、用户配置目录 `g7z/g7z.yaml`、`~/g7z.yaml`）。环境变量 `G7Z_LEVEL`、`G7Z_THREADS` 等同样生效。

## 说明

- 7z 写入为自研：每个固实块一个 LZMA2 folder，多线程并行压缩；固实前按文件类型聚类排序；BCJ 过滤器支持 x86 与 ARM64（`-bcj=auto` 按可执行文件头自动判别）；生成的 7z（含 AES 加密、-mhe 头部加密、BCJ 过滤）已通过官方 7-Zip `t`/`x` 校验。
- RAR5 写入（rarpack）：固实由 `-ms` 控制（off = 不固实，其余为固实），支持 `-p` 加密与 `-mhe` 头部加密，产物经官方 unrar `t`/`x` 校验；不单独存储目录项（路径保留在文件名中），`-mx` / `-md` / `-mmt` 对 rar 不生效。
- zip 压缩方法：`-mm=deflate`（默认）/ `store` / `zstd` / `xz`；zstd/xz 为较新方法，官方 7-Zip 23.01 尚不支持读取，g7z 自身读写正常。
- 完整性校验：`t` 与 `x` 都会逐条目比对 CRC；zip 额外比对本地文件头与中央目录的 CRC 是否一致（仅篡改本地头也能发现）。
- 解压路径做净化，拒绝 `..` 与绝对路径；目标各级父目录若为符号链接也一律拒绝，阻止目录穿越与符号链接逃逸。
- 退出码：0 成功，2 出错。

## 开发与测试

```bash
go test ./...              # 单元测试
go test -race ./...        # 竞态检测

./bench/interop.sh ./g7z   # 与官方 7-Zip 的互操作性（需 p7zip-full）
./bench/run.sh [语料目录]  # 压缩率/速度基准
```

`bench/interop.sh` 会验证 g7z 写 → 官方 7-Zip 读、官方 7-Zip 写 → g7z 读、
加密归档互操作、CRC 篡改检测与目录穿越防护，CI 中自动执行。

## 许可

本项目代码以 MIT 许可发布，见 [LICENSE](LICENSE)。
内置子包与第三方依赖的许可说明见 [NOTICE](NOTICE)。
