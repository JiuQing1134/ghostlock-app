# CVE-2026-98260 原生资产

本目录是 **已验证的 98260 native**，仅供 GhostLock 打包/部署使用，**不在本轮运行**。
本轮未执行 `magicroot` / `run.sh`，未使用 adb/fastboot，未改动 98260 源码。

## 来源

| 项 | 值 |
|---|---|
| 源码仓库 | `D:\win_root\CVE-2026-98260` |
| 来源 commit | `d7830abcdaec1e5f2b03f21bb5ff8738bee03e4e` |
| App 版本 | `versionName 1.1.4` / `versionCode 7` |
| 原生源码 | `app/native/cve98260.c`、`app/native/ko_patch.c`、`app/native/launcher.c`、`src/*.h` |
| 脚本来源 | commit `d7830abc` 的 `app/assets/` blob（LF 行尾） |

## 构建

```sh
cd /d/win_root/CVE-2026-98260
HOST_TAG=windows-x86_64 \
ANDROID_NDK_HOME="D:/Applications/Android/Sdk/ndk/30.0.16248370" \
API=30 sh app/native/build_native.sh
```

- NDK：r30 `30.0.16248370`，`HOST_TAG=windows-x86_64`，`API=30`
- 关键编译参数（脚本内）：`-fPIC`、`-shared`（lib）、`-fPIE -pie`（launcher）、
  `-Wl,-z,max-page-size=16384`（16 KB page size）
- 说明：任务给出的反斜杠形式 `ANDROID_NDK_HOME=D:\Applications\...` 在 Git Bash 中会被
  转义吞掉，实际使用正斜杠路径构建；工具链与参数不变。
- 构建产物先在 `app/prebuilt/arm64/` 生成，再复制到本目录。

ELF 校验：AArch64、`for Android 30`、ET_DYN（lib 为 shared object，magicroot 为 PIE，
解释器 `/system/bin/linker64`），LOAD 段 Align 均为 `0x4000`（16384）。

## 文件清单

| 文件 | 大小 (B) | SHA-256 | 模式 |
|---|---:|---|---|
| `magicroot` | 8240 | `e644d4818c590b87346be53ac9db6b5dd1ec0687a462d4776281a912f858d470` | 755 |
| `libmagicroot.so` | 81608 | `c1e3b020c6f81c6ca8e0e2d4c068de2c8150c53907773d8d9690e539e835bf7e` | 644 |
| `run.sh` | 6450 | `169cda43280aaccf4c77895a7b35561988a9fddc7841b6b59a898b9e8719563c` | 755 |
| `root_stage.sh` | 1707 | `607fdb32a0e3dbf1fc1289f799039e8d2a54b79a4f6d2d68733c6bac57a0b7c5` | 755 |
| `lib.sh` | 66 | `b5e79cc964e689a7091057473e2520597be897fea79690c2b838474a04c3e204` | 755 |
| `clean.sh` | 791 | `43cedd17e88295eae580d43c2cca0b1b374936c352b28cef736b95523c4e3a0c` | 755 |
| `ko-syms-6.12.58.txt` | 7853 | `4e564f13a09b756ddacd38fc817f9089bd854dbd6fb0bb3a5e5fe288457a656b` | 644 |

文本文件均从 commit blob 导出（LF 行尾），与 `git hash-object` 一致；
未使用 Windows 工作区的 CRLF 副本（`core.autocrlf=true` 会把脚本写成 CRLF，
直接部署到 Android 会导致 `sh` 解析异常）。

## 运行时依赖

- `run.sh` 要求同目录存在 `magicroot` 与 `libmagicroot.so`（或通过参数/`CVE_SO` 指定 .so）。
- `run.sh` 在运行时从已安装的 KernelSU 管理器提取 `ksud` 与 KMI `kernelsu.ko`：
  依次探测 `me.weishu.kernelsu`、`com.derq31.kernelsu`、`com.king.kernelsu` 的
  `lib/arm64/libksud.so`，再执行 `ksud debug extract-binary`。
  **本目录不包含、也不需要伪造 stock KernelSU APK。**
- `ko-syms-6.12.58.txt` 供 `ko_patch` 按 slide 重定位（226 条符号）。

## 内核适用范围（重要）

`run.sh` 只接受：

- `6.12.38-*` → 需要 `ko-syms-6.12.38.txt`（**按本次范围未复制**）
- `6.12.58-*` → 使用本目录的 `ko-syms-6.12.58.txt`

其他内核（包括 AAP-AN00 的 `6.12.23-android16-...`）会直接
`FAIL=unsupported_kernel`。本资产对应 98260 已验证的 6.12.38 / 6.12.58 设备，
不适用于 6.12.23 设备，除非上游另行适配。

## 未包含

- 98260 App 的 APK、Java 源码、资源与 Shizuku 依赖 jar。
- `ko-syms-6.12.38.txt`（如需支持 6.12.38 内核，从同一 commit 的
  `app/assets/ko-syms-6.12.38.txt` 补入即可）。
