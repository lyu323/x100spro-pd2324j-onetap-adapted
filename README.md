# X100s Pro 一键临时 Root 适配工程

针对 **vivo X100S Pro / PD2324J_A_17.3.6.11.W10.V000L1 / incremental 261119162915 /
内核 6.1.172-android14-11-maybe-dirty** 的一键临时 Root 适配工程。

从 GitHub 拉取真实可用的 GPL-2.0 数据驱动提权载荷，整合 Shizuku 编排、设备端 OTA 解析、
fail-closed profile 门禁与 root 验证，产出可直接安装的
[`dist/X100sPro_一键临时Root_适配版.apk`](dist/X100sPro_一键临时Root_适配版.apk)。

> 仅供自己拥有或获明确书面授权的设备研究使用。内核漏洞利用可能 panic 或重启，操作前备份。

## 本轮的关键发现：不需要按 build 重编译载荷

前几轮的结论是「必须离线重编译 wacom」，因为用的是
[YOUIMARK/cve-2026-99491-vivo-x100s-temproot](https://github.com/YOUIMARK/cve-2026-99491-vivo-x100s-temproot)
的 `wacom-x100s-17.3.5.8` —— 编译期把 `TIMER_SITE_LOW21=0x1a1758` 等常量写死进机器码，
本机是同 `uname -r` 不同内核镜像，调用点 low21 不匹配，512 个 timer 全部落空。

本轮在 GitHub 找到 **[Subtle-profound/ExtractKit-99491](https://github.com/Subtle-profound/ExtractKit-99491)**
（GPL-2.0，v9.457），其 99491 主载荷 `ek-w1-uid0-6.6` 是**数据驱动**的：

```
cd /data/local/tmp/extract-kit && exec ./ek-w1-uid0-6.6 \
    --mode=real_cred --ksu --workdir <dir> --profile <105 键 JSON> --ksu-manager <pkg>
```

`exp.c` 只 `strcmp(uname release)`，uhid/cred/input 偏移、符号地址、call site 全部从 profile 读。
上游 `PayloadCatalog.kt` 9.405 明确写「6.1 同样走这一份二进制，profile + ko-syms 由标定按 build 生成」；
9.408：「99491 不再按内核家族设门，只要这台机器标定过（profile 存在），任何内核都能在主页直接跑这条链」。

**结论：只要拿到本机镜像标定出的 105 键 profile，同一份 124,984 B 二进制就能跑，不用重编译。**

## 随包资产（SHA-256 与上游 pin 逐字一致）

| 文件 | 大小 | SHA-256 |
|---|---:|---|
| `ek-w1-uid0-6.6` | 124,984 | `6530b75fdaa340a8f5b0baf51bc2c1ee9c65fb7a9751c9287f44c06f246c4b22` |
| `ek-calib` | 424,848 | `1dc7f286bbde3059d7805b7e94785467998777d42ce7675b1166013f977b62a7` |
| `ek-core-uid0-6.1` | 451,152 | `4b6022dcdafe29df24d6bb2cece1660f92d64bd9f1db4a57d62c1bb2805a9f59` |
| `profile-6.6.json` | 3,162 | `5e6809b219280ce68d35d4a6c1fadb88a17db6da9d281de35059591c7beb70c2` |

`profile-6.6.json` 与 `ko-syms-6.1.157…txt` 只是格式样例，**不是本机 profile**。
完整许可文本见 `app/assets/GPL-2.0.txt` 与 `app/assets/NOTICE.txt`；本仓库 LICENSE 为 GPL-2.0。

## 为什么「一键」还差一次标定

上游 `WacomBuiltin.kt` 内置 profile 表只有 8 个精确 build（6.1.128-g52c266270871、
6.1.157-g19a495a97bff 等），**没有本机的 `6.1.172-android14-11-maybe-dirty`**。
上游原话：*「Only put values here that came out of a real image for that exact release:
a guessed profile writes cred / input_dev with the wrong offsets and panics the phone.」*

官方 OTA 全量包（`PD2324_A_17.3.6.11.W10.V000L1`，10092 MB）在构建环境里一律
`403 policy_default_denied` 且空间不足，所以**本机镜像必须由用户在手机上下载**。

因此本 APK 的门禁是 fail-closed：

```
环境指纹 → Shizuku → KSU 管理器 → 本机 profile（release 逐字一致 / 32 个必需键 / 来源声明）
→ 载荷 SHA 自检 → 部署 → 执行 → su -c id 验证
```

任何一步不过就不推送、不执行载荷，不写内核、不会 panic。

## 完整闭环（三步）

1. 在手机上下载与本机固件逐字对应的官方 OTA 全量包，点「导入 OTA 全量包」——
   App 用 seek 只读 Zip64 中央目录与 `payload.bin` 的 CrAU/protobuf manifest，
   只把 boot 分区解出成几十 MB，并做 `ANDROID!` 头 / gzip-lz4 解压 /
   `linux_banner` / `IKCFG` / kallsyms 解析
2. 把这份 `boot.img` 发我，或交给月虹 UHIDRoot 的「解析偏移」、Help Root 的
   「OTA 配置提取 / 申请适配」、ExtractKit 的标定页，生成 105 键 profile
   （键名清单可点「导出标定请求」，也可看 `app/assets/payload/wacom/profile-6.6.json`）
3. 点「导入标定 profile」导入 → 门禁放行 → 点「一键获取临时 root」

第 3 步之后是真一键：自动推送载荷与 profile、执行
`--mode=real_cred --ksu --profile … --ksu-manager …`、读运行日志、`su -c id` 验证，
全部在手机端完成，不用 PC、不用重编。

## 工程结构与构建

```
app/src/com/x100spro/onetap/   Java 源码（7 个类）
  MainActivity.java  UI 与交互
  OneTap.java        一键链编排、profile 门禁、载荷自检、标定请求
  Shell.java         Shizuku.newProcess → uid 2000 shell 域
  OtaPackage.java    Zip64 / payload.bin 流式提取
  BootImage.java     ANDROID! 头 / gzip-lz4 / linux_banner / IKCFG
  Kallsyms.java      token 表定位与符号名还原
  MiniJson.java      无依赖 JSON 解析
app/assets/          载荷、脚本、许可与说明
app/build_apk.py     ecj → D8(含 Shizuku API) → aapt2 → v2 签名 → 全量校验
app/test/            冒烟测试
dist/                成品 APK
docs/调研记录.md      本轮跨平台检索与结论
```

构建：`cd app && python3 build_apk.py`（需要 `/data/workspace/neo8/tools` 工具链与
`/data/workspace/shizuku/jars`；见交付说明）。

## 校验

- APK：605,585 字节，SHA-256 `7c7a10a33b578160a60baca9404a25692b65bf5da32dd079b0215dc2368d7f5e`，
  v2 签名，证书 SHA-256 前缀 `6664ec9043ec29b2c1548cae`
- 包名 `com.x100spro.onetap`，versionCode 3000，minSdk 24 / targetSdk 34
- DEX 110,604 字节：7 个自有类 + 打包 Shizuku API / AIDL 类
- 构建期：zip 完整性、v2 签名块、**全部 assets 逐字节一致**、STORED 4 字节对齐、
  AXML 包名/label/versionCode/launcher
- 冒烟：三条载荷 SHA 与上游 pin 一致；内置 105 键样例 release 与本机不同 → 门禁拒绝；
  三种 OTA 包（stored / deflate / 直接 boot.img）全部提取并解析出正确 release、
  4K 页大小与 kallsyms 关键符号；标定请求含 105 键 schema

## 风险与边界

- 内核 UAF 竞态、堆喷射、伪造 cred 可能直接 kernel panic 或重启；上游 README 明确写「没有安全失败」
- 若 probe/leak 或 slide 异常，普通重启即可回到干净状态，**不要同一 boot 重跑**
- 不写 boot / init_boot / vbmeta / super，不进 fastboot；root 只在本次启动内存中，重启即失效
- CVE 编号纪律：NVD 可核实的是 CVE-2026-99490（wacom bamboo pen UAF）；
  社区广泛使用的 99491 在 NVD 未检索到，本工程沿用上游命名但不当已验证 CVE
- 载荷只负责拿到 uid 0 + 满能力集；`kernelsu.ko` 能否装入取决于所选管理器的 ksud late-load
- 隐藏是军备竞赛，无「永久过检测」；营销红旗（95% 成功率、秒提权、绝不变砖）按传闻处理

## 相关仓库

- 历轮工具链与结论：[lyu323/x100spro-pd2324j-kernel-calibration](https://github.com/lyu323/x100spro-pd2324j-kernel-calibration)
- 已有静态一键工程：[lyu323/x100spro-pd2324j-one-tap-root](https://github.com/lyu323/x100spro-pd2324j-one-tap-root)
- 上游载荷：[Subtle-profound/ExtractKit-99491](https://github.com/Subtle-profound/ExtractKit-99491)
