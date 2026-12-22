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

## v3.1：修复截图里的报错 + 设备端完整标定器

用户实机截图里「一键获取临时 root」显示：
`[shizuku] exec 失败：java.lang.IllegalAccessException: Class
com.x100spro.onetap.Shell cannot access private static method
rikka.shizuku.Shizuku.newProcess(...)`，环境指纹被误判成「与固件不符」而中止。

根因：Shizuku API 的 `newProcess` 是 **private static**，v3 用反射直接 invoke，
没 `setAccessible(true)`。已修：按参数签名定位并 `setAccessible(true)`、
`Class.forName` 不提前初始化、用 `ShizukuRemoteProcess.waitForTimeout` 做超时、
新增「授权 Shizuku」按钮与自动权限申请、区分「读数命令未执行」与「读数不匹配」、
日志回调切回主线程、`largeHeap` 支持几十 MB 镜像。

同时把上游 `WacomCalib.kt` / `KallsymsFinder.kt` / `Btf.kt` 移植成 Java 装进 APK：

  · kallsyms 三路布局自动识别 → 名字→链接期绝对地址 + relative_base
  · 镜像内嵌 .BTF 或 `/sys/kernel/btf/vmlinux` → 结构体尺寸/成员偏移
  · 镜像里 `cap_last_cap` 变量算 cap 位图；`prepare_creds` 第一条
    `BL -> kmem_cache_alloc*` 反汇编推 `cred_site_low21`
  · 回填 105 键 profile + 223 项 ko-syms 表 + 来源声明 `.meta`
  · 落盘前跑与载荷侧 `profile_validate` 等价的硬条件预检

只填能从本机镜像确定性推导的值，推不出来保留模板值并写 note（不猜），
预检不过就不落盘、不放行 —— 满足上游「a guessed profile panics the phone」的警告。

## 为什么「一键」仍需要一次本机镜像

上游 `WacomBuiltin.kt` 内置 profile 表只有 8 个精确 build，
**没有本机的 `6.1.172-android14-11-maybe-dirty`**。官方 OTA 全量包
（10092 MB）在构建环境里一律 `403 policy_default_denied` 且空间不足，
所以**本机镜像必须由用户在手机上下载**；但标定本身现在在 APK 内完成，不用发我。

门禁仍是 fail-closed：

```
环境指纹 → Shizuku → KSU 管理器 → 本机 profile（release 逐字一致 / 32 必需键 /
载荷侧硬条件 / 标定来源声明）→ 载荷 SHA 自检 → 部署 → 执行 → su -c id 验证
```

任何一步不过就不推送、不执行载荷，不写内核、不会 panic。

## 完整闭环（手机端全自动，不用发我、不用 PC）

1. 在手机上下载与本机固件逐字对应的官方 OTA 全量包
2. 点「导入 OTA 全量包」—— 自动完成 Zip64/payload.bin 只读提取 boot、
   `ANDROID!`/gzip-lz4/linux_banner/IKCFG 解析，并**接着跑完整标定**
   （也可点「一键标定」直接选 boot.img / kernel Image / OTA zip）
3. 标定通过 → 105 键 profile + ko-syms + .meta 落盘 → 门禁放行 →
   点「一键获取临时 root」：自动推送载荷/profile/ko-syms、执行
   `--mode=real_cred --ksu --profile … --ksu-manager …`、读运行日志、
   `su -c id` 验证

`app/assets/payload/wacom/profile-6.6.json` 是键序/引号模板（105 键清单），
「导出标定请求」可导出含全部键名的 JSON。

## 工程结构与构建

```
app/src/com/x100spro/onetap/   Java 源码（11 个类）
  MainActivity.java  UI 与交互
  OneTap.java        一键链编排、profile 门禁、载荷自检、标定请求
  Shell.java         Shizuku.newProcess → uid 2000 shell 域
  OtaPackage.java    Zip64 / payload.bin 流式提取
  BootImage.java     ANDROID! 头 / gzip-lz4 / linux_banner / IKCFG
  Kallsyms.java      token 表定位与符号名还原
  MiniJson.java      无依赖 JSON 解析
  Btf.java           最小 BTF 解析器（结构尺寸/成员偏移）
  KallsymsFinder.java 三路布局的 kallsyms 地址还原
  WacomCalib.java    105 键 profile 生成 + 载荷侧硬条件预检
  Calibrator.java    设备端完整标定编排（profile/ko-syms/meta）
app/assets/          载荷、脚本、许可与说明
app/build_apk.py     ecj → D8(含 Shizuku API) → aapt2 → v2 签名 → 全量校验
app/test/            冒烟与端到端测试（含合成内核镜像生成器）
dist/                成品 APK
docs/调研记录.md      本轮跨平台检索与结论
```

构建：`cd app && python3 build_apk.py`（需要 `/data/workspace/neo8/tools` 工具链与
`/data/workspace/shizuku/jars`；见交付说明）。

## 校验

- APK：648,466 字节，SHA-256 `e9ec4f1c85dd14f6a472c657b890307120271ae12bba0f7270aacd4524199b63`，
  v2 签名，证书 SHA-256 前缀 `6664ec9043ec29b2c1548cae`
- 包名 `com.x100spro.onetap`，versionCode 3000，minSdk 24 / targetSdk 34
- DEX 153,460 字节：11 个自有类（含 Btf/KallsymsFinder/WacomCalib/Calibrator）+ Shizuku API
- 构建期：zip 完整性、v2 签名块、**全部 assets 逐字节一致**、STORED 4 字节对齐、
  AXML 包名/label/versionCode/launcher
- 冒烟：三条载荷 SHA 与上游 pin 一致；`private newProcess` 已 `setAccessible(true)`；
  `validate()` 对上游 105 键模板零误报；空镜像 build fail-closed；BTF 结构偏移解析正确；
  三种 OTA 包全部提取并解析出正确 release/4K 页大小/kallsyms 符号
- 端到端：合成内核镜像（32768 符号 + 内嵌 BTF）→ KallsymsFinder 还原地址逐位正确 →
  WacomCalib 回填 sym_*/cap_*/cred_site_low21 → 产出 105 键 profile，
  载荷侧硬条件 **0 问题**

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
