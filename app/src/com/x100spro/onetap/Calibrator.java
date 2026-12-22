package com.x100spro.onetap;

import android.content.Context;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 设备端完整标定：把本机 boot.img 折成 EK-W1 的 105 键 profile + ko-syms 表。
 * 全部常量来自本机镜像（kallsyms 符号地址、BTF 结构偏移、cap_last_cap 变量、
 * prepare_creds 里的 BL 调用点），不猜任何偏移。
 */
class Calibrator {


    static final class Result {
        boolean ok = false;
        String error = "", release = "", layout = "";
        int symbols = 0, btfTypes = 0, derived = 0, changedOrphans = 0;
        long relativeBase = 0;
        String profileJson = "", koSyms = "";
        File profileFile, metaFile, koSymsFile;
        List<String> problems = new ArrayList<String>();
        List<String> notes = new ArrayList<String>();
        String report = "";
    }

    private static String hex(long v) { return "0x" + Long.toHexString(v); }

    /** 从裸 Image 的 linux_banner 取 "Linux version " 后的第一个空白分隔串。 */
    private static String findRelease(byte[] b) {
        byte[] key = "Linux version ".getBytes();
        int limit = Math.min(b.length, 4 * 1024 * 1024);
        for (int i = 0; i + key.length < limit; i++) {
            boolean ok = true;
            for (int j = 0; j < key.length; j++) if (b[i + j] != key[j]) { ok = false; break; }
            if (!ok) continue;
            int s = i + key.length, e = s;
            while (e < b.length && b[e] != 0 && !Character.isWhitespace((char) (b[e] & 0xff))) e++;
            return e > s ? new String(b, s, e - s) : "";
        }
        return "";
    }

    static Result run(Context c, byte[] input, String expectedRelease, OneTap.Log log) {
        Result out = new Result();
        StringBuilder rep = new StringBuilder();
        try {
            byte[] image;
            int pageSize = 4096;
            String release;
            BootImage.Result br = BootImage.parse(input);
            if (br.valid && br.kernel != null) {
                image = br.kernel;
                pageSize = br.pageSize > 0 ? br.pageSize : 4096;
                release = br.release;
                rep.append("boot.img 解析：").append(br.summary().replace("\n", " | ")).append("\n");
            } else {
                // 也允许直接导入未压缩的 arm64 kernel Image
                image = input;
                release = findRelease(input);
                rep.append("按裸 kernel Image 处理（").append(input.length).append(" B）\n");
            }
            if (image == null || image.length < 1 << 20) {
                out.error = "内核镜像过小或无法解压：" + (br.valid ? "kernel 段为空" : br.error);
                out.report = rep.append(out.error).toString();
                return out;
            }
            out.release = release;
            rep.append("镜像 release = ").append(release).append("\n");
            log.line("镜像 " + image.length + " B，release=" + release);
            if (expectedRelease != null && !expectedRelease.isEmpty() && !expectedRelease.equals(release)) {
                out.error = "release 门禁：镜像=" + release + " 本机=" + expectedRelease + "，拒绝标定";
                out.report = rep.append(out.error).toString();
                return out;
            }

            // 1) kallsyms：名字 → 链接期绝对地址
            log.line("解析 kallsyms（三种布局自动识别）…");
            KallsymsFinder.Result k = KallsymsFinder.find(image, log);
            if (k == null) {
                out.error = "kallsyms 还原失败：镜像中未找到 markers/names/offsets 结构";
                out.report = rep.append(out.error).toString();
                return out;
            }
            out.symbols = k.symbols.size();
            out.relativeBase = k.relativeBase;
            out.layout = k.layout;
            rep.append("kallsyms：").append(out.symbols).append(" 个符号，relative_base=")
                    .append(hex(k.relativeBase)).append("（").append(k.layout).append("）\n");

            // 2) BTF：优先镜像内嵌 .BTF，其次 /sys/kernel/btf/vmlinux
            Btf btf = Btf.fromImage(image);
            String btfSrc = "镜像内嵌 .BTF";
            if (btf == null) {
                log.line("镜像内未找到 .BTF，尝试 /sys/kernel/btf/vmlinux…");
                byte[] blob = readSysBtf();
                if (blob != null) { btf = Btf.parse(blob); btfSrc = "/sys/kernel/btf/vmlinux"; }
            }
            if (btf == null) {
                out.error = "找不到 BTF：结构偏移无从推导（不能猜，猜了会 panic）";
                out.report = rep.append(out.error).toString();
                return out;
            }
            out.btfTypes = btf.typeCount();
            rep.append("BTF：").append(out.btfTypes).append(" 个类型（").append(btfSrc).append("）\n");

            // 3) 105 键生成 + 载荷侧硬条件预检
            String template = OneTap.assetString(c, "payload/wacom/profile-6.6.json");
            WacomCalib.Built built = WacomCalib.build(template, release, pageSize,
                    image, k.relativeBase, k.symbols, btf);
            out.derived = built.derived;
            out.problems = built.problems;
            out.notes = built.notes;
            out.profileJson = built.json;
            rep.append("profile：").append(built.derived).append(" 个键由镜像推导/复核\n");
            if (!built.ok()) {
                StringBuilder x = new StringBuilder("标定不合格（" + built.problems.size() + " 项）：\n");
                for (String s : built.problems) x.append("  ✘ ").append(s).append('\n');
                out.error = x.toString();
                out.report = rep.append(out.error).toString();
                return out;
            }
            rep.append("载荷侧 profile_validate 硬条件：全部通过 ✔\n");

            // 4) ko-syms：本机符号地址回填 223 个 KO 未定义符号
            out.koSyms = buildKoSyms(c, release, k.symbols, rep, log);

            // 5) 落盘（App 私有目录，一键门禁从这里读）
            File dir = OneTap.profileDir(c);
            out.profileFile = OneTap.localProfile(c);
            OneTap.write(out.profileFile, out.profileJson.getBytes("UTF-8"));
            out.metaFile = new File(dir, OneTap.profileStem() + ".meta");
            String meta = "# in-app calibration from boot.img / official OTA\n" +
                    "release=" + release + "\n" +
                    "source=in-app calibration from boot.img/OTA (kallsyms + BTF + call-site)\n" +
                    "boot_sha256=" + OneTap.sha(input) + "\n" +
                    "profile_sha256=" + OneTap.sha(out.profileJson.getBytes("UTF-8")) + "\n" +
                    "symbols=" + out.symbols + "\nbtf_types=" + out.btfTypes +
                    "\nlayout=" + k.layout + "\nderived=" + built.derived + "\n" +
                    "validate=passed\n";
            OneTap.write(out.metaFile, meta.getBytes("UTF-8"));
            out.koSymsFile = new File(dir, "ko-syms-" + OneTap.profileStem() + ".txt");
            OneTap.write(out.koSymsFile, out.koSyms.getBytes("UTF-8"));
            out.ok = true;
            rep.append("\n已写入：\n  ").append(out.profileFile.getAbsolutePath()).append("\n  ")
                    .append(out.metaFile.getAbsolutePath()).append("\n  ")
                    .append(out.koSymsFile.getAbsolutePath()).append("\n");
            rep.append("\n✔ 本机标定完成，一键门禁已具备放行条件。\n");
            out.report = rep.toString();
            return out;
        } catch (Exception e) {
            out.error = "标定异常：" + e;
            out.report = rep.append(out.error).toString();
            return out;
        }
    }

    /** 通过 Shizuku shell 读取 /sys/kernel/btf/vmlinux（base64 文本回传，避免二进制损坏）。 */
    private static byte[] readSysBtf() {
        try {
            String[] r = Shell.exec("base64 /sys/kernel/btf/vmlinux 2>/dev/null", 60);
            if (!"0".equals(r[0])) return null;
            String s = r[1].replaceAll("\\s", "");
            if (s.length() < 1000) return null;
            return android.util.Base64.decode(s, android.util.Base64.DEFAULT);
        } catch (Throwable t) { return null; }
    }

    /** 用本机 kallsyms 地址回填内置 223 个 KO 符号名，生成 ko-syms-<release>.txt。 */
    private static String buildKoSyms(Context c, String release, Map<String, Long> syms,
                                      StringBuilder rep, OneTap.Log log) {
        StringBuilder b = new StringBuilder();
        b.append("# format: 1\n# kernel_release: ").append(release).append("\n");
        List<String> names = new ArrayList<String>();
        try {
            String t = OneTap.assetString(c, "payload/wacom/ko-syms-6.1.157-android14-11-g19a495a97bff.txt");
            for (String line : t.split("\n")) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                String[] p = line.split("\\s+");
                if (p.length >= 2) names.add(p[0]);
            }
        } catch (Exception e) { rep.append("ko-syms 模板读取失败：").append(e).append('\n'); }
        int hit = 0;
        for (String n : names) {
            Long v = syms.get(n);
            if (v == null || v == 0) continue;
            hit++;
            b.append(n).append(' ').append(Long.toHexString(v)).append('\n');
        }
        b.insert(b.indexOf("# kernel_release") , "");
        String head = "# symbol_count: " + hit + "\n";
        int idx = b.indexOf("\n", b.indexOf("# kernel_release")) + 1;
        b.insert(idx, head);
        rep.append("ko-syms：").append(hit).append("/").append(names.size())
                .append(" 个 KO 未定义符号已从本机 kallsyms 回填\n");
        log.line("ko-syms 回填 " + hit + "/" + names.size());
        return b.toString();
    }
}
