package com.x100spro.onetap;

import android.content.Context;
import android.content.pm.PackageManager;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 针对 vivo X100S Pro / PD2324J_A_17.3.6.11.W10.V000L1 / 6.1.172 的一键链编排。
 *
 * 载荷来自 GitHub Subtle-profound/ExtractKit-99491（GPL-2.0），是数据驱动的
 * ek-w1-uid0-6.6：--mode=real_cred --ksu --profile <json> --ksu-manager <pkg>，
 * 105 键 profile 提供全部结构偏移/符号地址，不需要按 build 重编译。
 * 6.1 族走同一份二进制（上游 9.405/9.408 明确不再按内核家族设门）。
 *
 * fail-closed：本机 release 未标定出 profile 时，绝不推送/执行载荷。
 */
class OneTap {

    static final String RELEASE = "6.1.172-android14-11-maybe-dirty";
    static final String MODEL = "V2324HA";
    static final String DEVICE = "PD2324";
    static final String INCREMENTAL = "261119162915";
    static final String FIRMWARE = "PD2324J_A_17.3.6.11.W10.V000L1";
    static final String WORK = "/data/local/tmp/extract-kit";
    static final String BIN = "ek-w1-uid0-6.6";
    static final String PROFILE_REMOTE = WORK + "/wacom.profile";
    static final String SHA_WACOM = "6530b75fdaa340a8f5b0baf51bc2c1ee9c65fb7a9751c9287f44c06f246c4b22";
    static final String SHA_CALIB = "1dc7f286bbde3059d7805b7e94785467998777d42ce7675b1166013f977b62a7";
    static final String SHA_FAM61 = "4b6022dcdafe29df24d6bb2cece1660f92d64bd9f1db4a57d62c1bb2805a9f59";

    static final String[] MANAGERS = {
            "me.weishu.kernelsu", "com.rifsxd.ksunext", "com.sukisu.ultra",
            "com.sukisu.nova", "me.bakasu", "com.finasu", "me.kowsu"
    };

    /** 上游 105 键 profile 中决定能否安全写内核的必需键（缺失即拒绝）。 */
    static final String[] REQUIRED_KEYS = {
            "format", "cve", "release", "arch", "page_size",
            "sym_uhid_worker", "sym_inject_event", "sym_selinux_state", "sym_init_cred",
            "sym_per_cpu_offset", "sym_runqueues", "sym_input_dev_list",
            "cred_site_low21", "cred_req", "cred_bytes", "uhid_waitq_self",
            "ts_off_cred", "ts_off_real_cred", "ts_off_comm",
            "input_dev_size", "input_handle_size", "cap_last_cap", "cap_full_mask",
            "input_dev_num_vals_off", "input_dev_vals_off", "input_dev_evbit_off",
            "input_dev_swbit_off", "input_dev_event_off", "input_dev_hlist_off",
            "uhid_input_buf_data_off", "uhid_outq_off", "uhid_worker_off"
    };

    static final class Step {
        String name, out;
        boolean ok;
        Step(String n, boolean o, String s) { name = n; ok = o; out = s; }
    }

    interface Log { void line(String s); }

    static String assetString(Context c, String name) throws Exception {
        return new String(asset(c, name), "UTF-8");
    }

    static String profileStem() {
        return RELEASE.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    static String sha(byte[] b) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] h = d.digest(b);
            StringBuilder s = new StringBuilder();
            for (byte x : h) s.append(String.format("%02x", x & 0xff));
            return s.toString();
        } catch (Exception e) { return ""; }
    }

    static byte[] asset(Context c, String name) throws Exception {
        InputStream in = c.getAssets().open(name);
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[1 << 16];
        int n;
        while ((n = in.read(b)) > 0) bo.write(b, 0, n);
        in.close();
        return bo.toByteArray();
    }

    static String manager(Context c) {
        for (String p : MANAGERS) {
            try { c.getPackageManager().getPackageInfo(p, 0); return p; }
            catch (PackageManager.NameNotFoundException ignored) { }
        }
        return "";
    }

    /** App 私有目录里的本机标定产物。 */
    static File profileDir(Context c) {
        File d = new File(c.getFilesDir(), "profiles");
        if (!d.exists()) d.mkdirs();
        return d;
    }

    static File localProfile(Context c) {
        return new File(profileDir(c), RELEASE.replaceAll("[^A-Za-z0-9._-]", "_") + ".json");
    }

    /** 严格门禁：逐字 release + 必需键 + 载荷侧硬条件 + 标定来源声明。 */
    static String checkProfile(Context c) {
        File f = localProfile(c);
        if (!f.isFile()) return "缺少本机 profile：导入官方 OTA 全量包后点「一键标定」，或导入标定好的 105 键 JSON";
        try {
            byte[] b = readAll(f);
            String json = new String(b, "UTF-8");
            Map<String, Object> m = MiniJson.map(MiniJson.parse(json));
            String rel = MiniJson.str(m.get("release"));
            if (!RELEASE.equals(rel)) return "profile 的 release 与本机不一致：profile=" + rel + " 本机=" + RELEASE;
            StringBuilder miss = new StringBuilder();
            for (String k : REQUIRED_KEYS) if (!m.containsKey(k)) miss.append(k).append(' ');
            if (miss.length() > 0) return "profile 缺必需键：" + miss;
            if (!"1".equals(MiniJson.str(m.get("format")))) return "profile format 不是 1";
            List<String> probs = WacomCalib.validate(json);
            if (!probs.isEmpty()) {
                StringBuilder x = new StringBuilder("载荷侧硬条件未通过（" + probs.size() + " 项）：");
                for (int i = 0; i < Math.min(5, probs.size()); i++) x.append(' ').append(probs.get(i));
                return x.toString();
            }
            // 来源声明：自动标定的 .meta，或用户导入时写的声明
            File meta = new File(profileDir(c), profileStem() + ".meta");
            boolean declared = false;
            if (meta.isFile()) {
                String s = new String(readAll(meta), "UTF-8");
                declared = s.contains("source=") &&
                        (s.contains("boot.img") || s.contains("OTA") || s.contains("imported"));
            }
            String src = MiniJson.str(m.get("source"));
            if (src.contains("boot.img") || src.contains("OTA")) declared = true;
            if (!declared) return "profile 没有本机镜像标定来源声明（.meta / source 字段），拒绝执行";
            return "";
        } catch (Exception e) { return "profile 解析失败：" + e; }
    }

    static byte[] readAll(File f) throws Exception {
        java.io.FileInputStream in = new java.io.FileInputStream(f);
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[1 << 16]; int n;
        while ((n = in.read(b)) > 0) bo.write(b, 0, n);
        in.close(); return bo.toByteArray();
    }

    static void write(File f, byte[] b) throws Exception {
        FileOutputStream o = new FileOutputStream(f);
        o.write(b); o.flush(); o.close();
    }

    /** 用 Shizuku shell 的 stdin 把 assets 二进制写到 /data/local/tmp。 */
    static boolean push(Context c, String asset, String remote, Log log) {
        try {
            byte[] b = asset(c, asset);
            String[] r = Shell.exec("mkdir -p " + WORK, 20);
            if (!"0".equals(r[0])) { log.line("mkdir 失败：" + r[1]); return false; }
            Process p = Shell.open("cat > " + remote);
            if (p == null) { log.line("无法打开 shell stdin 通道"); return false; }
            OutputStream os = p.getOutputStream();
            os.write(b); os.flush(); os.close();
            try { p.waitFor(); } catch (InterruptedException ignored) { }
            String[] v = Shell.exec("wc -c < " + remote + " && sha256sum " + remote, 30);
            log.line("推送 " + remote + " (" + b.length + " B) 校验: " + v[1].trim());
            return v[1].trim().contains(String.valueOf(b.length));
        } catch (Exception e) { log.line("推送失败 " + asset + ": " + e); return false; }
    }

    static boolean pushBytes(byte[] b, String remote, Log log) {
        try {
            Process p = Shell.open("cat > " + remote);
            if (p == null) return false;
            OutputStream os = p.getOutputStream();
            os.write(b); os.flush(); os.close();
            try { p.waitFor(); } catch (InterruptedException ignored) { }
            return true;
        } catch (Exception e) { log.line("推送失败 " + remote + ": " + e); return false; }
    }

    /** 完整一键链；返回逐步结果。 */
    static java.util.List<Step> run(Context c, String mgr, Log log) {
        java.util.List<Step> steps = new java.util.ArrayList<Step>();
        // 1 环境
        String[] e = Shell.exec("uname -r; getprop ro.product.model; getprop ro.build.version.incremental; " +
                "getprop ro.product.device; getenforce; id; cat /proc/sys/kernel/random/boot_id", 30);
        String env = e[1].trim();
        boolean cmdOk = "0".equals(e[0]) && !env.contains("[shizuku]");
        boolean envOk = cmdOk && env.contains(RELEASE) && env.contains(MODEL) && env.contains(INCREMENTAL);
        String hint = envOk ? "" : (!cmdOk ?
                "\n✘ 读数命令未执行：请先启动 Shizuku 并授权本应用（点「授权 Shizuku」）" :
                "\n✘ 与 " + FIRMWARE + " 不符，拒绝执行");
        steps.add(new Step("环境指纹", envOk, "exit=" + e[0] + "\n" + env + hint));
        if (!envOk) return steps;

        // 2 Shizuku
        String sz = Shell.state();
        boolean szOk = sz.startsWith("binder=true");
        steps.add(new Step("Shizuku", szOk, sz + (szOk ? "" : "\n✘ 需先启动 Shizuku 并授权本应用")));
        if (!szOk) return steps;

        // 3 管理器
        String mm = mgr.isEmpty() ? manager(c) : mgr;
        boolean mgrOk = !mm.isEmpty();
        steps.add(new Step("KSU 管理器", mgrOk, "包名=" + (mm.isEmpty() ? "无" : mm) +
                (mgrOk ? "" : "\n✘ 需安装一个 KernelSU 同族管理器作为 late-load 接收端")));
        if (!mgrOk) return steps;

        // 4 profile 门禁（关键 fail-closed）
        String pe = checkProfile(c);
        boolean profOk = pe.isEmpty();
        steps.add(new Step("本机 profile 标定", profOk, profOk ?
                "✔ " + localProfile(c).getAbsolutePath() + " 校验通过（release 逐字一致 / 必需键齐全 / 来源声明）" :
                "✘ " + pe));
        if (!profOk) return steps;

        // 5 载荷哈希自检
        boolean shaOk = true;
        StringBuilder sh = new StringBuilder();
        try {
            String[] pairs = {
                    "payload/wacom/ek-w1-uid0-6.6|" + SHA_WACOM,
                    "payload/ek-calib|" + SHA_CALIB,
                    "payload/fam/ek-core-uid0-6.1|" + SHA_FAM61};
            for (String p : pairs) {
                String[] q = p.split("\\|");
                String got = sha(asset(c, q[0]));
                boolean ok = got.equals(q[1]);
                shaOk &= ok;
                sh.append(ok ? "✔ " : "✘ ").append(q[0]).append("  sha=").append(got).append('\n');
            }
        } catch (Exception ex) { shaOk = false; sh.append("读取 assets 失败：").append(ex); }
        steps.add(new Step("GPL-2.0 载荷自检", shaOk, sh.toString()));
        if (!shaOk) return steps;

        // 6 推送载荷 + profile
        boolean dep = true;
        dep &= push(c, "payload/wacom/ek-w1-uid0-6.6", WORK + "/" + BIN, log);
        dep &= push(c, "payload/ek-calib", WORK + "/ek-calib", log);
        dep &= push(c, "payload/fam/ek-core-uid0-6.1", WORK + "/ek-core-uid0-6.1", log);
        dep &= push(c, "stage/ksu_stage.sh", WORK + "/ksu_stage.sh", log);
        try {
            byte[] pb = readAll(localProfile(c));
            pushBytes(pb, PROFILE_REMOTE, log);
            File ks = new File(profileDir(c), "ko-syms-" + profileStem() + ".txt");
            if (ks.isFile()) {
                pushBytes(readAll(ks), WORK + "/ko-syms-" + RELEASE + ".txt", log);
                log.line("ko-syms 已推送：" + WORK + "/ko-syms-" + RELEASE + ".txt");
            } else log.line("注意：本机 ko-syms 表缺失，--ksu 可能退回纯 uid-0 shell");
        } catch (Exception ex) { dep = false; log.line("profile 推送失败：" + ex); }
        String[] perm = Shell.exec("chmod 755 " + WORK + "/" + BIN + " " + WORK + "/ek-calib " +
                WORK + "/ek-core-uid0-6.1; ls -l " + WORK, 30);
        log.line(perm[1].trim());
        steps.add(new Step("部署载荷与 profile", dep, dep ? "已落地 " + WORK : "推送失败，见上方日志"));
        if (!dep) return steps;

        // 7 执行（唯一会触发内核竞态的一步）
        String cmd = "cd " + WORK + " && exec ./" + BIN +
                " --mode=real_cred --ksu --workdir " + WORK +
                " --profile " + PROFILE_REMOTE + " --ksu-manager " + mm +
                " 2>&1 | tee " + WORK + "/run.log";
        log.line("执行: " + cmd);
        String[] run = Shell.exec(cmd, 180);
        String out = run[1];
        boolean runOk = "0".equals(run[0]) && !out.contains("refusing to run") &&
                !out.contains("guard] payload built for");
        steps.add(new Step("99491 数据驱动链", runOk, "exit=" + run[0] + "\n" +
                (out.length() > 20000 ? out.substring(0, 20000) + "\n…(截断)" : out)));

        // 8 验证
        String[] v = Shell.exec("su -c id; su -c getenforce; getprop sys.boot_completed", 30);
        boolean rootOk = v[1].contains("uid=0(root)");
        steps.add(new Step("root 验证", rootOk, v[1].trim() +
                (rootOk ? "\n✔ 临时 root 已生效（重启后失效）" : "\n✘ 未取得 uid=0；请保留日志并普通重启，不要同一 boot 重跑")));
        return steps;
    }

    /** 导出标定请求：列出需要从本机镜像确认的 105 键与目标指纹。 */
    static String calibrationRequest(Context c) {
        StringBuilder b = new StringBuilder();
        b.append("{\n\"target_firmware\":\"").append(FIRMWARE).append("\",\n");
        b.append("\"target_release\":\"").append(RELEASE).append("\",\n");
        b.append("\"model\":\"").append(MODEL).append("\",\"device\":\"").append(DEVICE)
                .append("\",\"incremental\":\"").append(INCREMENTAL).append("\",\n");
        b.append("\"fail_closed\":true,\n");
        b.append("\"profile_schema\":\"ExtractKit EK-W1 format=1 (105 keys)\",\n");
        b.append("\"source_required\":\"由与本机逐字对应的官方 OTA 全量包解出的 boot.img 现场生成\",\n");
        b.append("\"required_keys\":[\n");
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        try {
            byte[] d = asset(c, "payload/wacom/profile-6.6.json");
            m = MiniJson.map(MiniJson.parse(new String(d, "UTF-8")));
        } catch (Exception ignored) { }
        if (m.isEmpty()) for (String k : REQUIRED_KEYS) m.put(k, "");
        int n = 0;
        for (Map.Entry<String, Object> e : m.entrySet()) {
            n++;
            b.append("  \"").append(e.getKey()).append("\"")
                    .append(n < m.size() ? "," : "").append("\n");
        }
        b.append("],\n\"payload\":\"").append(BIN).append("\" sha256=\"").append(SHA_WACOM)
                .append("\"\n}\n");
        return b.toString();
    }
}
