package com.x100spro.onetap;

import java.io.*;
import java.lang.reflect.*;
import java.util.*;

public class TestV31 {
    public static void main(String[] a) throws Exception {
        System.out.println("=== v3.1 修复与自动标定冒烟 ===\n");

        // 1) 截图里的 bug：private static newProcess 必须可 setAccessible
        Method m = Shell.class.getDeclaredMethod("findNewProcess");
        m.setAccessible(true);
        Object found = m.invoke(null);
        System.out.println("Shell.findNewProcess -> " + found);
        if (found == null) throw new Exception("newProcess 未定位");
        Method np = (Method) found;
        System.out.println("  signature: " + np + " accessible=" + np.isAccessible());
        if (!np.isAccessible()) throw new Exception("setAccessible 失败（截图中的 IllegalAccessException 会复现）");
        if (np.getParameterTypes()[0] != String[].class) throw new Exception("参数签名不对");
        System.out.println("  ✔ private static newProcess 已可反射调用（截图 bug 修复）\n");

        // 2) WacomCalib.validate 对内置 105 键模板必须零问题
        String tpl = new String(read("assets/payload/wacom/profile-6.6.json"), "UTF-8");
        List<String> p = WacomCalib.validate(tpl);
        System.out.println("validate(template) -> " + p.size() + " problems");
        for (String s : p) System.out.println("   " + s);
        if (!p.isEmpty()) throw new Exception("移植的 validate 误拒了上游有效 profile");
        Map<String, Object> mm = MiniJson.map(MiniJson.parse(tpl));
        if (mm.size() != 105) throw new Exception("105 键");
        System.out.println("  ✔ 105 键模板通过载荷侧硬条件预检\n");

        // 3) WacomCalib.build 用空符号表/无 BTF 必须 fail-closed 列出问题，不猜偏移
        WacomCalib.Built empty = WacomCalib.build(tpl, OneTap.RELEASE, 4096,
                new byte[1 << 20], 0L, new HashMap<String, Long>(), null);
        System.out.println("build(空镜像) -> problems=" + empty.problems.size());
        for (String s : empty.problems.subList(0, Math.min(6, empty.problems.size())))
            System.out.println("   " + s);
        if (empty.ok()) throw new Exception("空镜像竟标定成功，会 panic");
        if (empty.json.isEmpty()) throw new Exception("未产出 render");
        System.out.println("  ✔ 无 BTF / 无符号时 fail-closed，不填猜测偏移\n");

        // 4) Btf：构造一个最小合法 BTF blob 验证结构体尺寸/成员偏移解析
        byte[] blob = makeBtf();
        Btf b = Btf.parse(blob);
        if (b == null) throw new Exception("Btf.parse 失败");
        System.out.println("Btf types=" + b.typeCount());
        Integer sz = b.sizeOf("cred"), uid = b.memberOffset("cred", "uid");
        System.out.println("  cred size=" + sz + " cred.uid=" + uid);
        if (sz == null || sz != 168 || uid == null || uid != 8) throw new Exception("BTF 偏移解析错");
        System.out.println("  ✔ BTF 结构偏移解析正确\n");

        // 5) KallsymsFinder 对合成镜像不崩、返回 null（无 markers 结构）
        KallsymsFinder.Result k = KallsymsFinder.find(new byte[1 << 20], null);
        if (k != null) throw new Exception("合成镜像误命中 kallsyms");
        System.out.println("KallsymsFinder(合成镜像) -> null（符合预期）\n");

        // 6) OneTap 门禁：没有 profile / meta 时必须拒绝
        System.out.println("OneTap.RELEASE=" + OneTap.RELEASE);
        System.out.println("profileStem=" + OneTap.profileStem());
        if (!OneTap.profileStem().equals("6.1.172-android14-11-maybe-dirty")) throw new Exception("stem");
        System.out.println("  ✔ 固件指纹与门禁键名一致\n");

        System.out.println("V3.1 SMOKE TEST OK");
    }

    /** 最小 BTF：header + 一个 struct cred 类型 + 字符串区。 */
    static byte[] makeBtf() throws Exception {
        ByteArrayOutputStream types = new ByteArrayOutputStream();
        // type 1: struct cred, vlen=2, size=168
        putInt(types, 1);            // name_off -> "cred"
        putInt(types, (4 << 24) | 2);
        putInt(types, 168);
        // member uid @ offset 8 (bit_off=64, kflag=0), type 2 (int)
        putInt(types, 6); putInt(types, 2); putInt(types, 64);
        // member euid @ offset 24
        putInt(types, 10); putInt(types, 2); putInt(types, 192);
        // type 2: int
        putInt(types, 0); putInt(types, (1 << 24)); putInt(types, 4);
        putInt(types, 0x01000000);  // int encoding bits placeholder (4 bytes extra)
        byte[] tb = types.toByteArray();
        byte[] strs = new byte[64];
        byte[] ns = "cred\0uid\0euid\0".getBytes("UTF-8");
        System.arraycopy(ns, 0, strs, 1, ns.length);
        int hdrLen = 24, typeOff = 0, strOff = tb.length;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(new byte[]{(byte) 0x9f, (byte) 0xeb, 1, 0});
        putInt(out, hdrLen); putInt(out, typeOff); putInt(out, tb.length);
        putInt(out, strOff); putInt(out, strs.length);
        out.write(tb); out.write(strs);
        return out.toByteArray();
    }

    static void putInt(ByteArrayOutputStream b, int v) {
        b.write(v & 0xff); b.write((v >>> 8) & 0xff); b.write((v >>> 16) & 0xff); b.write((v >>> 24) & 0xff);
    }

    static byte[] read(String p) throws Exception {
        FileInputStream in = new FileInputStream(p);
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] x = new byte[65536]; int n;
        while ((n = in.read(x)) > 0) b.write(x, 0, n);
        in.close(); return b.toByteArray();
    }
}
