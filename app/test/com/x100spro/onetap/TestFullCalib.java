package com.x100spro.onetap;

import java.io.*;
import java.util.*;

/** 端到端：合成内核镜像 → kallsyms 地址 + 内嵌 BTF → 105 键 profile 通过载荷侧硬条件。 */
public class TestFullCalib {
    public static void main(String[] a) throws Exception {
        byte[] img = read("test/synthetic_kernel.bin");
        System.out.println("合成镜像 " + img.length + " B");
        KallsymsFinder.Result k = KallsymsFinder.find(img, null);
        if (k == null) throw new Exception("kallsyms 还原失败");
        System.out.println("kallsyms: " + k.symbols.size() + " 符号, " + k.layout +
                ", base=0x" + Long.toHexString(k.relativeBase));
        Btf btf = Btf.fromImage(img);
        if (btf == null) throw new Exception("内嵌 .BTF 未找到");
        System.out.println("BTF: " + btf.typeCount() + " 类型");
        System.out.println("  cred size=" + btf.sizeOf("cred") + " ts.cred=" +
                btf.memberOffset("task_struct", "cred") + " uhid.outq=" +
                btf.memberOffset("uhid_device", "outq"));

        String tpl = new String(read("assets/payload/wacom/profile-6.6.json"), "UTF-8");
        WacomCalib.Built built = WacomCalib.build(tpl, OneTap.RELEASE, 4096,
                img, k.relativeBase, k.symbols, btf);
        System.out.println("build derived=" + built.derived + " problems=" + built.problems.size() +
                " notes=" + built.notes.size());
        for (String s : built.problems) System.out.println("  ✘ " + s);
        if (!built.ok()) throw new Exception("完整标定未通过载荷侧硬条件");
        Map<String, Object> m = MiniJson.map(MiniJson.parse(built.json));
        if (m.size() != 105) throw new Exception("产出的不是 105 键");
        for (String key : new String[]{"sym_uhid_worker", "sym_inject_event", "sym_selinux_state",
                "sym_init_cred", "sym_per_cpu_offset", "sym_runqueues", "sym_input_dev_list",
                "cred_site_low21", "cap_last_cap", "uhid_worker_func_off", "ts_off_cred"})
            System.out.println("  " + key + " = " + MiniJson.str(m.get(key)));
        if (!OneTap.RELEASE.equals(MiniJson.str(m.get("release")))) throw new Exception("release 未写回");
        if ("0".equals(MiniJson.str(m.get("sym_uhid_worker")))) throw new Exception("符号地址为零");
        System.out.println("\n✔ 完整标定链路产出合格 105 键 profile（validate 0 问题）");
        System.out.println("FULL CALIB E2E OK");
    }

    static byte[] read(String p) throws Exception {
        FileInputStream in = new FileInputStream(p);
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] x = new byte[65536]; int n;
        while ((n = in.read(x)) > 0) b.write(x, 0, n);
        in.close(); return b.toByteArray();
    }
}
