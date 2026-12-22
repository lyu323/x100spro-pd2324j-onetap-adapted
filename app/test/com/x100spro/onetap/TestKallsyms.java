package com.x100spro.onetap;

import java.io.*;
import java.util.*;

/** 构造 6.4+ 布局的合成 kernel Image，验证 KallsymsFinder 能还原名字→链接期地址。 */
public class TestKallsyms {

    static void put32(ByteArrayOutputStream b, int v) {
        b.write(v & 0xff); b.write((v >>> 8) & 0xff); b.write((v >>> 16) & 0xff); b.write((v >>> 24) & 0xff);
    }
    static void put16(ByteArrayOutputStream b, int v) { b.write(v & 0xff); b.write((v >>> 8) & 0xff); }
    static void put16(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); }
    static void put64(byte[] b, int o, long v) {
        for (int i = 0; i < 8; i++) b[o + i] = (byte) ((v >>> (8 * i)) & 0xff);
    }
    static void put32(byte[] b, int o, int v) {
        b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); b[o + 2] = (byte) (v >>> 16); b[o + 3] = (byte) (v >>> 24);
    }

    public static void main(String[] a) throws Exception {
        final int N = 32768;                 // 128 组 * 256 符号，满足 MIN_MARKERS
        final int M = N / 256;
        final long BASE = 0xffffffc008000000L;
        String[] special = {"_text", "prepare_creds", "kmem_cache_alloc", "cap_last_cap",
                "uhid_device_add_worker", "input_inject_event", "selinux_state", "init_cred",
                "__per_cpu_offset", "runqueues", "input_dev_list", "cred"};
        List<String> names = new ArrayList<String>();
        Map<String, Integer> idx = new HashMap<String, Integer>();
        for (int i = 0; i < N; i++) {
            String n = i < special.length ? special[i] : "sym_" + i;
            idx.put(n, i);
            names.add(n);
        }

        // token[i] = 一个可打印字节
        byte[] toks = new byte[256];
        for (int i = 0; i < 256; i++) toks[i] = (byte) (0x21 + (i % 94));
        Map<Byte, Integer> ti = new HashMap<Byte, Integer>();
        for (int i = 0; i < 256; i++) if (!ti.containsKey(toks[i])) ti.put(toks[i], i);
        int typeToken = ti.get((byte) 'T');

        // names 区
        ByteArrayOutputStream nm = new ByteArrayOutputStream();
        int[] markerPos = new int[M];
        for (int i = 0; i < N; i++) {
            if (i % 256 == 0) markerPos[i / 256] = nm.size();
            String n = names.get(i);
            nm.write(n.length() + 1);
            nm.write(typeToken);
            for (int j = 0; j < n.length(); j++) {
                Integer k = ti.get((byte) n.charAt(j));
                nm.write(k == null ? typeToken : k);
            }
        }
        byte[] namesBytes = nm.toByteArray();
        int namesStart = 0x1000;
        int markersOff = (namesStart + namesBytes.length + 3) & ~3;
        int tableOff = (markersOff + 4 * M + 7) & ~7;
        int tiOff = tableOff + 512;
        int offsetsOff = (tiOff + 512 + 3) & ~3;
        int baseOff = (offsetsOff + 4 * N + 7) & ~7;
        int total = baseOff + 8;
        byte[] img = new byte[total];
        System.arraycopy(namesBytes, 0, img, namesStart, namesBytes.length);
        for (int i = 0; i < M; i++) put32(img, markersOff + 4 * i, markerPos[i]);
        for (int i = 0; i < 256; i++) { img[tableOff + 2 * i] = toks[i]; img[tableOff + 2 * i + 1] = 0; }
        for (int i = 0; i < 256; i++) put16(img, tiOff + 2 * i, 2 * i);
        for (int i = 0; i < N; i++) put32(img, offsetsOff + 4 * i, i * 4);
        put64(img, baseOff, BASE);

        // 在 prepare_creds 处放一条 BL -> kmem_cache_alloc，验证 credAllocSite 推导
        int pcOff = idx.get("prepare_creds") * 4;
        int targetOff = idx.get("kmem_cache_alloc") * 4;
        int bl = 0x94000000 | (((targetOff - pcOff) / 4) & 0x03ffffff);
        put32(img, pcOff, bl);
        // cap_last_cap 变量 = 40
        put32(img, idx.get("cap_last_cap") * 4, 40);

        System.out.println("合成镜像 " + img.length + " B，names@" + namesStart +
                " markers@" + markersOff + " table@" + tableOff + " offsets@" + offsetsOff + " base@" + baseOff);
        KallsymsFinder.Result r = KallsymsFinder.find(img, new OneTap.Log() {
            public void line(String s) { System.out.println("  [k] " + s); }
        });
        if (r == null) throw new Exception("KallsymsFinder 未还原合成镜像");
        System.out.println("layout=" + r.layout + " symbols=" + r.symbols.size() +
                " numSyms=" + r.numSyms + " base=0x" + Long.toHexString(r.relativeBase));
        if (r.numSyms != N || r.relativeBase != BASE) throw new Exception("numSyms/base 不对");
        for (String s : special) {
            Long v = r.symbols.get(s);
            if (v == null) throw new Exception("缺符号 " + s);
            long expect = BASE + idx.get(s) * 4;
            if (v != expect) throw new Exception(s + " 地址错: 0x" + Long.toHexString(v) + " != 0x" + Long.toHexString(expect));
        }
        System.out.println("  ✔ 全部特殊符号地址逐位正确（含 _text == base）");

        // WacomCalib.build：符号地址应全部写入；BTF 缺失只报 BTF 类问题
        String tpl = new String(read("assets/payload/wacom/profile-6.6.json"), "UTF-8");
        WacomCalib.Built built = WacomCalib.build(tpl, OneTap.RELEASE, 4096, img, BASE, r.symbols, null);
        boolean symProblem = false;
        for (String s : built.problems) if (s.startsWith("symbol ")) symProblem = true;
        System.out.println("build problems=" + built.problems.size() + "（含 BTF 缺失项），符号类问题=" + symProblem);
        if (symProblem) throw new Exception("符号地址未被 build 采用");
        Map<String, Object> m = MiniJson.map(MiniJson.parse(built.json));
        for (String[] row : new String[][]{
                {"sym_inject_event", "input_inject_event"}, {"sym_selinux_state", "selinux_state"},
                {"sym_init_cred", "init_cred"}, {"sym_per_cpu_offset", "__per_cpu_offset"},
                {"sym_runqueues", "runqueues"}, {"sym_input_dev_list", "input_dev_list"}}) {
            String got = MiniJson.str(m.get(row[0]));
            String want = "0x" + Long.toHexString(r.symbols.get(row[1]));
            if (!got.equals(want)) throw new Exception(row[0] + " 未写回: " + got + " != " + want);
        }
        System.out.println("  ✔ 7 个 sym_* 键由本机 kallsyms 地址写回");
        String cap = MiniJson.str(m.get("cap_last_cap")), mask = MiniJson.str(m.get("cap_full_mask"));
        String site = MiniJson.str(m.get("cred_site_low21"));
        System.out.println("  cap_last_cap=" + cap + " cap_full_mask=" + mask + " cred_site_low21=" + site);
        if (!cap.equals("40")) throw new Exception("cap_last_cap 未从镜像读出");
        if (site.equals("0")) throw new Exception("cred 分配点 BL 未推导");
        System.out.println("  ✔ cap 位图与 prepare_creds BL 调用点由镜像推导");

        System.out.println("\nKALLSYMS E2E OK");
    }

    static byte[] read(String p) throws Exception {
        FileInputStream in = new FileInputStream(p);
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] x = new byte[65536]; int n;
        while ((n = in.read(x)) > 0) b.write(x, 0, n);
        in.close(); return b.toByteArray();
    }
}
