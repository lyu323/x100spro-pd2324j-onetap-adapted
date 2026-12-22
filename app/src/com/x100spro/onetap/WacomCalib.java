package com.x100spro.onetap;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 把本机 kallsyms + BTF + 内核镜像折成 EK-W1 载荷直接能吃的 105 键 profile。
 * 纪律：只改模板里已有的键；推不出来的保留模板值并记 note（不猜）；
 * 出厂前跑 validate()，把载荷侧 profile_validate 的硬条件先过一遍。
 * 移植自 ExtractKit 的 WacomCalib.kt（GPL-2.0）。
 */
class WacomCalib {

    static final class Built {
        String json = "";
        int derived = 0;
        List<String> problems = new ArrayList<String>();
        List<String> notes = new ArrayList<String>();
        boolean ok() { return problems.isEmpty(); }
    }

    private static final String[][] SYM_KEYS = {
            {"sym_uhid_worker", "uhid_device_add_worker", "uhid_add_worker"},
            {"sym_inject_event", "input_inject_event"},
            {"sym_selinux_state", "selinux_state"},
            {"sym_init_cred", "init_cred"},
            {"sym_per_cpu_offset", "__per_cpu_offset"},
            {"sym_runqueues", "runqueues"},
            {"sym_input_dev_list", "input_dev_list"},
    };

    private static final String[] ALLOC_SYMS = {
            "kmem_cache_alloc", "kmem_cache_alloc_noprof", "kmem_cache_zalloc",
            "kmem_cache_alloc_trace", "kmem_cache_alloc_trace_noprof", "__kmem_cache_alloc_node"
    };

    private static final String[] UHID_KEYS = {
            "uhid_waitq_self", "uhid_waitq_head_off", "uhid_outq_off",
            "uhid_worker_off", "uhid_worker_func_off"
    };

    private static final String[] REQUIRED_STRINGS = {
            "cve", "ksu_manager", "ksu_manager_apk_root", "ksu_workdir", "ksu_module_name",
            "ksu_ksud_name", "ksu_ksud_path", "ksu_ksu_bin_dir", "ksu_modules_dir",
            "ksu_lib_subpath", "ksu_lib_subpath_v8a"
    };

    private static final char Q = 34;

    private static String printable(String v) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (Character.isLetterOrDigit(c) || ".-_ +:/()@^".indexOf(c) >= 0) b.append(c);
        }
        return b.toString();
    }

    static Built build(String template, String release, int pageSize,
                       byte[] image, long relativeBase, Map<String, Long> symbols, Btf btf) {
        Built out = new Built();
        List<Entry> es = entries(template);
        if (es.isEmpty()) {
            out.json = template;
            out.problems.add("template is not a flat JSON object");
            return out;
        }
        Map<String, String> old = new LinkedHashMap<String, String>();
        for (Entry e : es) if (!old.containsKey(e.key)) old.put(e.key, e.token);
        final Map<String, String> next = new LinkedHashMap<String, String>();
        final List<String> problems = out.problems, notes = out.notes;

        put(next, old, problems, "format", "1");
        put(next, old, problems, "arch", Q + "arm64" + Q);
        put(next, old, problems, "page_size", String.valueOf(pageSize));
        if (release == null || release.trim().isEmpty() || release.equals("?")) {
            problems.add("kernel release string is empty; the payload compares uname() exactly");
        } else {
            put(next, old, problems, "release", Q + printable(release) + Q);
            put(next, old, problems, "label", Q + printable("in-app " + release.substring(0, Math.min(64, release.length()))) + Q);
        }

        // ---- 符号地址：kallsyms ----
        for (String[] row : SYM_KEYS) {
            long addr = 0;
            for (int i = 1; i < row.length; i++) {
                Long v = symbols.get(row[i]);
                if (v != null && v != 0) { addr = v; break; }
            }
            if (addr == 0) problems.add("symbol " + row[1] + " not in kallsyms (needed for " + row[0] + ")");
            else put(next, old, problems, row[0], Q + "0x" + Long.toHexString(addr) + Q);
        }

        // ---- 结构体偏移：BTF ----
        if (btf == null) {
            problems.add("this image carries no BTF: struct offsets cannot be derived");
        } else {
            size(next, old, problems, btf, "cred", "cred_req");
            size(next, old, problems, btf, "cred", "cred_bytes");
            off(next, old, problems, btf, "cred", "uid", "cred_uid_off");
            off(next, old, problems, btf, "cred", "euid", "cred_euid_off");
            off(next, old, problems, btf, "cred", "securebits", "cred_securebits_off");
            off(next, old, problems, btf, "cred", "cap_permitted", "cred_cap_permitted_off");
            off(next, old, problems, btf, "cred", "cap_effective", "cred_cap_effective_off");
            off(next, old, problems, btf, "cred", "cap_bset", "cred_cap_bset_off");
            off(next, old, problems, btf, "cred", "security", "cred_security_off");
            off(next, old, problems, btf, "cred", "user", "cred_user_off");
            off(next, old, problems, btf, "cred", "user_ns", "cred_user_ns_off");
            off(next, old, problems, btf, "cred", "rcu", "cred_rcu_off");
            Integer rcu = btf.sizeOf("rcu_head");
            if (rcu == null) rcu = btf.sizeOf("callback_head");
            if (rcu != null) put(next, old, problems, "cred_rcu_size", String.valueOf(rcu));
            else notes.add("BTF has no rcu_head/callback_head; template value kept for cred_rcu_size");

            off(next, old, problems, btf, "task_struct", "cred", "ts_off_cred");
            off(next, old, problems, btf, "task_struct", "real_cred", "ts_off_real_cred");
            off(next, old, problems, btf, "task_struct", "comm", "ts_off_comm");
            off(next, old, problems, btf, "rq", "curr", "rq_off_curr");
            off(next, old, problems, btf, "rq", "idle", "rq_off_idle");

            size(next, old, problems, btf, "input_dev", "input_dev_size");
            off(next, old, problems, btf, "input_dev", "evbit", "input_dev_evbit_off");
            off(next, old, problems, btf, "input_dev", "swbit", "input_dev_swbit_off");
            off(next, old, problems, btf, "input_dev", "grab", "input_dev_grab_off");
            off(next, old, problems, btf, "input_dev", "event_lock", "input_dev_event_lock_off");
            off(next, old, problems, btf, "input_dev", "num_vals", "input_dev_num_vals_off");
            off(next, old, problems, btf, "input_dev", "max_vals", "input_dev_max_vals_off");
            off(next, old, problems, btf, "input_dev", "vals", "input_dev_vals_off");
            off(next, old, problems, btf, "input_dev", "absbit", "input_dev_absbit_off");
            off(next, old, problems, btf, "input_dev", "absinfo", "input_dev_absinfo_off");
            offSoft(next, old, notes, btf, "input_dev", "event", "input_dev_event_off");
            Integer hl = btf.memberOffset("input_dev", "h_list");
            if (hl == null) hl = btf.memberOffset("input_dev", "hlist");
            if (hl == null) problems.add("BTF input_dev.h_list missing (needed for input_dev_hlist_off)");
            else put(next, old, problems, "input_dev_hlist_off", String.valueOf(hl));
            offSoft(next, old, notes, btf, "input_dev", "inhibited", "input_dev_inhibited_off");
            off(next, old, problems, btf, "input_dev", "id", "input_dev_id_off");
            off(next, old, problems, btf, "input_dev", "node", "input_dev_node_off");

            size(next, old, problems, btf, "input_absinfo", "absinfo_size");
            size(next, old, problems, btf, "input_handle", "input_handle_size");
            off(next, old, problems, btf, "input_handle", "dev", "input_handle_dev_off");
            off(next, old, problems, btf, "input_handle", "handler", "input_handle_handler_off");
            Integer ev = btf.memberOffset("input_handle", "events");
            if (ev == null) ev = btf.memberOffset("input_handle", "handle_events");
            if (ev == null) notes.add("BTF input_handle.events/handle_events missing; template value kept");
            else put(next, old, problems, "input_handle_events_off", String.valueOf(ev));
            offSoft(next, old, notes, btf, "input_handler", "event", "input_handler_event_off");

            // ---- uhid_device 几何：按类型找成员 ----
            Btf.Type ud = btf.struct("uhid_device");
            if (ud == null) {
                notes.add("BTF has no struct uhid_device; uhid_* kept from the template");
            } else {
                Btf.Member waitq = null;
                for (Btf.Member m : ud.members) {
                    Btf.Type t = btf.strip(m.typeId);
                    if (t != null && t.kind == 4 && t.name.equals("wait_queue_head")) { waitq = m; break; }
                }
                if (waitq == null) for (Btf.Member m : ud.members)
                    if (m.name.equals("waitq")) { waitq = m; break; }
                Integer headOff = btf.memberOffset("wait_queue_head", "head");
                if (waitq != null && headOff != null)
                    put(next, old, problems, "uhid_waitq_self", String.valueOf(waitq.byteOffset + headOff));
                else notes.add("uhid_device.waitq / wait_queue_head.head not in BTF; template value kept for uhid_waitq_self");

                Btf.Member outq = null;
                for (Btf.Member m : ud.members)
                    if (btf.pointedName(m.typeId).equals("uhid_event")) { outq = m; break; }
                if (outq == null) for (Btf.Member m : ud.members)
                    if (m.name.equals("outq")) { outq = m; break; }
                if (outq != null) {
                    put(next, old, problems, "uhid_outq_off", String.valueOf(outq.byteOffset));
                    put(next, old, problems, "uhid_waitq_head_off", String.valueOf(outq.byteOffset - 4));
                } else notes.add("uhid_device has no struct uhid_event * member; template value kept for uhid_outq_off");

                Btf.Member worker = null;
                for (Btf.Member m : ud.members) {
                    Btf.Type t = btf.strip(m.typeId);
                    if (t != null && t.kind == 4 && t.name.equals("work_struct")) { worker = m; break; }
                }
                if (worker == null) for (Btf.Member m : ud.members)
                    if (m.name.equals("worker")) { worker = m; break; }
                if (worker != null) {
                    put(next, old, problems, "uhid_worker_off", String.valueOf(worker.byteOffset));
                    Integer funcOff = btf.memberOffset("work_struct", "func");
                    if (funcOff != null) put(next, old, problems, "uhid_worker_func_off", String.valueOf(worker.byteOffset + funcOff));
                    else notes.add("work_struct.func not in BTF; template value kept for uhid_worker_func_off");
                } else notes.add("uhid_device has no struct work_struct member; template value kept for uhid_worker_off");

                for (String k : UHID_KEYS) {
                    Long a = numOf(old.get(k)), b = numOf(next.get(k));
                    if (a != null && b != null && a.longValue() != b.longValue())
                        notes.add("recomputed " + k + " = " + b + " (the 6.6 template said " + a + ")");
                }
            }
        }

        // ---- cap 位图：内核里 cap_last_cap 变量 ----
        Long capVa = symbols.get("cap_last_cap");
        if (capVa == null || capVa == 0) problems.add("symbol cap_last_cap not in kallsyms");
        else {
            long fo = capVa - relativeBase;
            int n = (fo >= 0 && fo + 4 <= image.length) ? u32(image, (int) fo) : -1;
            if (n < 1 || n > 62) problems.add("cap_last_cap at 0x" + Long.toHexString(capVa) + " reads " + n + ", expected 1..62");
            else {
                put(next, old, problems, "cap_last_cap", String.valueOf(n));
                put(next, old, problems, "cap_full_mask", String.valueOf((1L << (n + 1)) - 1));
            }
        }

        // ---- cred 分配点：prepare_creds 第一条 BL ----
        int site = credAllocSite(image, relativeBase, symbols);
        if (site == 0) {
            put(next, old, problems, "cred_site_low21", "0");
            notes.add("cred alloc site not found (slab path inlined); kmem oracle off, deterministic reclaim fallback");
        } else put(next, old, problems, "cred_site_low21", String.valueOf(site));

        out.json = render(template, next);
        out.derived = next.size();
        int changed = 0;
        for (Map.Entry<String, String> e : next.entrySet())
            if (!e.getValue().equals(old.get(e.getKey()))) changed++;
        problems.addAll(validate(out.json));
        distinct(problems);
        distinct(notes);
        if (changed < out.derived) notes.add(changed + " of " + out.derived + " keys differ from the template");
        return out;
    }

    private static void put(Map<String, String> next, Map<String, String> old,
                            List<String> problems, String key, String token) {
        if (!old.containsKey(key)) { problems.add("template is missing key " + key); return; }
        next.put(key, token);
    }

    private static void size(Map<String, String> next, Map<String, String> old, List<String> prob,
                             Btf btf, String struct, String key) {
        Integer v = btf.sizeOf(struct);
        if (v == null) prob.add("BTF has no struct " + struct + " (needed for " + key + ")");
        else put(next, old, prob, key, String.valueOf(v));
    }

    private static void off(Map<String, String> next, Map<String, String> old, List<String> prob,
                            Btf btf, String struct, String member, String key) {
        Integer v = btf.memberOffset(struct, member);
        if (v == null) prob.add("BTF " + struct + "." + member + " missing (needed for " + key + ")");
        else put(next, old, prob, key, String.valueOf(v));
    }

    private static void offSoft(Map<String, String> next, Map<String, String> old, List<String> notes,
                                Btf btf, String struct, String member, String key) {
        Integer v = btf.memberOffset(struct, member);
        if (v == null) notes.add("BTF " + struct + "." + member + " missing; template value kept for " + key);
        else put(next, old, new ArrayList<String>(), key, String.valueOf(v));
    }

    private static int u32(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8) |
                ((b[o + 2] & 0xff) << 16) | ((b[o + 3] & 0xff) << 24);
    }

    /** prepare_creds 里第一条 BL -> kmem_cache_alloc*，返回地址就是 cred 分配点。 */
    private static int credAllocSite(byte[] image, long base, Map<String, Long> symbols) {
        Long fn = symbols.get("prepare_creds");
        if (fn == null) fn = symbols.get("prepare_kernel_cred");
        if (fn == null) return 0;
        Set<Long> alloc = new HashSet<Long>();
        for (String n : ALLOC_SYMS) {
            Long v = symbols.get(n);
            if (v != null && v != 0) alloc.add(v);
        }
        if (alloc.isEmpty()) return 0;
        long limit = Math.min(nextSymbolAfter(symbols, fn), fn + 0x4000);
        for (long pc = fn; pc + 4 <= limit; pc += 4) {
            long fo = pc - base;
            if (fo < 0 || fo + 4 > image.length) return 0;
            int w = u32(image, (int) fo);
            if ((w & 0xfc000000) == 0x94000000) {
                long off = (long) (((w << 6) >> 4));
                if (alloc.contains(pc + off)) return (int) ((pc + 4) & 0x1fffff);
            }
        }
        return 0;
    }

    private static long nextSymbolAfter(Map<String, Long> symbols, long addr) {
        long best = Long.MAX_VALUE;
        for (long v : symbols.values()) if (Long.compareUnsigned(v, addr) > 0 && Long.compareUnsigned(v, best) < 0) best = v;
        return best == Long.MAX_VALUE ? addr + 0x4000 : best;
    }

    // ------------------------------------------------------------ validate
    static List<String> validate(String json) {
        List<String> p = new ArrayList<String>();
        List<Entry> es = entries(json);
        if (es.isEmpty()) { p.add("profile is not a flat JSON object"); return p; }
        Map<String, String> m = new LinkedHashMap<String, String>();
        for (Entry e : es) if (!m.containsKey(e.key)) m.put(e.key, e.token);
        final List<String> prob = p;

        if (num(m, p, "format") != 1) p.add("format must be 1");
        String arch = text(m, p, "arch");
        if (!arch.isEmpty() && !arch.equals("arm64") && !arch.equals("aarch64")) p.add("arch must be arm64 or aarch64");
        range(p, "page_size", num(m, p, "page_size"), 4096, 65536);
        text(m, p, "release");

        long credBytes = num(m, p, "cred_bytes");
        range(p, "cred_bytes", credBytes, 1, 256);
        fits(m, p, "cred_uid_off", 4, credBytes);
        fits(m, p, "cred_euid_off", 4, credBytes);
        fits(m, p, "cred_securebits_off", 4, credBytes);
        fits(m, p, "cred_cap_permitted_off", 8, credBytes);
        fits(m, p, "cred_cap_effective_off", 8, credBytes);
        fits(m, p, "cred_cap_bset_off", 8, credBytes);
        fits(m, p, "cred_security_off", 8, credBytes);
        fits(m, p, "cred_user_off", 8, credBytes);
        fits(m, p, "cred_user_ns_off", 8, credBytes);
        fits(m, p, "cred_rcu_off", num(m, p, "cred_rcu_size"), credBytes);

        long devSize = num(m, p, "input_dev_size");
        if (num(m, p, "c_off_d") + devSize > 4096) p.add("c_off_d + input_dev_size runs past the 4096 B anchor");
        if (num(m, p, "c_off_e") + 16 > 4096) p.add("c_off_e + input_handle runs past the 4096 B anchor");
        if (num(m, p, "c_off_fake") + credBytes > 4096) p.add("c_off_fake + cred_bytes runs past the 4096 B anchor");
        fits(m, p, "input_dev_evbit_off", 8, devSize);
        fits(m, p, "input_dev_swbit_off", 8, devSize);
        fits(m, p, "input_dev_grab_off", 8, devSize);
        fits(m, p, "input_dev_event_lock_off", 4, devSize);
        fits(m, p, "input_dev_num_vals_off", 4, devSize);
        fits(m, p, "input_dev_max_vals_off", 4, devSize);
        fits(m, p, "input_dev_vals_off", 8, devSize);
        fits(m, p, "input_dev_absbit_off", 8, devSize);
        fits(m, p, "input_dev_absinfo_off", 8, devSize);
        fits(m, p, "input_dev_event_off", 8, devSize);
        fits(m, p, "input_dev_hlist_off", 16, devSize);
        fits(m, p, "input_dev_inhibited_off", 1, devSize);
        fits(m, p, "input_dev_id_off", 8, devSize);
        fits(m, p, "input_dev_node_off", 16, devSize);
        long hSize = num(m, p, "input_handle_size");
        fits(m, p, "input_handle_dev_off", 8, hSize);
        fits(m, p, "input_handle_handler_off", 8, hSize);
        fits(m, p, "input_handle_events_off", 8, hSize);

        long enf = num(m, p, "selinux_enforcing_off"), ini = num(m, p, "selinux_initialized_off");
        if (enf < 0 || enf > ini || ini >= 4) p.add("selinux enforcing/initialized offsets look wrong");

        long last = num(m, p, "cap_last_cap");
        range(p, "cap_last_cap", last, 1, 62);
        long mask = num(m, p, "cap_full_mask");
        if (last >= 1 && last <= 62 && mask != (1L << (last + 1)) - 1)
            p.add("cap_full_mask must be (1 << (cap_last_cap + 1)) - 1");

        long waitq = num(m, p, "uhid_waitq_self");
        long serial = num(m, p, "uhid_serial_read_base_off");
        if (serial > waitq) p.add("uhid_serial_read_base_off is past uhid_waitq_self");
        else if ((waitq - serial) % 4 != 0) p.add("uhid_waitq_self - uhid_serial_read_base_off must be a multiple of 4");
        long workerOff = num(m, p, "uhid_worker_off"), workerFunc = num(m, p, "uhid_worker_func_off");
        if (workerFunc < workerOff || workerFunc < serial) p.add("uhid_worker_func_off sits before its anchors");
        else if ((workerFunc - serial) % 4 != 0) p.add("uhid_worker_func_off - uhid_serial_read_base_off must be a multiple of 4");
        long outqOff = num(m, p, "uhid_outq_off"), headOff = num(m, p, "uhid_waitq_head_off");
        if (outqOff - headOff != 4) p.add("uhid_waitq_head_off must be uhid_outq_off - 4 (got " + headOff + " vs " + outqOff + ")");
        if (waitq >= headOff) p.add("uhid_waitq_self must sit before uhid_waitq_head_off");
        long wgap = workerFunc - workerOff;
        if (wgap < 8 || wgap > 96) p.add("uhid_worker_func_off must sit 8..96 bytes past uhid_worker_off (got " + wgap + ")");

        range(p, "spray_pairs", num(m, p, "spray_pairs"), 1, 64);
        long sprayLen = num(m, p, "spray_len");
        if (sprayLen < devSize) p.add("spray_len must be at least input_dev_size");
        long skb = num(m, p, "spray_skb_req");
        if (skb != 0 && (skb < sprayLen || skb > 8192)) p.add("spray_skb_req must be 0, or between spray_len and 8192");
        range(p, "spray_burst_min", num(m, p, "spray_burst_min"), 32, 65536);
        range(p, "spray_burst_step", num(m, p, "spray_burst_step"), 8, 4096);
        range(p, "spray_wait_ms", num(m, p, "spray_wait_ms"), 0, 5000);
        range(p, "spray_hold_wait_ms", num(m, p, "spray_hold_wait_ms"), 0, 10000);
        range(p, "spray_fill", num(m, p, "spray_fill"), 1, 4096);
        range(p, "spray_trigger_rounds", num(m, p, "spray_trigger_rounds"), 1, 16);
        range(p, "spray_respray_rounds", num(m, p, "spray_respray_rounds"), 1, 64);
        range(p, "spray_cpu", num(m, p, "spray_cpu"), 0, 63);

        String dom = text(m, p, "selinux_shell_domain");
        if (!dom.isEmpty()) {
            String body = dom.length() > 7 ? dom.substring(4, dom.length() - 3) : "";
            boolean okD = dom.length() >= 8 && dom.startsWith("u:r:") && dom.endsWith(":s0");
            if (okD) for (int i = 0; i < body.length(); i++) {
                char c = body.charAt(i);
                if (!(Character.isLetterOrDigit(c) || c == '.' || c == '_')) { okD = false; break; }
            }
            if (!okD) p.add("selinux_shell_domain must look like u:r:<name>:s0");
        }

        String lib = unquote(m.get("pm_binder_lib") == null ? "" : m.get("pm_binder_lib")).trim();
        String svc = unquote(m.get("pm_service") == null ? "" : m.get("pm_service")).trim();
        String iface = unquote(m.get("pm_interface") == null ? "" : m.get("pm_interface")).trim();
        long txnApp = numQuiet(m, "pm_txn_get_application_info"), txnPkg = numQuiet(m, "pm_txn_get_package_info");
        long pmUser = numQuiet(m, "pm_user_id");
        if (!lib.isEmpty() || !svc.isEmpty() || !iface.isEmpty() || txnApp != 0 || txnPkg != 0) {
            if (lib.isEmpty() || svc.isEmpty() || iface.isEmpty()) p.add("pm_binder_lib / pm_service / pm_interface must all be set");
            if (txnApp < 1 || txnApp > 0xffff) p.add("pm_txn_get_application_info must be 1..65535");
            if (txnPkg < 1 || txnPkg > 0xffff) p.add("pm_txn_get_package_info must be 1..65535");
            if (pmUser < 0 || pmUser > 999) p.add("pm_user_id must be 0..999");
        }

        for (String[] row : SYM_KEYS) if (numQuiet(m, row[0]) == 0) p.add("symbol address missing: " + row[0]);
        for (String k : REQUIRED_STRINGS) text(m, p, k);
        distinct(p);
        return p;
    }

    private static long num(Map<String, String> m, List<String> p, String k) {
        Long v = numOf(m.get(k));
        if (v == null) { p.add("missing or non-numeric: " + k); return 0; }
        return v;
    }

    private static long numQuiet(Map<String, String> m, String k) {
        Long v = numOf(m.get(k));
        return v == null ? 0 : v;
    }

    private static String text(Map<String, String> m, List<String> p, String k) {
        String v = unquote(m.get(k) == null ? "" : m.get(k)).trim();
        if (v.isEmpty()) p.add("missing string: " + k);
        return v;
    }

    private static void range(List<String> p, String k, long v, long lo, long hi) {
        if (v < lo || v > hi) p.add(k + " must be " + lo + ".." + hi + " (got " + v + ")");
    }

    private static void fits(Map<String, String> m, List<String> p, String k, long width, long limit) {
        long v = num(m, p, k);
        if (v < 0 || v + width > limit) p.add(k + " does not fit: offset " + v + " + width " + width + " > " + limit);
    }

    // ------------------------------------------------- 模板文本 <-> (key, token)
    private static final class Entry {
        final String key, token; final int start, end;
        Entry(String k, String t, int s, int e) { key = k; token = t; start = s; end = e; }
    }

    private static String unquote(String raw) {
        String t = raw.trim();
        return t.length() >= 2 && t.charAt(0) == Q && t.charAt(t.length() - 1) == Q
                ? t.substring(1, t.length() - 1) : t;
    }

    private static List<Entry> entries(String text) {
        List<Entry> list = new ArrayList<Entry>();
        int i = 0;
        while (i < text.length()) {
            int open = text.indexOf(Q, i);
            if (open < 0) break;
            int close = text.indexOf(Q, open + 1);
            if (close < 0) break;
            String key = text.substring(open + 1, close);
            int j = close + 1;
            while (j < text.length() && Character.isWhitespace(text.charAt(j))) j++;
            if (j >= text.length() || text.charAt(j) != ':') { i = close + 1; continue; }
            j++;
            while (j < text.length() && Character.isWhitespace(text.charAt(j))) j++;
            int start = j, end = -1;
            if (j < text.length() && text.charAt(j) == Q) {
                int k = j + 1;
                while (k < text.length()) {
                    char c = text.charAt(k);
                    if (c == '\\') k += 2;
                    else if (c == Q) { k++; break; }
                    else k++;
                }
                end = k;
            } else {
                int k = j;
                while (k < text.length() && isNumChar(text.charAt(k))) k++;
                end = k;
            }
            if (end > start) { list.add(new Entry(key, text.substring(start, end), start, end)); i = end; }
            else i = close + 1;
        }
        return list;
    }

    private static boolean isNumChar(char c) {
        return Character.isDigit(c) || c == 'x' || c == 'X' ||
                (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static String render(String template, Map<String, String> next) {
        if (next.isEmpty()) return template;
        StringBuilder sb = new StringBuilder(template.length() + 64);
        int cursor = 0;
        for (Entry e : entries(template)) {
            String token = next.get(e.key);
            if (token == null) continue;
            sb.append(template, cursor, e.start).append(token);
            cursor = e.end;
        }
        sb.append(template, cursor, template.length());
        return sb.toString();
    }

    private static Long numOf(String token) {
        if (token == null) return null;
        String t = unquote(token);
        if (t.isEmpty()) return null;
        boolean neg = t.charAt(0) == '-';
        String body = neg ? t.substring(1) : t;
        if (body.isEmpty()) return null;
        boolean hex = body.length() > 2 && body.charAt(0) == '0' &&
                (body.charAt(1) == 'x' || body.charAt(1) == 'X');
        try {
            long v;
            if (hex) {
                String b = body.substring(2);
                try { v = Long.parseLong(b, 16); }
                catch (NumberFormatException e) { v = Long.parseUnsignedLong(b, 16); }
            } else v = Long.parseLong(body, 10);
            return neg ? -v : v;
        } catch (NumberFormatException e) { return null; }
    }

    private static void distinct(List<String> l) {
        Set<String> seen = new HashSet<String>();
        List<String> out = new ArrayList<String>();
        for (String s : l) if (seen.add(s)) out.add(s);
        l.clear(); l.addAll(out);
    }
}
