package com.x100spro.onetap;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 在解压后的内核镜像里定位 kallsyms token 表 / token index / names，
 * 并用 token 表还原符号名。只做"能不能定位、含哪些关键符号"的确认，
 * 不产出任何偏移地址（地址必须结合 BTF/符号表由完整标定流程推，见 fail-closed 说明）。
 */
class Kallsyms {

    static final String[] KEY_SYMBOLS = {
            "do_timer_create", "prepare_creds", "init_cred", "selinux_state",
            "__tracepoint_sys_exit", "uhid_device_add_worker", "wacom_driver",
            "uhid_char_major", "input_event", "cred", "hooks_defend",
            "__ksymtab", "kallsyms_offsets", "kernel_clone", "commit_creds"
    };

    static final class Result {
        boolean found;
        String error = "";
        int tokenTableOffset = -1;
        int tokenIndexOffset = -1;
        int namesOffset = -1;
        int symbolsDecoded = 0;
        int tokenTableBytes = 0;
        Map<String, Boolean> keySymbols = new LinkedHashMap<String, Boolean>();
        List<String> sample = new ArrayList<String>();
    }

    private static int u16(byte[] b, int p) {
        return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8);
    }

    private static boolean tokChar(int c) {
        // kallsyms token 是内核符号名的子串，允许可见 ASCII（排除 NUL）
        return c >= 0x20 && c <= 0x7e;
    }

    static Result scan(byte[] k) {
        Result r = new Result();
        if (k == null || k.length < 4096) {
            r.error = "内核镜像为空或过小";
            return r;
        }
        int[] found = findTokenTable(k);
        if (found == null) {
            r.error = "未定位到 kallsyms token 表（内核可能关闭 CONFIG_KALLSYMS 或布局不同）";
            return r;
        }
        r.found = true;
        r.tokenTableOffset = found[0];
        r.tokenIndexOffset = found[1];
        r.namesOffset = found[2];
        r.tokenTableBytes = found[1] - found[0];

        String[] toks = new String[256];
        int p = r.tokenTableOffset;
        for (int i = 0; i < 256; i++) {
            int e = p;
            while (e < k.length && k[e] != 0) e++;
            toks[i] = new String(k, p, e - p);
            p = e + 1;
        }

        for (String s : KEY_SYMBOLS) r.keySymbols.put(s, Boolean.FALSE);

        // kallsyms_names: 1 byte token 数 + N 个 1 byte token 索引
        p = r.namesOffset;
        int bad = 0, decoded = 0, max = 300000;
        StringBuilder sb = new StringBuilder();
        while (p < k.length && decoded < max) {
            int count = k[p++] & 0xff;
            if (count == 0 || count > 64 || p + count > k.length) break;
            sb.setLength(0);
            boolean ok = true;
            for (int j = 0; j < count; j++) {
                int t = k[p++] & 0xff;
                sb.append(toks[t]);
                if (sb.length() > 160) { ok = false; break; }
            }
            String name = sb.toString();
            if (!ok || !plausible(name)) {
                bad++;
                if (bad >= 5) break;
            } else {
                bad = 0;
                decoded++;
                if (r.sample.size() < 25) r.sample.add(name);
                for (String key : KEY_SYMBOLS) {
                    if (name.equals(key) || name.endsWith("." + key) ||
                            name.startsWith(key + ".") || name.contains(key)) {
                        r.keySymbols.put(key, Boolean.TRUE);
                    }
                }
            }
        }
        r.symbolsDecoded = decoded;
        return r;
    }

    private static boolean plausible(String s) {
        if (s.length() < 2 || s.length() > 128 || !tokChar(s.charAt(0))) return false;
        int weird = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!tokChar(c)) weird++;
            else if (!(Character.isLetterOrDigit(c) || c == '_' || c == '.' ||
                    c == '$' || c == '-' || c == '/' || c == ':' || c == '+')) weird++;
            if (weird > 3) return false;
        }
        return true;
    }

    /** 返回 {token_table, token_index, names}；靠 256 个 C 串 + 256 个递增 u16 精确确认。 */
    private static int[] findTokenTable(byte[] k) {
        int limit = Math.min(k.length - 1024, 96 * 1024 * 1024);
        int step = 1; // token 表不一定 4 对齐，逐字节扫（内核通常 40MB，可接受）
        for (int i = 0; i < limit; i += step) {
            if (k[i] < 0x20 || k[i] > 0x7e) continue;
            int p = i;
            boolean ok = true;
            for (int n = 0; n < 256; n++) {
                int e = p;
                while (e < k.length && e - p <= 64 && k[e] != 0 && tokChar(k[e] & 0xff)) e++;
                if (e >= k.length || k[e] != 0 || e == p || e - p > 64) { ok = false; break; }
                p = e + 1;
                if (p - i > 8192) { ok = false; break; }
            }
            if (!ok) continue;
            int idx = (p + 3) & ~3;
            if (idx + 512 > k.length) continue;
            if (u16(k, idx) != 0) continue;
            int prev = 0;
            boolean inc = true;
            for (int n = 1; n < 256; n++) {
                int v = u16(k, idx + n * 2);
                if (v <= prev || v > 8192) { inc = false; break; }
                prev = v;
            }
            if (!inc) continue;
            // token_index[255] 应接近 token 表长度
            if (Math.abs(prev - (p - i)) > 128) continue;
            return new int[]{i, idx, idx + 512};
        }
        return null;
    }

    static String summary(Result r) {
        if (!r.found) return "kallsyms: " + r.error;
        StringBuilder sb = new StringBuilder();
        sb.append("token_table @ 0x").append(Integer.toHexString(r.tokenTableOffset))
                .append("  (").append(r.tokenTableBytes).append(" B)\n")
                .append("token_index @ 0x").append(Integer.toHexString(r.tokenIndexOffset)).append("\n")
                .append("names      @ 0x").append(Integer.toHexString(r.namesOffset)).append("\n")
                .append("还原符号数  ").append(r.symbolsDecoded).append("\n")
                .append("关键符号命中：\n");
        for (Map.Entry<String, Boolean> e : r.keySymbols.entrySet()) {
            sb.append("  ").append(e.getValue() ? "[✓] " : "[ ] ").append(e.getKey()).append("\n");
        }
        if (!r.sample.isEmpty()) {
            sb.append("符号样例：").append(join(r.sample.subList(0, Math.min(6, r.sample.size()))));
        }
        return sb.toString();
    }

    private static String join(List<String> l) {
        StringBuilder sb = new StringBuilder();
        for (String s : l) { if (sb.length() > 0) sb.append(", "); sb.append(s); }
        return sb.toString();
    }
}
