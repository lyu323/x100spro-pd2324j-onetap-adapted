package com.x100spro.onetap;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 从 arm64 kernel Image 还原 kallsyms：名字 → 内核链接期绝对地址 + relative_base。
 * 支持 6.4+ 新布局、6.1/5.15 旧布局、4.19/5.4 vendor 绝对地址表。
 * 移植自 ExtractKit 的 KallsymsFinder.kt（GPL-2.0）。
 */
class KallsymsFinder {


    static final class Result {
        Map<String, Long> symbols = new HashMap<String, Long>();
        int numSyms;
        long relativeBase;
        int markersOffset;
        String layout = "";
    }

    private static final int MIN_MARKERS = 128, MAX_MARKERS = 4096;
    private static final int STEP_MIN = 32, STEP_MAX = 20000;
    private static final int NAME_WINDOW = 8 * 1024 * 1024;
    private static final int TOKEN_SCAN_WINDOW = 4 * 1024 * 1024;

    private static int align(int v, int a) { return (v + a - 1) & ~(a - 1); }
    private static String hex(long v) { return "0x" + Long.toHexString(v); }

    private final ByteBuffer buf;
    private final byte[] image;
    private final OneTap.Log log;

    private KallsymsFinder(byte[] image, OneTap.Log log) {
        this.image = image;
        this.buf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        this.log = log;
    }

    private void p(String s) { if (log != null) log.line(s); }

    static Result find(byte[] image, OneTap.Log log) {
        if (image == null || image.length < 4096) return null;
        KallsymsFinder f = new KallsymsFinder(image, log);
        f.p("扫描 markers…");
        List<int[]> cands = f.findMarkers();
        f.p("markers 候选 " + cands.size() + " 组");
        for (int[] c : cands) {
            int mo = c[0], mc = c[1];
            int[] markers = new int[mc];
            for (int i = 0; i < mc; i++) markers[i] = f.buf.getInt(mo + 4 * i);
            Result r = f.modernLayout(mo, markers);
            if (r != null) return r;
            f.p("新布局不匹配，尝试旧布局（6.1/5.15）…");
            r = f.legacyLayout(mo, markers);
            if (r != null) return r;
            r = f.absoluteLayout(mo, markers);
            if (r != null) return r;
        }
        return null;
    }

    // ------------------------------------------------------------ 布局 A（6.4+）
    private Result modernLayout(int markersOff, int[] markers) {
        int mCount = markers.length;
        int tableOff = align(markersOff + 4 * mCount, 8);
        Object[] parsed = parseTokens(tableOff);
        if (parsed == null) return null;
        byte[][] tokens = (byte[][]) parsed[0];
        int tableEnd = (Integer) parsed[1];
        int tiOff = findTokenIndex(tableEnd);
        if (tiOff < 0) return null;
        int offsetsOff = align(tiOff + 512, 4);
        int namesStart = findNamesStart(tokens, markersOff, markers[1]);
        if (namesStart < 0) { p("新布局：没找到 names 起点"); return null; }
        p("解码符号表…");
        Object[] walked = walkNames(namesStart, markersOff, mCount);
        int count = (Integer) walked[0];
        int[] positions = (int[]) walked[1];
        if (count <= 0 || !markersMatch(positions, markers)) return null;
        int baseOff = align(offsetsOff + 4 * count, 8);
        if (baseOff + 8 > image.length) return null;
        long base = buf.getLong(baseOff);
        if (!plausibleBase(base)) return null;
        Map<String, Long> syms = buildSymbols(tokens, namesStart, count, offsetsOff, base, false, 0);
        if (syms.isEmpty() || !sanityOk(syms, base)) return null;
        Result r = new Result();
        r.symbols = syms; r.numSyms = count; r.relativeBase = base;
        r.markersOffset = markersOff; r.layout = "6.4+ 新布局";
        p("符号 " + syms.size() + " 个，base=" + hex(base) + "（新布局）");
        return r;
    }

    // ------------------------------------------------------- 布局 B（6.1/5.15）
    private Result legacyLayout(int markersOff, int[] markers) {
        int mCount = markers.length;
        p("旧布局：扫描 token 表（从 0x" + Integer.toHexString(markersOff + 4 * mCount) + " 起）");
        byte[][] tokens = scanTokenTable(markersOff + 4 * mCount);
        if (tokens == null) { p("旧布局：没找到 token 表"); return null; }
        int namesStart = findNamesStart(tokens, markersOff, markers[1]);
        if (namesStart < 0) { p("旧布局：没找到 names 起点"); return null; }
        p("旧布局：names @ 0x" + Integer.toHexString(namesStart));
        Object[] walked = walkNames(namesStart, markersOff, mCount);
        int count = (Integer) walked[0];
        int[] positions = (int[]) walked[1];
        if (count <= 0) { p("旧布局：names 走不通"); return null; }
        if (!markersMatch(positions, markers)) { p("旧布局：markers 对不上（count=" + count + "）"); return null; }
        p("旧布局：回溯定位 offsets/base…");
        int[] located = findOffsetsAndBase(namesStart, count);
        if (located == null) { p("旧布局：没找到 offsets/base"); return null; }
        int offsetsOff = located[0];
        long base = buf.getLong(located[1]);
        Map<String, Long> syms = buildSymbols(tokens, namesStart, count, offsetsOff, base, false, 0);
        if (syms.isEmpty() || !sanityOk(syms, base)) { p("旧布局：_text 与 base 对不上"); return null; }
        Result r = new Result();
        r.symbols = syms; r.numSyms = count; r.relativeBase = base;
        r.markersOffset = markersOff; r.layout = "6.1/5.15 旧布局";
        p("符号 " + syms.size() + " 个，base=" + hex(base) + "（旧布局）");
        return r;
    }

    // ----------------------------------------------- 布局 C（4.19/5.4 绝对地址表）
    private Result absoluteLayout(int markersOff, int[] markers) {
        int mCount = markers.length;
        byte[][] tokens = scanTokenTable(markersOff + 4 * mCount);
        if (tokens == null) return null;
        int namesStart = findNamesStart(tokens, markersOff, markers[1]);
        if (namesStart < 0) return null;
        Object[] walked = walkNames(namesStart, markersOff, mCount);
        int count = (Integer) walked[0];
        int[] positions = (int[]) walked[1];
        if (count <= 0 || !markersMatch(positions, markers)) return null;
        int addrOff = findAbsoluteTable(namesStart, count);
        if (addrOff < 0) return null;
        Map<String, Long> syms = buildSymbols(tokens, namesStart, count, 0, 0, true, addrOff);
        if (syms.isEmpty()) return null;
        long base = buf.getLong(addrOff);
        if (!sanityOk(syms, base)) return null;
        Result r = new Result();
        r.symbols = syms; r.numSyms = count; r.relativeBase = base;
        r.markersOffset = markersOff; r.layout = "绝对地址表布局";
        p("符号 " + syms.size() + " 个，base=" + hex(base) + "（绝对地址表）");
        return r;
    }

    private int findAbsoluteTable(int namesStart, int count) {
        for (int delta = 0; delta <= 64; delta += 4) {
            int off = namesStart - 8 * count - delta;
            if (off < 8 || off + 8L * count > image.length) continue;
            long first = buf.getLong(off);
            if (!plausibleAddr(first) || (first & 0xfff) != 0) continue;
            if (!looksAscendingAbs(off, count)) continue;
            if (!plausibleAddr(buf.getLong(off + 8 * (count - 1)))) continue;
            return off;
        }
        return -1;
    }

    private boolean looksAscendingAbs(int off, int count) {
        if (count < 16) return false;
        int step = Math.max(1, count / 64);
        long prev = buf.getLong(off);
        if (!plausibleAddr(prev)) return false;
        for (int i = step; i < count; i += step) {
            long v = buf.getLong(off + 8 * i);
            if (!plausibleAddr(v) || Long.compareUnsigned(v, prev) < 0) return false;
            prev = v;
        }
        return true;
    }

    private static boolean plausibleAddr(long v) {
        return Long.compareUnsigned(v, 0xFFFF000000000000L) >= 0 &&
                Long.compareUnsigned(v, 0x1000000000000L) < 0;
    }

    private byte[][] scanTokenTable(int from) {
        int end = Math.min(from + TOKEN_SCAN_WINDOW, image.length - 1024);
        int p = Math.max(0, from);
        while (p < end) {
            Object[] parsed = parseTokens(p);
            if (parsed != null) {
                byte[][] tokens = (byte[][]) parsed[0];
                int tableEnd = (Integer) parsed[1];
                for (int delta = 0; delta <= 32; delta++) {
                    int ti = tableEnd + delta;
                    if (ti + 512 > image.length || buf.getShort(ti) != 0) continue;
                    boolean ok = true;
                    int prev = -1;
                    for (int i = 0; i < 256; i++) {
                        int v = buf.getShort(ti + 2 * i) & 0xffff;
                        if (v < prev) { ok = false; break; }
                        prev = v;
                    }
                    if (ok) {
                        int startsOk = 0, q = p;
                        for (int i = 0; i < 256; i++) {
                            int v = buf.getShort(ti + 2 * i) & 0xffff;
                            if (p + v == q) startsOk++;
                            int z = q;
                            while (z < image.length && image[z] != 0) z++;
                            q = z + 1;
                        }
                        if (startsOk >= 250) return tokens;
                    }
                }
            }
            p++;
        }
        return null;
    }

    private int[] findOffsetsAndBase(int namesStart, int count) {
        int span = Math.min(namesStart, 24 * 1024 * 1024);
        int off = namesStart - 8, limit = namesStart - span;
        while (off >= limit && off >= 8) {
            long base = buf.getLong(off);
            if (plausibleBase(base)) {
                for (int delta = 0; delta <= 64; delta += 4) {
                    int oo = off - 4 * count - delta;
                    if (oo < 0) break;
                    if (oo + 4L * count > image.length) continue;
                    if (buf.getInt(oo) != 0 || !looksMonotonic(oo, count)) continue;
                    long last = Integer.toUnsignedLong(buf.getInt(oo + 4 * (count - 1)));
                    if (last >= 0x1000 && last <= 0x40000000L) return new int[]{oo, off};
                }
            }
            off -= 8;
        }
        return null;
    }

    private boolean looksMonotonic(int off, int count) {
        if (count < 16) return false;
        int step = Math.max(1, count / 64);
        int prev = buf.getInt(off);
        for (int i = step; i < count; i += step) {
            int v = buf.getInt(off + 4 * i);
            if (v < prev) return false;
            prev = v;
        }
        return true;
    }

    private static boolean markersMatch(int[] positions, int[] markers) {
        if (positions.length < markers.length) return false;
        for (int i = 0; i < markers.length; i++) if (positions[i] != markers[i]) return false;
        return true;
    }

    private static boolean plausibleBase(long base) {
        return Long.compareUnsigned(base, 0xFFFFFF8000000000L) >= 0 && (base & 0xfff) == 0;
    }

    private static boolean sanityOk(Map<String, Long> syms, long base) {
        Long text = syms.containsKey("_text") ? syms.get("_text") : syms.get("_stext");
        if (text == null) return true;
        long d = text - base;
        return d == 0 || (d >= 0 && d <= 0x200000);
    }

    private Map<String, Long> buildSymbols(byte[][] tokens, int namesStart, int count,
                                          int offsetsOff, long base, boolean absolute, int addrOff) {
        Map<String, Long> syms = new HashMap<String, Long>(count * 2);
        int q = namesStart;
        for (int i = 0; i < count; i++) {
            int[] h = readRecordHeader(q);
            int len = h[1], start = h[0];
            if (len <= 0 || start + len > image.length) break;
            q = start + len;
            String name = decodeName(tokens, image, start, len);
            if (name.length() < 2) continue;
            String key = name.substring(1);
            if (syms.containsKey(key)) continue;
            long addr;
            if (absolute) addr = buf.getLong(addrOff + 8 * i);
            else {
                long uoff = Integer.toUnsignedLong(buf.getInt(offsetsOff + 4 * i));
                addr = uoff >= 0x80000000L ? base - (0x100000000L - uoff) : base + uoff;
            }
            syms.put(key, addr);
        }
        return syms;
    }

    // ---------------------------------------------------------------- 各阶段
    private List<int[]> findMarkers() {
        List<int[]> out = new ArrayList<int[]>();
        int o = 0;
        while (o + 8 <= image.length) {
            if (buf.getInt(o) == 0 && buf.getInt(o + 4) > STEP_MIN) {
                int run = 1, prev = 0, p = o + 4;
                while (p + 4 <= image.length && run < MAX_MARKERS) {
                    int v = buf.getInt(p), d = v - prev;
                    if (d <= STEP_MIN || d > STEP_MAX) break;
                    run++; prev = v; p += 4;
                }
                if (run >= MIN_MARKERS) { out.add(new int[]{o, run}); o = p; continue; }
            }
            o += 4;
        }
        return out;
    }

    /** 256 个 NUL 结尾的可打印 token；返回 {tokens, tableEnd}。 */
    private Object[] parseTokens(int start) {
        if (start <= 0 || start >= image.length) return null;
        byte[][] tokens = new byte[256][];
        int p = start;
        for (int i = 0; i < 256; i++) {
            int q = p, limit = Math.min(p + 512, image.length);
            while (q < limit && image[q] != 0) q++;
            if (q >= limit) return null;
            byte[] t = new byte[q - p];
            System.arraycopy(image, p, t, 0, t.length);
            for (byte x : t) { int c = x & 0xff; if (c < 0x20 || c > 0x7e) return null; }
            tokens[i] = t;
            p = q + 1;
        }
        return new Object[]{tokens, p};
    }

    private int findTokenIndex(int tableEnd) {
        for (int delta = 0; delta <= 32; delta++) {
            int cand = tableEnd + delta;
            if (cand + 512 > image.length || buf.getShort(cand) != 0) continue;
            boolean ok = true;
            int prev = -1;
            for (int i = 0; i < 256; i++) {
                int v = buf.getShort(cand + 2 * i) & 0xffff;
                if (v <= prev || v > 8192) { ok = false; break; }
                prev = v;
            }
            if (ok) return cand;
        }
        return -1;
    }

    private int findNamesStart(byte[][] tokens, int markersOff, int marker1) {
        int p = Math.max(0, markersOff - NAME_WINDOW);
        while (p < markersOff) {
            int[] h = readRecordHeader(p);
            int len = h[1], nameAt = h[0];
            if (len >= 1 && len <= 64 && nameAt + len <= markersOff) {
                String name = decodeName(tokens, image, nameAt, len);
                if (name.length() >= 2 && ident(name.substring(1))) {
                    int q = p;
                    boolean ok = true;
                    for (int i = 0; i < 256; i++) {
                        int[] hh = readRecordHeader(q);
                        if (hh[1] < 1 || hh[1] > 512 || hh[0] + hh[1] > image.length) { ok = false; break; }
                        q = hh[0] + hh[1];
                    }
                    if (ok && q - p == marker1) return p;
                }
            }
            p++;
        }
        return -1;
    }

    private static boolean ident(String s) {
        if (s.isEmpty()) return false;
        char c = s.charAt(0);
        if (!(Character.isLetter(c) || c == '_' || c == '.' || c == '$')) return false;
        for (int i = 1; i < s.length(); i++) {
            char x = s.charAt(i);
            if (!(Character.isLetterOrDigit(x) || x == '_' || x == '.' || x == '$')) return false;
        }
        return true;
    }

    private Object[] walkNames(int start, int markersOff, int mCount) {
        int[] positions = new int[mCount];
        java.util.Arrays.fill(positions, -1);
        int q = start, count = 0;
        while (q < markersOff && q + 2 < image.length) {
            int[] h = readRecordHeader(q);
            int len = h[1];
            if (len < 1 || len > 512) {
                if (markersOff - q > 8) return new Object[]{-1, positions};
                break;
            }
            if (count % 256 == 0 && count / 256 < mCount) positions[count / 256] = q - start;
            q = h[0] + len;
            count++;
        }
        return new Object[]{count, positions};
    }

    private int[] readRecordHeader(int q) {
        int pos = q, len = image[pos] & 0xff;
        pos++;
        if ((len & 0x80) != 0) {
            if (pos >= image.length) return new int[]{pos, -1};
            len = (len & 0x7f) | ((image[pos] & 0xff) << 7);
            pos++;
        }
        return new int[]{pos, len};
    }

    private static String decodeName(byte[][] tokens, byte[] img, int off, int len) {
        StringBuilder sb = new StringBuilder(len * 4);
        for (int i = off; i < off + len; i++) {
            byte[] t = tokens[img[i] & 0xff];
            if (t == null) continue;
            for (byte x : t) sb.append((char) (x & 0xff));
        }
        return sb.toString();
    }
}
