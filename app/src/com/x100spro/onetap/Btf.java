package com.x100spro.onetap;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 最小 BTF 读取器：给出 struct 尺寸、成员偏移与类型关系，供 105 键标定使用。
 * 数据源可以是 /sys/kernel/btf/vmlinux 的裸 blob，也可以是内核镜像内嵌的 .BTF 段。
 * 移植自 ExtractKit 的 Btf.kt（GPL-2.0）。
 */
class Btf {

    static final class Member {
        final String name; final int typeId; final int byteOffset;
        Member(String n, int t, int o) { name = n; typeId = t; byteOffset = o; }
    }

    static final class Type {
        final int id; final String name; final int kind; final int size;
        final List<Member> members;
        Type(int i, String n, int k, int s, List<Member> m) {
            id = i; name = n; kind = k; size = s; members = m;
        }
    }

    private final byte[] raw;
    private final List<Type> types = new ArrayList<Type>();
    private int strStart, strEnd;

    private Btf(byte[] r) { raw = r; }

    private static int u16(byte[] b, int o) { return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8); }

    static int u32(byte[] b, int o) {
        return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8) |
                ((b[o + 2] & 0xff) << 16) | ((b[o + 3] & 0xff) << 24);
    }

    /** 从内核 Image 中定位内嵌 .BTF（magic 0xeb9f 01 00，小端）。 */
    static Btf fromImage(byte[] image) {
        if (image == null) return null;
        for (int h = 0; h + 24 < image.length; h++) {
            if ((image[h] & 0xff) != 0x9f || (image[h + 1] & 0xff) != 0xeb) continue;
            if ((image[h + 2] & 0xff) != 1) continue;
            int hdrLen = u32(image, h + 4);
            if (hdrLen != 24) continue;
            int typeOff = u32(image, h + 8), typeLen = u32(image, h + 12);
            int strOff = u32(image, h + 16), strLen = u32(image, h + 20);
            if (typeLen <= 0 || strLen <= 0 || typeLen > image.length || strLen > image.length) continue;
            int need = hdrLen + Math.max(typeOff + typeLen, strOff + strLen);
            if (h + need > image.length + 16) continue;
            byte[] blob = new byte[Math.min(need, image.length - h)];
            System.arraycopy(image, h, blob, 0, blob.length);
            Btf b = parse(blob);
            if (b != null && b.types.size() >= 8) return b;
        }
        return null;
    }

    static Btf parse(byte[] blob) {
        if (blob == null || blob.length <= 24 || u16(blob, 0) != 0xeb9f) return null;
        Btf b = new Btf(blob);
        try { b.read(); } catch (Exception e) { return null; }
        return b.types.isEmpty() ? null : b;
    }

    private void read() {
        int hdrLen = u32(raw, 4), typeOff = u32(raw, 8), typeLen = u32(raw, 12);
        int strOff = u32(raw, 16), strLen = u32(raw, 20);
        int ts = hdrLen + typeOff, te = ts + typeLen;
        strStart = hdrLen + strOff;
        strEnd = Math.min(strStart + strLen, raw.length);
        if (te > raw.length || ts < 0 || strStart < 0) throw new IllegalStateException("BTF 越界");

        int off = ts, id = 1;
        while (off + 12 <= te) {
            int nameOff = u32(raw, off), info = u32(raw, off + 4), sizeOrType = u32(raw, off + 8);
            off += 12;
            int kind = (info >>> 24) & 0x1f;
            int vlen = info & 0xffff;
            int kflag = (info >>> 31) & 1;
            List<Member> members = new ArrayList<Member>();
            if (kind == 4 || kind == 5) {
                for (int m = 0; m < vlen && off + 12 <= te; m++) {
                    int mo = u32(raw, off), mt = u32(raw, off + 4), mof = u32(raw, off + 8);
                    off += 12;
                    int bitOff = kflag == 1 ? (mof & 0xffffff) : mof;
                    members.add(new Member(name(mo), mt, bitOff / 8));
                }
            } else if (kind == 6 || kind == 13) off += vlen * 8;
            else if (kind == 15 || kind == 19) off += vlen * 12;
            else if (kind == 1 || kind == 14 || kind == 17 || kind == 3) off += (kind == 3) ? 12 : 4;
            types.add(new Type(id, name(nameOff), kind, sizeOrType, members));
            id++;
        }
    }

    private String name(int off) {
        if (off == 0) return "";
        int i = strStart + off;
        if (i < 0 || i >= strEnd) return "";
        StringBuilder sb = new StringBuilder();
        while (i < strEnd && raw[i] != 0) { sb.append((char) (raw[i] & 0xff)); i++; }
        return sb.toString();
    }

    Type type(int id) { return id >= 1 && id <= types.size() ? types.get(id - 1) : null; }

    Type struct(String n) {
        for (Type t : types) if ((t.kind == 4 || t.kind == 5) && t.name.equals(n)) return t;
        return null;
    }

    Integer sizeOf(String n) { Type t = struct(n); return t == null ? null : t.size; }

    /** BFS 下探匿名 union/struct，最浅命中优先。返回字节偏移。 */
    Integer memberOffset(String structName, String member) {
        Type root = struct(structName);
        if (root == null) return null;
        List<int[]> frontier = new ArrayList<int[]>();
        frontier.add(new int[]{root.id, 0});
        Set<Integer> seen = new HashSet<Integer>();
        for (int depth = 0; depth < 6 && !frontier.isEmpty(); depth++) {
            List<int[]> next = new ArrayList<int[]>();
            for (int[] f : frontier) {
                if (!seen.add(f[0])) continue;
                Type t = type(f[0]);
                if (t == null || (t.kind != 4 && t.kind != 5)) continue;
                for (Member m : t.members) {
                    int o = f[1] + m.byteOffset;
                    if (m.name.equals(member)) return o;
                    next.add(new int[]{m.typeId, o});
                }
            }
            frontier = next;
        }
        return null;
    }

    /** 去掉 typedef / const / volatile / restrict / type_tag 壳。 */
    Type strip(int id) {
        Type t = type(id);
        for (int n = 0; n < 8 && t != null; n++) {
            int k = t.kind;
            Type nx = (k == 8 || k == 9 || k == 10 || k == 11 || k == 18) ? type(t.size) : null;
            if (nx == null) return t;
            t = nx;
        }
        return t;
    }

    String pointedName(int id) {
        Type t = strip(id);
        if (t == null || t.kind != 2) return "";
        Type p = strip(t.size);
        return p == null ? "" : p.name;
    }

    String describe(int id) {
        Type t = strip(id);
        if (t == null) return "?";
        String head = kindName(t.kind) + (t.name.isEmpty() ? "" : ":" + t.name);
        if (t.kind != 2) return head;
        Type p = strip(t.size);
        return p == null ? head : head + "->" + kindName(p.kind) + (p.name.isEmpty() ? "" : ":" + p.name);
    }

    String kindName(int k) {
        switch (k) {
            case 1: return "int"; case 2: return "ptr"; case 3: return "array";
            case 4: return "struct"; case 5: return "union"; case 6: return "enum";
            case 7: return "fwd"; case 8: return "typedef"; case 12: return "func";
            case 13: return "func_proto"; case 14: return "var"; case 16: return "float";
            case 19: return "enum64"; default: return "kind" + k;
        }
    }

    int typeCount() { return types.size(); }
}
