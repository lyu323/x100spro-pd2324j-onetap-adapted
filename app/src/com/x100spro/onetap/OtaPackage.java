package com.x100spro.onetap;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.zip.Inflater;

/**
 * 从 vivo 官方 OTA 全量包（10GB 级 zip）里只读取需要的部分解出 boot.img。
 * 全程 seek + 流式拷贝，不把整个包读进内存，不复制 10GB 文件。
 */
class OtaPackage {

    static final class Entry {
        String name;
        int method;
        long compressedSize;
        long size;
        long localOffset;
        public String toString() {
            return name + "  (" + size + " B, " + (method == 0 ? "stored" : "deflate") + ")";
        }
    }

    static final class Part {
        String name;
        long offset, length;
        int type;
    }

    static final class Result {
        boolean ok;
        String error = "";
        List<Entry> entries = new ArrayList<Entry>();
        String zipNote = "";
        String payloadNote = "";
        String outputNote = "";
        File output;
        long outputSize;

        String listText() {
            StringBuilder b = new StringBuilder();
            b.append("OTA 包内条目（共 ").append(entries.size()).append(" 项）：\n");
            int n = 0;
            for (Entry e : entries) {
                b.append("  ").append(e).append("\n");
                if (++n >= 60) { b.append("  … 仅列前 60 项\n"); break; }
            }
            if (!zipNote.isEmpty()) b.append(zipNote).append("\n");
            if (!payloadNote.isEmpty()) b.append(payloadNote).append("\n");
            return b.toString();
        }
    }

    private final FileChannel ch;
    private final long len;

    private OtaPackage(FileChannel ch, long len) { this.ch = ch; this.len = len; }

    private byte[] read(long off, int n) throws Exception {
        if (off < 0 || n < 0 || off + n > len) throw new Exception("越界读取 off=" + off + " n=" + n);
        ByteBuffer b = ByteBuffer.allocate(n);
        ch.position(off);
        while (b.hasRemaining()) { if (ch.read(b) < 0) break; }
        if (b.hasRemaining()) throw new Exception("读取不足 off=" + off);
        return b.array();
    }

    private static int u16(byte[] b, int p) { return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8); }
    private static long u32(byte[] b, int p) {
        return ((long) b[p] & 0xff) | (((long) b[p + 1] & 0xff) << 8) |
                (((long) b[p + 2] & 0xff) << 16) | (((long) b[p + 3] & 0xff) << 24);
    }
    private static long u64(byte[] b, int p) { return u32(b, p) | (u32(b, p + 4) << 32); }

    /** 解析中央目录；10GB 全量包几乎必然是 Zip64。 */
    private List<Entry> central() throws Exception {
        int tail = (int) Math.min(len, 65557 + 20);
        byte[] t = read(len - tail, tail);
        int eocd = -1;
        for (int i = tail - 22; i >= 0; i--) {
            if (u32(t, i) == 0x06054b50L) { eocd = i; break; }
        }
        if (eocd < 0) throw new Exception("未找到 zip EOCD，可能不是 zip 包");
        long count = u16(t, eocd + 10);
        long cdSize = u32(t, eocd + 12);
        long cdOff = u32(t, eocd + 16);
        if (count == 0xffff || cdSize == 0xffffffffL || cdOff == 0xffffffffL) {
            int loc = eocd - 20;
            if (loc < 0 || u32(t, loc) != 0x07064b50L) throw new Exception("Zip64 定位符缺失");
            long z64 = u64(t, loc + 8);
            byte[] z = read(z64, 56);
            if (u32(z, 0) != 0x06064b50L) throw new Exception("Zip64 EOCD 签名不符");
            count = u64(z, 32);
            cdSize = u64(z, 40);
            cdOff = u64(z, 48);
        }
        if (cdOff < 0 || cdOff + cdSize > len || count > 100000 || cdSize > 64 * 1024 * 1024)
            throw new Exception("中央目录范围异常 cdOff=" + cdOff + " cdSize=" + cdSize);
        byte[] cd = read(cdOff, (int) cdSize);
        List<Entry> out = new ArrayList<Entry>();
        int p = 0;
        for (long i = 0; i < count; i++) {
            if (p + 46 > cd.length || u32(cd, p) != 0x02014b50L) break;
            Entry e = new Entry();
            e.method = u16(cd, p + 10);
            e.compressedSize = u32(cd, p + 20);
            e.size = u32(cd, p + 24);
            int nl = u16(cd, p + 28), el = u16(cd, p + 30), cl = u16(cd, p + 32);
            e.localOffset = u32(cd, p + 42);
            e.name = new String(cd, p + 46, nl);
            int ep = p + 46 + nl, end = ep + el;
            while (ep + 4 <= end) {
                int id = u16(cd, ep), sz = u16(cd, ep + 2), q = ep + 4;
                if (id == 0x0001) {
                    if (e.size == 0xffffffffL && q + 8 <= end) { e.size = u64(cd, q); q += 8; }
                    if (e.compressedSize == 0xffffffffL && q + 8 <= end) { e.compressedSize = u64(cd, q); q += 8; }
                    if (e.localOffset == 0xffffffffL && q + 8 <= end) { e.localOffset = u64(cd, q); q += 8; }
                }
                ep += 4 + sz;
            }
            out.add(e);
            p += 46 + nl + el + cl;
        }
        return out;
    }

    /** 流式拷贝某个 zip 条目的数据段。 */
    private void extract(Entry e, File out) throws Exception {
        byte[] lh = read(e.localOffset, 30);
        if (u32(lh, 0) != 0x04034b50L) throw new Exception("local header 签名不符: " + e.name);
        long start = e.localOffset + 30 + u16(lh, 26) + u16(lh, 28);
        OutputStream o = new FileOutputStream(out);
        try { copy(start, e.compressedSize, o, e.method == 8, Long.MAX_VALUE); }
        finally { o.close(); }
    }

    /** 从 off 读 n 字节写 out；deflate 时边读边解压；maxOut 限制解压后写出量。 */
    private void copy(long off, long n, OutputStream out, boolean deflate, long maxOut) throws Exception {
        if (off < 0 || off + n > len) throw new Exception("数据段越界 off=" + off + " n=" + n);
        byte[] in = new byte[1 << 16];
        byte[] tmp = new byte[1 << 16];
        ByteBuffer bb = ByteBuffer.wrap(in);
        Inflater inf = deflate ? new Inflater(true) : null;
        long left = n, produced = 0;
        ch.position(off);
        try {
            while (left > 0 && produced < maxOut) {
                bb.clear();
                bb.limit((int) Math.min(in.length, left));
                int r = ch.read(bb);
                if (r <= 0) break;
                left -= r;
                if (inf == null) {
                    int w = (int) Math.min(r, maxOut - produced);
                    out.write(in, 0, w);
                    produced += w;
                } else {
                    inf.setInput(in, 0, r);
                    while (!inf.needsInput() && produced < maxOut) {
                        int k = inf.inflate(tmp);
                        if (k > 0) {
                            int w = (int) Math.min(k, maxOut - produced);
                            out.write(tmp, 0, w);
                            produced += w;
                        } else if (inf.finished() || inf.needsDictionary()) { left = 0; break; }
                        else break;
                    }
                }
            }
        } finally { if (inf != null) inf.end(); }
    }

    /** ChromeOS payload.bin：只读 manifest + 目标分区数据段。 */
    static final class PayloadInfo {
        final List<Part> parts = new ArrayList<Part>();
        final long dataBase;
        PayloadInfo(byte[] m, long dataBase) {
            this.dataBase = dataBase;
            Pb r = new Pb(m);
            while (!r.eof()) {
                int t = r.tag();
                if (t == (2 << 3 | 2)) {
                    Part p = partition(r.bytes());
                    if (p != null) parts.add(p);
                } else r.skip(t);
            }
        }
        private Part partition(byte[] b) {
            Pb r = new Pb(b);
            String name = null;
            long off = -1, total = 0;
            int type = 0;
            while (!r.eof()) {
                int t = r.tag();
                if (t == (1 << 3 | 2)) name = new String(r.bytes());
                else if (t == (6 << 3 | 2)) {
                    long[] op = operation(r.bytes());
                    if (off < 0) { off = op[0]; type = (int) op[2]; }
                    total += op[1];
                } else r.skip(t);
            }
            if (name == null) return null;
            Part p = new Part();
            p.name = name;
            p.offset = Math.max(0, off);
            p.length = total;
            p.type = type;
            return p;
        }
        /** InstallOperation: 1=type(varint) 3=data_offset 4=data_length */
        private long[] operation(byte[] b) {
            Pb r = new Pb(b);
            long type = 0, off = 0, len = 0;
            while (!r.eof()) {
                int t = r.tag();
                int f = t >> 3, w = t & 7;
                if (w == 0) {
                    long v = r.varint();
                    if (f == 1) type = v;
                    else if (f == 3) off = v;
                    else if (f == 4) len = v;
                } else r.skip(t);
            }
            return new long[]{off, len, type};
        }
    }

    /** 极简 protobuf 读器（本项目只用 varint / length-delimited）。 */
    static final class Pb {
        final byte[] b;
        int p;
        Pb(byte[] b) { this.b = b; }
        boolean eof() { return p >= b.length; }
        int tag() { return (int) varint(); }
        long varint() {
            long v = 0; int s = 0;
            while (p < b.length && s < 70) {
                int c = b[p++] & 0xff;
                v |= ((long) (c & 0x7f)) << s;
                if ((c & 0x80) == 0) return v;
                s += 7;
            }
            return v;
        }
        byte[] bytes() {
            int n = (int) varint();
            if (n < 0 || p + n > b.length) return new byte[0];
            byte[] o = Arrays.copyOfRange(b, p, p + n);
            p += n;
            return o;
        }
        void skip(int tag) {
            switch (tag & 7) {
                case 0: varint(); break;
                case 1: p += 8; break;
                case 2: int n = (int) varint(); p += n; break;
                case 5: p += 4; break;
                default: throw new RuntimeException("bad wire " + (tag & 7));
            }
            if (p > b.length) p = b.length;
        }
    }

    private PayloadInfo parsePayload(long base) throws Exception {
        byte[] h = read(base, 16);
        if (!(h[0] == 'C' && h[1] == 'r' && h[2] == 'A' && h[3] == 'U'))
            throw new Exception("payload 头不是 CrAU");
        long manifestLen = u64(h, 4);
        int sigLen = (int) u32(h, 12);
        if (manifestLen <= 0 || manifestLen > 64L * 1024 * 1024)
            throw new Exception("manifest 长度异常 " + manifestLen);
        byte[] m = read(base + 16, (int) manifestLen);
        return new PayloadInfo(m, base + 16 + manifestLen + sigLen);
    }

    static Result process(FileChannel ch, long len, File outDir) throws Exception {
        Result r = new Result();
        OtaPackage o = new OtaPackage(ch, len);
        r.entries = o.central();
        r.zipNote = "zip 大小=" + len + " 字节；中央目录解析成功";

        for (Entry e : r.entries) {
            String n = e.name.toLowerCase();
            if ((n.endsWith("boot.img") || n.endsWith("init_boot.img")) && e.size < 256L * 1024 * 1024) {
                File f = new File(outDir, "boot.img");
                o.extract(e, f);
                r.ok = true; r.output = f; r.outputSize = f.length();
                r.outputNote = "已从条目 " + e.name + " 提取";
                return r;
            }
        }

        for (Entry e : r.entries) {
            if (!e.name.toLowerCase().endsWith("payload.bin")) continue;
            byte[] lh = o.read(e.localOffset, 30);
            long base = e.localOffset + 30 + u16(lh, 26) + u16(lh, 28);
            PayloadInfo pi;
            long prefixLen = 0;
            File prefix = null;
            if (e.method == 0) {
                pi = o.parsePayload(base);
            } else if (e.method == 8) {
                // zip 内 deflate 压缩的 payload 不能随机 seek；流式解压前 128 MiB
                // （manifest + 通常靠前的 boot 分区数据）到临时文件再解析。
                prefix = new File(outDir, "payload_prefix.bin");
                FileOutputStream fo = new FileOutputStream(prefix);
                try { o.copy(base, e.compressedSize, fo, true, 128L * 1024 * 1024); } finally { fo.close(); }
                prefixLen = prefix.length();
                if (prefixLen < 16) { r.error = "payload.bin 解压结果过小"; return r; }
                java.io.FileInputStream pf = new java.io.FileInputStream(prefix);
                try { pi = new OtaPackage(pf.getChannel(), prefixLen).parsePayload(0); }
                finally { pf.close(); }
            } else {
                r.error = "payload.bin 使用了不支持的 zip 压缩方式 " + e.method;
                return r;
            }
            StringBuilder sb = new StringBuilder("payload.bin 分区：\n");
            Part boot = null;
            for (Part p : pi.parts) {
                sb.append("  ").append(p.name).append("  data_off=").append(p.offset)
                        .append(" len=").append(p.length).append(" type=").append(p.type).append("\n");
                if (p.name.equals("boot") || p.name.equals("init_boot")) {
                    if (boot == null || p.name.equals("boot")) boot = p;
                }
            }
            r.payloadNote = sb.toString();
            if (boot == null) { r.error = "payload.bin 里未找到 boot 分区"; return r; }
            long src = pi.dataBase + boot.offset;
            if (prefix != null && src + boot.length > prefixLen) {
                r.error = "payload.bin 在 zip 内被 deflate 压缩，boot 段超出前 128 MiB 可流式范围；" +
                        "请用电脑解包出 boot.img 再发我";
                return r;
            }
            boolean xz = (boot.type == 2 || boot.type == 3);
            File f = new File(outDir, xz ? "boot.xz" : "boot.img");
            OutputStream os = new FileOutputStream(f);
            try {
                if (prefix == null) o.copy(src, boot.length, os, false, Long.MAX_VALUE);
                else {
                    java.io.FileInputStream pf = new java.io.FileInputStream(prefix);
                    try { new OtaPackage(pf.getChannel(), prefixLen).copy(src, boot.length, os, false, Long.MAX_VALUE); }
                    finally { pf.close(); }
                }
            } finally { os.close(); }
            r.ok = true; r.output = f; r.outputSize = f.length();
            r.outputNote = "已从 payload.bin 的 " + boot.name + " 分区提取" +
                    (xz ? "（REPLACE_XZ 压缩段，把这个文件发我即可，我这边解压）" : "");
            return r;
        }
        r.error = "包里既没有 boot.img 也没有 payload.bin；请把包内条目列表发我";
        return r;
    }
}
