package com.x100spro.onetap;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.zip.GZIPInputStream;

/** 解析 Android boot.img 头、取出并解压内核段，提取本机内核身份。 */
class BootImage {

    static final class Result {
        boolean valid;
        String error = "";
        int headerVersion = -1;
        int pageSize = 0;
        int kernelSize = 0;
        int kernelOffset = 0;
        String compression = "";
        byte[] kernel;
        String release = "";
        String linuxBanner = "";
        String configPageSize = "";
        boolean hasIkcfg = false;

        String summary() {
            if (!valid) return "镜像无效：" + error;
            return "boot v" + headerVersion + "  page=" + pageSize +
                    "  kernel=" + kernelSize + "  压缩=" + compression +
                    "  解压后=" + (kernel == null ? 0 : kernel.length) +
                    "\nrelease=" + (release.isEmpty() ? "?" : release) +
                    "\n.config 页大小=" + (configPageSize.isEmpty() ? "未取到" : configPageSize);
        }
    }

    private static int u32(byte[] b, int p) {
        if (p < 0 || p + 4 > b.length) return 0;
        return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8) |
                ((b[p + 2] & 0xff) << 16) | ((b[p + 3] & 0xff) << 24);
    }

    private static int u16(byte[] b, int p) {
        if (p < 0 || p + 2 > b.length) return 0;
        return (b[p] & 0xff) | ((b[p + 1] & 0xff) << 8);
    }

    static Result parse(byte[] img) {
        Result r = new Result();
        if (img == null || img.length < 1024) {
            r.error = "文件过小，不是 boot 镜像";
            return r;
        }
        byte[] magic = Arrays.copyOfRange(img, 0, 8);
        if (!new String(magic).startsWith("ANDROID!")) {
            // OTA 全量包 / payload.bin / 普通 zip 也允许导入，但明确拒绝标定
            String head = new String(Arrays.copyOfRange(img, 0, Math.min(16, img.length)));
            if (head.startsWith("PK")) {
                r.error = "这是 zip/OTA 包，请先解出其中的 boot.img 再导入";
            } else if (head.startsWith("CrAU")) {
                r.error = "这是 ChromeOS payload.bin，请先解出 boot.img 再导入";
            } else {
                r.error = "没有 ANDROID! 头（前 8 字节=" + head.trim() + "）";
            }
            return r;
        }
        r.valid = true;
        r.headerVersion = u32(img, 8 + 4 * 9); // v1+ header_version 偏移；v0 为 0
        // 标准 boot 头：magic(8) kernel_size(4) kernel_addr(4) ramdisk_size(4)
        // ramdisk_addr(4) second_size(4) second_addr(4) tags_addr(4) page_size(4)
        r.kernelSize = u32(img, 8);
        r.pageSize = u32(img, 8 + 4 * 8);
        if (r.pageSize <= 0 || (r.pageSize & (r.pageSize - 1)) != 0) r.pageSize = 4096;
        int hv = u32(img, 8 + 4 * 9);
        if (hv > 8 || hv < 0) hv = 0; // v0 该位置是 header_size 前的其它字段
        r.headerVersion = hv;
        int extra = 0;
        if (hv >= 1) extra += 4 + u32(img, 8 + 4 * 10) ; // ramdisk 相关，近似
        // kernel 段起点 = 1 个 page（v0/v1/v2/v3 都是头部占 1 page）
        r.kernelOffset = r.pageSize;
        if (r.kernelSize <= 0 || r.kernelOffset + r.kernelSize > img.length) {
            r.error = "内核段越界（kernel_size=" + r.kernelSize + ", 文件=" + img.length + "）";
            r.valid = false;
            return r;
        }
        byte[] seg = Arrays.copyOfRange(img, r.kernelOffset, r.kernelOffset + r.kernelSize);

        // 判定压缩格式
        if (seg.length >= 2 && (seg[0] & 0xff) == 0x1f && (seg[1] & 0xff) == 0x8b) {
            r.compression = "gzip";
            r.kernel = gunzip(seg);
        } else if (seg.length >= 4 && (seg[0] & 0xff) == 0x02 && (seg[1] & 0xff) == 0x21 &&
                (seg[2] & 0xff) == 0x4c && (seg[3] & 0xff) == 0x18) {
            r.compression = "lz4-legacy";
            r.kernel = lz4Legacy(seg);
        } else if (seg.length >= 4 && (seg[0] & 0xff) == 0x04 && (seg[1] & 0xff) == 0x22 &&
                (seg[2] & 0xff) == 0x4d && (seg[3] & 0xff) == 0x18) {
            r.compression = "lz4-frame";
            r.kernel = lz4Frame(seg);
        } else {
            r.compression = "raw";
            r.kernel = seg;
        }
        if (r.kernel == null || r.kernel.length < 1024) {
            r.error = "内核解压失败或结果过小（" + r.compression + "）";
            r.valid = false;
            return r;
        }
        // 从 linux_banner 提取完整 release 串
        int p = indexOf(r.kernel, "Linux version ".getBytes(), 0, 64 * 1024 * 1024);
        if (p >= 0) {
            int s = p + "Linux version ".length();
            int e = s;
            while (e < r.kernel.length && e - s < 256 && r.kernel[e] != ' ' &&
                    r.kernel[e] != '\n' && r.kernel[e] != 0) e++;
            r.release = new String(r.kernel, s, e - s).trim();
            int be = e;
            while (be < r.kernel.length && be - e < 512 && r.kernel[be] != 0 && r.kernel[be] != '\n') be++;
            r.linuxBanner = new String(r.kernel, p, Math.max(0, be - p)).trim();
        }
        if (r.release.isEmpty()) {
            // 退路：搜 utsrelease 形态的 6.1.172-android14-11- 串
            int q = indexOf(r.kernel, "-android14-11-".getBytes(), 0, r.kernel.length);
            if (q > 8) {
                int s = q;
                while (s > 0 && isReleaseChar(r.kernel[s - 1])) s--;
                int e = q;
                while (e < r.kernel.length && isReleaseChar(r.kernel[e])) e++;
                r.release = new String(r.kernel, s, e - s).trim();
            }
        }
        // 内核内嵌 .config（IKCFG_ST + gzip）
        int cfg = indexOf(r.kernel, "IKCFG_ST".getBytes(), 0, r.kernel.length);
        if (cfg >= 0) {
            byte[] gz = Arrays.copyOfRange(r.kernel, cfg + 8,
                    Math.min(r.kernel.length, cfg + 8 + 2 * 1024 * 1024));
            byte[] conf = gunzip(gz);
            if (conf != null && conf.length > 32) {
                r.hasIkcfg = true;
                String c = new String(conf);
                if (c.contains("CONFIG_ARM64_4K_PAGES=y")) r.configPageSize = "4K";
                else if (c.contains("CONFIG_ARM64_16K_PAGES=y")) r.configPageSize = "16K";
                else if (c.contains("CONFIG_ARM64_64K_PAGES=y")) r.configPageSize = "64K";
            }
        }
        return r;
    }

    private static boolean isReleaseChar(byte b) {
        char c = (char) (b & 0xff);
        return Character.isLetterOrDigit(c) || c == '.' || c == '-' || c == '_' || c == '+';
    }

    static int indexOf(byte[] hay, byte[] needle, int from, int limit) {
        int end = Math.min(hay.length, limit) - needle.length;
        for (int i = Math.max(0, from); i <= end; i++) {
            int j = 0;
            while (j < needle.length && hay[i + j] == needle[j]) j++;
            if (j == needle.length) return i;
        }
        return -1;
    }

    private static byte[] gunzip(byte[] gz) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(1 << 20, gz.length * 3));
        try {
            GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(gz), 65536);
            byte[] buf = new byte[1 << 16];
            int n;
            long total = 0;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                total += n;
                if (total > 256L * 1024 * 1024) break;
            }
            in.close();
        } catch (Exception e) {
            // 尾部常跟其它内核段/填充；已解出的部分仍然有效
            if (out.size() == 0) return null;
        }
        return out.size() > 0 ? out.toByteArray() : null;
    }

    /** LZ4 legacy frame: magic + 若干 (u32 长度 + 压缩块)，结束块长度为 0。 */
    private static byte[] lz4Legacy(byte[] src) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(src.length * 3);
        int p = 4;
        try {
            while (p + 4 <= src.length) {
                int len = u32(src, p);
                p += 4;
                if (len <= 0 || len > 64 * 1024 * 1024 || p + len > src.length) break;
                byte[] blk = lz4Block(Arrays.copyOfRange(src, p, p + len));
                if (blk == null) return null;
                out.write(blk);
                p += len;
                if (out.size() > 256 * 1024 * 1024) break;
            }
        } catch (Exception e) {
            return null;
        }
        return out.size() > 0 ? out.toByteArray() : null;
    }

    /** 标准 LZ4 frame（跳过 FLG/BD/HC 与校验），逐块解压。 */
    private static byte[] lz4Frame(byte[] src) {
        if (src.length < 7) return null;
        int p = 4;
        int flg = src[p++] & 0xff;
        int bd = src[p++] & 0xff;
        p++; // HC
        if ((flg & 0x08) != 0) p += 8;      // content size
        if ((flg & 0x01) != 0) p += 4;      // dict id
        ByteArrayOutputStream out = new ByteArrayOutputStream(src.length * 3);
        try {
            while (p + 4 <= src.length) {
                int len = u32(src, p);
                p += 4;
                if (len == 0) break;
                boolean uncompressed = (len & 0x80000000) != 0;
                int n = len & 0x7fffffff;
                if (n <= 0 || p + n > src.length) break;
                byte[] data = Arrays.copyOfRange(src, p, p + n);
                p += n;
                if ((flg & 0x04) != 0) p += 4; // block checksum
                if (uncompressed) out.write(data);
                else {
                    byte[] blk = lz4Block(data);
                    if (blk == null) return null;
                    out.write(blk);
                }
                if (out.size() > 256 * 1024 * 1024) break;
            }
        } catch (Exception e) {
            return null;
        }
        return out.size() > 0 ? out.toByteArray() : null;
    }

    /** 解压一个 LZ4 block（块内自引用，线性复杂度）。 */
    private static byte[] lz4Block(byte[] src) {
        byte[] out = new byte[Math.max(1 << 20, src.length * 3)];
        int op = 0, p = 0;
        try {
            while (p < src.length) {
                int token = src[p++] & 0xff;
                int lit = token >>> 4;
                if (lit == 15) {
                    int b;
                    do { b = src[p++] & 0xff; lit += b; } while (b == 255 && p < src.length);
                }
                if (lit < 0 || p + lit > src.length) break;
                out = ensure(out, op + lit);
                System.arraycopy(src, p, out, op, lit);
                p += lit;
                op += lit;
                if (p + 2 > src.length) break;
                int offset = u16(src, p);
                p += 2;
                if (offset <= 0 || offset > op) return null;
                int ml = token & 0x0f;
                if (ml == 15) {
                    int b;
                    do { b = src[p++] & 0xff; ml += b; } while (b == 255 && p < src.length);
                }
                ml += 4;
                out = ensure(out, op + ml);
                int pos = op - offset;
                for (int i = 0; i < ml; i++) out[op + i] = out[pos + i];
                op += ml;
                if (op > 256 * 1024 * 1024) break;
            }
        } catch (Exception e) {
            return null;
        }
        return Arrays.copyOf(out, op);
    }

    private static byte[] ensure(byte[] a, int need) {
        if (need <= a.length) return a;
        int n = a.length;
        while (n < need && n < 256 * 1024 * 1024) n *= 2;
        return Arrays.copyOf(a, Math.max(need, n));
    }
}
