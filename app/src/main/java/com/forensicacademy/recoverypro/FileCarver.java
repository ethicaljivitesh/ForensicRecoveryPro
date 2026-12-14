package com.forensicacademy.recoverypro;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Signature (header/footer + structure) based file carving.
 * Reads the container file through a read-only memory map, so even large cache/dump files
 * do not consume Java heap. Carved data is never modified - only offsets are reported.
 */
public final class FileCarver {
    private FileCarver() {}

    public interface Cancel {
        boolean isCancelled();
    }

    public static final class Hit {
        public long offset, length;
        public String ext, mime, note;
        public Category cat;
        public int confidence;
    }

    private static final long MAP_MAX = 1_500_000_000L;
    private static final int MAX_HITS = 3000;
    private static final int MAX_JPEG = 64 * 1024 * 1024;
    private static final int MAX_PNG = 64 * 1024 * 1024;
    private static final int MAX_PDF = 200 * 1024 * 1024;
    private static final int MAX_ZIP = 300 * 1024 * 1024;

    private static int u(MappedByteBuffer m, int i) {
        return m.get(i) & 0xFF;
    }

    private static long u32(MappedByteBuffer m, int i) {
        return ((long) u(m, i) << 24) | (u(m, i + 1) << 16) | (u(m, i + 2) << 8) | u(m, i + 3);
    }

    public static List<Hit> carve(File f, Cancel cancel) throws IOException {
        List<Hit> out = new ArrayList<>();
        long fileLen = f.length();
        if (fileLen < 2048) return out;
        try (RandomAccessFile raf = new RandomAccessFile(f, "r"); FileChannel ch = raf.getChannel()) {
            int limit = (int) Math.min(fileLen, MAP_MAX);
            MappedByteBuffer m = ch.map(FileChannel.MapMode.READ_ONLY, 0, limit);
            int i = 0;
            while (i < limit - 16 && out.size() < MAX_HITS) {
                if ((i & 0xFFFFF) == 0 && cancel != null && cancel.isCancelled()) break;
                int b = u(m, i);
                Hit h = null;
                switch (b) {
                    case 0xFF:
                        if (u(m, i + 1) == 0xD8 && u(m, i + 2) == 0xFF) h = tryJpeg(m, i, limit);
                        break;
                    case 0x89:
                        if (u(m, i + 1) == 'P' && u(m, i + 2) == 'N' && u(m, i + 3) == 'G') h = tryPng(m, i, limit);
                        break;
                    case 0x25:
                        if (u(m, i + 1) == 'P' && u(m, i + 2) == 'D' && u(m, i + 3) == 'F' && u(m, i + 4) == '-')
                            h = tryPdf(m, i, limit);
                        break;
                    case 0x50:
                        if (u(m, i + 1) == 'K' && u(m, i + 2) == 3 && u(m, i + 3) == 4) h = tryZip(m, i, limit);
                        break;
                    case 0x00:
                        if (u(m, i + 1) == 0 && u(m, i + 2) == 0 && u(m, i + 3) >= 16 && u(m, i + 3) <= 64
                                && u(m, i + 4) == 'f' && u(m, i + 5) == 't' && u(m, i + 6) == 'y' && u(m, i + 7) == 'p')
                            h = tryMp4(m, i, limit);
                        break;
                    default:
                        break;
                }
                if (h == null) {
                    i++;
                    continue;
                }
                if (h.offset == 0 && h.length >= fileLen * 0.98) {
                    // the file itself is a normal, complete file - nothing hidden
                    i += (int) h.length;
                    continue;
                }
                if (h.offset == 0) {
                    // genuine file followed by extra bytes -> possible appended / hidden payload
                    long trailing = fileLen - h.length;
                    if (trailing > 4096) {
                        Hit t = new Hit();
                        t.offset = h.length;
                        t.length = trailing;
                        t.ext = "bin";
                        t.mime = "application/octet-stream";
                        t.cat = Category.HIDDEN;
                        t.confidence = 70;
                        t.note = "Data appended after the end of a valid " + h.ext.toUpperCase() + " (possible hidden payload / steganography)";
                        out.add(t);
                    }
                } else {
                    out.add(h);
                }
                i += (int) Math.max(1, h.length);
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ JPEG
    private static Hit tryJpeg(MappedByteBuffer m, int s, int limit) {
        int len = jpegLength(m, s, (int) Math.min((long) limit, (long) s + MAX_JPEG));
        if (len < 3000) return null;
        Hit h = base(s, len, "jpg", "image/jpeg", Category.PHOTO, 90);
        h.note = "JPEG with valid segment structure and EOI marker";
        return h;
    }

    static int jpegLength(MappedByteBuffer m, int start, int limit) {
        int p = start + 2;
        boolean sos = false, sof = false;
        while (p + 4 <= limit) {
            if (u(m, p) != 0xFF) return -1;
            int mk = u(m, p + 1);
            if (mk == 0xFF) {
                p++;
                continue;
            }
            if (mk == 0xD9) return (sos && sof) ? p + 2 - start : -1;
            if (mk == 0x00 || mk == 0x01 || (mk >= 0xD0 && mk <= 0xD8)) {
                p += 2;
                continue;
            }
            int len = (u(m, p + 2) << 8) | u(m, p + 3);
            if (len < 2) return -1;
            if (mk >= 0xC0 && mk <= 0xC2) sof = true;
            p += 2 + len;
            if (mk == 0xDA) {
                sos = true;
                while (p + 1 < limit) {
                    if (u(m, p) == 0xFF) {
                        int n = u(m, p + 1);
                        if (n == 0x00 || (n >= 0xD0 && n <= 0xD7)) {
                            p += 2;
                            continue;
                        }
                        if (n == 0xFF) {
                            p++;
                            continue;
                        }
                        break;
                    }
                    p++;
                }
            }
        }
        return -1;
    }

    // ------------------------------------------------------------------ PNG
    private static Hit tryPng(MappedByteBuffer m, int s, int limit) {
        if (!(u(m, s + 4) == 0x0D && u(m, s + 5) == 0x0A && u(m, s + 6) == 0x1A && u(m, s + 7) == 0x0A)) return null;
        int end = (int) Math.min((long) limit, (long) s + MAX_PNG);
        int p = s + 8;
        while (p + 12 <= end) {
            long len = u32(m, p);
            int t0 = u(m, p + 4), t1 = u(m, p + 5), t2 = u(m, p + 6), t3 = u(m, p + 7);
            if (!(isAlpha(t0) && isAlpha(t1) && isAlpha(t2) && isAlpha(t3))) return null;
            long next = p + 12L + len;
            if (next > end) return null;
            p = (int) next;
            if (t0 == 'I' && t1 == 'E' && t2 == 'N' && t3 == 'D') {
                int total = p - s;
                if (total < 1000) return null;
                Hit h = base(s, total, "png", "image/png", Category.PHOTO, 90);
                h.note = "PNG with valid chunk chain ending in IEND";
                return h;
            }
        }
        return null;
    }

    private static boolean isAlpha(int c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    // ------------------------------------------------------------------ PDF
    private static Hit tryPdf(MappedByteBuffer m, int s, int limit) {
        int end = (int) Math.min((long) limit, (long) s + MAX_PDF);
        for (int p = s + 8; p + 5 <= end; p++) {
            if (u(m, p) == '%' && u(m, p + 1) == '%' && u(m, p + 2) == 'E' && u(m, p + 3) == 'O' && u(m, p + 4) == 'F') {
                int q = p + 5;
                if (q < limit && u(m, q) == '\r') q++;
                if (q < limit && u(m, q) == '\n') q++;
                int len = q - s;
                if (len < 1000) return null;
                Hit h = base(s, len, "pdf", "application/pdf", Category.DOCUMENT, 80);
                h.note = "PDF header ... %%EOF trailer";
                return h;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------ ZIP / Office / APK
    private static Hit tryZip(MappedByteBuffer m, int s, int limit) {
        int end = (int) Math.min((long) limit, (long) s + MAX_ZIP);
        for (int p = s + 30; p + 22 <= end; p++) {
            if (u(m, p) == 'P' && u(m, p + 1) == 'K' && u(m, p + 2) == 5 && u(m, p + 3) == 6) {
                int comment = u(m, p + 20) | (u(m, p + 21) << 8);
                long total = (long) p + 22 + comment - s;
                if (total < 200 || s + total > limit) return null;
                int peek = (int) Math.min(8192, total);
                byte[] pk = new byte[peek];
                for (int k = 0; k < peek; k++) pk[k] = m.get(s + k);
                String hdr = new String(pk, java.nio.charset.StandardCharsets.ISO_8859_1);
                String ext = "zip";
                Category c = Category.OTHER;
                if (hdr.contains("AndroidManifest.xml")) ext = "apk";
                else if (hdr.contains("word/")) { ext = "docx"; c = Category.DOCUMENT; }
                else if (hdr.contains("xl/")) { ext = "xlsx"; c = Category.DOCUMENT; }
                else if (hdr.contains("ppt/")) { ext = "pptx"; c = Category.DOCUMENT; }
                Hit h = base(s, total, ext, "application/zip", c, 75);
                h.note = "ZIP local header ... end-of-central-directory record";
                return h;
            }
        }
        return null;
    }

    // ------------------------------------------------------------------ MP4 / MOV / HEIC / M4A
    private static final Set<String> BOX = new HashSet<>(Arrays.asList(
            "ftyp", "moov", "mdat", "free", "skip", "wide", "uuid", "moof", "mfra", "meta", "pnot", "styp", "sidx", "pdin", "udta"));

    private static Hit tryMp4(MappedByteBuffer m, int s, int limit) {
        String brand = "" + (char) u(m, s + 8) + (char) u(m, s + 9) + (char) u(m, s + 10) + (char) u(m, s + 11);
        long p = s;
        boolean mdat = false, moov = false, truncated = false;
        int boxes = 0;
        while (p + 8 <= limit) {
            int ip = (int) p;
            long sz = u32(m, ip);
            String t = "" + (char) u(m, ip + 4) + (char) u(m, ip + 5) + (char) u(m, ip + 6) + (char) u(m, ip + 7);
            if (!BOX.contains(t)) break;
            if (boxes == 0 && !t.equals("ftyp")) break;
            long hdr = 8;
            if (sz == 1) {
                if (ip + 16 > limit) break;
                sz = (u32(m, ip + 8) << 32) | u32(m, ip + 12);
                hdr = 16;
            } else if (sz == 0) {
                sz = limit - p;
            }
            if (sz < hdr) break;
            if (p + sz > limit) {
                if (t.equals("mdat")) {
                    mdat = true;
                    truncated = true;
                    p = limit;
                }
                break;
            }
            if (t.equals("mdat")) mdat = true;
            if (t.equals("moov")) moov = true;
            p += sz;
            boxes++;
        }
        long len = p - s;
        if (len < 10000 || !mdat) return null;
        Category c = Category.VIDEO;
        String ext = "mp4", mime = "video/mp4";
        if (brand.equals("heic") || brand.equals("heix") || brand.equals("mif1") || brand.equals("msf1")) {
            c = Category.PHOTO; ext = "heic"; mime = "image/heic";
        } else if (brand.equals("M4A ") || brand.equals("M4B ")) {
            c = Category.AUDIO; ext = "m4a"; mime = "audio/mp4";
        } else if (brand.equals("qt  ")) {
            ext = "mov"; mime = "video/quicktime";
        } else if (brand.startsWith("3g")) {
            ext = "3gp"; mime = "video/3gpp";
        }
        Hit h = base(s, len, ext, mime, c, (moov && !truncated) ? 85 : 45);
        h.note = "ISO-BMFF box chain (brand " + brand.trim() + ")" + (truncated ? " - TRUNCATED, partial recovery" : "")
                + (moov ? "" : " - moov atom missing, may not play");
        return h;
    }

    private static Hit base(long off, long len, String ext, String mime, Category c, int conf) {
        Hit h = new Hit();
        h.offset = off;
        h.length = len;
        h.ext = ext;
        h.mime = mime;
        h.cat = c;
        h.confidence = conf;
        return h;
    }
}
