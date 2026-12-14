package com.forensicacademy.recoverypro;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * SQLite forensic carving: pulls readable text out of data that SQLite has "deleted" but not yet wiped -
 * freelist pages, freeblocks inside live pages and the unallocated gap of b-tree leaf pages.
 * Works on any readable database file (backups, exported DBs, root-copied mmssms.db / contacts2.db / calllog.db).
 */
public final class SqliteCarver {
    private SqliteCarver() {}

    public static final class Frag {
        public final long page;
        public final String kind, text;

        Frag(long page, String kind, String text) {
            this.page = page;
            this.kind = kind;
            this.text = text;
        }
    }

    private static int u16(byte[] b, int o) {
        return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF);
    }

    private static long u32(byte[] b, int o) {
        return ((long) (b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16) | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    public static boolean isSqlite(File f) {
        try (RandomAccessFile r = new RandomAccessFile(f, "r")) {
            if (r.length() < 512) return false;
            byte[] h = new byte[16];
            r.readFully(h);
            return startsWithMagic(h);
        } catch (IOException e) {
            return false;
        }
    }

    private static boolean startsWithMagic(byte[] h) {
        byte[] m = "SQLite format 3\0".getBytes(StandardCharsets.ISO_8859_1);
        for (int i = 0; i < m.length; i++) if (h[i] != m[i]) return false;
        return true;
    }

    public static List<Frag> carve(File f, int maxFrags, FileCarver.Cancel c) throws IOException {
        List<Frag> out = new ArrayList<>();
        try (RandomAccessFile r = new RandomAccessFile(f, "r")) {
            long len = r.length();
            if (len < 512) return out;
            byte[] hdr = new byte[100];
            r.readFully(hdr);
            if (!startsWithMagic(hdr)) return out;
            int ps = u16(hdr, 16);
            if (ps == 1) ps = 65536;
            if (ps < 512 || (ps & (ps - 1)) != 0) return out;
            long pages = len / ps;
            Set<Long> free = freelist(r, ps, pages, u32(hdr, 32));
            byte[] page = new byte[ps];
            for (long p = 1; p <= pages && out.size() < maxFrags; p++) {
                if (c != null && (p & 0x3FF) == 0 && c.isCancelled()) break;
                r.seek((p - 1) * ps);
                r.readFully(page);
                if (free.contains(p)) {
                    strings(page, 0, ps, "Freelist page", p, out, maxFrags);
                    continue;
                }
                int h = (p == 1) ? 100 : 0;
                int t = page[h] & 0xFF;
                if (t != 0x0D && t != 0x0A) continue; // table-leaf / index-leaf only
                int cells = u16(page, h + 3);
                int cs = u16(page, h + 5);
                if (cs == 0) cs = 65536;
                int ptrEnd = h + 8 + 2 * cells;
                if (ptrEnd <= cs && cs <= ps) strings(page, ptrEnd, cs, "Unallocated space in page", p, out, maxFrags);
                int fb = u16(page, h + 1);
                int guard = 0;
                while (fb > 0 && fb + 4 <= ps && guard++ < 1000) {
                    int next = u16(page, fb);
                    int size = u16(page, fb + 2);
                    int end = Math.min(ps, fb + size);
                    if (fb + 4 < end) strings(page, fb + 4, end, "Deleted record (freeblock)", p, out, maxFrags);
                    if (next <= fb) break;
                    fb = next;
                }
            }
        }
        return out;
    }

    /** For -wal / -journal files: plain readable strings (old page images live here). */
    public static List<Frag> rawStrings(File f, long maxBytes, int maxFrags, FileCarver.Cancel c) throws IOException {
        List<Frag> out = new ArrayList<>();
        try (RandomAccessFile r = new RandomAccessFile(f, "r")) {
            long len = Math.min(r.length(), maxBytes);
            byte[] buf = new byte[1 << 20];
            long pos = 0;
            while (pos < len && out.size() < maxFrags) {
                if (c != null && c.isCancelled()) break;
                int n = (int) Math.min(buf.length, len - pos);
                r.seek(pos);
                r.readFully(buf, 0, n);
                strings(buf, 0, n, "Journal / WAL content", pos >> 12, out, maxFrags);
                pos += n;
            }
        }
        return out;
    }

    private static Set<Long> freelist(RandomAccessFile r, int ps, long pages, long trunk) throws IOException {
        Set<Long> s = new HashSet<>();
        byte[] b = new byte[ps];
        int guard = 0;
        while (trunk > 0 && trunk <= pages && guard++ < 100000 && s.add(trunk)) {
            r.seek((trunk - 1) * ps);
            r.readFully(b);
            long next = u32(b, 0);
            long n = u32(b, 4);
            for (int k = 0; k < n && 8 + 4 * k + 4 <= ps; k++) {
                long leaf = u32(b, 8 + 4 * k);
                if (leaf > 0 && leaf <= pages) s.add(leaf);
            }
            trunk = next;
        }
        return s;
    }

    private static boolean textByte(byte x) {
        int v = x & 0xFF;
        return (v >= 0x20 && v < 0x7F) || v == '\n' || v == '\r' || v == '\t' || (v & 0x80) != 0;
    }

    private static void strings(byte[] b, int from, int to, String kind, long page, List<Frag> out, int max) {
        int s = -1;
        for (int i = from; i <= to; i++) {
            boolean ok = i < to && textByte(b[i]);
            if (ok) {
                if (s < 0) s = i;
            } else if (s >= 0) {
                int len = i - s;
                if (len >= 6) {
                    String t = new String(b, s, len, StandardCharsets.UTF_8).trim();
                    if (good(t) && out.size() < max)
                        out.add(new Frag(page, kind, t.length() > 300 ? t.substring(0, 300) : t));
                }
                s = -1;
            }
        }
    }

    private static boolean good(String t) {
        if (t.length() < 6) return false;
        int alnum = 0;
        for (int i = 0; i < t.length(); i++) if (Character.isLetterOrDigit(t.charAt(i))) alnum++;
        return alnum >= 4 && alnum * 3 >= t.length();
    }
}
